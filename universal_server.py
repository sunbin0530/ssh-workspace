"""Multi-profile, multi-session SSH MCP with a loopback-only human terminal."""
import argparse
from dataclasses import asdict, replace
from ipaddress import ip_address
from pathlib import Path
import queue
import re
import socket
import threading
import time
import tkinter as tk
from types import SimpleNamespace
import uuid
import webbrowser

import paramiko
from mcp.server.fastmcp import FastMCP

from bastion_state import MENU_TOKEN, asset_menu_text
from command_policy import deletion_reason
from job_state import SETTLED
from mcp_server import AgentConsole
from probe import build_probe_command, missing_sections, parse_probe_output, select_sections
from profiles import ProfileStore
from ssh_otp import Console, fingerprint, send_command_line, send_terminal_line
from terminal_buffer import TerminalBuffer
from redaction import redact
import transfer


HOST_VERIFICATION_COMMAND = 'hostname && hostname -I'
# Results carried across a reconnect. Each entry can hold a whole capped job output (128 KiB),
# so an uncapped dictionary grows by megabytes on every re-authentication of a long session.
PREVIOUS_RESULTS_KEEP = 50
# Answers a blocked prompt may receive. Anything else must be a new command or an interrupt.
STDIN_ANSWERS = frozenset(('y', 'n', 'yes', 'no', ''))
SHELL_KEEPALIVE_INTERVAL = 60
SHELL_KEEPALIVE_INPUT = b':\r'
SHELL_TARGET = re.compile(
    r'(?:^|\n)(?:\[(?P<bracket>[\w.-]+@[\w.-]+) [^\]\n]*\][#$]'
    r'|(?P<plain>[\w.-]+@[\w.-]+):[^\n]*[#$])\s*$', re.ASCII)


class SessionConsole(AgentConsole):
    PROMPT_TIMEOUT = 300
    browser_handles_bastion_auth = True
    terminal_type = 'xterm-256color'

    def __init__(self, profile, manager):
        self.profile = profile
        self.manager = manager
        self.terminal = TerminalBuffer()
        self.terminal_dimensions = (140, 40)
        self.connection_attempt = 1
        self.connection_error = None
        self.previous_results = {}
        self.target_hint = None
        self.verified_host = None
        self.verification_job = None
        self.shell_keepalive = True
        self.control_revision = 0
        self.controller = None
        # 共享写：浏览器终端的键盘可用，同时工具仍可提交命令（仅限已确认的目标 Shell）。
        # 与 human_active 的区别：共享模式不 invalidate_target，不需要重新确认主机。
        self.shared = False
        self.last_human_input_at = 0.0
        self.pending_human_input = 0
        self.transfer = None
        self.prompt_lock = threading.Lock()
        self.browser_prompt = None
        args = SimpleNamespace(host=profile.host, port=profile.port, user=profile.username,
                               fingerprint=profile.fingerprint, adapter=profile.adapter, command_file=None)
        super().__init__(args, manager.root)
        self.auth_stage = 'connecting'
        self.root.title(f'SSH 认证 / 审批 — {profile.name}')

    def prompt_is_live(self):
        transport = getattr(self, 'transport', None)
        channel = getattr(self, 'channel', None)
        return (not self.stop.is_set() and (transport is None or transport.is_active())
                and (channel is None or not channel.closed))

    def request_prompt(self, kind, title, content, timeout=PROMPT_TIMEOUT):
        request = {'id': uuid.uuid4().hex, 'kind': kind, 'title': title, 'content': content,
                   'done': threading.Event(), 'answer': None, 'deadline': time.monotonic() + timeout}
        with self.prompt_lock:
            if self.browser_prompt or not self.prompt_is_live():
                return None
            self.browser_prompt = request
        try:
            while self.prompt_is_live() and time.monotonic() < request['deadline']:
                if request['done'].wait(.1):
                    return request['answer'] if self.prompt_is_live() else None
            return None
        finally:
            with self.prompt_lock:
                self.browser_prompt = None

    def prompt_pending(self, request):
        return (request and not request['done'].is_set()
                and time.monotonic() < request['deadline'] and self.prompt_is_live())

    def prompt_view(self):
        with self.prompt_lock:
            request = self.browser_prompt
            if self.prompt_pending(request):
                return {key: request[key] for key in ('id', 'kind', 'title', 'content')}

    def answer_prompt(self, prompt_id, approved, value):
        with self.prompt_lock:
            request = self.browser_prompt
            if not self.prompt_pending(request) or request['id'] != prompt_id:
                raise ValueError('此提示已结束，请查看页面当前状态。')
            if approved and request['kind'] == 'secret' and not value:
                raise ValueError('请输入凭证。')
            request['answer'] = (value if request['kind'] in ('secret', 'share') else True) if approved else None
            request['done'].set()

    def ask_secret(self, title, prompt):
        answer = self.request_prompt('secret', title, prompt)
        if answer is None:
            raise RuntimeError('认证已取消或超时')
        self.secrets.append(answer)
        return answer

    def review_command(self, command):
        return self.request_prompt('approval', '确认远端命令', redact(command, self.secrets)) is True

    def tool_write_blocked(self, grace=1.5, typing_ttl=30):
        """工具写入闸门。

        human_active：登录/菜单阶段由人独占，工具一律不写。
        shared：人在终端里也能敲键，只有「无在跑任务 + 输入行没有未提交的内容 +
        最近 grace 秒没按键」时才允许工具写入，避免两个来源的字节在同一个 PTY 上交错，
        把半条命令拼接起来。typing_ttl 之后仍未回车视为放弃该行。
        """
        if self.human_active:
            return True
        if not getattr(self, 'shared', False):
            return False
        idle = time.monotonic() - getattr(self, 'last_human_input_at', 0.0)
        if self.jobs.active or idle < grace:
            return True
        return bool(getattr(self, 'pending_human_input', 0)) and idle < typing_ttl

    def note_human_input(self, text):
        """记录人在共享终端里的按键；回车表示一行已提交，计数清零。"""
        self.last_human_input_at = time.monotonic()
        if '\n' in text or '\r' in text:
            self.pending_human_input = 0
        else:
            self.pending_human_input = getattr(self, 'pending_human_input', 0) + len(text)

    def invalidate_target(self):
        """Caller holds the manager lock. Invalidate queued work and open approvals."""
        self.target_ready = False
        self.verified_host = None
        self.verification_job = None
        self.control_revision += 1
        self.jobs.uncertain()
        with self.prompt_lock:
            request = self.browser_prompt
            if request and request['kind'] == 'approval':
                request['answer'] = None
                request['done'].set()

    def share_menu(self):
        if self.auth_stage != 'submitted' or self.human_active or self.stop.is_set():
            return
        content = self.bastion.candidate
        for secret in self.secrets:
            if secret:
                content = content.replace(secret, '[REDACTED]')
        reviewed = self.request_prompt('share', '确认共享资产菜单', content)
        if reviewed is not None and self.auth_stage == 'submitted' and not self.human_active and not self.stop.is_set():
            self.bastion.grant(reviewed)

    def can_confirm_target(self, revision):
        return (revision == self.control_revision and not self.human_active and self.auth_stage == 'shell'
                and self.channel and not self.channel.closed and not self.stop.is_set())

    def queue_target_confirmation(self, revision):
        with self.manager.lock:
            if type(revision) is not int or not self.can_confirm_target(revision):
                raise ValueError('目标状态已变化，请刷新状态后重新确认。')
            with self.jobs.lock:
                key = self.jobs.active
                if key and self.jobs.items[key]['status'] != 'disconnected_outcome_unknown':
                    raise ValueError('请等待当前 Agent 任务结束，再确认目标。')
            self.target_ready = False
            self.events.put(('mcp_confirm', revision))

    def confirm_target(self, revision=None):
        if revision is None:
            # Tk button callback: no argument is passed, so take the live revision
            # and re-enter through the queue. Handling the body inline would hit
            # the revision guard below and silently do nothing.
            if self.auth_stage != 'shell' or not self.channel or self.channel.closed:
                self.notify('尚未进入 Shell，请先完成 OTP 和资产选择')
                return
            with self.manager.lock:
                revision = self.control_revision
            try:
                self.queue_target_confirmation(revision)
            except ValueError as error:
                self.notify(str(error))
            return
        with self.manager.lock:
            if not self.can_confirm_target(revision):
                return
        key = self.jobs.active
        if key:
            job = self.jobs.read(key)
            if job['status'] == 'disconnected_outcome_unknown':
                checked = self.request_prompt('confirm', '核实接管前任务',
                    '接管前任务结果未知。请先核实远端操作已结束、终端已回到目标 Shell。\n'
                    '确认后保留该任务的未知结果记录，仅允许新的命令。')
                if not checked:
                    return
        with self.manager.lock:
            if not self.can_confirm_target(revision):
                return
            with self.jobs.lock:
                if key and self.jobs.active == key and self.jobs.items[key]['status'] == 'disconnected_outcome_unknown':
                    self.jobs.items[key]['status'] = 'outcome_unknown_reviewed_by_user'
                    self.jobs.active = None
            self.verified_host = None
            self.verification_job = None
            self.control_revision += 1
            self.target_ready = True
            self.notify('目标 Shell 已由用户确认，等待 Agent 命令')

    def verify_host_key(self, key):
        actual = fingerprint(key)
        if self.args.fingerprint:
            return super().verify_host_key(key)
        approved = self.request_prompt('confirm', '核对 SSH 主机指纹',
            f'{self.profile.username}@{self.profile.host}:{self.profile.port}\n\n{actual}\n\n'
            '与管理员或可信记录核对一致后，确认保存此指纹。')
        if not approved or self.stop.is_set():
            raise RuntimeError('Host key was not approved')
        self.profile = replace(self.profile, fingerprint=actual)
        self.manager.profiles.save(self.profile)
        self.args.fingerprint = actual

    def authenticate(self, transport):
        self.auth_stage = 'ssh_authenticating'
        # Paramiko waits for keyboard-interactive callbacks within this deadline.
        transport.auth_timeout = self.PROMPT_TIMEOUT * 2 + 30
        if not self.profile.private_key_path:
            return super().authenticate(transport)
        key_path = Path(self.profile.private_key_path).expanduser()
        try:
            key = paramiko.PKey.from_path(key_path)
        except (paramiko.PasswordRequiredException, TypeError):
            phrase = self.ask_secret('SSH 私钥口令', f'请输入私钥口令：{key_path.name}')
            key = paramiko.PKey.from_path(key_path, password=phrase.encode())
        transport.auth_publickey(self.profile.username, key)
        if not transport.is_authenticated():
            raise RuntimeError('Private-key authentication was not completed')

    def on_connection_error(self, phase, error):
        detail = redact(str(error), self.secrets)
        detail = ' '.join(detail.split())
        detail = ''.join(char for char in detail if char.isprintable())[:600]
        self.connection_error = {'phase': phase, 'type': type(error).__name__, 'detail': detail}
        super().on_connection_error(phase, detail or type(error).__name__)

    def on_terminal_data(self, data):
        self.terminal.append(data)

    def resize_terminal(self, cols, rows):
        with self.manager.lock:
            self.terminal_dimensions = (cols, rows)
            self.on_terminal_opened()

    def on_terminal_opened(self):
        with self.manager.lock:
            if self.channel and not self.channel.closed and not self.stop.is_set():
                cols, rows = self.terminal_dimensions
                self.channel.resize_pty(width=cols, height=rows)

    def on_terminal_idle(self, tail, idle_seconds):
        if not self.shell_keepalive or idle_seconds < SHELL_KEEPALIVE_INTERVAL:
            return False
        match = SHELL_TARGET.search(tail)
        if not match or (match.group('bracket') or match.group('plain')) != self.target_hint:
            return False
        with self.manager.lock:
            channel = self.channel
            if (not self.shell_keepalive or self.auth_stage != 'shell' or not self.target_ready
                    or not self.verified_host or self.human_active or self.controller is not None
                    or self.jobs.active or self.navigation_pending or self.stop.is_set()
                    or not channel or channel.closed or self.prompt_view()):
                return False
            # Do not wait behind a sender. The control lock prevents a takeover
            # or queued Agent job from starting while these two bytes are sent.
            if not self.send_lock.acquire(blocking=False):
                return False
            try:
                if channel.recv_ready() or not channel.send_ready():
                    return False
                if channel.send(SHELL_KEEPALIVE_INPUT) != len(SHELL_KEEPALIVE_INPUT):
                    raise OSError('Incomplete shell keepalive write')
            except (OSError, EOFError):
                self.shell_keepalive = False
                self.target_ready = False
                self.control_revision += 1
                self.terminal.append('\r\n[SSH Workspace] Shell 保活发送失败，请检查终端并重新确认目标。\r\n'.encode())
            finally:
                self.send_lock.release()
        return True

    def read_job(self, job_id):
        if job_id in self.previous_results:
            return self.previous_results[job_id]
        if job_id not in self.jobs.items:
            # A pruned or mismatched id used to surface as a KeyError; say what to do instead.
            raise ValueError('Unknown job_id for this session; recent settled jobs are pruned, '
                             'so read a result before starting new work')
        result = self.jobs.read(job_id, self.secrets)
        if result['status'] == 'awaiting_user_confirmation':
            prompt = self.prompt_view()
            result['approval'] = {
                'ready': bool(prompt and prompt['kind'] == 'approval'),
                'location': 'SSH Workspace browser, 待审批命令 button',
                'reason': redact(self.jobs.items[job_id]['approval_reason'], self.secrets),
                'action': 'Click 确认执行 or 取消 in SSH Workspace. Do not type an approval into chat.',
            }
        if (self.target_ready and not self.stop.is_set()
                and self.verification_job == (job_id, self.control_revision)
                and result['status'] == 'completed' and result['exit_code'] == 0):
            lines = result['output'].strip().splitlines()
            if len(lines) == 2 and re.fullmatch(r'[A-Za-z0-9_.-]{1,253}', lines[0]):
                try:
                    addresses = [str(ip_address(value)) for value in lines[1].split()]
                except ValueError:
                    addresses = []
                if addresses:
                    self.verified_host = {'hostname': lines[0], 'addresses': addresses}
        return result

    def on_terminal_text(self, clean, tail, previous_stage):
        if self.auth_stage == 'shell' and self.adapter.post_login_mfa and (menu := asset_menu_text(tail)):
            with self.manager.lock:
                self.invalidate_target()
                self.target_hint = None
                self.bastion.reset()
                self.bastion.feed(menu, True)
                self.auth_stage = 'submitted'
            super().on_terminal_text(clean, tail, previous_stage)
            return
        if (match := SHELL_TARGET.search(tail)) and (self.auth_stage == 'shell' or self.human_active):
            hint = match.group('bracket') or match.group('plain')
            if len(hint) <= 253 and hint != self.target_hint:
                with self.manager.lock:
                    if self.target_hint is not None:
                        self.invalidate_target()
                    self.target_hint = hint
        # Admit only post-authentication output to the shareable menu. The
        # transition chunk can contain terminal echo from the login dialogue.
        if self.auth_stage == 'submitted':
            if previous_stage != 'submitted':
                marker = tail.rfind('操作命令')
                if marker >= 0:
                    self.bastion.feed(tail[marker:], True)
            else:
                self.bastion.feed(clean, True)
        elif self.auth_stage == 'shell':
            self.bastion.feed(clean, False)
        if self.target_ready:
            self.jobs.feed(clean)
        super().on_terminal_text(clean, tail, previous_stage)

    def execute_job(self, key, wrapped):
        def allowed():
            return (self.auth_stage == 'shell' and self.target_ready and not self.human_active
                    and not self.stop.is_set() and self.jobs.active == key
                    and self.jobs.items[key].get('target_revision') == self.control_revision
                    and self.jobs.items[key]['status'] == 'running')

        try:
            with self.send_lock:
                channel = self.channel
                if channel is None or channel.closed or not allowed():
                    raise RuntimeError('Target Shell is no longer available')
                send_command_line(channel, wrapped, self.stop, pause=.001,
                                  abort_if=lambda: not allowed(), guard=self.manager.lock)
        except Exception:
            with self.manager.lock:
                self.jobs.uncertain(key)
                if self.jobs.active == key:
                    self.target_ready = False

    def interrupt_job(self, reason='agent requested interrupt'):
        """Stop a foreground command with Ctrl+C and release the job slot.

        Lock order is send_lock then manager.lock, matching execute_job, so a
        concurrent job submission cannot deadlock against this call.
        """
        with self.send_lock:
            with self.manager.lock:
                key = self.jobs.active
                if not key:
                    raise ValueError('No active job to interrupt; nothing is running')
                if self.human_active:
                    raise ValueError('User holds human control; release it in SSH Workspace first')
                status = self.jobs.items[key]['status']
                channel = self.channel
                if status == 'running':
                    if channel is None or channel.closed or self.stop.is_set():
                        raise RuntimeError('Target Shell is no longer available')
                    channel.sendall(b'\x03')
                self.jobs.interrupt(key, reason)
                return {'job_id': key, 'status': 'interrupted', 'sent_ctrl_c': status == 'running'}

    def send_stdin_answer(self, answer):
        """Answer a blocking prompt with one whitelisted token plus Enter.

        Only y/n/yes/no/empty are accepted so this cannot become a channel for
        arbitrary keystrokes, passwords or inline credentials.
        """
        value = '' if answer is None else answer.strip().lower()
        if value not in STDIN_ANSWERS:
            raise ValueError('answer must be one of y, n, yes, no or an empty line')
        with self.send_lock:
            with self.manager.lock:
                if self.human_active:
                    raise ValueError('User holds human control; release it in SSH Workspace first')
                channel = self.channel
                if channel is None or channel.closed or self.stop.is_set():
                    raise RuntimeError('Target Shell is no longer available')
                channel.sendall(value.encode('utf-8') + b'\r')
                return {'answer': value, 'sent': True, 'active_job_id': self.jobs.active}

    def append(self, text):
        Console.append(self, redact(text, self.secrets))

    def disconnect(self):
        with self.manager.lock:
            self.invalidate_target()
            self.stop.set()
            self.controller = None
            self.human_active = False
        super().disconnect()

    def handle_control_event(self, kind, value):
        if kind == 'mcp_connect':
            self.connect()
            return False
        if kind == 'mcp_human':
            self.status.set('人工接管中，Agent 输入已暂停' if self.human_active else '已交还 Agent，等待核对主机')
            return False
        if kind in ('mcp_confirm', 'mcp_share', 'mcp_disconnect', 'mcp_submit'):
            def handle():
                if kind == 'mcp_confirm':
                    self.confirm_target(value)
                elif kind == 'mcp_share':
                    self.share_menu()
                elif kind == 'mcp_disconnect':
                    if not self.jobs.active or self.request_prompt('confirm', '断开会话', '当前任务尚未结束，断开可能影响前台进程。'):
                        self.disconnect()
                elif kind == 'mcp_submit':
                    self.submit_queued_job(*value)
                else:
                    super(SessionConsole, self).handle_control_event(kind, value)
            threading.Thread(target=handle, daemon=True).start()
            return False
        return super().handle_control_event(kind, value)

    def submit_queued_job(self, key, expires):
        def current():
            return (self.target_ready and self.auth_stage == 'shell' and not self.human_active
                    and not self.stop.is_set() and time.monotonic() <= expires
                    and job.get('target_revision') == self.control_revision)

        with self.manager.lock:
            job = self.jobs.items[key]
            if not current() or job['status'] != 'queued':
                self.jobs.approve(key, False)
                return
            reason = job['approval_reason']
            if reason:
                self.jobs.mark_awaiting(key)
        approved = self.review_command(reason + '\n\n' + job['command']) if reason else True
        with self.manager.lock:
            wrapped = self.jobs.approve(key, approved and current())
        if wrapped:
            self.execute_job(key, wrapped)


class Manager:
    def __init__(self, profiles_path):
        self.root = tk.Tk()
        self.root.withdraw()
        self.profiles = ProfileStore(profiles_path)
        self.sessions = {}
        self.lock = threading.RLock()
        self.requests = queue.Queue()
        self.browser_url = None
        self.browser_seen = None
        self.root.after(50, self.pump)

    def pump(self):
        try:
            while True:
                task = self.requests.get_nowait()
                if task.get('cancelled'):
                    continue
                try:
                    task['value'] = task['fn']()
                except Exception as error:
                    task['error'] = str(error)
                finally:
                    task['done'].set()
        except queue.Empty:
            pass
        self.root.after(50, self.pump)

    def local(self, fn):
        task = {'fn': fn, 'done': threading.Event()}
        self.requests.put(task)
        if not task['done'].wait(10):
            task['cancelled'] = True
            raise RuntimeError('Local UI is busy; inspect the local window before retrying')
        if 'error' in task:
            raise ValueError(task['error'])
        return task.get('value')

    def open_ui(self):
        with self.lock:
            if self.browser_seen is not None and time.monotonic() - self.browser_seen < 60:
                return 'local_browser_already_open'
            if self.browser_url and webbrowser.open(self.browser_url):
                self.browser_seen = time.monotonic()
                return 'local_browser_requested'
            return 'local_browser_unavailable'

    def browser_heartbeat(self):
        with self.lock:
            self.browser_seen = time.monotonic()

    def prompts(self):
        with self.lock:
            return [dict(prompt, session_id=key, name=console.profile.name)
                    for key, console in self.sessions.items() if (prompt := console.prompt_view())]

    def connect(self, profile_id):
        profile = self.profiles.get(profile_id)

        def create():
            key = uuid.uuid4().hex[:12]
            console = SessionConsole(profile, self)
            with self.lock:
                self.sessions[key] = console
            console.events.put(('mcp_connect', None))
            if self.browser_seen is None:
                self.open_ui()
            return self.connection_request(key, console)

        return self.local(create)

    def reconnect(self, key):
        def restart():
            with self.lock:
                old = self.get(key)
                if old.closed or old.auth_stage != 'disconnected' or not old.stop.is_set():
                    raise ValueError('只能重新连接已断开的会话。')
                console = SessionConsole(old.profile, self)
                console.connection_attempt = old.connection_attempt + 1
                console.terminal_dimensions = old.terminal_dimensions
                console.shell_keepalive = old.shell_keepalive
                console.terminal.append(old.terminal.since(0)[1])
                console.terminal.append(b'\r\n\x1b[0m[SSH Workspace: new SSH connection]\r\n')
                console.previous_results = old.previous_results.copy()
                with old.jobs.lock:
                    for job_id in old.jobs.items:
                        console.previous_results[job_id] = old.jobs.read(job_id, old.secrets)
                # Keep the newest results only; the oldest are the least likely to be re-read.
                while len(console.previous_results) > PREVIOUS_RESULTS_KEEP:
                    console.previous_results.pop(next(iter(console.previous_results)))
                old.close()
                self.sessions[key] = console
                self.select_session(key)
                console.events.put(('mcp_connect', None))
                return self.connection_request(key, console)
        return self.local(restart)

    @staticmethod
    def connection_request(key, console):
        return {'session_id': key, 'profile_id': console.profile.id,
                'connection_attempt': console.connection_attempt, 'status': 'local_authentication_requested'}

    def get(self, session_id=None):
        with self.lock:
            if not session_id:
                if len(self.sessions) != 1:
                    raise ValueError('Specify session_id; there must be exactly one session to omit it')
                return next(iter(self.sessions.values()))
            if session_id not in self.sessions:
                raise ValueError('Unknown session_id')
            return self.sessions[session_id]

    def statuses(self, browser=False):
        with self.lock:
            return [self.status(key, browser=browser) for key in reversed(self.sessions)]

    def select_session(self, key):
        with self.lock:
            if key not in self.sessions:
                raise ValueError('会话不存在。')
            self.sessions[key] = self.sessions.pop(key)

    def mark_session_used(self, console):
        with self.lock:
            key = next((key for key, value in self.sessions.items() if value is console), None)
            if key is not None:
                self.select_session(key)

    def set_shell_keepalive(self, key, enabled):
        if type(enabled) is not bool:
            raise ValueError('Shell 保活开关必须为布尔值。')
        with self.lock:
            console = self.get(key)
            if enabled and (console.auth_stage != 'shell' or not console.target_ready
                            or not console.verified_host or console.stop.is_set()
                            or not console.channel or console.channel.closed):
                raise ValueError('请先确认目标 Shell 并核对主机，再开启 Shell 保活。')
            console.shell_keepalive = enabled

    def remove_session(self, key):
        def remove():
            with self.lock:
                if key not in self.sessions:
                    raise ValueError('会话不存在。')
                console = self.sessions[key]
                if console.auth_stage != 'disconnected' or not console.stop.is_set():
                    raise ValueError('请先断开此会话，再删除记录。')
                console.close()
                del self.sessions[key]
        return self.local(remove)

    def status(self, key, browser=False):
        console = self.get(key)
        confirmed = console.target_ready and not console.stop.is_set()
        verified_host = console.verified_host if confirmed else None
        return {'session_id': key, 'profile_id': console.profile.id, 'name': console.profile.name,
                'connection_attempt': console.connection_attempt,
                'host': console.profile.host, 'username': console.profile.username,
                'connected': bool(console.transport and console.transport.is_authenticated() and not console.stop.is_set()),
                'stage': console.auth_stage, 'target_confirmed': confirmed, 'verified_host': verified_host,
                'connection_error': console.connection_error if console.auth_stage == 'disconnected' else None,
                **({'target_revision': console.control_revision} if browser else {}),
                'verification_command': HOST_VERIFICATION_COMMAND if confirmed and not verified_host else None,
                'shell_keepalive': console.shell_keepalive,
                'transfer': (getattr(console, 'transfer', None) or {}).get('remote_path'),
                'human_active': console.human_active, 'shared': getattr(console, 'shared', False),
                'asset_menu_shared': console.bastion.shared,
                'active_job_id': console.jobs.active, 'navigation': console.navigation, 'window_closed': console.closed}


def build_server(manager):
    server = FastMCP(
        'ssh-otp', log_level='WARNING',
        instructions=(
            'Use ssh_sessions to discover session IDs. After the user confirms the target Shell, '
            'call ssh_verify_host and then ssh_result before other remote commands. '
            'For remote Linux commands use ssh_submit with a single-line command argument, not data. '
            'After host verification prefer ssh_probe for the standard environment snapshot '
            '(identity, system, resources, network, runtimes, versions, workload, containers) '
            'instead of writing that battery by hand. '
            'When content cannot fit one command line, call ssh_upload to copy a local file '
            'through the same channel; it verifies the remote checksum before returning. '
            'Do not run those commands in the local PowerShell or Bash. '
            'Inspect script effects yourself and use deletion_summary for concrete deletion operations. '
            'ssh_submit and ssh_result block up to their wait_seconds and return as soon as the job finishes; '
            'never sleep locally between polls, just call ssh_result again with wait_seconds. '
            'queued does not mean an approval prompt is ready. '
            'When a job stays running because the remote prompt blocks, answer it with '
            'ssh_stdin (y/n/yes/no/empty) or stop it with ssh_interrupt; never ask the user '
            'to type into the terminal for this. '
            'The user completes authentication and any deletion approval in SSH Workspace.'
        ),
    )

    @server.tool()
    def ssh_profiles() -> list[dict]:
        """List non-secret saved connection profiles. User adds/edits profiles locally; never pass credentials in tools."""
        return [asdict(item) for item in manager.profiles.list()]

    @server.tool()
    def ssh_connect(profile_id: str | None = None) -> dict:
        """Create a persistent SSH session from a saved profile and open the human terminal. User completes local password/OTP/key/trust prompts. Returns session_id, not authentication success."""
        if profile_id is None:
            profiles = manager.profiles.list()
            if not profiles:
                return {'status': 'profile_required', 'ui': manager.local(manager.open_ui)}
            if len(profiles) != 1:
                raise ValueError('Call ssh_profiles and specify a profile_id')
            profile_id = profiles[0].id
        return manager.connect(profile_id)

    @server.tool()
    def ssh_open_ui() -> dict:
        """Open the local human terminal UI without exposing its browser-only access token to the model."""
        return {'status': manager.local(manager.open_ui)}

    @server.tool()
    def ssh_sessions() -> list[dict]:
        """List session identities and stages, without terminal/login transcripts."""
        return manager.statuses()

    @server.tool()
    def ssh_status(session_id: str | None = None) -> dict:
        """Read the current state and whether to use ssh_verify_host. Discover the session ID with ssh_sessions before calling this tool."""
        with manager.lock:
            console = manager.get(session_id)
            key = next(key for key, value in manager.sessions.items() if value is console)
            return manager.status(key)

    def submit_remote_command(command: str, session_id: str | None, deletion_summary: str | None = None,
                              wait_seconds: int = 0) -> dict:
        if deletion_summary is not None and (not deletion_summary.strip() or len(deletion_summary) > 2000):
            raise ValueError('deletion_summary must describe the concrete deletion and its affected targets')
        with manager.lock:
            console = manager.get(session_id)
            if console.profile.adapter == 'company-bastion' and console.auth_stage == 'submitted':
                raise ValueError('The target Shell is no longer active. Select the target from the bastion menu, then confirm and verify the host again.')
            if getattr(console, 'transfer', None):
                raise ValueError('A file upload is in progress; read its result before sending commands')
            if console.human_active:
                raise ValueError('User holds human control; release it in SSH Workspace first')
            if console.tool_write_blocked():
                raise ValueError('User is typing in the shared terminal; retry in a moment')
            if not console.target_ready or console.stop.is_set() or console.navigation_pending:
                raise ValueError('User must release human control and confirm the target Shell locally')
            verifying = console.verified_host is None
            if verifying and command.strip() != HOST_VERIFICATION_COMMAND:
                raise ValueError('First verify the current host with ssh_verify_host, then read its ssh_result')
            key = console.jobs.submit(command, deletion_summary)
            console.jobs.items[key]['target_revision'] = console.control_revision
            requires_confirmation = bool(console.jobs.items[key]['approval_reason'])
            if verifying:
                console.verification_job = (key, console.control_revision)
            manager.mark_session_used(console)
            console.events.put(('mcp_submit', (key, time.monotonic() + 300)))
        queued = {'job_id': key, 'status': 'queued', 'requires_confirmation': requires_confirmation,
                  'next_action': 'Call ssh_result with wait_seconds; do not sleep locally between polls.'}
        if wait_seconds <= 0:
            return queued
        # Blocking happens outside manager.lock: the SSH reader thread needs that
        # lock to record output and finish the job, so waiting inside it deadlocks.
        console.jobs.wait_for(key, wait_seconds)
        with manager.lock:
            result = console.read_job(key)
        result['requires_confirmation'] = requires_confirmation
        result['settled'] = result['status'] in SETTLED
        if result['status'] == 'awaiting_user_confirmation':
            result['next_action'] = 'Ask the user to approve in SSH Workspace 待审批命令, then call ssh_result again.'
        elif not result['settled']:
            result['next_action'] = 'Still running. Call ssh_result with wait_seconds again, or ssh_interrupt if it is stuck.'
        return result

    @server.tool()
    def ssh_verify_host(session_id: str) -> dict:
        """Run a fixed read-only hostname and IP check on the user-confirmed remote Shell and wait for its result. Pass only session_id. If status is still running, read it with ssh_result."""
        return submit_remote_command(HOST_VERIFICATION_COMMAND, session_id, wait_seconds=10)

    @server.tool()
    def ssh_probe(session_id: str | None = None, sections: str | None = None,
                  wait_seconds: int | None = None) -> dict:
        """Run one fixed, read-only environment probe on the confirmed target and return labeled sections.

        Use it right after ssh_verify_host instead of writing a whoami/version/ports battery by hand:
        identity, system, resources, network, runtimes, versions, workload and containers come back
        as separate sections with exit codes, in one round trip. It runs no user-supplied command, so
        it needs no deletion approval. `sections` is a comma-separated filter over those names.
        If the result is still running, call ssh_result before sending anything else.

        Each section is bounded on the remote side, so a wedged command reports exit 124 instead of
        holding the probe open. wait_seconds only bounds how long one call blocks, and it defaults to
        a budget derived from the section count; it returns as soon as the job settles, so passing a
        larger value costs nothing unless the remote really hangs.
        """
        names = [item.strip() for item in sections.split(',')] if sections else None
        # The wait is a backstop, not the primary bound: remote sections already time out on their own.
        budget = min(55, 10 + 6 * len(select_sections(names)))
        if wait_seconds is not None:
            budget = wait_seconds
        token = 'PRB' + uuid.uuid4().hex[:10]
        result = submit_remote_command(build_probe_command(token, names), session_id, None, budget)
        with manager.lock:
            console = manager.get(session_id)
            key = next(key for key, value in manager.sessions.items() if value is console)
            host = console.verified_host
        result['session_id'] = key
        result['probe'] = {'host': host, 'sections': [], 'missing': []}
        if result.get('status') == 'completed':
            found = parse_probe_output(result.pop('output', '') or '', token)
            result['probe']['sections'] = found
            result['probe']['missing'] = missing_sections(found, names)
        return result

    @server.tool()
    def ssh_submit(command: str, session_id: str | None = None, deletion_summary: str | None = None,
                   wait_seconds: int = 25) -> dict:
        """Run a single-line remote command via command, not data, and normally return the finished result. Agent must inspect scripts and indirect effects first. If they delete resources or data, supply deletion_summary describing targets and impact to request approval. Do not request approval merely for shell substitution or script execution. Explicit deletion is also detected locally. Blocks up to wait_seconds (capped at 60) so short commands finish in one call; a job needing approval returns at once with approval.ready. If status is still running, call ssh_result with wait_seconds instead of sleeping locally. Direct the user to SSH Workspace only when approval.ready is true."""
        return submit_remote_command(command, session_id, deletion_summary, wait_seconds)

    @server.tool()
    def ssh_interrupt(session_id: str | None = None, reason: str | None = None) -> dict:
        """Send Ctrl+C to the confirmed target Shell and stop the job that is stuck.

        Use this when ssh_result keeps reporting status running because the remote
        command waits for input or never finishes. Queued or awaiting jobs are
        cancelled without sending bytes. Read ssh_result afterwards: the end marker
        is lost on interrupt, so the job reports interrupted with partial output.
        """
        console = manager.get(session_id)
        text = (reason or 'agent requested interrupt').strip()[:200]
        result = console.interrupt_job(text)
        manager.mark_session_used(console)
        return result

    @server.tool()
    def ssh_stdin(answer: str, session_id: str | None = None) -> dict:
        """Answer a remote interactive prompt that is blocking a submitted job.

        answer must be y, n, yes, no or an empty line; anything else is rejected so
        this stays a confirmation channel rather than a general keystroke feed.
        Typical use is a cp overwrite prompt. Prefer ssh_interrupt when the prompt
        should be abandoned instead of answered. ssh_result reports such a blocked
        job as status=running with pending_prompt set.
        """
        console = manager.get(session_id)
        result = console.send_stdin_answer(answer)
        manager.mark_session_used(console)
        return result

    def require_transfer_target(console):
        """Shared guards for any PTY transfer; both callers must reject the same states."""
        if console.human_active:
            raise ValueError('User holds human control; release it in SSH Workspace first')
        if console.tool_write_blocked():
            raise ValueError('User is typing in the shared terminal; retry in a moment')
        if not console.target_ready or console.stop.is_set() or console.navigation_pending:
            raise ValueError('User must release human control and confirm the target Shell locally')
        if not console.verified_host:
            raise ValueError('Verify the current host with ssh_verify_host before transferring files')
        if console.jobs.active:
            raise ValueError('Another command is in progress; read its result first')
        if console.transfer:
            raise ValueError('Another transfer is in progress')

    @server.tool()
    def ssh_upload(local_path: str, remote_path: str, session_id: str | None = None) -> dict:
        """Upload one local file into the confirmed remote Shell over the existing SSH channel.

        Use this when content cannot travel through ssh_submit's single-line command
        argument, for example a script or tarball. A directory is packed into a tar.gz here
        and extracted into remote_path, which must already exist. Bytes travel as base64
        through the PTY; a missing or unwritable destination is refused before anything is
        sent, and an interrupted upload leaves a partial result that must be re-sent.
        The Agent reads local_path itself, so only send files the user agreed to
        transfer. Verify the host with ssh_verify_host first.
        """
        with manager.lock:
            console = manager.get(session_id)
            key = next(key for key, value in manager.sessions.items() if value is console)
            require_transfer_target(console)
            source = transfer.check_local(local_path)
            try:
                data = transfer.tar_directory(source) if source.is_dir() else source.read_bytes()
            except OSError:
                raise ValueError('local_path could not be read') from None
            console.transfer = {'local_path': str(source), 'remote_path': remote_path}
        try:
            result = transfer.upload(console, data, remote_path, extract=source.is_dir())
        finally:
            with manager.lock:
                console.transfer = None
        manager.mark_session_used(console)
        return {'session_id': key, 'local_path': str(source), 'remote_path': remote_path,
                'kind': 'directory' if source.is_dir() else 'file', **result}

    @server.tool()
    def ssh_write(remote_path: str, content: str, session_id: str | None = None) -> dict:
        """Write Agent-provided text to a remote file over the same SSH channel and verify it.

        Use it when the payload is text already in hand — a script, a config fragment, a service
        unit — instead of staging a local file and calling ssh_upload. Bytes travel as base64
        through the PTY and the remote md5 must match before returning, so the parent directory of
        remote_path must already exist. Content is capped at 256 KiB; send larger or binary
        payloads with ssh_upload. The same target verification and human-control guards as
        ssh_upload apply, and credential destinations such as ~/.ssh/id_rsa are refused.
        """
        data = transfer.check_content(content)
        transfer.check_content_target(remote_path)
        with manager.lock:
            console = manager.get(session_id)
            key = next(key for key, value in manager.sessions.items() if value is console)
            require_transfer_target(console)
            console.transfer = {'remote_path': remote_path, 'source': 'content'}
        try:
            result = transfer.upload(console, data, remote_path)
        finally:
            with manager.lock:
                console.transfer = None
        manager.mark_session_used(console)
        return {'session_id': key, 'remote_path': remote_path, **result}

    @server.tool()
    def ssh_result(job_id: str, session_id: str | None = None, wait_seconds: int = 20) -> dict:
        """Read marked job output and block until it settles or wait_seconds passes. Returns only marked output, never login or human-terminal output. Default wait 20s, capped at 60. Prefer this over sleeping locally; unknown/running outcomes must not be retried blindly. A running job that sits on an interactive prompt returns pending_prompt: answer it with ssh_stdin or stop it with ssh_interrupt instead of polling again."""
        with manager.lock:
            console = manager.get(session_id)
        # Wait outside manager.lock: the SSH reader thread needs it to finish the job.
        console.jobs.wait_for(job_id, wait_seconds)
        with manager.lock:
            result = console.read_job(job_id)
        result['settled'] = result['status'] in SETTLED
        return result

    @server.tool()
    def ssh_bastion_view(session_id: str | None = None) -> dict:
        """Read the company adapter's locally approved asset-menu transcript only."""
        console = manager.get(session_id)
        if console.profile.adapter != 'company-bastion':
            raise ValueError('This profile uses standard SSH, not the company menu adapter')
        return console.bastion.read(console.secrets)

    @server.tool()
    def ssh_bastion_send(menu_input: str, session_id: str | None = None) -> dict:
        """Send a single observed asset-menu token. No credentials/shell syntax. User must first share the menu; blocked in human mode or a Shell."""
        console = manager.get(session_id)
        if not MENU_TOKEN.fullmatch(menu_input):
            raise ValueError('Expected one safe menu token')
        if console.profile.adapter != 'company-bastion' or console.human_active or not console.bastion.shared or console.auth_stage != 'submitted' or console.stop.is_set():
            raise ValueError('Asset navigation is not authorized or applicable')
        if console.jobs.active or console.navigation_pending:
            raise ValueError('Another operation is pending')
        console.navigation_pending = True
        manager.mark_session_used(console)
        console.navigation = {'status': 'queued', 'input': menu_input}
        console.events.put(('mcp_bastion', (menu_input, time.monotonic() + 300)))
        return console.navigation

    return server


def main():
    import uvicorn
    from terminal_web import make_app

    parser = argparse.ArgumentParser()
    parser.add_argument('--profiles-file', type=Path, default=Path.home() / '.ssh-workspace/profiles.json')
    parser.add_argument('--ui', action='store_true', help='Open the standalone connection manager without an MCP client')
    args = parser.parse_args()
    manager = Manager(args.profiles_file)
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(32)
    port = listener.getsockname()[1]
    app, token = make_app(manager, port)
    manager.browser_url = f'http://127.0.0.1:{port}/#{token}'
    http = uvicorn.Server(uvicorn.Config(app, log_level='error', access_log=False, proxy_headers=False))
    threading.Thread(target=lambda: http.run(sockets=[listener]), daemon=True).start()
    server = build_server(manager)

    def serve():
        try:
            server.run(transport='stdio')
        finally:
            http.should_exit = True
            manager.requests.put({'fn': manager.root.quit, 'done': threading.Event()})

    if args.ui:
        manager.root.after(800, manager.open_ui)
    else:
        threading.Thread(target=serve, daemon=True).start()
    try:
        manager.root.mainloop()
    finally:
        with manager.lock:
            for console in manager.sessions.values():
                console.disconnect()
        http.should_exit = True
        listener.close()


if __name__ == '__main__':
    main()
