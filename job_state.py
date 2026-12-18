"""Bounded job output. Authentication transcript is never an MCP resource."""
import re
import shlex
import threading
import time
import uuid
from command_policy import deletion_reason
from redaction import contains_credential, redact

# Statuses that will never change again. Waiting stops on these.
SETTLED = ('completed', 'rejected', 'interrupted', 'disconnected_outcome_unknown')
MAX_WAIT_SECONDS = 60

# 每个会话保留多少条已结算任务记录用于排查；更早的会被回收。
SETTLED_KEEP = 50

# Interactive prompts carry no trailing newline, so they land exactly in the
# unfinished line that read() holds back to avoid leaking a half-echoed
# credential. Recognize only confirmation-shaped prompts (never free text) so
# the held line can be surfaced as pending_prompt without weakening that guard.
PROMPT_PATTERN = re.compile(
    r'(?:'
    r'\?\s*$'                                    # cp: overwrite 'x'?
    r'|\[(?:y/n|y/n/a|y/N|Y/n|yes/no)\]'         # [y/N]
    r'|\((?:y/n|yes/no)\)'                       # (yes/no)
    r'|(?:password|passphrase|密码|口令)[^\n]{0,40}[:：]\s*$'
    r')',
    re.I)
PROMPT_MAX = 200


class Jobs:
    def __init__(self, limit=131072):
        self.lock = threading.RLock()
        # Signalled on every status transition so tools can block instead of polling.
        self.changed = threading.Condition(self.lock)
        self.limit = limit
        self.items = {}
        self.active = None

    def _prune_settled(self):
        """回收已结算的旧任务，避免长会话撞上 100 条上限。

        只回收 SETTLED 且不是 disconnected_outcome_unknown 的记录：后者代表
        「结果未知、需人工核实」，必须保留。最近 SETTLED_KEEP 条仍然留着供排查。
        调用方必须已持有 self.lock。
        """
        if self.active and self.active in self.items:
            keep_active = True
        else:
            keep_active = False
        removable = [key for key, job in self.items.items()
                     if job['status'] in SETTLED
                     and job['status'] != 'disconnected_outcome_unknown'
                     and not (keep_active and key == self.active)]
        excess = len(removable) - SETTLED_KEEP
        for key in removable[:excess] if excess > 0 else ():
            self.items.pop(key, None)

    def submit(self, command, deletion_summary=None):
        if not command.strip() or len(command) > 8000 or any(ord(c) < 32 for c in command):
            raise ValueError('Use a nonempty single-line command, at most 8000 characters, without control characters')
        if contains_credential(command) or (deletion_summary and contains_credential(deletion_summary)):
            raise ValueError('Inline credentials are not accepted. Use a remote credential file, secret manager or preconfigured environment.')
        with self.lock:
            if self.active:
                raise ValueError('Another job is pending or running; inspect its status first')
            self._prune_settled()
            if len(self.items) >= 100:
                raise ValueError('Session job limit reached; start a new connector after reviewing results')
            key = uuid.uuid4().hex
            reason = deletion_summary or deletion_reason(command)
            self.items[key] = dict(job_id=key, command=command, status='queued', approval_reason=reason,
                                   output='', exit_code=None, truncated=False, started=False, scan='')
            self.active = key
            return key

    def approve(self, key, allowed):
        with self.lock:
            job = self.items[key]
            if job['status'] not in ('queued', 'awaiting_user_confirmation'):
                return None
            job['status'] = 'running' if allowed else 'rejected'
            if not allowed:
                self.active = None
                self.changed.notify_all()
                return None
            # Single-line eval preserves current shell/cwd. Markers distinguish output from PTY echo.
            begin, end = 'SSHOTP_' + key + '_BEGIN', 'SSHOTP_' + key + '_END'
            return "printf '\\n%s\\n' " + shlex.quote(begin) + '; eval ' + shlex.quote(job['command']) + "; printf '\\n" + end + ":%s\\n' \"$?\""

    def feed(self, text):
        with self.lock:
            if not self.active:
                return
            job = self.items[self.active]
            if job['status'] != 'running':
                return
            job['scan'] += text.replace('\r', '')
            begin = '\nSSHOTP_' + job['job_id'] + '_BEGIN\n'
            if not job['started']:
                pos = job['scan'].find(begin)
                if pos < 0:
                    job['scan'] = job['scan'][-len(begin):]
                    return
                job['started'] = True
                job['scan'] = job['scan'][pos + len(begin):]
            end = re.search(r'\nSSHOTP_' + job['job_id'] + r'_END:(\d+)\n', job['scan'])
            if end:
                self._append(job, job['scan'][:end.start()])
                job['exit_code'] = int(end.group(1))
                job['status'] = 'completed'
                job['scan'] = ''
                self.active = None
                self.changed.notify_all()
            else:
                # Keep a small suffix for an end marker split across packets.
                keep = 100
                if len(job['scan']) > keep:
                    self._append(job, job['scan'][:-keep])
                    job['scan'] = job['scan'][-keep:]

    def _append(self, job, text):
        space = self.limit - len(job['output'])
        job['output'] += text[:space]
        job['truncated'] |= len(text) > space

    def uncertain(self, key=None):
        with self.lock:
            key = key or self.active
            if key and self.items[key]['status'] in ('running', 'queued', 'awaiting_user_confirmation'):
                self.items[key]['status'] = 'disconnected_outcome_unknown'
            # Do not permit further commands on a desynchronized/disconnected shell.
            self.changed.notify_all()

    def interrupt(self, key=None, reason=''):
        """Release the active job after Ctrl+C so the next command can be queued.

        The shell prompt survives Ctrl+C, so the target stays usable; only the
        end marker is lost, which is why the job must never stay 'running'.
        """
        with self.lock:
            key = key or self.active
            if not key or key not in self.items:
                return None
            job = self.items[key]
            if job['status'] not in ('running', 'queued', 'awaiting_user_confirmation'):
                return None
            job['status'] = 'interrupted'
            # Flush what already arrived: without the end marker nothing else will.
            self._append(job, job['scan'])
            job['scan'] = ''
            job['interrupt_reason'] = reason
            if self.active == key:
                self.active = None
            self.changed.notify_all()
            return key

    def mark_awaiting(self, key):
        """Move a queued job to approval wait and wake blocking readers at once."""
        with self.lock:
            job = self.items.get(key)
            if not job or job['status'] != 'queued':
                return False
            job['status'] = 'awaiting_user_confirmation'
            self.changed.notify_all()
            return True

    def wait_for(self, key, seconds):
        """Block until the job settles, needs the user, or the deadline passes.

        Returns True when the job reached a state worth reporting, False on
        timeout. Never call this while holding Manager.lock: the SSH reader
        thread needs this lock to record output and finish the job.
        """
        limit = min(max(0, seconds), MAX_WAIT_SECONDS)
        with self.lock:
            job = self.items.get(key)
            if job is None:
                return False
            deadline = time.monotonic() + limit
            while job['status'] not in SETTLED and job['status'] != 'awaiting_user_confirmation':
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self.changed.wait(remaining)
            return True

    @staticmethod
    def _pending_prompt(tail, secrets):
        """Return the held-back line when it is a recognizable input prompt.

        Anything that already looks like or contains a credential is refused,
        so this never becomes a side channel for secrets cut across packets.
        """
        line = tail.strip()
        if not line or len(line) > PROMPT_MAX:
            return None
        if any(secret and secret in line for secret in secrets):
            return None
        if contains_credential(line):
            return None
        if not PROMPT_PATTERN.search(line):
            return None
        return redact(line, secrets)

    def read(self, key, secrets=()):
        with self.lock:
            job = self.items[key]
            result = {k: job[k] for k in ('job_id', 'status', 'output', 'exit_code', 'truncated')}
            if job.get('interrupt_reason'):
                result['interrupt_reason'] = job['interrupt_reason']
            # Include buffered output only after a verified BEGIN marker; never include SSH login output.
            if job['started'] and job['status'] == 'running':
                raw = (job['output'] + job['scan'])[:self.limit]
                tail = raw.rsplit('\n', 1)[1] if '\n' in raw else raw
                # Hold the unfinished line so a split credential cannot escape
                # filtering through successive polls.
                result['output'] = raw.rsplit('\n', 1)[0] if '\n' in raw else ''
                prompt = self._pending_prompt(tail, secrets)
                if prompt:
                    result['pending_prompt'] = prompt
                    result['hint'] = ('Remote command is waiting for input; answer with ssh_stdin '
                                      '(y/n/yes/no or an empty line), or stop it with ssh_interrupt.')
            for secret in secrets:
                if secret:
                    result['output'] = result['output'].replace(secret, '[REDACTED]')
                    # A split echo ending with a secret prefix must not leak via polling.
                    for size in range(1, len(secret)):
                        if result['output'].endswith(secret[:size]):
                            result['output'] = result['output'][:-size] + '[REDACTED]'
                            break
            result['output'] = redact(result['output'], secrets)
            return result
