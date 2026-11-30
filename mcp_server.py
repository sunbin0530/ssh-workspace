"""Entry point for the ssh-otp MCP server. All sessions are served by universal_server."""
import threading

from job_state import Jobs
from bastion_state import BastionView, is_immediate_menu_key
from ssh_otp import Console


class AgentConsole(Console):
    """Session state shared with SessionConsole. Prompting and menus live in the web UI."""

    def __init__(self, args, parent=None):
        super().__init__(args, parent)
        # Empty command list disables the Tk self-check sequence; web sessions drive their own work.
        self.commands = ''
        self.jobs = Jobs()
        self.bastion = BastionView()
        self.navigation = {'status': 'idle'}
        self.navigation_pending = False
        self.target_ready = False
        self.opening = False
        self.closed = False
        self.root.withdraw()

    def notify(self, text):
        """Report to the UI status line when one exists; headless tests have none."""
        status = getattr(self, 'status', None)
        if status is not None:
            status.set(text)

    def connect(self):
        if self.opening:
            return
        if self.jobs.active:
            self.notify('任务状态未结清：请先读取任务结果，不要在结果未知时重新执行。')
            return
        self.target_ready = False
        self.bastion.reset()
        self.opening = True
        self.stop.clear()
        threading.Thread(target=self.run, daemon=True).start()

    def send_line(self, text):
        if self.auth_stage == 'submitted' and is_immediate_menu_key(text, self.bastion.tail):
            with self.send_lock:
                if not self.channel or self.stop.is_set():
                    raise RuntimeError('Not connected')
                self.channel.sendall(b's')
            return
        super().send_line(text)

    def send_manual(self):
        if self.jobs.active or self.navigation_pending:
            return
        # Local intervention invalidates the target assertion (user may hop to a different host).
        self.target_ready = False
        super().send_manual()

    def disconnect(self):
        self.target_ready = False
        self.opening = False
        self.jobs.uncertain()
        self.bastion.reset()
        if self.navigation_pending:
            self.navigation = {'status': 'disconnected_outcome_unknown'}
            self.navigation_pending = False
        super().disconnect()

    def close(self):
        self.closed = True
        super().close()

    def handle_control_event(self, kind, value):
        # SessionConsole handles every event it raises; unknown kinds are ignored.
        return False


def main():
    from universal_server import main as universal_main
    universal_main()


if __name__ == '__main__':
    main()