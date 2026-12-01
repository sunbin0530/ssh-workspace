"""共享写模式的离线回归：人和 Agent 同时可用，但不会同时写同一个 PTY。"""
import time
import unittest

from job_state import Jobs
from universal_server import SessionConsole


def make_console(shared=True):
    console = SessionConsole.__new__(SessionConsole)
    console.human_active = False
    console.shared = shared
    console.last_human_input_at = 0.0
    console.pending_human_input = 0
    console.jobs = Jobs()
    return console


class SharedWriteTests(unittest.TestCase):
    def test_exclusive_human_blocks_tools(self):
        console = make_console(shared=False)
        console.human_active = True
        self.assertTrue(console.tool_write_blocked())

    def test_shared_idle_allows_tools(self):
        self.assertFalse(make_console().tool_write_blocked())

    def test_shared_typing_blocks_tools(self):
        console = make_console()
        console.note_human_input('ls -l')
        self.assertTrue(console.tool_write_blocked())

    def test_enter_clears_pending_line(self):
        console = make_console()
        console.note_human_input('pwd')
        console.note_human_input('\r')
        self.assertEqual(console.pending_human_input, 0)
        # 回车后仍有 grace 窗口，避免 Agent 抢在刚提交的命令前面插入字节
        self.assertTrue(console.tool_write_blocked())
        console.last_human_input_at = time.monotonic() - 2
        self.assertFalse(console.tool_write_blocked())

    def test_abandoned_line_expires(self):
        console = make_console()
        console.note_human_input('half typed')
        console.last_human_input_at = time.monotonic() - 60
        self.assertFalse(console.tool_write_blocked())

    def test_unshared_console_is_not_affected_by_typing(self):
        console = make_console(shared=False)
        console.note_human_input('ls')
        self.assertFalse(console.tool_write_blocked())


if __name__ == '__main__':
    unittest.main()