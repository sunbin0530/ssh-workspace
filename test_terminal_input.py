"""Offline regression checks; no network or real credentials."""
import threading
import time
import unittest

from ssh_otp import COMMAND_CHUNK, OTP_PROMPT, Console, send_command_line, send_terminal_line
from adapters import authentication_options


class LegacyInputTests(unittest.TestCase):
    def test_takeover_aborts_agent_line_before_enter(self):
        packets = []
        class Channel:
            def sendall(self, value):
                packets.append(value)
        with self.assertRaises(RuntimeError):
            send_terminal_line(Channel(), 'abc', threading.Event(), pause=0, abort_if=lambda: len(packets)>0)
        self.assertEqual(packets, [b'a'])
    def test_menu_choice_arrives_before_enter(self):
        received = []

        class Channel:
            def sendall(self, data):
                received.append((time.monotonic(), data))

        send_terminal_line(Channel(), '1', threading.Event())
        self.assertEqual([item[1] for item in received], [b'1', b'\r'])
        self.assertGreaterEqual(received[1][0] - received[0][0], .2)

    def test_otp_not_submitted_as_paste(self):
        packets = []

        class Channel:
            def sendall(self, data):
                packets.append(data)

        send_terminal_line(Channel(), '123456', threading.Event(), pause=0)
        self.assertTrue(all(len(packet) == 1 for packet in packets))
        self.assertEqual(b''.join(packets), b'123456\r')

    def test_menu_does_not_open_otp_dialog(self):
        self.assertIsNone(OTP_PROMPT.search('请选择多因子认证方式:\n [1] 手机令牌OTP\n> '))
        self.assertIsNotNone(OTP_PROMPT.search('请输入手机令牌OTP: '))

    def test_authentication_options_follow_server_menu(self):
        menu = '请选择多因子认证方式：\n  [2] 手机令牌\n  [3] 短信验证码\n  [a] 其他验证\n> '
        self.assertEqual(authentication_options(menu), {'2': '手机令牌', '3': '短信验证码', 'a': '其他验证'})
        self.assertEqual(authentication_options(menu[:-2]), {})
        self.assertEqual(authentication_options('操作命令：\n [s] 搜索资源\n> '), {})
        self.assertIsNotNone(OTP_PROMPT.search('请输入短信验证码： '))

    def test_cancel_sends_nothing(self):
        stop = threading.Event()
        stop.set()

        class Channel:
            def sendall(self, data):
                raise AssertionError('Cancelled input must not reach remote host')

        with self.assertRaises(RuntimeError):
            send_terminal_line(Channel(), '1', stop)


class ConsoleAppendTests(unittest.TestCase):
    """Scrolling a hidden console used to cost seconds per output event and stalled job dispatch."""

    @staticmethod
    def console(viewable):
        console = Console.__new__(Console)
        console.secrets = []
        seen = []

        class Output:
            def configure(self, **kwargs):
                seen.append(('configure', kwargs.get('state')))

            def insert(self, index, text):
                seen.append(('insert', len(text)))

            def delete(self, start, end):
                seen.append(('delete', start, end))

            def winfo_viewable(self):
                return viewable

            def see(self, index):
                seen.append(('see', index))

        console.output = Output()
        return console, seen

    def test_hidden_console_never_scrolls(self):
        console, seen = self.console(viewable=0)
        console.append('x' * 1000)
        self.assertNotIn('see', [item[0] for item in seen])

    def test_visible_console_scrolls_once_per_interval(self):
        console, seen = self.console(viewable=1)
        console.append('x' * 10)
        console.append('y' * 10)
        self.assertEqual([item[0] for item in seen].count('see'), 1)

    def test_widget_is_trimmed_to_the_cap(self):
        console, seen = self.console(viewable=0)
        console.append('x' * (console.MAX_OUTPUT_CHARS + 5000))
        deletes = [item for item in seen if item[0] == 'delete']
        self.assertEqual(len(deletes), 1)
        self.assertEqual(deletes[0][2], '1.0 + 5000 chars')
        self.assertEqual(console.output_chars, console.MAX_OUTPUT_CHARS)


class CommandLineTests(unittest.TestCase):
    """Commands use the chunked path; interactive logins keep per-character typing."""

    @staticmethod
    def channel(packets):
        class Channel:
            def sendall(self, data):
                packets.append(data)
        return Channel()

    def test_command_travels_in_bounded_chunks_with_cr_last(self):
        packets = []
        line = 'x' * 700
        send_command_line(self.channel(packets), line, threading.Event(), pause=0)
        self.assertEqual([len(packet) for packet in packets], [256, 256, 188, 1])
        self.assertEqual(b''.join(packets), line.encode() + b'\r')

    def test_a_long_probe_line_needs_only_a_few_writes(self):
        packets = []
        send_command_line(self.channel(packets), 'y' * 1705, threading.Event(), pause=0)
        # One write per chunk: 1705 characters must not become 1705 packets.
        self.assertLessEqual(len(packets), 1705 // COMMAND_CHUNK + 2)

    def test_takeover_aborts_between_chunks(self):
        packets = []
        with self.assertRaises(RuntimeError):
            send_command_line(self.channel(packets), 'z' * 600, threading.Event(), pause=0,
                              abort_if=lambda: len(packets) >= 1)
        self.assertEqual(len(packets), 1)

    def test_cancelled_command_sends_nothing(self):
        stop = threading.Event()
        stop.set()

        class Channel:
            def sendall(self, data):
                raise AssertionError('Cancelled command must not reach remote host')

        with self.assertRaises(RuntimeError):
            send_command_line(Channel(), 'x', stop)

    def test_control_characters_are_refused(self):
        for text in ('a\nb', 'a\rb', 'a\x00b'):
            with self.assertRaises(ValueError):
                send_command_line(self.channel([]), text, threading.Event(), pause=0)


if __name__ == '__main__':
    unittest.main()
