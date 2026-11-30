"""Offline checks for the PTY upload path; no network or real SSH channel."""
import base64
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest

import transfer


class Terminal:
    def __init__(self):
        self.data = b''
        self.end = 0

    def append(self, data):
        self.data += data
        self.end += len(data)

    def since(self, cursor):
        start = self.end - len(self.data)
        return self.end, self.data[cursor - start:], cursor < start or cursor > self.end


class Channel:
    """Stands in for the remote Shell: decodes the base64 stream it receives."""

    closed = False

    def __init__(self, terminal, corrupt=False):
        self.terminal = terminal
        self.stage = 'idle'
        self.payload = b''
        self.corrupt = corrupt
        self.commands = []

    def sendall(self, value):
        if value.startswith(b'stty'):
            self.commands.append(value.decode().strip())
            return
        if value.startswith(b'base64 -d > '):
            self.stage = 'data'
            self.commands.append(value.decode().strip())
            return
        if self.stage == 'data':
            if value == b'\x04':
                self.stage = 'verify'
            else:
                self.payload += value[:-1]
            return
        if value.startswith(b'printf "\\nSSHOTP_UP_'):
            tag = value.split(b'\\n')[1].split(b':')[0].decode()
            digest = hashlib.md5(base64.b64decode(self.payload or b'')).hexdigest()
            if self.corrupt:
                digest = '0' * 32
            self.terminal.append(('\r\n%s:%s\r\n' % (tag, digest)).encode())


class Console:
    def __init__(self, corrupt=False):
        self.terminal = Terminal()
        self.channel = Channel(self.terminal, corrupt=corrupt)
        self.send_lock = threading.Lock()
        self.stop = threading.Event()


class SplitTests(unittest.TestCase):
    def test_chunks_stay_under_the_tty_line_limit(self):
        data = os.urandom(20000)
        parts = transfer.split(data)
        self.assertTrue(all(len(part) <= 4000 for part in parts))
        self.assertEqual(base64.b64decode(''.join(parts)), data)

    def test_empty_file_produces_no_payload(self):
        self.assertEqual(transfer.split(b''), [])

    def test_rejects_unsafe_chunk_size(self):
        for size in (0, 3, 8000):
            with self.assertRaises(ValueError):
                transfer.split(b'x', chunk=size)


class LocalPathTests(unittest.TestCase):
    def test_rejects_credential_names_and_directories(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ('id_rsa', '.env', 'credentials'):
                path = Path(folder) / name
                path.write_text('secret')
                with self.assertRaises(ValueError):
                    transfer.check_local(str(path))
            nested = Path(folder) / '.ssh' / 'config'
            nested.parent.mkdir()
            nested.write_text('Host *')
            with self.assertRaises(ValueError):
                transfer.check_local(str(nested))

    def test_rejects_missing_and_oversized_files(self):
        with self.assertRaises(ValueError):
            transfer.check_local('/definitely/not/here')
        with tempfile.NamedTemporaryFile() as handle:
            handle.write(b'x' * 16)
            handle.flush()
            original = transfer.MAX_BYTES
            transfer.MAX_BYTES = 4
            try:
                with self.assertRaises(ValueError):
                    transfer.check_local(handle.name)
            finally:
                transfer.MAX_BYTES = original

    def test_accepts_a_normal_file(self):
        with tempfile.NamedTemporaryFile(suffix='.txt', delete=False) as handle:
            handle.write(b'data')
        try:
            self.assertEqual(transfer.check_local(handle.name).name, Path(handle.name).name)
        finally:
            os.unlink(handle.name)


class RemotePathTests(unittest.TestCase):
    def test_rejects_control_characters(self):
        for value in ('', '  ', '/tmp/a\nb', '/tmp/a\rb'):
            with self.assertRaises(ValueError):
                transfer.check_remote_path(value)

    def test_quotes_single_quotes(self):
        command = transfer.decoder_command("/tmp/it's here.tgz")
        self.assertIn("\"'\"", command)
        self.assertNotIn("it's", command)


class UploadTests(unittest.TestCase):
    def test_round_trip_is_verified(self):
        console = Console()
        data = os.urandom(9000)
        result = transfer.upload(console, data, '/tmp/skill.tgz', pause=0)
        self.assertTrue(result['verified'])
        self.assertEqual(result['md5'], hashlib.md5(data).hexdigest())
        self.assertEqual(base64.b64decode(console.channel.payload), data)
        self.assertIn('stty echo', console.channel.commands[-1])

    def test_empty_file_round_trip(self):
        console = Console()
        result = transfer.upload(console, b'', '/tmp/empty', pause=0)
        self.assertTrue(result['verified'])
        self.assertEqual(result['bytes'], 0)

    def test_checksum_mismatch_is_an_error(self):
        console = Console(corrupt=True)
        with self.assertRaises(ValueError):
            transfer.upload(console, b'payload', '/tmp/bad', pause=0)

    def test_closed_channel_is_rejected(self):
        console = Console()
        console.channel.closed = True
        with self.assertRaises(RuntimeError):
            transfer.upload(console, b'payload', '/tmp/x', pause=0)

    def test_interruption_stops_the_stream(self):
        console = Console()
        console.stop.set()
        with self.assertRaises(RuntimeError):
            transfer.upload(console, os.urandom(6000), '/tmp/x', pause=0)


if __name__ == '__main__':
    unittest.main()