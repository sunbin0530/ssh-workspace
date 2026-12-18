"""Offline checks for the PTY upload path; no network or real SSH channel."""
import base64
import hashlib
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest
import io
import tarfile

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

    def __init__(self, terminal, corrupt=False, missing=False, deny_dir=False, extract_entries=3,
                 echo=False):
        self.terminal = terminal
        self.stage = 'idle'
        self.payload = b''
        self.corrupt = corrupt
        self.missing = missing
        self.deny_dir = deny_dir
        self.echo = echo          # a real PTY echoes what it is sent, before `stty -echo` lands
        self.extract = False
        self.extract_entries = extract_entries
        self.commands = []
        self.values = []

    def sendall(self, value):
        self.values.append(value)
        if self.echo:
            self.terminal.append(value.replace(b'\n', b'\r\n'))
        if value.startswith(b'if [ -d '):
            tag = re.search(rb'SSHOTP_UP_\w+', value).group().decode()
            verdict = 'no' if self.deny_dir else 'ok'
            self.terminal.append(('\r\n%s:%s\r\n' % (tag, verdict)).encode())
            return
        if b'| wc -l' in value:
            # Extraction confirms itself by listing the destination.
            tag = re.search(rb'SSHOTP_UP_\w+', value).group().decode()
            self.terminal.append(('\r\n%s:%d\r\n' % (tag, self.extract_entries)).encode())
            return
        if value.startswith(b'stty'):
            self.commands.append(value.decode().strip())
            return
        if value.startswith(b'base64 -d > ') or value.startswith(b'base64 -d | tar '):
            self.stage = 'data'
            self.extract = value.startswith(b'base64 -d | tar ')
            self.commands.append(value.decode().strip())
            return
        if self.stage == 'data':
            if value == b'\x04':
                self.stage = 'verify'
            else:
                self.payload += value[:-1]
            return
        if b'md5sum' in value:
            # The verify line passes the tag as a printf argument, so find it by pattern.
            tag = re.search(rb'SSHOTP_UP_\w+', value).group().decode()
            digest = hashlib.md5(base64.b64decode(self.payload or b'')).hexdigest()
            if self.corrupt:
                digest = '0' * 32
            if self.missing:
                digest = ''          # md5sum of a file that does not exist prints nothing
            self.terminal.append(('\r\n%s:%s\r\n' % (tag, digest)).encode())


class Console:
    def __init__(self, corrupt=False, missing=False, deny_dir=False, echo=False):
        self.terminal = Terminal()
        self.channel = Channel(self.terminal, corrupt=corrupt, missing=missing, deny_dir=deny_dir,
                               echo=echo)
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
    def test_marker_text_never_appears_literally_in_a_command(self):
        # The PTY echoes the command before `stty -echo` lands, so a literal marker in the command
        # text would answer its own question. This is the defect that logged a real shell out.
        commands = (transfer.directory_check_command('/tmp/dir', 'TAGX'),
                    transfer.verify_command('/tmp/file', 'TAGX'),
                    transfer.entry_count_command('/tmp/file', 'TAGX'))
        for command in commands:
            self.assertNotIn('TAGX:', command)

    def test_the_check_requires_the_decoder_to_exist(self):
        # A missing `base64` fails the redirect the same way a bad path does, and the payload would
        # then be interpreted as shell commands.
        self.assertIn('command -v base64', transfer.directory_check_command('/tmp/dir', 'TAGX'))
        self.assertNotIn('command -v tar', transfer.directory_check_command('/tmp/dir', 'TAGX'))
        self.assertIn('command -v tar',
                      transfer.directory_check_command('/tmp/dir', 'TAGX', need_tar=True))

    def test_rejects_control_characters(self):
        for value in ('', '  ', '/tmp/a\nb', '/tmp/a\rb'):
            with self.assertRaises(ValueError):
                transfer.check_remote_path(value)

    def test_quotes_single_quotes(self):
        command = transfer.decoder_command("/tmp/it's here.tgz")
        self.assertIn("\"'\"", command)
        self.assertNotIn("it's", command)


class DirectoryUploadTests(unittest.TestCase):
    """A skill directory is packed locally and extracted by the remote side."""

    @staticmethod
    def make_tree(folder, files):
        source = Path(folder) / 'skill'
        source.mkdir()
        for name, text in files.items():
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding='utf-8')
        return source

    def test_check_local_accepts_a_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            source = self.make_tree(folder, {'SKILL.md': 'hello'})
            self.assertEqual(transfer.check_local(str(source)), source)

    def test_archive_contains_every_file_under_its_relative_path(self):
        with tempfile.TemporaryDirectory() as folder:
            source = self.make_tree(folder, {'SKILL.md': 'hello', 'nested/x.txt': 'y'})
            blob = transfer.tar_directory(source)
        names = tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz').getnames()
        self.assertIn('SKILL.md', names)
        self.assertIn('nested/x.txt', names)

    def test_directory_upload_uses_the_extract_decoder_and_reports_entries(self):
        console = Console()
        with tempfile.TemporaryDirectory() as folder:
            source = self.make_tree(folder, {'SKILL.md': 'hello'})
            blob = transfer.tar_directory(source)
        result = transfer.upload(console, blob, '/data/skills', pause=0, extract=True)
        self.assertTrue(result['extracted'])
        self.assertEqual(result['entries'], 3)
        self.assertTrue(any('tar -xzf -' in command for command in console.channel.commands))

    def test_credential_files_inside_a_directory_are_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            source = self.make_tree(folder, {'id_rsa': 'secret'})
            with self.assertRaises(ValueError):
                transfer.check_local(str(source))


class ContentWriteTests(unittest.TestCase):
    """The ssh_write path: Agent text becomes bytes, then takes the same verified transfer."""

    def test_text_round_trip_reaches_the_remote_byte_for_byte(self):
        console = Console()
        text = '#!/bin/sh\necho 你好\n'
        result = transfer.upload(console, transfer.check_content(text), '/tmp/run.sh', pause=0)
        self.assertTrue(result['verified'])
        self.assertEqual(base64.b64decode(console.channel.payload), text.encode('utf-8'))

    def test_content_limit_is_enforced(self):
        original = transfer.MAX_CONTENT_BYTES
        transfer.MAX_CONTENT_BYTES = 4
        try:
            self.assertEqual(transfer.check_content('1234'), b'1234')
            with self.assertRaises(ValueError):
                transfer.check_content('12345')
        finally:
            transfer.MAX_CONTENT_BYTES = original

    def test_content_must_be_text(self):
        with self.assertRaises(ValueError):
            transfer.check_content(b'bytes')

    def test_credential_destinations_are_refused(self):
        for path in ('/root/.ssh/id_rsa', '~/.aws/credentials', '/app/.env.production',
                     '/home/u/.docker/config.json'):
            with self.assertRaises(ValueError, msg=path):
                transfer.check_content_target(path)

    def test_ordinary_destinations_are_accepted(self):
        for path in ('/tmp/run.sh', '/etc/systemd/system/app.service',
                     '/home/u/app/.env.example', '/opt/ssh/id_rsa.pub'):
            self.assertEqual(transfer.check_content_target(path), path)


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

    def test_a_file_that_never_landed_is_an_error_not_a_false_flag(self):
        # A missing parent directory makes md5sum print nothing; that must not look like success.
        console = Console(missing=True)
        with self.assertRaises(ValueError):
            transfer.upload(console, b'payload', '/tmp/no-such-dir/f.txt', pause=0)

    def test_unwritable_destination_fails_before_any_payload_is_sent(self):
        # Streaming into a dead decoder would run the base64 lines as shell commands and turn the
        # closing ^D into an EOF that logs the user out, so the check has to happen first.
        console = Console(deny_dir=True)
        with self.assertRaises(ValueError):
            transfer.upload(console, b'payload', '/tmp/no-such-dir/f.txt', pause=0)
        self.assertEqual(console.channel.payload, b'')
        self.assertNotIn(b'\x04', console.channel.values)
        self.assertFalse(any(value.startswith(b'stty') for value in console.channel.values))

    def test_an_echoed_command_cannot_answer_its_own_directory_check(self):
        # With echo on, the check's own command text re-enters the terminal buffer first.
        console = Console(deny_dir=True, echo=True)
        with self.assertRaises(ValueError):
            transfer.upload(console, b'payload', '/tmp/no-such-dir/f.txt', pause=0)
        self.assertEqual(console.channel.payload, b'')
        self.assertNotIn(b'\x04', console.channel.values)

    def test_an_echoed_command_still_verifies_a_real_upload(self):
        console = Console(echo=True)
        data = os.urandom(3000)
        result = transfer.upload(console, data, '/tmp/echoed.bin', pause=0)
        self.assertTrue(result['verified'])
        self.assertEqual(result['md5'], hashlib.md5(data).hexdigest())

    def test_an_echoed_command_still_reports_extract_entries(self):
        console = Console(echo=True)
        result = transfer.upload(console, b'archive', '/data/skills', pause=0, extract=True)
        self.assertEqual(result['entries'], 3)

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
