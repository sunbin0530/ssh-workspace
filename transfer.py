"""Upload a local file into the remote Shell over the existing PTY channel.

A bastion asset only exposes an interactive Shell, so there is no SFTP/SCP
channel to the target. Bytes therefore travel as base64 lines fed to
``base64 -d``. Canonical-mode line length caps a single line well below the
4096-byte MAX_CANON limit, so chunks stay under it. The caller holds the
console send lock for the whole write, which keeps a queued Agent command from
interleaving with the payload.

Nothing here reads credentials or mutates session state beyond the PTY.
"""
import base64
import hashlib
import re
from pathlib import Path
import secrets
import shlex
import time

CHUNK = 3000
MAX_BYTES = 64 * 1024 * 1024
# Agent-authored text is bounded well below the file limit: megabytes of generated content means
# the caller is doing something wrong, and base64 through a PTY is slow. Larger payloads belong in
# a local file sent with ssh_upload.
MAX_CONTENT_BYTES = 256 * 1024
TAG_PREFIX = 'SSHOTP_UP_'
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')

# Refuse the files most likely to leak a long-lived credential. This is a
# guard rail, not a sandbox: the caller is expected to trust the Agent.
SENSITIVE_NAMES = {'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', '.netrc',
                   '.pgpass', '.git-credentials', 'credentials', 'shadow'}
SENSITIVE_DIRS = {'.ssh', '.aws', '.gnupg', '.kube', '.docker'}
# `.env.example` and friends carry no secret and are a normal thing to write. `.env` and
# `.env.production` are refused: over-refusing would push callers to ssh_submit one-liners,
# which verifies nothing.
TEMPLATE_SUFFIXES = ('example', 'sample', 'template', 'dist')


def check_local(path):
    """Validate a local upload source before its bytes are read."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError('local_path is required')
    file = Path(path).expanduser()
    if not file.is_file():
        raise ValueError('local_path is not a readable file')
    if file.name in SENSITIVE_NAMES or file.name.startswith('.env'):
        raise ValueError('Refusing to upload credential files')
    if any(part in SENSITIVE_DIRS for part in file.parts[:-1]):
        raise ValueError('Refusing to upload files from credential directories')
    try:
        size = file.stat().st_size
    except OSError:
        raise ValueError('local_path is not readable') from None
    if size > MAX_BYTES:
        raise ValueError('File exceeds the %d byte upload limit' % MAX_BYTES)
    return file


def split(data, chunk=CHUNK):
    """Return base64 chunks small enough for a canonical-mode tty line."""
    if chunk < 4 or chunk > 4000:
        raise ValueError('chunk must stay within the tty line limit')
    text = base64.b64encode(data).decode('ascii')
    return [text[index:index + chunk] for index in range(0, len(text), chunk)]


def decoder_command(remote_path):
    return 'base64 -d > ' + shlex.quote(remote_path) + '\n'


def verify_command(remote_path, tag):
    # cut -c1-32 keeps only the digest; md5sum pads the filename with two spaces.
    return ('printf "\\n' + tag + ':%s\\n" "$(md5sum ' + shlex.quote(remote_path)
            + ' 2>/dev/null | cut -c1-32)"\n')


def check_remote_path(remote_path):
    if not isinstance(remote_path, str) or not remote_path.strip():
        raise ValueError('remote_path is required')
    if any(ord(char) < 32 for char in remote_path):
        raise ValueError('remote_path must be a single line without control characters')
    if len(remote_path) > 4000:
        raise ValueError('remote_path is too long')
    return remote_path


def check_content(content):
    """Validate Agent-supplied text before it becomes upload bytes."""
    if not isinstance(content, str):
        raise ValueError('content must be a string')
    data = content.encode('utf-8')
    if len(data) > MAX_CONTENT_BYTES:
        raise ValueError('content exceeds the %d byte limit; stage a local file and use ssh_upload'
                         % MAX_CONTENT_BYTES)
    return data


def check_content_target(remote_path):
    """Validate the destination of Agent-supplied text.

    The same credential guard as check_local, applied to the destination path: writing a private
    key or a cloud credential file from chat leaks exactly what uploading one would leak.
    """
    check_remote_path(remote_path)
    parts = [part for part in remote_path.replace('\\', '/').split('/') if part and part != '~']
    name = (parts[-1] if parts else '').lower()
    if name in SENSITIVE_NAMES:
        raise ValueError('Refusing to write a credential file')
    if name.startswith('.env') and name[len('.env'):].lstrip('.') not in TEMPLATE_SUFFIXES:
        raise ValueError('Refusing to write a credential file')
    if any(part.lower() in SENSITIVE_DIRS for part in parts[:-1]):
        raise ValueError('Refusing to write inside a credential directory')
    return remote_path


def upload(console, data, remote_path, timeout=300, chunk=CHUNK, pause=0.001):
    """Write bytes to remote_path and verify them, returning a result dict."""
    check_remote_path(remote_path)
    if len(data) > MAX_BYTES:
        raise ValueError('File exceeds the %d byte upload limit' % MAX_BYTES)
    digest = hashlib.md5(data).hexdigest()
    tag = TAG_PREFIX + secrets.token_hex(8)
    parts = split(data, chunk)
    cursor = console.terminal.since(0)[0]
    try:
        with console.send_lock:
            channel = console.channel
            if channel is None or channel.closed:
                raise RuntimeError('Target Shell is no longer available')
            channel.sendall(b'stty -echo 2>/dev/null\n')
            time.sleep(.2)
            channel.sendall(decoder_command(remote_path).encode('utf-8'))
            time.sleep(.2)
            for part in parts:
                if console.stop.is_set():
                    raise RuntimeError('Connection cancelled')
                channel.sendall(part.encode('ascii') + b'\n')
                if pause:
                    time.sleep(pause)
            # The last chunk ended with a newline, so ^D is at the start of a
            # line and means EOF rather than flush.
            channel.sendall(b'\x04')
            time.sleep(.2)
            channel.sendall(verify_command(remote_path, tag).encode('utf-8'))
        remote = await_checksum(console, tag, cursor, timeout)
    finally:
        restore_echo(console)
    if remote and remote != digest:
        raise ValueError('Remote checksum %s does not match the local %s' % (remote, digest))
    return {'bytes': len(data), 'md5': digest, 'remote_md5': remote or None,
            'verified': remote == digest}


def await_checksum(console, tag, cursor, timeout):
    pattern = re.compile(re.escape(tag) + r':([0-9a-f]{0,32})')
    deadline = time.monotonic() + timeout
    seen = ''
    while time.monotonic() < deadline:
        if console.stop.is_set():
            raise RuntimeError('Connection cancelled')
        cursor, data, reset = console.terminal.since(cursor)
        if reset:
            seen = ''
        if data:
            seen = (seen + ANSI.sub('', data.decode('utf-8', 'replace')).replace('\r', ''))[-8192:]
            match = pattern.search(seen)
            if match:
                return match.group(1)
        time.sleep(.05)
    raise RuntimeError('Timed out waiting for the remote checksum')


def restore_echo(console):
    """Best-effort echo restore; never masks a transfer error."""
    try:
        with console.send_lock:
            channel = console.channel
            if channel and not channel.closed:
                channel.sendall(b'stty echo 2>/dev/null\n')
    except Exception:
        pass
