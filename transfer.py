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
import io
import posixpath
import re
from pathlib import Path
import secrets
import shlex
import tarfile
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
    """Validate a local upload source before its bytes are read.

    A directory is accepted and tarred for the remote side, which is what the README already
    promises for a skill directory.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValueError('local_path is required')
    source = Path(path).expanduser()
    if not (source.is_file() or source.is_dir()):
        raise ValueError('local_path is not a readable file or directory')
    if source.is_file():
        _refuse_credential_name(source.name)
        if any(part in SENSITIVE_DIRS for part in source.parts[:-1]):
            raise ValueError('Refusing to upload files from credential directories')
        try:
            size = source.stat().st_size
        except OSError:
            raise ValueError('local_path is not readable') from None
        if size > MAX_BYTES:
            raise ValueError('File exceeds the %d byte upload limit' % MAX_BYTES)
        return source
    if any(part in SENSITIVE_DIRS for part in source.parts):
        raise ValueError('Refusing to upload files from credential directories')
    total = 0
    for child in source.rglob('*'):
        if not child.is_file():
            continue
        _refuse_credential_name(child.name)
        if any(part in SENSITIVE_DIRS for part in child.relative_to(source).parts[:-1]):
            raise ValueError('Refusing to upload files from credential directories')
        try:
            total += child.stat().st_size
        except OSError:
            raise ValueError('directory entry is not readable: %s' % child.name) from None
        if total > MAX_BYTES:
            raise ValueError('Directory exceeds the %d byte upload limit' % MAX_BYTES)
    return source


def _refuse_credential_name(name):
    if name in SENSITIVE_NAMES or (name.startswith('.env') and name[len('.env'):].lstrip('.') not in TEMPLATE_SUFFIXES):
        raise ValueError('Refusing to upload credential files')


def tar_directory(source):
    """Pack a directory into deterministic gzip bytes for the remote `tar -xzf -` decoder."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
        for child in sorted(source.rglob('*')):
            archive.add(child, arcname=str(child.relative_to(source)), recursive=False)
    return buffer.getvalue()


def split(data, chunk=CHUNK):
    """Return base64 chunks small enough for a canonical-mode tty line."""
    if chunk < 4 or chunk > 4000:
        raise ValueError('chunk must stay within the tty line limit')
    text = base64.b64encode(data).decode('ascii')
    return [text[index:index + chunk] for index in range(0, len(text), chunk)]


def decoder_command(remote_path):
    return 'base64 -d > ' + shlex.quote(remote_path) + '\n'


def extract_command(remote_path):
    """Decode into `tar -xzf -` rooted at remote_path, which must already exist."""
    return 'base64 -d | tar -xzf - -C ' + shlex.quote(remote_path) + '\n'


def entry_count_command(remote_path, tag):
    """Report how many top-level entries the extraction directory holds."""
    # The tag is a printf argument, so the command text itself never contains `tag:<digits>`.
    return ('printf "\\n%s:%s\\n" ' + shlex.quote(tag) + ' "$(ls -A ' + shlex.quote(remote_path)
            + ' 2>/dev/null | wc -l)"\n')


def verify_command(remote_path, tag):
    # cut -c1-32 keeps only the digest; md5sum pads the filename with two spaces.
    # The tag is an argument, not part of the format string, so an echo cannot match it.
    return ('printf "\\n%s:%s\\n" ' + shlex.quote(tag) + ' "$(md5sum ' + shlex.quote(remote_path)
            + ' 2>/dev/null | cut -c1-32)"\n')


def directory_check_command(remote_path, tag, need_tar=False):
    """Ask the shell whether the destination is writable before any payload is sent.

    A failed redirect returns the shell to its prompt, and the remaining base64 lines then run as
    commands while the closing ^D acts as EOF and logs the user out. Checking first is what keeps a
    bad path a plain error. The decoder itself must exist for the same reason: a missing `base64`
    would leave the payload on the command line too.

    The tag travels as a printf argument, never inside the format string: this runs before echo is
    turned off, so the PTY echoes the whole command back and a literal `tag:ok` in it would match
    the answer we are waiting for.
    """
    folder = posixpath.dirname(remote_path) or '.'
    quoted = shlex.quote(folder)
    tools = ' && command -v base64 >/dev/null 2>&1'
    if need_tar:
        tools += ' && command -v tar >/dev/null 2>&1'
    return ("if [ -d %s ] && [ -w %s ]%s; then printf '\\n%%s:ok\\n' %s; "
            "else printf '\\n%%s:no\\n' %s; fi\n"
            % (quoted, quoted, tools, shlex.quote(tag), shlex.quote(tag)))


def await_verdict(console, tag, cursor, timeout=10):
    """Wait for one `tag:ok` or `tag:no` marker from the directory check."""
    return _await_pattern(console, re.compile(r'^' + re.escape(tag) + r':(ok|no)$', re.M),
                          cursor, timeout)


def await_count(console, tag, cursor, timeout=10):
    """Wait for one `tag:<count>` marker and return the number, or None."""
    value = _await_pattern(console, re.compile(r'^' + re.escape(tag) + r':(\d+)$', re.M),
                           cursor, timeout)
    return None if value is None else int(value)


def _await_pattern(console, pattern, cursor, timeout):
    """Scan the terminal for one marker, returning its captured group or None on timeout."""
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
            matches = list(pattern.finditer(seen))
            if matches:
                # The newest marker wins: the PTY may echo the command before the real answer.
                return matches[-1].group(1)
        time.sleep(.05)
    return None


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


def upload(console, data, remote_path, timeout=300, chunk=CHUNK, pause=0.001, extract=False):
    """Write bytes to remote_path and verify them, returning a result dict."""
    check_remote_path(remote_path)
    if len(data) > MAX_BYTES:
        raise ValueError('File exceeds the %d byte upload limit' % MAX_BYTES)
    digest = hashlib.md5(data).hexdigest()
    tag = TAG_PREFIX + secrets.token_hex(8)
    parts = split(data, chunk)
    cursor = console.terminal.since(0)[0]
    check_tag = TAG_PREFIX + 'CHK' + secrets.token_hex(6)
    with console.send_lock:
        channel = console.channel
        if channel is None or channel.closed:
            raise RuntimeError('Target Shell is no longer available')
        channel.sendall(directory_check_command(remote_path, check_tag, need_tar=extract).encode('utf-8'))
    verdict = await_verdict(console, check_tag, cursor)
    if verdict != 'ok':
        raise ValueError('Cannot write %s: its parent directory is missing or not writable, '
                         'or the remote %s is unavailable' % (remote_path, 'tar' if extract else 'base64'))
    try:
        with console.send_lock:
            channel = console.channel
            if channel is None or channel.closed:
                raise RuntimeError('Target Shell is no longer available')
            channel.sendall(b'stty -echo 2>/dev/null\n')
            time.sleep(.2)
            channel.sendall((extract_command(remote_path) if extract else
                             decoder_command(remote_path)).encode('utf-8'))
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
            if extract:
                # An extracted directory has no single checksum, so it is confirmed by listing it.
                channel.sendall(entry_count_command(remote_path, tag).encode('utf-8'))
            else:
                channel.sendall(verify_command(remote_path, tag).encode('utf-8'))
        if extract:
            entries = await_count(console, tag, cursor, timeout)
            if not entries:
                raise ValueError('Extraction produced nothing under %s; check the archive and the '
                                 'remote tar' % remote_path)
            return {'bytes': len(data), 'md5': digest, 'entries': entries, 'extracted': True}
        remote = await_checksum(console, tag, cursor, timeout)
    finally:
        restore_echo(console)
    if remote and remote != digest:
        raise ValueError('Remote checksum %s does not match the local %s' % (remote, digest))
    if not remote:
        # An empty checksum means md5sum produced nothing, which only happens when the file is not
        # there: usually a missing parent directory. Returning `verified: false` here let a failed
        # write look like a normal result, so it fails loudly instead.
        raise ValueError('The remote checksum was empty: remote_path was not written. '
                         'Check that its parent directory exists.')
    return {'bytes': len(data), 'md5': digest, 'remote_md5': remote or None,
            'verified': remote == digest}


def await_checksum(console, tag, cursor, timeout):
    # Anchored to a whole line: the PTY echoes the command, and the marker must be the remote answer.
    pattern = re.compile(r'^' + re.escape(tag) + r':([0-9a-f]{0,32})$', re.M)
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
