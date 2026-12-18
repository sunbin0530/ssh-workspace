"""Fixed read-only environment probe: one round trip instead of a hand-written battery.

The Agent used to spend several ssh_submit calls writing the same whoami/version/ports battery by
hand, with hand-rolled `echo "=== x ==="` separators. This module owns that battery instead: a
fixed section list, a single-line command that labels every section, and a parser that returns
labeled results. It never accepts a user-supplied command, so it stays read-only by construction.
"""
import re
import shlex

# Ordered, read-only, non-interactive. Missing tools stay silent: that is information too,
# and none of these may prompt, because the target is a PTY.
SECTIONS = (
    ('identity', 'id -un 2>/dev/null; id -gn 2>/dev/null; hostname 2>/dev/null; pwd'),
    ('system', "uname -srm 2>/dev/null; sed -n '1,4p' /etc/os-release 2>/dev/null; uptime 2>/dev/null"),
    ('resources', 'nproc 2>/dev/null; free -m 2>/dev/null; df -h / 2>/dev/null'),
    ('network', 'hostname -I 2>/dev/null; ip -4 route 2>/dev/null | head -3; ss -tln 2>/dev/null | head -12'),
    ('runtimes', 'command -v python3; command -v node; command -v java; command -v docker; '
                 'command -v git; command -v kubectl; command -v systemctl'),
    ('versions', r'command -v python3 >/dev/null 2>&1 && python3 -V 2>&1 | head -1; '
                 r'command -v node >/dev/null 2>&1 && node -v 2>/dev/null; '
                 r'command -v java >/dev/null 2>&1 && java -version 2>&1 | head -1; '
                 r'command -v docker >/dev/null 2>&1 && docker --version 2>/dev/null'),
    ('workload', 'ps -eo pid,comm,pcpu,pmem --sort=-pcpu 2>/dev/null | head -8'),
    ('containers', "command -v docker >/dev/null 2>&1 && "
                   "docker ps --format '{{.Names}}\\t{{.Image}}\\t{{.Status}}' 2>/dev/null | head -10"),
)

SECTION_NAMES = tuple(name for name, _ in SECTIONS)

# Bounded output: one noisy section must not crowd out the others in the model's context.
MAX_SECTION_CHARS = 2000
# Each section is bounded on the remote side, so a wedged `df`, `ps` or `docker` cannot hold the
# whole probe open. A section that hits this reports exit 124 (timeout's status) instead of hanging.
SECTION_TIMEOUT_SECONDS = 5
ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')


def select_sections(names=None):
    """Return the ordered (name, body) pairs for the requested filter.

    :param names: section names to keep, or None for every section.
    :returns: ordered pairs.
    :raises ValueError: when a requested name is unknown, so a typo never silently narrows a probe.
    """
    if names is None:
        return SECTIONS
    requested = [str(name).strip() for name in names if str(name).strip()]
    unknown = [name for name in requested if name not in SECTION_NAMES]
    if unknown:
        raise ValueError(
            'Unknown probe sections: ' + ', '.join(unknown) + '. Use: ' + ', '.join(SECTION_NAMES))
    if not requested:
        return SECTIONS
    keep = set(requested)
    return tuple((name, body) for name, body in SECTIONS if name in keep)


def build_probe_command(token, names=None, section_timeout=SECTION_TIMEOUT_SECONDS):
    """Compose the single-line remote command for one probe.

    :param token: per-call marker token; output from another call can never satisfy this one.
    :param names: optional section filter.
    :param section_timeout: per-section wall-clock bound in seconds, applied on the remote side.
    :returns: one line, without control characters, for ssh_submit.
    """
    if section_timeout < 1:
        raise ValueError('section_timeout must be at least one second')
    # `$TO` expands to zero or two words, so a target without coreutils still runs (unbounded).
    parts = ["if command -v timeout >/dev/null 2>&1; then TO='timeout %d'; else TO=''; fi"
             % section_timeout]
    for name, body in select_sections(names):
        parts.append("printf '\\n%s\\n' '{token}:{name}'".format(token=token, name=name))
        parts.append('$TO sh -c ' + shlex.quote(body))
        parts.append("printf '\\n%s:%s\\n' '{token}:end' \"$?\"".format(token=token))
    return '; '.join(parts)


def parse_probe_output(output, token, max_section_chars=MAX_SECTION_CHARS):
    """Split one probe's raw output into labeled sections.

    The PTY echoes the submitted command, so a marker only counts as a boundary when a whole line
    is exactly `<token>:<name>` or `<token>:end:<code>`. Anything else stays section content.

    :param output: merged PTY output returned by the job.
    :param token: the token used to build the command.
    :param max_section_chars: per-section cap, with `truncated` set when it applies.
    :returns: ordered list of {name, exit, output, truncated}.
    """
    begin = re.compile(r'^' + re.escape(token) + r':([a-z]+)$')
    end = re.compile(r'^' + re.escape(token) + r':end:(\d+)$')
    sections = {}
    order = []
    current = None
    buffer = []
    for raw in ANSI.sub('', output or '').split('\n'):
        line = raw.replace('\r', '')
        marker = line.strip()
        start = begin.match(marker)
        if start is not None and current is None:
            current = start.group(1)
            buffer = []
            continue
        stop = end.match(marker)
        if stop is not None and current is not None:
            text = '\n'.join(buffer).strip('\n')
            sections[current] = {
                'name': current,
                'exit': int(stop.group(1)),
                'output': text[:max_section_chars],
                'truncated': len(text) > max_section_chars,
            }
            order.append(current)
            current = None
            buffer = []
            continue
        if current is not None:
            buffer.append(line)
    return [sections[name] for name in order]


def missing_sections(found, names=None):
    """Report requested sections that produced no marker, so a partial probe is visible."""
    expected = [name for name, _ in select_sections(names)]
    seen = {item['name'] for item in found}
    return [name for name in expected if name not in seen]
