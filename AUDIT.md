# Transfers: a dead decoder could run the payload as commands — 2026-12-18

Found by writing to a path whose parent directory did not exist, on a real host.

## Verification

- `base64 -d > /tmp/missing-dir/file` fails immediately, so the shell returned to its prompt while
  the remaining base64 lines were still streamed: those ran as commands, and the closing ^D at an
  idle prompt is EOF. The session's root shell exited and the target was invalidated.
- The first fix attempt added a `[ -d ] && [ -w ]` preflight, but it ran before `stty -echo`, so the
  PTY echoed the command and the scanner matched the literal `tag:ok` inside its own command text.
  The write proceeded and the shell was logged out a second time.
- `test_an_echoed_command_*` reproduces a PTY echo in the fake channel; the marker invariant test
  fails against the old command builders (mutation-checked). `python -m unittest discover` ran 126
  tests.

## Concrete changes

- The preflight checks the destination directory, its writability, and that `base64` (and `tar` for
  a directory) actually exist before any byte is streamed.
- Every marker travels as a `printf` argument, never inside the format string, so no command text
  contains a literal `tag:ok`; the scanners are anchored to whole lines as a second barrier.
- An empty remote checksum is an error: a write that never landed no longer returns a
  success-shaped result.
- `ssh_upload` accepts a directory: it is packed to tar.gz locally and extracted with
  `tar -xzf -` into `remote_path`, confirmed by the extracted entry count.

## Limits

The preflight covers the destinations and tools observed here. A decoder that starts and then dies
mid-stream still leaves the tail of the payload on the command line, because a PTY has no channel to
close the way a real pipe does.

-----

# Console redraw stalled job dispatch — 2026-12-18

Found by using the shipped tools against a real host: after one command that printed 200 KB, every
later command stayed `queued` forever while the SSH channel reported `connected: true`.

## Verification

- `ssh_open_ui` timed out with `Local UI is busy`, which proved the whole Tk thread had stopped
  serving timers, not just one console's event pump.
- A reduced local probe isolated the cause: `ScrolledText.see('end')` costs seconds per call.
  1 KB inserted per 100 ms tick with `see()` needed 3.8 s for one tick; a single 8 KB insert never
  finished inside a 10 s watchdog; the same inserts without `see()` handled 192 KB in 0.058 s.
- The Agent compositions keep the Tk window withdrawn, so every output event was paying that cost
  on the thread that also dispatches jobs.
- After the fix the probe completes the previously-wedging workload with 32 ticks and a 0.011 s
  worst callback; `python -m unittest discover` ran 112 tests.

## Concrete changes

- `Console.append` bounds the widget at `MAX_OUTPUT_CHARS` (256 KiB), trimming from the start.
- `scroll_to_end` scrolls only when `winfo_viewable()` is true and at most every
  `SEE_INTERVAL_SECONDS` (0.2 s). The hidden Agent console therefore never pays for `see()`.
- Three regression tests exercise a stub widget: no scroll while hidden, one scroll per interval
  while visible, and exact trimming once the cap is exceeded.

## Limits

The Tk display is still a single unbounded session; a human watching the standalone UI can outrun
the 256 KiB window, in which case older lines are dropped from the widget while the browser terminal
keeps the full bounded history.

-----

# Command send path and output drain — 2026-12-17

Two client-side limits, found by reading the reader loop after a real probe took over 20 seconds on
a confirmed target and the delay could not be explained by the remote commands themselves.

## Verification

- `execute_job` sent the wrapped command through `send_terminal_line`, which writes one byte per
  packet: a 1705-character probe spent 1705 x 5 ms = 8.5 s typing before the remote saw the line.
- The reader loop performed one `recv(16384)` per `time.sleep(.05)`, capping model-visible job
  output at ~320 KiB/s regardless of link speed.
- `python -m unittest discover` ran 106 tests after the change, including the untouched
  per-character OTP test that proves the login path still types.

## Concrete changes

- `send_command_line` sends a prepared command in 256-character chunks with a 1 ms pause, keeping the
  takeover check on every chunk and CR on its own after a short pause. The same line now costs 7
  writes instead of 1705. `send_terminal_line` is unchanged and still types per character, because a
  legacy bastion reads login input per packet and the OTP path must not arrive as a paste.
- The reader loop drains every packet the channel already holds before deciding anything, in bounded
  passes of 8 receives so a stop request or a login prompt is still serviced; it sleeps only when no
  data arrived.

## Limits

The chunk size is a compromise: it is far above per-character typing and well below the 3000-byte
packets the upload path already sends over the same channel. A peer that rejects bulk input would
still need the per-character path, and no such peer has been observed.

-----

# Throughput and memory — 2026-12-16

Two hot-path defects were measured, not guessed, before changing anything.

## Verification

- `TerminalBuffer.append` with a 1 MiB window: 20 MB of output cost 2.66 s of copying on the SSH
  reader thread; after the change, 0.004 s.
- `previous_results` after a reconnect carried the whole prior dictionary forward and grew by up to
  100 capped results (128 KiB each) per re-authentication.
- Full `python -m unittest discover` ran 101 tests; the stdio smoke test still discovers 15 tools.

## Concrete changes

- `TerminalBuffer` keeps chunks in a deque and trims to exactly the window instead of rebuilding the
  whole buffer on every packet. The public `since()` still returns `bytes`, so the WebSocket sender
  and the existing byte-exact tests are unaffected.
- Results carried across a reconnect are capped at `PREVIOUS_RESULTS_KEEP` (50, matching the settled
  job retention), dropping the oldest first; the freshest result that a caller is most likely to
  re-read survives the trim.

## Limits

The WebSocket output loop still polls the buffer every 50 ms. Measured idle cost is negligible and an
event-driven rewrite would need cross-thread signalling, so it stays as is.

-----

# MCP surface: environment probe and text write — 2026-12-16

Two tools were added after auditing recorded session logs (634 tool calls across 8 sessions): 83 of
128 `ssh_submit` calls hand-rolled `echo "=== x ==="` separators for the same
whoami/version/ports battery, and 18 `ssh_upload` calls existed only to move text that was already
in hand.

## Verification

- 18 tests in `test_transfer.py` and 13 in `test_probe.py` passed; full `python -m unittest discover`
  ran 100 tests.
- Stdio MCP smoke test discovered 15 tools, including `ssh_probe` and `ssh_write`.
- The composed probe command was executed in a real `bash` and parsed back: 8 of 8 sections
  recovered, no marker token leaked into section content, per-section exit codes preserved.

## Concrete changes

- `ssh_probe` runs a fixed, read-only section list. It takes no user-supplied command, so it cannot
  become an approval bypass, and it reuses `submit_remote_command`, so every existing guard
  (target verification, human control, transfer in progress) still applies. Sections are capped at
  2000 characters each and missing sections are reported rather than silently dropped.
- Each probe call uses its own marker token; a PTY echo of the submitted command cannot be mistaken
  for a section boundary.
- Every probe section is bounded on the remote side with `timeout` (5 s, detected once per call and
  skipped where coreutils is absent), so a wedged `df`, `ps` or `docker` reports exit 124 instead of
  holding the probe open. The client-side `wait_seconds` is therefore a backstop, not the primary
  bound, and it defaults to a budget derived from the section count (10 + 6 s per section, capped at
  55). Measured on a real menu-driven bastion, the full battery outlasted a fixed 20 s wait, and the
  timeout idiom was verified in a real shell against a 30 s sleep.
- `ssh_write` sends Agent-supplied text through the existing base64 + remote-md5 transfer, avoiding
  the local temp file that `ssh_upload` requires. Content is capped at 256 KiB, and credential
  destinations are refused with the same intent as `check_local`; `.env.example`-style templates
  stay allowed so callers are not pushed into unverified one-liners.
- `require_transfer_target` now holds the shared transfer guards, so `ssh_upload` and `ssh_write`
  cannot drift apart.
- An unknown or pruned `job_id` now returns an actionable error instead of a `KeyError`.
- The release allowlist gained `probe.py`, `transfer.py` and `legacy_ssh.py`: both runtime modules
  were imported but missing from the package file list, so a built archive failed at import.

## Limits

The probe is a snapshot of a fixed command set; it does not replace inspecting an unfamiliar
service. Section exit codes are the status of the section's last command, or 124 when that section
hit its remote timeout; a mid-section failure shows as output, not as a distinct signal. Neither
tool is a sandbox: `ssh_write` still writes wherever the remote account may write.

-----

# Initial security hardening — 2026-11-18

## Verification

- 46 regression tests passed in the independent Windows project environment.
- Stdio MCP smoke test passed, including discovery of 10 tools and denial of unauthenticated command execution.
- Windows and macOS release packages built from a source file allowlist with SHA256SUMS.
- Dependency audit ran through pip-audit against requirements.lock. 35 packages were reported for the current Windows environment, with no known vulnerabilities after upgrading Paramiko to 5.0.1.
- Production source, fixtures and packages were checked for the original internal host/address/account defaults.
- No old project Git history or connection profiles were imported.

## Concrete fixes

- New installations have no preset host or username. Examples use documentation addresses.
- Explicit deletion detection now handles sudo/env options, timeout wrappers and common pathlib deletion calls.
- Common inline password/token arguments are blocked before queuing. Known credentials and common output formats are filtered. Incomplete result lines are held across polls.
- Agent jobs carry the current target-control revision. Target invalidation cancels pending approval and jobs. The sender checks the revision before every character and final carriage return.
- Profile reads and writes use an interprocess file lock. Writes use fsync and atomic replacement.
- Dependency versions and distribution hashes are locked. Installers require hashes.
- MIT license and upstream terminal licenses are included.

## Limits

The deletion classifier is not a sandbox, and credential filtering is not complete DLP. The Agent and remote account must be trusted. A command already executed cannot be undone by changing target state. Raw human terminal history stays in local memory and the remote system may keep audit/history records.

macOS installer syntax and shared source have been checked, but real macOS GUI/SSH execution and the new SSH algorithms against legacy bastions have not been verified. CI workflow definitions are included and have not run on GitHub yet. No penetration test has been performed.

The first dependency audit identified the Paramiko RSA/SHA-1 advisory. The upgrade follows the upstream changelog:
https://www.paramiko.org/changelog.html
