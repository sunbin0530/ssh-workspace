---
name: ssh-workspace
description: Operate remote Linux hosts through the local SSH Workspace stdio MCP, shared human terminal, target verification and concrete deletion approvals.
---

# SSH Workspace

Use the registered ssh_otp MCP server. The browser and Agent share the same SSH channel.

1. Discover saved profiles and sessions with ssh_profiles and ssh_sessions. New installations start with no profiles. Call ssh_connect to open the local browser. The human configures the host, verifies its fingerprint, logs in and selects a target.
2. The human clicks 交还 Agent in a target Shell. Use ssh_status, then ssh_verify_host and ssh_result. Check the hostname and IP before other commands. For Kubernetes, also check kubectl config current-context.
3. Submit a single-line Linux command through ssh_submit(command, session_id). Never send remote commands to local PowerShell/Bash. Inspect scripts and indirect effects yourself. If deletion is involved, provide deletion_summary with the concrete targets and impact.
   Before composing your own environment checks, call ssh_probe(session_id, sections=None): it returns identity, system, resources, network, runtimes, versions, workload and containers as labeled sections with exit codes in one round trip, runs no user-supplied command, and needs no approval. Use ssh_submit for everything it does not cover.
   When the payload is text you already hold (a script, a config fragment, a service unit), call ssh_write(remote_path, content) instead of writing a local temp file and uploading it: same channel, same remote md5 check, 256 KiB cap. Credential destinations such as ~/.ssh/id_rsa or .env are refused by design; do not try to route around that with a one-liner.
   For a skill directory or a binary, use ssh_upload(local_path, remote_path): a directory is packed to tar.gz and extracted into remote_path, which must already exist. An unwritable destination is refused before any byte is sent, so never work around it by streaming the payload yourself.
4. ssh_submit blocks for wait_seconds (default 25) and normally returns the finished result; ssh_result blocks for wait_seconds (default 20). Both return the moment the job settles, so never sleep locally between polls: call ssh_result again instead. Only approval.ready=true means the local browser has a live approval. Use ssh_open_ui if it is not visible. The user approves via 待审批命令, then 确认执行 or 取消. Do not ask the user to decide whether an ordinary script might indirectly delete.
   If the job stays running because a remote prompt blocks (for example cp overwrite), answer it with ssh_stdin(y|n|yes|no|empty). If the command hangs or should be abandoned, call ssh_interrupt to send Ctrl+C and free the job slot; the job then reports interrupted with the output collected so far. Never ask the user to type into the terminal for either case.
5. Any human takeover or target change invalidates queued work and approvals. Recheck ssh_status and the host after the next handoff. Unknown command outcomes require human inspection, never automatic replay.

Credentials belong in the local authentication UI or a remote secret manager/config file. Do not put passwords or API tokens in commands or chat. Redaction is best effort. Use least-privileged remote accounts.

For menu navigation, ssh_bastion_view/ssh_bastion_send require a locally shared asset menu. Follow the actual observed menu. Some menus handle s as an immediate key; wait for the search prompt before sending the keyword.

Runtime configuration is in ~/.ssh-workspace/profiles.json. Existing installations can explicitly choose an old profile file via --profiles-file. Windows uses .venv/Scripts/python.exe, macOS uses .venv/bin/python. Both run mcp_server.py through stdio. Standalone UI uses universal_server.py --ui. Different client processes have separate SSH sessions.

Shell keepalive defaults to on. It sends : after 60 idle seconds only at a verified Shell prompt without an active job or human control. The user can disable it in the browser.

Never delete remote data or resources without concrete local user approval. The classifier is a guard, not a sandbox. Read SECURITY.md for the full trust boundary.
