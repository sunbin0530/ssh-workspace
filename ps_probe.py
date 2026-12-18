"""临时探针：列出本机 mcp_server.py 进程及其监听端口。"""
import subprocess

ps = subprocess.run(
    ['powershell', '-NoProfile', '-Command',
     "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | "
     "Where-Object { $_.CommandLine -like '*mcp_server.py*' } | "
     "ForEach-Object { \"{0}|{1}|{2}\" -f $_.ProcessId, $_.CreationDate, $_.CommandLine }"],
    capture_output=True, text=True)
print('--- mcp processes')
print(ps.stdout.strip() or '(none)')
if ps.stderr.strip():
    print('stderr:', ps.stderr.strip()[:400])

net = subprocess.run(['netstat', '-ano'], capture_output=True, text=True)
lines = [line for line in net.stdout.splitlines() if 'LISTENING' in line and '127.0.0.1' in line]
print('--- listening (loopback)')
print('\n'.join(lines[:20]) or '(none)')