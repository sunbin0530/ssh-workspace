import os
from pathlib import Path
import subprocess
import sys
import unittest

ENV_VAR = 'SSH_WORKSPACE_LEGACY_SHA1'
ROOT = Path(__file__).parent
PROBE = (
    'import paramiko, legacy_ssh\n'
    'print(bool(legacy_ssh.enable_if_requested()))\n'
    'print("ssh-rsa" in paramiko.Transport._preferred_keys)\n'
    'print("ssh-rsa" in paramiko.Transport._key_info)\n'
    'print("ssh-rsa" in paramiko.RSAKey.HASHES)\n'
)


def probe(value):
    """Run the patch in a fresh interpreter so the global paramiko state stays clean."""
    environment = {key: item for key, item in os.environ.items() if key != ENV_VAR}
    if value is not None:
        environment[ENV_VAR] = value
    result = subprocess.run([sys.executable, '-c', PROBE], cwd=ROOT, env=environment,
                            capture_output=True, text=True, timeout=180)
    if result.returncode != 0:
        raise AssertionError(result.stderr or result.stdout)
    return [line.strip() for line in result.stdout.strip().splitlines()]


class LegacyHostKeyTests(unittest.TestCase):
    def test_default_keeps_paramiko_hardened(self):
        self.assertEqual(probe(None), ['False', 'False', 'False', 'False'])
        for value in ('0', 'false', 'no', 'off', ''):
            self.assertEqual(probe(value), ['False', 'False', 'False', 'False'], value)

    def test_opt_in_accepts_only_the_sha1_host_key_algorithm(self):
        for value in ('1', 'true', 'YES', 'On'):
            self.assertEqual(probe(value), ['True', 'True', 'True', 'True'], value)

    def test_stronger_algorithms_stay_first(self):
        environment = {key: item for key, item in os.environ.items() if key != ENV_VAR}
        environment[ENV_VAR] = '1'
        code = ('import paramiko, legacy_ssh; legacy_ssh.enable_if_requested(); '
                'print(paramiko.Transport._preferred_keys[-1])')
        result = subprocess.run([sys.executable, '-c', code], cwd=ROOT, env=environment,
                                capture_output=True, text=True, timeout=180)
        self.assertEqual(result.stdout.strip(), 'ssh-rsa', result.stderr)


if __name__ == '__main__':
    unittest.main()
