"""Opt-in compatibility for SSH peers that only offer the SHA-1 `ssh-rsa` host key.

Paramiko 5 removed the ssh-rsa (SHA-1) host-key algorithm outright, so a peer that
advertises nothing else fails the key exchange with
"Incompatible ssh peer (no acceptable host key)". Setting the environment variable
SSH_WORKSPACE_LEGACY_SHA1=1 re-registers exactly that one algorithm, plus the SHA-1
signature verification it needs, and nothing else. Host-key pinning still applies,
so the only accepted risk is the weaker signature algorithm itself.
"""
import os
import threading

import paramiko
from cryptography.hazmat.primitives import hashes

ENV_VAR = 'SSH_WORKSPACE_LEGACY_SHA1'
ALGORITHM = 'ssh-rsa'
_lock = threading.Lock()
_applied = False


def requested():
    """True when the operator opted in for this process."""
    return os.environ.get(ENV_VAR, '').strip().lower() in ('1', 'true', 'yes', 'on')


def is_enabled():
    return _applied


def enable():
    """Register the legacy algorithm once. Returns True when this call did it."""
    global _applied
    with _lock:
        if _applied:
            return False
        transport = paramiko.Transport
        if ALGORITHM not in transport._preferred_keys:
            # Appended last, so peers that offer something stronger still negotiate it.
            transport._preferred_keys = tuple(transport._preferred_keys) + (ALGORITHM,)
        transport._key_info = dict(transport._key_info)
        transport._key_info[ALGORITHM] = paramiko.RSAKey
        if ALGORITHM not in paramiko.RSAKey.HASHES:
            paramiko.RSAKey.HASHES = dict(paramiko.RSAKey.HASHES)
            paramiko.RSAKey.HASHES[ALGORITHM] = hashes.SHA1
        _applied = True
        return True


def enable_if_requested():
    """Return a one-line notice when this call enabled the algorithm, else None."""
    if not requested():
        return None
    if enable():
        return (f'{ENV_VAR} 已启用：本进程接受旧式 ssh-rsa（SHA-1）主机密钥算法，'
                '主机指纹仍会校验。')
    return None
