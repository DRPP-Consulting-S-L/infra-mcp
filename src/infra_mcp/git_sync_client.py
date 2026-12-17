"""Bounded client for the separate owner-installed Git socket identity.

The gateway checks the managed grant before invoking workspace_control over
its protected forced SSH identity. This client cannot issue grants or tokens.
The ordinary Bubblewrap sandbox must never mount this socket.
"""
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time

from .git_policy import checked_branch, checked_commit

SOCKET = Path('/run/infra-mcp-git-sync/broker.sock')
MAX_BYTES = 4096


def _trusted_socket():
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in SOCKET.parent.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise PermissionError('git_sync_socket_parent_untrusted')
        info = os.stat(SOCKET.name, dir_fd=fd, follow_symlinks=False)
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o660):
            raise PermissionError('git_sync_socket_untrusted')
    finally:
        os.close(fd)


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate_git_socket_key')
        out[key] = value
    return out


def request_pinned_checkout(request):
    if (type(request) is not dict or set(request) != {'branch', 'commit', 'job_id'}
            or type(request['job_id']) is not str
            or not re.fullmatch('[0-9a-f]{32}', request['job_id'])):
        raise ValueError('git_sync_request_invalid')
    checked_branch(request['branch'])
    checked_commit(request['commit'])
    _trusted_socket()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(105)
        deadline = time.monotonic() + 105
        stream.connect(str(SOCKET))
        _, uid, _ = struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            raise PermissionError('git_sync_socket_not_owner_activated')
        stream.sendall(json.dumps({'version': 1, **request}, separators=(',', ':')).encode())
        stream.shutdown(socket.SHUT_WR)
        raw = bytearray()
        while len(raw) <= MAX_BYTES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('git_sync_reply_timed_out')
            stream.settimeout(remaining)
            chunk = stream.recv(min(4096, MAX_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > MAX_BYTES:
            raise ValueError('git_sync_reply_too_large')
        reply = json.loads(raw, object_pairs_hook=_unique)
    if (type(reply) is not dict or
            type(reply.get('version')) is not int or reply['version'] != 1
            or reply.get('job_id') != request['job_id']
            or type(reply.get('ok')) is not bool
            or type(reply.get('result')) is not dict):
        raise PermissionError('git_sync_transport_denied')
    if reply['ok'] is False:
        # Legacy worker replies have no error_code. Never reinterpret those
        # unknown failures as definitive, or retry the job automatically.
        if set(reply) != {'version', 'job_id', 'ok', 'result', 'error_code'}:
            raise PermissionError('git_sync_transport_denied')
        code = reply['error_code']
        if (type(code) is not str or
                not re.fullmatch(r'(?:git_sync_[a-z0-9_]{1,64}|'
                                 r'git_worker_[a-z0-9_]{1,64}|'
                                 r'fixed_git_[a-z0-9_]{1,64}|'
                                 r'managed_grant_required|duplicate_json_key|'
                                 r'os_error_[1-9][0-9]{0,3}|unclassified)', code)):
            raise PermissionError('git_sync_transport_denied')
        raise PermissionError(code)
    if set(reply) != {'version', 'job_id', 'ok', 'result'}:
        raise PermissionError('git_sync_transport_denied')
    result = reply['result']
    if (set(result) != {'status', 'commit', 'branch', 'workspace', 'owner_checkout_modified'}
            or result['status'] != 'pinned_isolated_checkout_ready'
            or result['commit'] != request['commit'] or result['branch'] != request['branch']
            or result['owner_checkout_modified'] is not False
            or type(result['workspace']) is not str or not result['workspace'].startswith('/')
            or len(result['workspace']) > 512 or '..' in Path(result['workspace']).parts
            or any(ord(c) < 32 for c in result['workspace'])):
        raise PermissionError('git_sync_receipt_unconfirmed')
    return result
