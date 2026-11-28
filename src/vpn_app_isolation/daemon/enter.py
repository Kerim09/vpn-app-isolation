"""Fixed privileged child: mask known network brokers in private mounts, then drop.

Not setuid. Only the root daemon calls this installed entrypoint. User inputs
are never interpreted as mount paths or commands before permanent setpriv drop.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import sys

from ..common import IsolationError


def mask_brokers(uid: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x00020000) != 0:  # CLONE_NEWNS
        raise IsolationError('Cannot create private child mount namespace')
    if libc.mount(None, b'/', None, 16384 | (1 << 18), None) != 0:  # MS_REC|MS_PRIVATE
        raise IsolationError('Cannot make child mounts private')
    paths = ['/run/dbus/system_bus_socket', f'/run/user/{uid}/bus',
             '/run/systemd/resolve/io.systemd.Resolve', '/run/nscd/socket',
             f'/run/user/{uid}/at-spi/bus']
    for name in paths:
        path = Path(name)
        if not path.exists():
            continue
        if path.is_symlink():
            raise IsolationError('Network broker socket is a symlink; launch refused')
        if libc.mount(b'/dev/null', os.fsencode(path), None, 4096, None) != 0:  # MS_BIND
            raise IsolationError('Cannot mask a known network broker; launch refused')


def expected_prefix(uid: int, gid: int) -> list[str]:
    return [f'--reuid={uid}', f'--regid={gid}', '--clear-groups', '--bounding-set=-all',
            '--inh-caps=-all', '--ambient-caps=-all', '--no-new-privs', '/usr/bin/env', '-i']


def main() -> None:
    import pwd
    if os.geteuid() != 0 or len(sys.argv) < 13:
        raise SystemExit('Trusted daemon entry only; not setuid')
    uid = int(sys.argv[1])
    if uid < 1000 or uid == 65534:
        raise SystemExit('Invalid desktop uid')
    identity = sys.argv[2]
    prefix = '--namespace-inode='
    if not identity.startswith(prefix) or not identity[len(prefix):].isdecimal():
        raise SystemExit('Verified namespace identity required')
    inode = int(identity[len(prefix):])
    if inode <= 0 or Path('/proc/self/ns/net').stat().st_ino != inode:
        raise SystemExit('Namespace identity changed; application will not execute')
    arguments = sys.argv[3:]
    if arguments[:9] != expected_prefix(uid, pwd.getpwuid(uid).pw_gid):
        raise SystemExit('Invalid privilege-drop prefix')
    mask_brokers(uid)
    os.execve('/usr/bin/setpriv', ['/usr/bin/setpriv', *arguments],
              {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
