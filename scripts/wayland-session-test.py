#!/usr/bin/python3
"""Real nested Weston, shm frames and negative controls with a disposable headless parent."""
import ctypes
import secrets
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.file_exchange import copy_selected
from vpn_app_isolation.offline import open_storage
from vpn_app_isolation.wayland import connect_nested, run, terminate


PROBE = r"""
import errno, os, re, signal, socket, subprocess, sys
from pathlib import Path
assert os.environ['WAYLAND_SOCKET'] == '0'
assert not any(k in os.environ for k in ('DISPLAY', 'DBUS_SESSION_BUS_ADDRESS', 'PULSE_SERVER'))
assert not any(os.path.exists(p) for p in (sys.argv[1], '/parent', '/proc/1', '/sys',
    '/etc/machine-id', '/run/dbus', '/tmp/.X11-unix', '/dev/dri', '/dev/snd', '/dev/video0'))
assert list(Path('/runtime').iterdir()) == []
assert Path('/downloads/selected').read_bytes() == b'fixture'
assert Path('/downloads/foreign-relay').is_socket()
for domain in (socket.AF_UNIX, socket.AF_INET, socket.AF_INET6, socket.AF_NETLINK):
    try:
        socket.socket(domain)
    except PermissionError as exc:
        assert exc.errno == errno.EPERM
    else:
        raise RuntimeError('socket creation permitted')
import ctypes
lib = ctypes.CDLL(None, use_errno=True)
assert lib.msgget(int(sys.argv[2]), 0) == -1 and ctypes.get_errno() == errno.ENOENT
try:
    os.kill(int(sys.argv[3]), 0)
except ProcessLookupError:
    pass
else:
    raise RuntimeError('Host process visible')
assert ctypes.CDLL(None).prctl(39, 0, 0, 0, 0) == 1
with open('/tmp/trace', 'wb', buffering=0) as trace:
    child = subprocess.Popen(['/usr/bin/weston-simple-shm'], stderr=trace,
                             env={**os.environ, 'WAYLAND_DEBUG': 'client'})
    try:
        child.wait(timeout=4)
    except subprocess.TimeoutExpired:
        child.send_signal(signal.SIGINT)
        child.wait(timeout=3)
text = Path('/tmp/trace').read_text()
assert child.returncode == 0, child.returncode
assert 'xdg_surface' in text and 'wl_shm' in text
# Repeated redraws require frame callbacks from the nested compositor.
assert len(re.findall(r'wl_surface[#@]\d+\.frame\(', text)) >= 3
with open('/downloads/result', 'x') as out:
    out.write('frames and denials')
"""


def main() -> None:
    if os.getuid() == 0:
        raise SystemExit("Run as a disposable VM desktop user")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        home = root / 'home'
        home.mkdir(mode=0o700)
        runtime = root / 'runtime'
        runtime.mkdir(mode=0o700)
        sentinel = home / 'synthetic-personal-file'
        sentinel.write_bytes(b'fixture')
        identity = 'e' * 24
        parent = subprocess.Popen(['/usr/bin/weston', '--no-config', '--backend=headless',
                                   '--renderer=pixman', '--shell=kiosk', '--socket=wayland-7',
                                   '--idle-time=0'], env={'XDG_RUNTIME_DIR': str(runtime),
                                   'HOME': str(home), 'PATH': '/usr/bin'}, cwd=tmp)
        try:
            with connect_nested(parent, runtime / 'wayland-7'):
                pass
            with open_storage(home, identity) as dirs, socket.socket(socket.AF_UNIX) as relay:
                downloads = home / '.local/share/vpn-app-isolation/sandboxes' / identity / 'downloads'
                relay.bind(f"/proc/self/fd/{dirs['downloads']}/foreign-relay")
                relay.listen()
                src = os.open(home, os.O_DIRECTORY)
                try:
                    copy_selected(src, sentinel.name, dirs['downloads'], 'selected', exporting=False)
                finally:
                    os.close(src)
                key = secrets.randbelow(0x7ffffffe)+1
                lib = ctypes.CDLL(None)
                queue = lib.msgget(key, 0o1000 | 0o2000 | 0o600)
                assert queue >= 0 and lib.msgget(key, 0) == queue
                try:
                    cmd = ['/usr/bin/python3', '-I', '-c', PROBE, str(sentinel), str(key), str(os.getpid())]
                    if run(home, identity, cmd, runtime, 'wayland-7') != 0:
                        raise RuntimeError("Graphical acceptance client failed")
                finally:
                    assert lib.msgctl(queue, 0, None) == 0
                assert (downloads / 'result').read_text() == 'frames and denials'
                relay.setblocking(False)
                try:
                    relay.accept()
                except BlockingIOError:
                    pass
                else:
                    raise RuntimeError('Foreign relay was reached')
        finally:
            terminate(parent)
        print("PASS: nested xdg-shell shm frames, private storage, selected file and resource denials")


if __name__ == '__main__':
    main()
