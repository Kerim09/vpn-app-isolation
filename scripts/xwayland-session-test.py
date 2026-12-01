#!/usr/bin/python3
"""Two independent X11 roots on a disposable headless parent. Synthetic data only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.wayland import connect_nested, terminate
from vpn_app_isolation.xwayland import run

PROBE = """
import ctypes, os, socket, subprocess, sys, time
from pathlib import Path
env = os.environ
assert not {'WAYLAND_SOCKET','WAYLAND_DISPLAY','PULSE_SERVER','DBUS_SESSION_BUS_ADDRESS'} & env.keys()
assert not Path('/tmp/.X11-unix').exists() and not Path('/parent').exists()
try:
    socket.socket(socket.AF_UNIX)
except PermissionError:
    pass
else:
    raise RuntimeError('Unexpected filesystem socket access')
cmd = ['/usr/bin/xprop', '-root']
def result(args, **kw):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4, **kw)
assert result(['/usr/bin/xdpyinfo']).returncode == 0
assert result(['/usr/bin/xdpyinfo'], env={**env,'XAUTHORITY':'/nonexistent'}).returncode != 0
x = ctypes.CDLL('libX11.so.6')
ptr, ul = ctypes.c_void_p, ctypes.c_ulong
x.XOpenDisplay.argtypes = [ctypes.c_char_p]
x.XOpenDisplay.restype = ptr
d = x.XOpenDisplay(None)
assert d
x.XDefaultRootWindow.argtypes = [ptr]
x.XDefaultRootWindow.restype = ul
x.XCreateSimpleWindow.argtypes = [ptr,ul,ctypes.c_int,ctypes.c_int,ctypes.c_uint,ctypes.c_uint,ctypes.c_uint,ul,ul]
x.XCreateSimpleWindow.restype = ul
w = x.XCreateSimpleWindow(d,x.XDefaultRootWindow(d),0,0,120,100,0,0,0x33aa44)
x.XMapWindow.argtypes = [ptr,ul]
x.XMapWindow(d,w)
x.XSync.argtypes = [ptr,ctypes.c_int]
x.XSync(d,0)
assert b'IsViewable' in result(['/usr/bin/xwininfo','-id',str(w)]).stdout
assert result(cmd + ['-f','VAI_FIXTURE','8s','-set','VAI_FIXTURE',sys.argv[1]]).returncode == 0
Path('/downloads/ready').touch()
for _ in range(150):
    if Path('/downloads/check').exists(): break
    time.sleep(.1)
assert Path('/downloads/check').exists()
assert sys.argv[1].encode() in result(cmd + ['VAI_FIXTURE']).stdout
"""


def main() -> None:
    if os.getuid() == 0:
        raise SystemExit("Run as a disposable VM desktop user")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        parent = subprocess.Popen(["/usr/bin/weston", "--no-config", "--backend=headless",
            "--renderer=pixman", "--shell=kiosk", "--socket=wayland-7", "--idle-time=0"],
            env={"PATH": "/usr/bin", "HOME": tmp, "XDG_RUNTIME_DIR": str(runtime)})
        stack.callback(terminate, parent)
        with connect_nested(parent, runtime / "wayland-7"):
            pass
        with ThreadPoolExecutor(max_workers=2) as pool:
            clients = []
            markers = []
            for token in ("a"*24, "b"*24):
                home = root/token
                home.mkdir(mode=0o700)
                clients.append(pool.submit(run, home, token, ["/usr/bin/python3", "-I", "-c", PROBE, token],
                                           runtime, "wayland-7"))
                markers.append(home/".local/share/vpn-app-isolation/sandboxes"/token/"downloads")
            deadline = time.monotonic() + 20
            while not all((p/"ready").exists() for p in markers):
                if any(f.done() for f in clients) or time.monotonic() >= deadline:
                    raise RuntimeError("Private X window/authority control failed")
                time.sleep(.1)
            for path in markers:
                (path/"check").touch()
            if any(f.result(timeout=10) != 0 for f in clients):
                raise RuntimeError("Private X11 root identity mismatch")
        if any(runtime.glob("vai-*")):
            raise RuntimeError("Private graphical runtime survived exit")
    print("PASS: two concurrent private X11 windows, independent roots, cookie denial and cleanup")


if __name__ == "__main__":
    main()
