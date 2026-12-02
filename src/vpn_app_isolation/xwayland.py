"""An offline XCB application in front of a dedicated rootful Xwayland and nested Weston."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile

from .common import IsolationError
from .offline import DESTINATIONS, filter_fd, namespace_command, open_storage, validate_command
from .wayland import nested_display, terminate
from .x11_session import DISPLAY


def authority() -> bytes:
    def field(value: bytes) -> bytes:
        return struct.pack(">H", len(value)) + value
    return (b"\xff\xff" + field(b"") + field(str(DISPLAY).encode()) +
            field(b"MIT-MAGIC-COOKIE-1") + field(secrets.token_bytes(16)))


def run(home: Path, identity: str, command: list[str], runtime: Path, display: str) -> int:
    validate_command(command)
    if not Path("/usr/bin/Xwayland").is_file():
        raise IsolationError("Missing package: xwayland")
    with ExitStack() as stack:
        storage = stack.enter_context(open_storage(home, identity))
        weston, stream = nested_display(stack, runtime, display)
        control, reply = socket.socketpair(type=socket.SOCK_SEQPACKET)
        stack.enter_context(control)
        stack.enter_context(reply)
        with tempfile.NamedTemporaryFile(dir=runtime) as cookie:
            cookie.write(authority())
            cookie.flush()
            helper = Path(__file__).with_name("x11_session.py")
            common = ["--ro-bind", str(helper), "/broker/x11.py", "--ro-bind", cookie.name, "/runtime/auth",
                      "--setenv", "XDG_RUNTIME_DIR", "/runtime", "--setenv", "HOME", "/home",
                      "--setenv", "PATH", "/usr/bin"]
            def spawn(server: bool) -> subprocess.Popen:
                policy = filter_fd(unix_broker=server, private_bus=not server)
                stack.callback(os.close, policy)
                argv = namespace_command(policy, "x-server" if server else "x-client") + common
                args = ["/usr/bin/python3", "-I", "/broker/x11.py"]
                if server:
                    argv += ["--dir", "/home", "--ro-bind", "/usr/share/X11/xkb", "/usr/share/X11/xkb"]
                    args += ["server"]
                else:
                    for key, fd in storage.items():
                        argv += ["--bind-fd", str(fd), DESTINATIONS[key]]
                    for key, value in {"DISPLAY": f"127.0.0.1:{DISPLAY}", "XAUTHORITY": "/runtime/auth",
                            "QT_QPA_PLATFORM": "xcb", "GDK_BACKEND": "x11", "XDG_CONFIG_HOME": "/config",
                            "XDG_DATA_HOME": "/data", "XDG_CACHE_HOME": "/cache"}.items():
                        argv += ["--setenv", key, value]
                    args += ["client", *command]
                proc = subprocess.Popen([*argv, "--chdir", "/home", "--", *args],
                        pass_fds=(policy,) if server else (policy, *storage.values()),
                        stdin=stream if server else subprocess.DEVNULL, stdout=control if server else reply,
                        stderr=subprocess.DEVNULL, cwd="/", env={"PATH": "/usr/bin"})
                stack.callback(terminate, proc)
                return proc
            server = spawn(True)
            app = spawn(False)
            control.close()
            reply.close()
            stream.close()
            while True:
                try:
                    return app.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    if server.poll() is not None or weston.poll() is not None:
                        raise IsolationError("Private display server exited")
