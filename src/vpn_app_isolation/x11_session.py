"""Fixed helpers executed inside disposable, mutually isolated X server and client namespaces."""
from __future__ import annotations

import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import time

# The same number can be reused: every client has its own new loopback namespace.
DISPLAY = 76
ENDPOINT = f"/tmp/.X11-unix/X{DISPLAY}"


def client(command: list[str]) -> None:
    with socket.socket(fileno=1) as control, socket.socket(socket.AF_INET) as listener:
        listener.bind(("127.0.0.1", 6000 + DISPLAY))
        listener.listen(16)
        socket.send_fds(control, [b"L"], [listener.fileno()])
        control.settimeout(12)
        if control.recv(1) != b"R":
            raise RuntimeError("Private X server unavailable")
    # The untrusted application inherits no control channel or Wayland connection.
    fd = os.open("/dev/null", os.O_WRONLY)
    os.dup2(fd, 1, inheritable=True)
    if fd != 1:
        os.close(fd)
    os.execv(command[0], command)


def bridge(listener: socket.socket, server: subprocess.Popen) -> None:
    """Bounded byte stream relay. Neither direction transports ancillary data."""
    peers: dict[socket.socket, socket.socket] = {}
    buffers: dict[socket.socket, bytearray] = {}
    limit = 65536
    with selectors.DefaultSelector() as selector:
        selector.register(listener, selectors.EVENT_READ)
        listener.setblocking(False)
        def events(sock: socket.socket) -> None:
            mask = (selectors.EVENT_READ if len(buffers[peers[sock]]) < limit else 0)
            if buffers[sock]:
                mask |= selectors.EVENT_WRITE
            if sock in selector.get_map():
                if mask:
                    selector.modify(sock, mask)
                else:
                    selector.unregister(sock)
            elif mask:
                selector.register(sock, mask)
        try:
            while server.poll() is None:
                for key, mask in selector.select(0.1):
                    sock = key.fileobj
                    if sock is listener:
                        local, _ = listener.accept()
                        if len(peers) >= 64:
                            local.close()
                            continue
                        x11 = socket.socket(socket.AF_UNIX)
                        try:
                            x11.settimeout(1)
                            x11.connect(ENDPOINT)
                        except OSError:
                            x11.close()
                            local.close()
                            continue
                        for first, second in ((local, x11), (x11, local)):
                            first.setblocking(False)
                            buffers[first] = bytearray()
                            peers[first] = second
                            selector.register(first, selectors.EVENT_READ)
                        continue
                    if sock not in peers:
                        continue
                    other = peers[sock]
                    try:
                        if mask & selectors.EVENT_WRITE:
                            del buffers[sock][:sock.send(buffers[sock])]
                        if mask & selectors.EVENT_READ:
                            chunk = sock.recv(limit - len(buffers[other]))
                            if not chunk:
                                raise EOFError
                            buffers[other].extend(chunk)
                    except BlockingIOError:
                        pass
                    except (EOFError, OSError):
                        for endpoint in (sock, other):
                            if endpoint in selector.get_map():
                                selector.unregister(endpoint)
                            peers.pop(endpoint)
                            buffers.pop(endpoint)
                            endpoint.close()
                        continue
                    events(sock)
                    events(other)
        finally:
            for endpoint in peers:
                endpoint.close()


def serve() -> None:
    # stdin is a preconnected *nested* Wayland socket, stdout is the one-time
    # handshake with the trusted bootstrap. Neither endpoint enters the client.
    with socket.socket(fileno=1) as control:
        control.settimeout(12)
        data, fds, flags, _ = socket.recv_fds(control, 1, 1)
        if data != b"L" or len(fds) != 1 or flags & socket.MSG_CTRUNC:
            raise RuntimeError("Invalid private listener")
        with socket.socket(fileno=fds[0]) as listener:
            if listener.family != socket.AF_INET or listener.getsockname() != ("127.0.0.1", 6000 + DISPLAY):
                raise RuntimeError("Unexpected listener identity")
            Path("/tmp/.X11-unix").mkdir(mode=0o1777)
            # libwayland expects an inheritable descriptor and consumes it.
            server = subprocess.Popen(["/usr/bin/Xwayland", f":{DISPLAY}", "-auth", "/runtime/auth",
                                       "-nolisten", "tcp", "-noreset", "-shm", "-geometry", "800x600"],
                                      env={**os.environ, "WAYLAND_SOCKET": "0"}, stdout=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 8
                while not Path(ENDPOINT).is_socket():
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Private Xwayland startup failed")
                    time.sleep(.025)
                control.sendall(b"R")
                bridge(listener, server)
                raise RuntimeError("Private Xwayland exited")
            finally:
                server.kill()
                server.wait()


if __name__ == "__main__":
    if sys.argv[1:] == ["server"]:
        serve()
    elif sys.argv[1:2] == ["client"]:
        client(sys.argv[2:])
