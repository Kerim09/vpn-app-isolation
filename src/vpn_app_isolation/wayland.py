"""Offline graphical pilot. A private Weston instance serves one isolated client."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import signal
import tempfile
import time

from .common import IsolationError, app_id
from .notifications import NotificationSink
from .playback import configure_alsa, start_playback
from .microphone import start_capture
from .offline import DESTINATIONS, filter_fd, namespace_command, open_storage, validate_command


def parent_display(runtime: Path, name: str) -> int:
    if not runtime.is_absolute() or not re.fullmatch(r'wayland-[0-9]+', name):
        raise IsolationError("A local Wayland session is required")
    directory = os.open(runtime, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise IsolationError("Unsafe session runtime directory")
        fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
        info = os.fstat(fd)
        if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid():
            return fd
        os.close(fd)
        raise IsolationError("Expected the session owner's Wayland socket")
    finally:
        os.close(directory)


def terminate(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def connect_nested(process: subprocess.Popen, path: Path) -> socket.socket:
    deadline = time.monotonic() + 8
    while process.poll() is None and time.monotonic() < deadline:
        connection = socket.socket(socket.AF_UNIX)
        try:
            endpoint = os.open(path, os.O_PATH | os.O_NOFOLLOW)
            try:
                info = os.fstat(endpoint)
                if info.st_uid != os.getuid() or not stat.S_ISSOCK(info.st_mode):
                    raise IsolationError("Private compositor listener was replaced")
                connection.connect(f"/proc/self/fd/{endpoint}")
            finally:
                os.close(endpoint)
        except (FileNotFoundError, ConnectionRefusedError):
            connection.close()
            time.sleep(0.025)
        except BaseException:
            connection.close()
            raise
        else:
            return connection
    raise IsolationError("Private Weston startup failed or timed out")


def nested_display(stack: ExitStack, runtime: Path, display: str) -> tuple[subprocess.Popen, socket.socket]:
    parent = parent_display(runtime, display)
    stack.callback(os.close, parent)
    # Keep the broker's listener outside all persistent client directories.
    private = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=runtime, prefix='vai-')))
    state = os.open(private, os.O_DIRECTORY | os.O_NOFOLLOW)
    stack.callback(os.close, state)
    broker_policy = filter_fd(unix_broker=True)
    stack.callback(os.close, broker_policy)
    broker = namespace_command(broker_policy, "compositor")
    broker += ["--ro-bind-fd", str(parent), "/parent/display",
               "--bind-fd", str(state), "/runtime", "--dir", "/home",
               "--ro-bind", "/usr/share/X11/xkb", "/usr/share/X11/xkb",
               "--setenv", "XKB_CONFIG_ROOT", "/usr/share/X11/xkb",
               "--setenv", "HOME", "/home", "--setenv", "XDG_RUNTIME_DIR", "/runtime",
               "--setenv", "WAYLAND_DISPLAY", "/parent/display",
               "--", "/usr/bin/weston", "--no-config", "--backend=wayland",
               "--renderer=pixman", "--shell=kiosk", "--socket=nested", "--idle-time=0"]
    isolated = dict(cwd="/", env={"PATH": "/usr/bin"}, close_fds=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    compositor = subprocess.Popen(broker, stdin=subprocess.DEVNULL,
                                  pass_fds=(parent, state, broker_policy), **isolated)
    stack.callback(terminate, compositor)
    stream = stack.enter_context(connect_nested(compositor, private / "nested"))
    return compositor, stream


def run(home: Path, identity: str, command: list[str], runtime: Path, display: str, *,
        notifications: bool = False, playback: bool = False, microphone_seconds: int = 0, gui_language: str | None = None) -> int:
    validate_command(command)
    app_id(identity)
    with ExitStack() as stack:
        storage = stack.enter_context(open_storage(home, identity))
        policy = filter_fd(private_bus=notifications)
        stack.callback(os.close, policy)
        compositor, stream = nested_display(stack, runtime, display)
        isolated = dict(cwd="/", env={"PATH": "/usr/bin"}, close_fds=True,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        client = namespace_command(policy, "graphical")
        for key, fd in storage.items():
            client += ["--bind-fd", str(fd), DESTINATIONS[key]]
        # Clients use libwayland's already-connected socket contract. They cannot
        # connect to filesystem relays, even if a socket appears in their downloads.
        env = {"HOME": "/home", "PATH": "/usr/bin", "XDG_RUNTIME_DIR": "/runtime",
               "XDG_CONFIG_HOME": "/config", "XDG_DATA_HOME": "/data", "XDG_CACHE_HOME": "/cache",
               "WAYLAND_SOCKET": "0", "QT_QPA_PLATFORM": "wayland", "GDK_BACKEND": "wayland",
               "QT_QUICK_BACKEND": "software"}
        for key, value in env.items():
            client += ["--setenv", key, value]
        player = None
        capture = None
        if playback or microphone_seconds:
            # Keep audio and configuration out of the compositor's runtime.
            media_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=runtime, prefix="vai-audio-")))
            configure_alsa(media_dir, client, playback, bool(microphone_seconds))
        if microphone_seconds:
            capture = start_capture(stack, media_dir, runtime, identity, microphone_seconds, client, command[0], gui_language)
        if playback:
            player = start_playback(stack, media_dir, runtime, client)
            stack.callback(terminate, player)
        sink = None
        client_io = isolated.copy()
        if notifications:
            sink = NotificationSink(identity)
            stack.callback(sink.close)
            inbox, outbox = socket.socketpair(type=socket.SOCK_SEQPACKET)
            stack.enter_context(inbox)
            stack.enter_context(outbox)
            client_io["stdout"] = outbox
            helper = Path(__file__).with_name("notification_session.py")
            client += ["--ro-bind", str(helper), "/broker/session.py"]
            command = ["/usr/bin/python3", "-I", "/broker/session.py", *command]
        client += ["--chdir", "/home", "--", *command]
        app = subprocess.Popen(client, stdin=stream, pass_fds=(*storage.values(), policy), **client_io)
        stack.callback(terminate, app)
        stream.close()
        while True:
            if capture:
                capture.poll()
            if sink:
                sink.drain(inbox)
            try:
                status = app.wait(timeout=0.1)
                if sink:
                    sink.drain(inbox)
                return status
            except subprocess.TimeoutExpired:
                if player and player.poll() is not None:
                    raise IsolationError("Playback broker exited")
                if compositor.poll() is not None:
                    raise IsolationError("Private compositor exited during the session")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--microphone-seconds", type=int, default=0, help="Request one timed microphone grant in the controlling terminal (1–120 s)")
    parser.add_argument("--consent-language", choices=("ru", "en"), help="Use a trusted graphical microphone prompt")
    parser.add_argument("--xwayland", action="store_true", help="Use a dedicated offline X server (no media brokers)")
    parser.add_argument("--playback", action="store_true", help="Allow one-way ALSA PCM playback")
    parser.add_argument("--notifications", action="store_true", help="Allow expiring text notifications")
    parser.add_argument("app_id")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    def stop(signum: int, frame: object) -> None:
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, stop)
    try:
        params = (Path(pwd.getpwuid(os.getuid()).pw_dir), args.app_id, args.command,
                  Path(os.environ.get("XDG_RUNTIME_DIR", "")), os.environ.get("WAYLAND_DISPLAY", ""))
        if args.xwayland:
            if args.notifications or args.playback or args.microphone_seconds:
                raise IsolationError("Media and notification brokers require the native Wayland backend")
            from .xwayland import run as run_x11
            status = run_x11(*params)
        else:
            status = run(*params, notifications=args.notifications, playback=args.playback,
                         microphone_seconds=args.microphone_seconds, gui_language=args.consent_language)
    except (OSError, IsolationError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Graphical sandbox refused: {exc}\n")
    if status:
        parser.exit(1, f"Graphical sandbox or client failed (status {status})\n")


if __name__ == "__main__":
    main()
