"""One local source, explicit terminal consent, time-limited raw PCM capture."""
from __future__ import annotations

from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import select
import subprocess
from typing import Callable

from .common import IsolationError


def selected_source(server: str, runtime: Path) -> str:
    def query(*args: str) -> str:
        return subprocess.check_output(["/usr/bin/pactl", "--server=" + server, *args],
            env={"PATH": "/usr/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": str(runtime)},
            text=True, timeout=3, stderr=subprocess.DEVNULL)
    name = query("get-default-source").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,200}", name):
        raise IsolationError("Cannot identify a local capture source")
    for item in json.loads(query("--format=json", "list", "sources")):
        if (item.get("name") == name and item.get("monitor_source", "unknown") in (None, "")
                and "NETWORK" not in item.get("flags", []) and not name.endswith(".monitor")):
            return name
    raise IsolationError("Default source unavailable, networked or a playback monitor")


class Capture:
    def __init__(self, process: subprocess.Popen, requested_stop: Callable[[], bool], stopped: Callable[[], None], drain: int):
        self.process = process
        self.requested_stop = requested_stop
        self.stopped = stopped
        self.drain = drain
        self.active = True

    def revoke(self) -> None:
        if self.active:
            self.active = False
            self.process.kill()
            self.process.wait()
            # Remove any pre-revocation PCM still buffered in the kernel pipe.
            try:
                while os.read(self.drain, 65536):
                    pass
            except BlockingIOError:
                pass
            self.stopped()

    def poll(self) -> None:
        if not self.active:
            return
        if self.process.poll() is not None:
            self.revoke()
        elif self.requested_stop():
            self.revoke()


def start_capture(stack: ExitStack, directory: Path, runtime: Path, identity: str,
                  seconds: int, client: list[str], executable: str, gui_language: str | None = None) -> Capture:
    if type(seconds) is not int or not 1 <= seconds <= 120:
        raise IsolationError("Microphone duration must be 1–120 seconds")
    server = "unix:" + str(runtime / "pulse/native")
    name = selected_source(server, runtime)
    # A controlling terminal on the trusted side. stdin of the confined app
    # carries Wayland and its new session cannot open this terminal.
    if gui_language is not None:
        from .gui.capture_consent import Consent
        dialog = Consent(identity, executable, name, seconds, gui_language)
        stack.callback(dialog.close)
        requested_stop = dialog.revoked
        stopped = dialog.close
    else:
        console_fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        console = stack.enter_context(os.fdopen(console_fd, "r", encoding="utf-8"))
        prompt = stack.enter_context(os.fdopen(os.dup(console_fd), "w", encoding="utf-8", buffering=1))
        prompt.write(f"{identity} · {executable}\nMicrophone / Микрофон: {name} ({seconds} s)\n"
                     "Type YES to allow once / Введите YES для разового доступа: ")
        prompt.flush()
        if console.readline(16).strip() != "YES":
            raise IsolationError("Microphone consent denied")
        def requested_stop() -> bool:
            return bool(select.select([console], [], [], 0)[0])

        def stopped() -> None:
            prompt.write("Capture stopped. / Захват остановлен.\n")
            prompt.flush()
        prompt.write("Press Enter to revoke / Нажмите Enter для отзыва.\n")
    fifo = directory / "microphone"
    os.mkfifo(fifo, 0o600)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    stack.callback(os.close, reader)
    writer = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    stack.callback(os.close, writer)
    os.set_blocking(writer, True)
    fifo.chmod(0o400)
    client += ["--ro-bind", str(fifo), "/runtime/microphone"]
    # A kernel timer survives exec. The parent-death signal also covers a
    # supervisor crash. The worker checks its expected parent after prctl.
    process = subprocess.Popen(["/usr/bin/python3", "-I", str(Path(__file__).with_name("capture_worker.py")),
                                str(os.getpid()), str(seconds), name, server],
                               stdin=subprocess.DEVNULL, stdout=writer, stderr=subprocess.DEVNULL,
                               env={"PATH": "/usr/bin", "XDG_RUNTIME_DIR": str(runtime)}, cwd="/",
                               close_fds=True, start_new_session=True)
    capture = Capture(process, requested_stop, stopped, reader)
    # Keep reader and writer open until the session ends so a guest opening the
    # FIFO late cannot cause a new capture or access another source.
    stack.callback(capture.revoke)
    return capture
