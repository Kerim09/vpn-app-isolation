"""Trusted launch construction. The executable runs only after setpriv drop."""
from __future__ import annotations

import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
from typing import Any

from ..common import NS, IsolationError
from ..launchers.desktop import expand
from .processes import processes

SAFE_SESSION = {"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "LANG", "LC_ALL", "LC_CTYPE", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP"}


def validate_arguments(arguments: list[str]) -> None:
    if not isinstance(arguments, list) or len(arguments) > 128:
        raise IsolationError("Invalid arguments")
    if any(not isinstance(arg, str) or len(arg) > 8192 or "\x00" in arg or "--no-sandbox" in arg or "--disable-setuid-sandbox" in arg for arg in arguments):
        raise IsolationError("Invalid argument or disabled application sandbox")


def validate_app(value: dict[str, Any], uid: int) -> dict[str, Any]:
    required = {"id", "name", "executable", "arguments", "environment", "desktop", "desktop_id", "icon", "method", "supported", "reason"}
    actions = value.get("actions")
    if actions is not None:
        if not isinstance(actions, dict) or len(actions) > 32:
            raise IsolationError("Invalid desktop actions")
        for key, arguments in actions.items():
            if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", key):
                raise IsolationError("Invalid desktop action identifier")
            validate_arguments(arguments)
    if set(value) - {"actions"} != required or value["supported"] is not True or value["method"] not in {"DEB/native", "manual"}:
        raise IsolationError("Unsupported application schema/backend")
    for key in ["id", "name", "executable", "desktop", "desktop_id", "icon", "method", "reason"]:
        if not isinstance(value[key], str) or len(value[key]) > 4096 or "\x00" in value[key]:
            raise IsolationError("Invalid application field")
    executable = Path(value["executable"])
    if not executable.is_absolute() or not executable.is_file() or not os.access(executable, os.X_OK):
        raise IsolationError("Executable must be an absolute installed regular file")
    resolved = executable.resolve()
    if resolved.name in {"flatpak", "snap", "sudo", "pkexec", "env"} or ".appimage" in resolved.name.lower() or resolved.is_relative_to("/snap"):
        raise IsolationError("This packaging/wrapper backend is not supported")
    # Pin the inode without invoking a replacement device's open operation.
    descriptor = os.open(resolved, os.O_PATH | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise IsolationError("Executable changed to a non-regular file")
        with open(f"/proc/self/fd/{descriptor}", "rb") as stream:
            header = stream.read(12)
    finally:
        os.close(descriptor)
    if header.startswith(b"\x7fELF") and header[8:10] == b"AI":
        raise IsolationError("AppImage requires a verified dedicated backend")
    home = Path(pwd.getpwuid(uid).pw_dir)
    if not any(resolved.is_relative_to(root) for root in [Path("/usr"), Path("/opt"), home]):
        raise IsolationError("Executable outside supported application locations")
    validate_arguments(value["arguments"])
    env = value["environment"]
    if env not in ({}, {"QTWEBENGINE_CHROMIUM_FLAGS": "--disable-gpu"}):
        raise IsolationError("Unsupported application environment")
    value["executable"] = str(resolved)
    return value


def launch_command(app: dict[str, Any], uid: int, extra: list[str], session: dict[str, str], *, namespace_inode: int) -> tuple[list[str], dict[str, str]]:
    user = pwd.getpwuid(uid)
    if uid < 1000 or uid == 65534:
        raise IsolationError("Only regular desktop users may launch")
    if type(namespace_inode) is not int or namespace_inode <= 0:
        raise IsolationError("Verified namespace identity is required")
    if not isinstance(extra, list) or len(extra) > 128 or any(not isinstance(x, str) or len(x) > 8192 or "\x00" in x or "--no-sandbox" in x or "--disable-setuid-sandbox" in x for x in extra):
        raise IsolationError("Invalid file/URL arguments")
    if not isinstance(session, dict) or any(k not in SAFE_SESSION for k in session):
        raise IsolationError("Unsupported session variable")
    for key, value in session.items():
        if not isinstance(value, str) or len(value) > 4096 or any(c in value for c in "\x00\n\r"):
            raise IsolationError("Invalid session environment")
    if "DISPLAY" in session and not re.fullmatch(r":\d+(?:\.\d+)?", session["DISPLAY"]):
        raise IsolationError("Only local X11 displays supported")
    if "WAYLAND_DISPLAY" in session and not re.fullmatch(r"wayland-[0-9]+", session["WAYLAND_DISPLAY"]):
        raise IsolationError("Only standard local Wayland socket names supported")
    env = {"HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name,
           "PATH": "/usr/local/bin:/usr/bin:/bin", "XDG_RUNTIME_DIR": f"/run/user/{uid}",
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent/vai-session-bus",
           "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/nonexistent/vai-system-bus",
           "NO_PROXY": "*", "no_proxy": "*", **session, **app["environment"]}
    args = expand(app["arguments"], extra, name=app["name"], icon=app["icon"], desktop=app["desktop"])
    command = ["/usr/sbin/ip", "netns", "exec", NS, "/usr/bin/vai-enter", str(uid),
               f"--namespace-inode={namespace_inode}",
               f"--reuid={uid}", f"--regid={user.pw_gid}", "--clear-groups",
               "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
               "--no-new-privs", "/usr/bin/env", "-i",
               *[f"{k}={v}" for k, v in env.items()], app["executable"], *args]
    return command, env


def launch(app: dict[str, Any], uid: int, extra: list[str], session: dict[str, str], *, namespace_inode: int) -> subprocess.Popen[bytes]:
    if any(not p["protected"] for p in processes(uid, app["executable"])):
        raise IsolationError("Existing unisolated instance detected; close it manually before launching")
    command, _ = launch_command(app, uid, extra, session, namespace_inode=namespace_inode)
    # Initial privileged helpers receive only trusted environment. Session values
    # appear as argv to env AFTER permanent privilege drop, never in the root loader.
    return subprocess.Popen(command, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                            cwd=pwd.getpwuid(uid).pw_dir, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=None, close_fds=True,
                            start_new_session=True)
