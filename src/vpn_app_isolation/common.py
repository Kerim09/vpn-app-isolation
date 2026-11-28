"""Validation, bounded subprocess execution and atomic state."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

BUS = "io.github.Kerim09.VpnAppIsolation"
OBJECT = "/io/github/Kerim09/VpnAppIsolation"
ACTION = "io.github.Kerim09.vpn-app-isolation.manage"
STATE = Path("/var/lib/vpn-app-isolation")
CONFIG = Path("/etc/vpn-app-isolation/config.json")
NS = "vai-direct"
VETH = "vai-host"
PEER = "vai-app"
TABLE = "42760"
PREF = "100"
SUBNET = "10.203.254.0/30"
HOST = "10.203.254.1"
APP = "10.203.254.2"
NFT_TABLE = "vai_guard"


class IsolationError(RuntimeError):
    """An operation failed closed; never silently launch outside isolation."""


def interface_name(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value) or value.startswith("-"):
        raise IsolationError("Invalid interface name")
    return value


def app_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{24}", value):
        raise IsolationError("Invalid application identifier")
    return value


def public_dns(values: list[str]) -> list[str]:
    if not isinstance(values, list) or not 1 <= len(values) <= 3 or any(not isinstance(v, str) for v in values):
        raise IsolationError("Choose 1 to 3 public IPv4 DNS servers")
    for value in values:
        try:
            addr = ipaddress.IPv4Address(value)
        except ValueError as exc:
            raise IsolationError("Invalid DNS address") from exc
        if not addr.is_global or addr.is_multicast:
            raise IsolationError("Only public unicast IPv4 DNS is supported")
    return values


def run(args: list[str], *, data: str | None = None, timeout: int = 12) -> str:
    """Never shell=True. Environment cannot inject Python, loader or proxy settings."""
    if not args or not args[0].startswith("/"):
        raise IsolationError("Tool path must be absolute")
    try:
        proc = subprocess.run(args, input=data, text=True, capture_output=True,
                              timeout=timeout, check=False, close_fds=True,
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IsolationError(f"{args[0]} unavailable or timed out") from exc
    if proc.returncode:
        # Never expose command arguments / private topology to untrusted callers.
        raise IsolationError(f"{Path(args[0]).name} failed (exit {proc.returncode})")
    return proc.stdout


def atomic_json(path: Path, value: Any, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".vai-")
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        Path(temporary).unlink(missing_ok=True)


def load_config(path: Path = CONFIG) -> dict[str, Any]:
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or set(value) != {"schema", "dns", "interfaces", "prefer", "log_level"} or value["schema"] != 1:
        raise IsolationError("Unsupported configuration schema")
    public_dns(value["dns"])
    if not isinstance(value["interfaces"], list) or len(value["interfaces"]) > 32:
        raise IsolationError("Invalid interface selection")
    for name in value["interfaces"]:
        interface_name(name)
    if value["prefer"] not in {"metric", "ethernet", "wifi"}:
        raise IsolationError("Invalid interface preference")
    if value["log_level"] not in {"ERROR", "WARNING", "INFO", "DEBUG"}:
        raise IsolationError("Invalid log level")
    return value
