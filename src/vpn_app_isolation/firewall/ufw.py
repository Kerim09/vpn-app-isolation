"""Read the actual UFW policy state, independently of the systemd unit."""
from typing import Callable

from ..common import IsolationError, run


def observe(execute: Callable[..., str] = run) -> str:
    try:
        output = execute(["/usr/sbin/ufw", "status"])
    except (IsolationError, OSError):
        return "UNAVAILABLE"
    status = [line.strip() for line in output.splitlines() if line.startswith("Status:")]
    if status == ["Status: active"]:
        return "ACTIVE"
    if status == ["Status: inactive"]:
        return "INACTIVE"
    return "UNKNOWN"
