"""Read-only ownership proof for the exact runtime created by this service."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from ..common import NS, VETH, IsolationError, run


def runtime_identity(execute: Callable[..., str] = run) -> dict[str, str | int]:
    # Netlink works in private test namespaces too; an inherited sysfs mount
    # can describe a different network namespace.
    links = json.loads(execute(["/usr/sbin/ip", "-j", "-d", "link", "show", "dev", VETH]))
    if (not isinstance(links, list) or len(links) != 1
        or links[0].get("ifname") != VETH
        or links[0].get("linkinfo", {}).get("info_kind") != "veth"
        or type(links[0].get("ifindex")) is not int or links[0]["ifindex"] <= 0):
        raise IsolationError("Owned veth cannot be identified")
    namespace = Path("/run/netns") / NS
    if namespace.is_symlink():
        raise IsolationError("Named namespace must not be a symlink")
    return {"boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "veth_index": links[0]["ifindex"], "veth_alias": links[0].get("ifalias", ""), "namespace_inode": namespace.stat().st_ino}


def matches_identity(record: dict[str, Any], actual: dict[str, Any]) -> bool:
    return (isinstance(record, dict) and type(record.get("schema")) is int
            and record["schema"] in {1, 2} and record.get("phase") == "ready"
            and (record["schema"] == 1 or actual.get("veth_alias") == "vpn-app-isolation:"+str(record.get("token", "")))
            and isinstance(record.get("boot"), str) and record["boot"] == actual["boot"]
            and all(type(record.get(key)) is int and record[key] > 0
                    and record[key] == actual[key] for key in ("veth_index", "namespace_inode")))


def require_identity(record: dict[str, Any], execute: Callable[..., str] = run) -> None:
    if not matches_identity(record, runtime_identity(execute)):
        raise IsolationError("Runtime ownership changed or creation incomplete; keep protection blocked")
