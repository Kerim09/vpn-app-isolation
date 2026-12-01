"""Non-interactive UFW preparation. Return counts and fixed policy names only."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Callable

from ..common import IsolationError, run
from .ufw import observe


def readiness(execute: Callable[..., str] = run, defaults: Path = Path("/etc/default/ufw"),
              sysfs: Path = Path("/sys/class/net")) -> dict[str, Any]:
    try:
        config = defaults.read_text()
    except OSError:
        config = ""
    policies = dict(re.findall(r'^(DEFAULT_(?:INPUT|OUTPUT|FORWARD)_POLICY|IPV6)=["\']?(DROP|ACCEPT|REJECT|yes|no)["\']?$', config, re.M))
    report: dict[str, Any] = {"ufw": observe(execute), "defaults": policies,
                              "sudo_required_for_unreadable_checks": True}
    for key, command in {
        "rules4": ["/usr/sbin/ip", "-j", "-4", "rule", "show"],
        "rules6": ["/usr/sbin/ip", "-j", "-6", "rule", "show"],
        "routes4": ["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all"],
        "routes6": ["/usr/sbin/ip", "-j", "-6", "route", "show", "table", "all"],
        "firewall_chains": ["/usr/sbin/nft", "-j", "list", "chains"],
        "listeners_tcp": ["/usr/bin/ss", "-H", "-ltn"],
        "listeners_udp": ["/usr/bin/ss", "-H", "-lun"],
    }.items():
        try:
            output = execute(command, timeout=4)
            if key == "firewall_chains":
                report[key] = sum("chain" in obj for obj in json.loads(output)["nftables"])
            elif key.startswith("listeners"):
                report[key] = len(output.splitlines())
            else:
                report[key] = len(json.loads(output))
        except (IsolationError, OSError, ValueError, TypeError, KeyError):
            report[key] = None
    try:
        report["physical_candidates"] = sum((p/"device").exists() for p in sysfs.iterdir())
    except OSError:
        report["physical_candidates"] = None
    for service in ("NetworkManager", "docker", "lxc", "vmware"):
        try:
            report[service] = execute(["/usr/bin/systemctl", "show", service + ".service",
                                       "--property=ActiveState", "--value"], timeout=4).strip() in {"active", "activating"}
        except (IsolationError, OSError):
            report[service] = None
    report["thunderbird_namespace_present"] = Path("/run/netns/thunderbird-wan").exists()
    report["proposed_port_exceptions"] = []
    return report


def preview(execute: Callable[..., str] = run) -> bool:
    try:
        execute(["/usr/sbin/ufw", "--dry-run", "enable"], timeout=10)
        return True
    except (IsolationError, OSError):
        return False
