"""Non-interactive UFW preparation. Return counts and fixed policy names only."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Callable

from ..common import TABLE, VETH, IsolationError, run
from ..networking.discovery import physical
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
    report["policy_conflicts"] = None
    report["external_forward_chains"] = None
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
                chains = [obj["chain"] for obj in json.loads(output)["nftables"] if "chain" in obj]
                report[key] = len(chains)
                report["external_forward_chains"] = sum(c.get("hook") == "forward" and
                    c.get("table") != "vai_guard" for c in chains)
            elif key.startswith("listeners"):
                report[key] = len(output.splitlines())
            else:
                entries = json.loads(output)
                report[key] = len(entries)
                if key == "rules4":
                    report["policy_conflicts"] = sum(
                        r.get("priority") in (100, 101) and not (
                            r.get("iif") == VETH and (
                                r.get("priority") == 100 and str(r.get("table")) == TABLE or
                                r.get("priority") == 101 and r.get("action", r.get("type")) == "unreachable"))
                        for r in entries)
        except (IsolationError, OSError, ValueError, TypeError, KeyError):
            report[key] = None
    try:
        devices = execute(["/usr/bin/nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"], timeout=4)
        records = [parts for line in devices.splitlines() if len(parts := line.split(":")) == 3]
        report["physical_candidates"] = sum(state == "connected" and physical(name, kind, sysfs)
                                            for name, kind, state in records)
        report["vpn_devices"] = sum(kind in {"tun", "wireguard", "vpn", "ip-tunnel"}
                                    for _, kind, _ in records)
    except (IsolationError, OSError, ValueError):
        report["vpn_devices"] = None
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
