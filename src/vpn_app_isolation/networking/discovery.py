"""Positive identification: real sysfs hardware plus connected NM type."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import ipaddress
import json
from pathlib import Path
from typing import Any

from ..common import interface_name, run


@dataclass(frozen=True)
class Uplink:
    name: str
    index: int
    kind: str
    address: str
    prefix: str
    gateway: str
    metric: int

    def json(self) -> dict[str, Any]:
        return asdict(self)


def physical(name: str, kind: str, sysfs: Path = Path("/sys/class/net")) -> bool:
    interface_name(name)
    path = sysfs / name
    try:
        return (kind in {"ethernet", "wifi"}
                and (path / "device").exists()
                and (path / "type").read_text().strip() == "1"
                and "/virtual/" not in str(path.resolve()))
    except OSError:
        return False


def discover(config: dict[str, Any]) -> tuple[list[Uplink], list[str]]:
    links = json.loads(run(["/usr/sbin/ip", "-j", "-d", "link", "show"]))
    addresses = json.loads(run(["/usr/sbin/ip", "-j", "-4", "address", "show"]))
    # Read all route tables: VPNs may move physical routes out of main.
    routes = json.loads(run(["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all"]))
    devices = run(["/usr/bin/nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device"]).splitlines()
    types = {parts[0]: parts[1] for line in devices if len(parts := line.split(":")) == 3 and parts[2] == "connected"}
    result: list[Uplink] = []
    unknown: list[str] = []
    for link in links:
        name = link["ifname"]
        kind = types.get(name, "")
        if not physical(name, kind):
            if name != "lo":
                unknown.append(name)
            continue
        if config["interfaces"] and name not in config["interfaces"]:
            continue
        if "UP" not in link.get("flags", []) or "LOWER_UP" not in link.get("flags", []):
            continue
        defaults = [r for r in routes if r.get("dev") == name and r.get("dst") == "default" and r.get("gateway") and r.get("table") not in {42760, "42760"} and r.get("type", "unicast") == "unicast"]
        for route in defaults:
            gateway = ipaddress.IPv4Address(route["gateway"])
            for device in addresses:
                if device["ifname"] != name:
                    continue
                for addr in device.get("addr_info", []):
                    if addr.get("scope") != "global" or addr.get("family") != "inet":
                        continue
                    prefix = ipaddress.IPv4Interface(f'{addr["local"]}/{addr["prefixlen"]}')
                    if gateway not in prefix.network:
                        continue
                    result.append(Uplink(interface_name(name), int(link["ifindex"]), kind,
                                         str(prefix.ip), str(prefix.network), str(gateway),
                                         int(route.get("metric", 0))))
    preference = config["prefer"]
    result.sort(key=lambda u: (0 if preference == "metric" or u.kind == preference else 1, u.metric, u.name))
    return result, sorted(unknown)
