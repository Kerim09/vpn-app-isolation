"""Owned network lifecycle. A failed reconciliation always revokes egress."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
from typing import Any, Callable

from ..common import (APP, HOST, NFT_TABLE, NS, PEER, PREF, STATE, SUBNET,
                      TABLE, VETH, IsolationError, atomic_json, run)
from ..firewall.rules import guard_create, guard_update, ufw_permission
from .discovery import Uplink, discover
from .identity import require_identity, runtime_identity


def write_namespace_file(path: Path, content: str) -> None:
    """Public resolver/NSS data must stay readable after the UID drop.

    Keep the inode for existing per-process bind mounts, but do not inherit the
    daemon's private state umask (0077) for these non-secret app-visible files.
    """
    with path.open("w") as stream:
        os.fchmod(stream.fileno(), 0o644)
        stream.write(content)


class Engine:
    def __init__(self, state: Path = STATE, execute: Callable[..., str] = run, *, namespace_root: Path = Path("/etc/netns")):
        # Internal dependency injection for private tests; no D-Bus/config input.
        self.namespace_root = namespace_root
        self.state = state
        self.run = execute
        self.active: Uplink | None = None
        self.last_error: str | None = None
        self.marker = state / "network.json"

    def block(self) -> None:
        self.run(["/usr/sbin/nft", "-f", "-"], data=guard_update(None))
        self.active = None

    def _check_free(self) -> None:
        """Never adopt or flush a resource just because it has our desired name."""
        if not self.marker.exists() and VETH in self.run(["/usr/sbin/ufw", "show", "added"]):
            raise IsolationError("Reserved interface is referenced by existing UFW rules; refusing adoption")
        links = json.loads(self.run(["/usr/sbin/ip", "-j", "link", "show"]))
        rules = json.loads(self.run(["/usr/sbin/ip", "-j", "-4", "rule", "show"]))
        routes = json.loads(self.run(["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all"]))
        namespaces = self.run(["/usr/sbin/ip", "netns", "list"]).splitlines()
        tables = json.loads(self.run(["/usr/sbin/nft", "-j", "list", "ruleset"]))
        if any("flowtable" in item for item in tables["nftables"]):
            raise IsolationError("Flow offload present; isolation requires a reviewed flowtable exclusion")
        if not self.marker.exists() and (self.namespace_root / NS).exists():
            raise IsolationError("Reserved per-netns configuration exists; refusing adoption")
        if (any(x["ifname"] in {VETH, PEER} for x in links)
            or any(x.split()[0] == NS for x in namespaces if x.split())
            or any(x.get("priority") in {100, 101} for x in rules)
            or any(str(x.get("table")) == TABLE for x in routes)
            or any(x.get("table", {}).get("name") == NFT_TABLE for x in tables["nftables"])):
            raise IsolationError("Reserved namespace/interface/table/rule conflict; no changes made")
        subnet = ipaddress.ip_network(SUBNET)
        for route in routes:
            dst = route.get("dst", "default")
            if dst == "default":
                continue
            try:
                network = ipaddress.ip_network(dst, strict=False)
            except ValueError:
                continue
            if network.overlaps(subnet) and (route.get("scope") == "link" or network.prefixlen >= subnet.prefixlen):
                raise IsolationError("Isolation subnet overlaps an existing route; no changes made")

    def ensure(self, config: dict[str, Any]) -> None:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        previous = json.loads(self.marker.read_text()) if self.marker.exists() else None
        saved_ufw = previous.get("ufw", []) if previous else []
        new_boot = previous and previous.get("boot") != boot
        if not previous or new_boot:
            self._check_free()
            # Write intent before any mutation; partial setup requires explicit repair,
            # never delete resources speculatively on daemon restart.
            atomic_json(self.marker, {"schema": 1, "phase": "creating", "ufw": saved_ufw, "boot": boot})
            self.run(["/usr/sbin/nft", "-f", "-"], data=guard_create())
            self.run(["/usr/sbin/ip", "netns", "add", NS])
            self.run(["/usr/sbin/ip", "link", "add", VETH, "type", "veth", "peer", "name", PEER])
            self.run(["/usr/sbin/ip", "link", "set", PEER, "netns", NS])
            self.run(["/usr/sbin/ip", "address", "add", HOST + "/30", "dev", VETH])
            self.run(["/usr/sbin/ip", "netns", "exec", NS, "/usr/sbin/sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"])
            self.run(["/usr/sbin/ip", "-n", NS, "address", "add", APP + "/30", "dev", PEER])
            self.run(["/usr/sbin/ip", "-n", NS, "link", "set", "lo", "up"])
            self.run(["/usr/sbin/ip", "-n", NS, "link", "set", PEER, "up"])
            self.run(["/usr/sbin/ip", "-n", NS, "route", "add", "default", "via", HOST, "dev", PEER])
            self.run(["/usr/sbin/ip", "rule", "add", "priority", PREF, "iif", VETH, "lookup", TABLE])
            self.run(["/usr/sbin/ip", "rule", "add", "priority", "101", "iif", VETH, "unreachable"])
            self.run(["/usr/sbin/ip", "link", "set", VETH, "up"])
            from ..daemon.diagnostics import guard_fingerprint
            fingerprint = guard_fingerprint(json.loads(self.run(["/usr/sbin/nft", "-j", "list", "table", "inet", NFT_TABLE])))
            atomic_json(self.marker, {"schema": 1, "phase": "ready", "ufw": saved_ufw,
                                     "guard_fingerprint": fingerprint, **runtime_identity(self.run)})
        else:
            value = json.loads(self.marker.read_text())
            self.block()
            if value["phase"] != "ready":
                raise IsolationError("Partial setup: repair in a disposable VM before proceeding")
            # Reboot leaves persistent intent but no runtime. Never trust the marker alone.
            if not Path(f"/run/netns/{NS}").exists():
                raise IsolationError("Runtime absent (possibly reboot); explicit owned-runtime recovery required")
            require_identity(value, self.run)
        self.block()
        dns_dir = self.namespace_root / NS
        dns_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
        write_namespace_file(dns_dir / "resolv.conf", "".join(f"nameserver {x}\n" for x in config["dns"]) + "options timeout:2 attempts:2\n")
        nss = Path("/etc/nsswitch.conf").read_text().splitlines()
        nss = [line for line in nss if not line.lstrip().startswith("hosts:")]
        write_namespace_file(dns_dir / "nsswitch.conf", "\n".join(nss) + "\nhosts: files dns\n")
        # Disable host reverse-path filtering ONLY on our veth. VPN PBR would
        # otherwise cause false drops. No changes to physical/all settings.
        self.run(["/usr/sbin/sysctl", "-qw", f"net.ipv4.conf.{VETH}.rp_filter=0"])

    def reconcile(self, config: dict[str, Any]) -> None:
        self.block()
        try:
            # A never-used FIB table does not exist yet: `ip route flush` exits
            # 2 instead of creating it. Materialize a deny route first while
            # the guard is closed; the terminal rule also covers the flush.
            self.run(["/usr/sbin/ip", "route", "replace", "unreachable", "default", "table", TABLE, "metric", "32767"])
            self.run(["/usr/sbin/ip", "route", "flush", "table", TABLE])
            self.run(["/usr/sbin/ip", "route", "add", "unreachable", "default", "table", TABLE, "metric", "32767"])
            if self.run(["/usr/sbin/sysctl", "-n", "net.ipv4.ip_forward"]).strip() != "1":
                raise IsolationError("IPv4 forwarding disabled; explicit administrator decision required")
            if "Status: active" not in self.run(["/usr/sbin/ufw", "status"]):
                raise IsolationError("UFW inactive; egress remains blocked")
            uplinks, _ = discover(config)
            uplink = uplinks[0] if uplinks else None
            if not uplink:
                self.last_error = "No verified physical default route"
                return
            state = json.loads(self.marker.read_text())
            if uplink.name not in state["ufw"]:
                # Intent recorded before UFW mutation for safe recovery/removal.
                state["ufw"].append(uplink.name)
                atomic_json(self.marker, state)
            self.run(ufw_permission(uplink.name))
            self.run(["/usr/sbin/ip", "route", "add", uplink.prefix, "dev", uplink.name, "src", uplink.address, "table", TABLE])
            self.run(["/usr/sbin/ip", "route", "add", "default", "via", uplink.gateway, "dev", uplink.name, "table", TABLE, "metric", "100"])
            # Commit allow set last; until here traffic remains blocked.
            self.run(["/usr/sbin/nft", "-f", "-"], data=guard_update(uplink))
            self.active = uplink
            self.last_error = None
        except Exception as exc:
            self.block()
            self.last_error = str(exc)
            raise
