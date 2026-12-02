"""Owned network lifecycle. A failed reconciliation always revokes egress."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any, Callable

from ..common import (APP, HOST, NFT_TABLE, NS, PEER, PREF, STATE, SUBNET,
                      TABLE, VETH, IsolationError, atomic_json, run)
from ..firewall.ufw import observe
from ..firewall.rules import guard_create, guard_update, ufw_permission
from .discovery import Uplink, discover
from .identity import require_identity, runtime_identity
from .recovery import cleanup, locked, owner, staging, staging_link


def write_namespace_file(path: Path, content: str) -> None:
    """Public resolver/NSS data must stay readable after the UID drop.

    Keep the inode for existing per-process bind mounts, but do not inherit the
    daemon's private state umask (0077) for these non-secret app-visible files.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644)
    with os.fdopen(fd, "w") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise IsolationError("Unsafe resolver/NSS bind source; refusing overwrite")
        os.fchmod(stream.fileno(), 0o644)
        stream.truncate(0)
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

    def quarantine(self) -> None:
        """Sever only a positively owned veth if guard/state is damaged."""
        links = json.loads(self.run(["/usr/sbin/ip", "-j", "-d", "link", "show"]))
        link = next((x for x in links if x["ifname"] == VETH), None)
        if not link or link.get("linkinfo", {}).get("info_kind") != "veth":
            return
        tagged = bool(re.fullmatch(r"vpn-app-isolation:[a-f0-9]{32}", link.get("ifalias", "")))
        legacy = False
        try:
            record = json.loads(self.marker.read_text())
            legacy = (record.get("schema") == 1 and record.get("phase") == "ready"
                      and record.get("veth_index") == link["ifindex"]
                      and record.get("boot") == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                      and record.get("namespace_inode") == Path("/run/netns/vai-direct").stat().st_ino)
        except (OSError, ValueError, AttributeError, TypeError):
            pass
        if tagged or legacy:
            self.run(["/usr/sbin/ip", "link", "set", VETH, "down"])
        self.active = None

    def block(self) -> None:
        self.active = None
        try:
            if not self.marker.exists():
                raise IsolationError("No ownership journal; refusing firewall mutation")
            record = json.loads(self.marker.read_text())
            actual = json.loads(self.run(["/usr/sbin/nft", "-j", "list", "table", "inet", NFT_TABLE]))
            from ..daemon.diagnostics import guard_fingerprint
            if record.get("schema") == 2:
                table = next((x["table"] for x in actual["nftables"] if "table" in x), {})
                if (record.get("boot") != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                    or table.get("comment") != owner(record)):
                    raise IsolationError("Guard ownership differs; refusing firewall mutation")
            else:
                require_identity(record, self.run)
                if not record.get("guard_fingerprint"):
                    raise IsolationError("Legacy guard ownership is unproven; owned veth quarantined")
            if record.get("guard_fingerprint") and guard_fingerprint(actual) != record["guard_fingerprint"]:
                raise IsolationError("Guard structure changed; owned veth quarantined")
            self.run(["/usr/sbin/nft", "-f", "-"], data=guard_update(None))
        except Exception:
            self.quarantine()
            raise

    def _check_free(self, *, creating: bool = True) -> None:
        """Never adopt or flush a resource just because it has our desired name."""
        if not self.marker.exists() and VETH in self.run(["/usr/sbin/ufw", "show", "added"]):
            raise IsolationError("Reserved interface is referenced by existing UFW rules; refusing adoption")
        links = json.loads(self.run(["/usr/sbin/ip", "-j", "link", "show"]))
        rules = json.loads(self.run(["/usr/sbin/ip", "-j", "-4", "rule", "show"]))
        routes = json.loads(self.run(["/usr/sbin/ip", "-j", "-4", "route", "show", "table", "all"]))
        namespaces = self.run(["/usr/sbin/ip", "netns", "list"]).splitlines()
        tables = json.loads(self.run(["/usr/sbin/nft", "-j", "list", "ruleset"]))
        if creating and any("flowtable" in item for item in tables["nftables"]):
            raise IsolationError("Flow offload present; isolation requires a reviewed flowtable exclusion")
        if not self.marker.exists() and (self.namespace_root / NS).exists():
            raise IsolationError("Reserved per-netns configuration exists; refusing adoption")
        if (any(x["ifname"] in {VETH, PEER} for x in links)
            or any(x.split()[0] == NS for x in namespaces if x.split())
            or any(x.get("priority") in {100, 101} for x in rules)
            or any(str(x.get("table")) == TABLE for x in routes)
            or any(x.get("table", {}).get("name") == NFT_TABLE for x in tables["nftables"])):
            raise IsolationError("Reserved namespace/interface/table/rule conflict; no changes made")
        if not creating:
            return
        # An explicit remote private aggregate may contain real destinations.
        # Do not shadow it with our connected /30 merely because it is broader.
        # Broad public/split-default VPN routes remain eligible for coexistence.
        subnet = ipaddress.ip_network(SUBNET)
        for route in routes:
            dst = route.get("dst", "default")
            if dst == "default":
                continue
            try:
                network = ipaddress.ip_network(dst, strict=False)
            except ValueError:
                continue
            if network.overlaps(subnet) and (route.get("scope") == "link" or network.prefixlen >= subnet.prefixlen
                or network.subnet_of(ipaddress.ip_network("10.0.0.0/8"))):
                raise IsolationError("Isolation subnet overlaps an existing route; no changes made")

    def ensure(self, config: dict[str, Any]) -> None:
        with locked(self.state):
            try:
                self._ensure(config)
            except Exception:
                self.quarantine()
                raise

    def _ensure(self, config: dict[str, Any]) -> None:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        previous = json.loads(self.marker.read_text()) if self.marker.exists() else None
        saved_ufw = previous.get("ufw", []) if previous else []
        if previous and previous.get("phase") in {"creating", "removing"}:
            # Never resume commands speculatively. Validate and roll back our
            # exact partial transaction, then start a new guarded attempt.
            cleanup(self, previous)
            self.marker.unlink()
            previous = None
        if not previous or previous.get("boot") != boot:
            self._check_free()
            record = {"schema": 2, "phase": "creating", "ufw": saved_ufw,
                      "boot": boot, "token": uuid.uuid4().hex}
            if (Path("/run/netns") / staging(record)).exists() or any(x["ifname"] == staging_link(record) for x in json.loads(self.run(["/usr/sbin/ip", "-j", "link", "show"]))):
                raise IsolationError("Random staging identifier collision; no changes made")
            atomic_json(self.marker, record)
            self.run(["/usr/sbin/nft", "-f", "-"], data=guard_create(owner(record)))
            temporary = staging(record)
            self.run(["/usr/sbin/ip", "netns", "add", temporary])
            record["namespace_inode"] = (Path("/run/netns") / temporary).stat().st_ino
            atomic_json(self.marker, record)
            target = Path("/run/netns") / NS
            # O_EXCL: a foreign binding appearing after conflict checks wins;
            # never mount over an existing namespace.
            fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            self.run(["/usr/bin/mount", "--bind", str(Path("/run/netns") / temporary), str(target)])
            temporary_link = staging_link(record)
            self.run(["/usr/sbin/ip", "link", "add", "name", temporary_link, "type", "veth", "peer", "name", PEER])
            self.run(["/usr/sbin/ip", "link", "set", temporary_link, "alias", owner(record)])
            self.run(["/usr/sbin/ip", "link", "set", temporary_link, "name", VETH])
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
            atomic_json(self.marker, {**record, "phase": "ready", "guard_fingerprint": fingerprint, **runtime_identity(self.run)})
        else:
            self.block()
            require_identity(previous, self.run)
        # A ready commit precedes removal of the staging name. Both bindings
        # refer to the same pinned inode; a crash here is harmless and retryable.
        ready = json.loads(self.marker.read_text())
        if ready.get("schema") == 2:
            temporary = Path("/run/netns") / staging(ready)
            if temporary.exists():
                if temporary.is_symlink() or temporary.stat().st_ino != ready["namespace_inode"]:
                    raise IsolationError("Staging namespace ownership changed")
                self.run(["/usr/sbin/ip", "netns", "delete", temporary.name])
        self.block()
        # Only loopback needs IPv6 for local RPC. Existing installations can
        # acquire ::1 without recreating their namespace or widening forwarding.
        self.run(["/usr/sbin/ip", "netns", "exec", NS, "/usr/sbin/sysctl", "-qw",
                  "net.ipv6.conf.default.disable_ipv6=1", f"net.ipv6.conf.{PEER}.disable_ipv6=1",
                  "net.ipv6.conf.all.forwarding=0", "net.ipv6.conf.lo.disable_ipv6=0"])
        self.run(["/usr/sbin/ip", "link", "set", VETH, "up"])
        dns_dir = self.namespace_root / NS
        dns_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
        for directory in (self.namespace_root, dns_dir):
            info = directory.stat()
            if directory.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise IsolationError("Unsafe namespace configuration directory")
        write_namespace_file(dns_dir / "resolv.conf", "".join(f"nameserver {x}\n" for x in config["dns"]) + "options timeout:2 attempts:2\n")
        nss = Path("/etc/nsswitch.conf").read_text().splitlines()
        nss = [line for line in nss if not line.lstrip().startswith("hosts:")]
        write_namespace_file(dns_dir / "nsswitch.conf", "\n".join(nss) + "\nhosts: files dns\n")
        self.run(["/usr/sbin/sysctl", "-qw", f"net.ipv4.conf.{VETH}.rp_filter=0"])

    def preflight_remove(self) -> None:
        with locked(self.state):
            if self.marker.exists():
                cleanup(self, json.loads(self.marker.read_text()), validate_only=True)
            else:
                self._check_free(creating=False)

    def remove(self) -> None:
        with locked(self.state):
            try:
                self._remove()
            except Exception:
                self.quarantine()
                raise

    def _remove(self) -> None:
        if not self.marker.exists():
            self._check_free(creating=False)
            return
        record = json.loads(self.marker.read_text())
        # Preserve legacy ready evidence until cleanup completes. Modern
        # removal intent survives retries after individual objects vanish.
        if record.get("schema") == 2:
            record["phase"] = "removing"
            atomic_json(self.marker, record)
        cleanup(self, record)
        self.marker.unlink()

    def reconcile(self, config: dict[str, Any]) -> None:
        with locked(self.state):
            self._reconcile(config)

    def _reconcile(self, config: dict[str, Any]) -> None:
        self.block()
        try:
            # A never-used FIB table does not exist yet: `ip route flush` exits
            # 2 instead of creating it. Materialize a deny route first while
            # the guard is closed; the terminal rule also covers the flush.
            self.run(["/usr/sbin/ip", "route", "replace", "unreachable", "default", "table", TABLE, "metric", "32767"])
            self.run(["/usr/sbin/ip", "route", "flush", "table", TABLE])
            self.run(["/usr/sbin/ip", "route", "add", "unreachable", "default", "table", TABLE, "metric", "32767"])
            if self.run(["/usr/sbin/sysctl", "-n", "net.ipv4.ip_forward"]).strip() != "1":
                self.last_error = "IPv4 forwarding disabled; explicit administrator decision required"
                return
            ufw = observe(self.run)
            if ufw != "ACTIVE":
                self.last_error = f"UFW {ufw.lower()}; egress remains blocked"
                return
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
            if observe(self.run) != "ACTIVE":
                self.last_error = "UFW changed during reconciliation; egress remains blocked"
                return
            # Commit allow set last; until here traffic remains blocked.
            self.run(["/usr/sbin/nft", "-f", "-"], data=guard_update(uplink))
            self.active = uplink
            self.last_error = None
        except Exception as exc:
            self.block()
            self.last_error = str(exc)
            raise
