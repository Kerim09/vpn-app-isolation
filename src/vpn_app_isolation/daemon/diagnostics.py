"""Observable runtime status; no configuration-only green indicators."""
from __future__ import annotations

import hashlib
import json
import socket
from typing import Any, Callable

from .. import __version__
from ..common import APP, NFT_TABLE, TABLE, VETH, IsolationError, interface_name, run
from ..firewall.ufw import observe
from ..networking.engine import Engine
from ..networking.identity import matches_identity, runtime_identity
from .processes import processes
from .launch import launch_command


def guard_fingerprint(value: dict[str, Any]) -> str:
    def clean(obj: Any) -> Any:
        if isinstance(obj, list):
            return [clean(x) for x in obj if not isinstance(x, dict) or "metainfo" not in x]
        if isinstance(obj, dict):
            return {k: ({} if k == "counter" else clean(v)) for k, v in obj.items() if k not in {"handle", "elem"}}
        return obj
    return hashlib.sha256(json.dumps(clean(value), sort_keys=True).encode()).hexdigest()


def ifindices(values: list[Any], resolve: Callable[[str], int] = socket.if_nametoindex) -> list[int]:
    """nft JSON may render iface_index set elements as interface names."""
    result = []
    for value in values:
        if type(value) is int:
            index = value
        elif isinstance(value, str):
            index = int(value) if value.isdecimal() else resolve(interface_name(value))
        else:
            raise IsolationError("Unsupported nft interface-index representation")
        if index <= 0:
            raise IsolationError("Invalid nft interface index")
        result.append(index)
    return result


def inspect(engine: Engine, uid: int, execute: Callable[..., str] = run) -> dict[str, Any]:
    checks = dict.fromkeys(("guard", "namespace", "identity", "policy", "ufw", "forwarding", "allow_set", "route"), False)
    error = engine.last_error
    observation_failed = False
    ufw = observe(execute)
    checks["ufw"] = ufw == "ACTIVE"
    try:
        guard = json.loads(execute(["/usr/sbin/nft", "-j", "list", "table", "inet", NFT_TABLE]))
        marker = json.loads(engine.marker.read_text())
        checks["guard"] = guard_fingerprint(guard) == marker.get("guard_fingerprint")
        actual = runtime_identity(execute)
        checks["namespace"] = actual["namespace_inode"] > 0
        checks["identity"] = matches_identity(marker, actual)
        rules = json.loads(execute(["/usr/sbin/ip", "-j", "-4", "rule", "show"]))
        checks["policy"] = any(x.get("priority") == 100 and x.get("iif") == VETH and str(x.get("table")) == TABLE for x in rules) and any(x.get("priority") == 101 and x.get("iif") == VETH and x.get("action", x.get("type")) == "unreachable" for x in rules)
        checks["forwarding"] = execute(["/usr/sbin/sysctl", "-n", "net.ipv4.ip_forward"]).strip() == "1"
        values = [x["set"].get("elem", []) for x in guard["nftables"] if "set" in x and x["set"].get("name") == "physical"]
        allowed = values[0] if values else []
        checks["allow_set"] = ifindices(allowed) == ([engine.active.index] if engine.active else [])
        if engine.active:
            route = json.loads(execute(["/usr/sbin/ip", "-j", "-4", "route", "get", "9.9.9.9", "from", APP, "iif", VETH]))
            checks["route"] = bool(route and route[0].get("dev") == engine.active.name
                                   and route[0].get("gateway") == engine.active.gateway
                                   and str(route[0].get("table")) == TABLE)
        else:
            checks["route"] = False
    except (IsolationError, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        observation_failed = True
        error = str(exc)
    protected = not observation_failed and all(checks[key] for key in ("guard", "policy", "allow_set", "namespace", "identity"))
    active = protected and all(checks.values()) and engine.active is not None
    return {"service": "running", "state": "ACTIVE" if active else ("BLOCKED" if protected and engine.active is None else "ERROR"),
            "ufw_state": ufw, "checks": checks, "uplink": engine.active.json() if engine.active else None,
            "error": error, "processes": processes(uid) if uid else [],
            "last_test": "NOT RUN", "system_acceptance": "BLOCKED"}


def anonymize(status: dict[str, Any]) -> dict[str, Any]:
    """Allowlist export; no routes, addresses, PIDs, application paths or logs."""
    return {"schema": 1, "version": __version__, "state": status.get("state", "UNKNOWN"),
            "checks": {key: bool(value) for key, value in status.get("checks", {}).items() if key in {"guard", "namespace", "identity", "policy", "ufw", "forwarding", "allow_set", "route"}},
            "system_acceptance": status.get("system_acceptance", "NOT RUN"),
            "last_test": status.get("last_test", "NOT RUN")}


def namespace_diagnostics(uid: int, namespace_inode: int, execute: Callable[..., str] = run) -> dict[str, str]:
    """Fixed read-only tools, pinned after namespace entry and run as owner UID.

    No caller-selected executable/arguments. Reuse the launcher's namespace pin
    and capability drop so a rebind cannot make root inspect a foreign netns.
    """
    result = {}
    for key, executable, arguments in (("connections", "/usr/bin/ss", ["-tupn"]),
                                        ("routes6", "/usr/sbin/ip", ["-6", "route", "show"])):
        app = {"name": "VPN App Isolation diagnostics", "icon": "", "desktop": "",
               "executable": executable, "arguments": arguments, "environment": {}}
        command, _ = launch_command(app, uid, [], {}, namespace_inode=namespace_inode)
        result[key] = execute(command, timeout=5)
    return result
