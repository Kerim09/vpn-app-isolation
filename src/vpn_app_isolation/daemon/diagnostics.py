"""Observable runtime status; no configuration-only green indicators."""
from __future__ import annotations

import hashlib
import json
import socket
from pathlib import Path
from typing import Any, Callable

from ..common import APP, NFT_TABLE, NS, TABLE, VETH, IsolationError, interface_name, run
from ..networking.engine import Engine
from .processes import processes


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
    checks: dict[str, bool] = {}
    error = engine.last_error
    try:
        guard = json.loads(execute(["/usr/sbin/nft", "-j", "list", "table", "inet", NFT_TABLE]))
        marker = json.loads(engine.marker.read_text())
        checks["guard"] = guard_fingerprint(guard) == marker.get("guard_fingerprint")
        checks["namespace"] = Path(f"/run/netns/{NS}").exists()
        rules = json.loads(execute(["/usr/sbin/ip", "-j", "-4", "rule", "show"]))
        checks["policy"] = any(x.get("priority") == 100 and x.get("iif") == VETH and str(x.get("table")) == TABLE for x in rules) and any(x.get("priority") == 101 and x.get("iif") == VETH and x.get("action", x.get("type")) == "unreachable" for x in rules)
        checks["ufw"] = "Status: active" in execute(["/usr/sbin/ufw", "status"])
        checks["forwarding"] = execute(["/usr/sbin/sysctl", "-n", "net.ipv4.ip_forward"]).strip() == "1"
        values = [x["set"].get("elem", []) for x in guard["nftables"] if "set" in x and x["set"].get("name") == "physical"]
        allowed = values[0] if values else []
        checks["allow_set"] = ifindices(allowed) == ([engine.active.index] if engine.active else [])
        if engine.active:
            route = json.loads(execute(["/usr/sbin/ip", "-j", "-4", "route", "get", "9.9.9.9", "from", APP, "iif", VETH]))
            checks["route"] = bool(route and route[0].get("dev") == engine.active.name and str(route[0].get("table")) == TABLE)
        else:
            checks["route"] = False
    except (IsolationError, OSError, ValueError, KeyError) as exc:
        error = str(exc)
    protected = bool(checks.get("guard") and checks.get("policy") and checks.get("allow_set") and checks.get("namespace"))
    active = protected and all(checks.values()) and engine.active is not None
    return {"service": "running", "state": "ACTIVE" if active else ("BLOCKED" if protected and engine.active is None else "ERROR"),
            "checks": checks, "uplink": engine.active.json() if engine.active else None,
            "error": error, "processes": processes(uid) if uid else [],
            "last_test": "NOT RUN", "system_acceptance": "BLOCKED"}


def anonymize(status: dict[str, Any]) -> dict[str, Any]:
    """Allowlist export; no routes, addresses, PIDs, application paths or logs."""
    return {"schema": 1, "version": "0.1.0", "state": status.get("state", "UNKNOWN"),
            "checks": {key: bool(value) for key, value in status.get("checks", {}).items() if key in {"guard", "namespace", "policy", "ufw", "forwarding", "allow_set", "route"}},
            "system_acceptance": status.get("system_acceptance", "NOT RUN"),
            "last_test": status.get("last_test", "NOT RUN")}
