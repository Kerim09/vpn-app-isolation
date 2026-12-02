"""System bus API. No user-provided command is ever executed as root."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import signal
from time import monotonic
from typing import Any

from ..common import (ACTION, BUS, OBJECT, STATE, IsolationError, app_id,
                      atomic_json, load_config, run)
from ..networking.discovery import discover
from ..networking.engine import Engine
from .diagnostics import inspect, namespace_diagnostics
from .launch import launch, validate_app
from .processes import components, packaged_paths, snapshot

LOG = logging.getLogger("vpn-app-isolation")


def validate_backend(backend: str, app: dict) -> None:
    if backend == "direct":
        return
    if backend not in ("offline", "wayland", "xwayland") or Path(app["executable"]).parent != Path("/usr/bin") or app["environment"]:
        raise IsolationError("Selected isolation backend cannot run this application")


def main() -> None:
    import dbus
    import dbus.service
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib

    if os.geteuid() != 0:
        raise SystemExit("Daemon must run as the installed system service")
    os.umask(0o077)
    logging.basicConfig(level=load_config()["log_level"])
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    authority = dbus.Interface(bus.get_object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority", follow_name_owner_changes=True), "org.freedesktop.PolicyKit1.Authority")
    engine = Engine()
    registry_path = STATE/"applications.json"
    registry = json.loads(registry_path.read_text()) if registry_path.exists() else {"schema": 1, "uid": None, "apps": {}}
    children: dict[int, tuple[str, Any]] = {}
    remembered: dict[str, set[tuple[int, str]]] = {}

    owned: dict[str, set[tuple[int, str, int]]] = {}

    def observe_apps(uid: int) -> tuple[list, dict]:
        rows = snapshot(uid)
        current = {(r["pid"], r["start"], r["session"]) for r in rows}
        result = {}
        for key, app in registry["apps"].items():
            live = {pid for pid, (owner, child) in children.items()
                    if owner == key and child.poll() is None}
            live.update(sid for _, _, sid in current.intersection(owned.get(key, set())))
            values = components(rows, app["executable"], app["desktop_id"],
                                remembered=remembered.get(key), sessions=live, package=packaged_paths(app["executable"]))
            remembered[key] = {(row["pid"], row["start"]) for row in values}
            owned[key] = {(row["pid"], row["start"], row["session"]) for row in values if row["owned"]}
            result[key] = values
        return [row for row in rows if row["protected"]], result
    last_signature: str | None = None
    initialized = False
    last_fault: tuple[str, float] | None = None
    last_block: str | None = None

    def authorize(sender: str, interactive: bool) -> int:
        if not sender or not sender.startswith(":"):
            raise IsolationError("Unique system bus sender required")
        uid = int(bus.get_unix_user(sender))
        if uid < 1000 or uid == 65534:
            raise IsolationError("Regular desktop user required")
        subject = ("system-bus-name", {"name": dbus.String(sender, variant_level=1)})
        result = authority.CheckAuthorization(subject, ACTION if interactive else ACTION + ".launch", {}, dbus.UInt32(1 if interactive else 0), "", timeout=120)
        if not result[0]:
            raise IsolationError("Polkit authorization denied")
        if registry["uid"] is not None and registry["uid"] != uid:
            raise IsolationError("This version supports one enrolled user per installation")
        return uid

    def service_autostart() -> bool | None:
        try:
            state = run(["/usr/bin/systemctl", "show", "vpn-app-isolation.service", "--property=UnitFileState", "--value"]).strip()
            return True if state in {"enabled", "enabled-runtime"} else (False if state in {"disabled", "masked", "masked-runtime"} else None)
        except IsolationError:
            return None

    def save_apps(uid: int, apps: dict[str, Any]) -> None:
        replacement = {**registry, "uid": uid, "apps": apps}
        atomic_json(registry_path, replacement)
        registry.update(replacement)

    def tick() -> bool:
        nonlocal last_signature, initialized, last_block, last_fault
        try:
            if not registry["uid"]:
                return True
            config = load_config()
            if not initialized:
                engine.ensure(config)
                initialized = True
            health = inspect(engine, 0)
            checks = health.get("checks", {})
            ufw = health.get("ufw_state", "UNKNOWN")
            # A healthy guard with an open allowance must close when a
            # prerequisite is lost. Re-observe the empty set before proceeding.
            if engine.active and ufw != "ACTIVE" and all(
                    checks.get(key) for key in ("guard", "namespace", "identity", "policy", "allow_set")):
                engine.block()
                health = inspect(engine, 0)
            if health["state"] == "ERROR":
                raise IsolationError("Runtime guard/policy integrity check failed; protection blocked")
            uplinks, _ = discover(config)
            signature = json.dumps([ufw, checks.get("forwarding"), [x.json() for x in uplinks], config], sort_keys=True)
            if signature != last_signature:
                engine.reconcile(config)
                # A second UFW observation may disagree with the first.
                # Retry while prerequisites and the selected uplink are present.
                if ufw == "ACTIVE" and checks.get("forwarding") and uplinks and not engine.active:
                    last_signature = None
                else:
                    last_signature = signature
            reason = engine.last_error
            if reason != last_block:
                LOG.info("Network state: %s", reason or "reconciled")
                last_block = reason
            last_fault = None
            if children or any(remembered.values()):
                observe_apps(registry["uid"])
            for identifier, (_, process) in list(children.items()):
                if process.poll() is not None:
                    children.pop(identifier)
        except Exception as exc:
            last_signature = None
            engine.last_error = str(exc)
            fault = type(exc).__name__ + ": " + str(exc)
            now = monotonic()
            if last_fault is None or last_fault[0] != fault or now - last_fault[1] >= 60:
                LOG.exception("Reconciliation failed; revoking egress")
                last_fault = (fault, now)
            try:
                engine.block()
            except (IsolationError, OSError):
                LOG.error("Cannot update guard; administrative diagnosis required")
        return True

    def api_error(function: Any) -> Any:
        import functools
        @functools.wraps(function)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            try:
                return function(*args, **kwargs)
            except (IsolationError, ValueError, KeyError, OSError, TypeError) as exc:
                raise dbus.DBusException(str(exc), name=BUS+".Error") from exc
        return wrapped

    class Service(dbus.service.Object):
        @dbus.service.method(BUS, in_signature="", out_signature="s", sender_keyword="sender")
        @api_error
        def Status(self, sender: str = "") -> str:
            uid = int(bus.get_unix_user(sender))
            if uid < 1000 or uid != registry["uid"]:
                return json.dumps({"service": "running", "state": "UNCONFIGURED", "apps": {}, "checks": {}, "last_test": "NOT RUN", "service_autostart": service_autostart()})
            status = inspect(engine, 0)
            try:
                _, status["vpn_or_unknown"] = discover(load_config())
            except IsolationError:
                status["vpn_or_unknown"] = []
            status["service_autostart"] = service_autostart()
            status["apps"] = {key: {k: v for k, v in app.items() if k != "backend"}
                              for key, app in registry["apps"].items()}
            status["backends"] = {key: app.get("backend", "direct") for key, app in registry["apps"].items()}
            status["observer_pid_namespace"] = Path("/proc/self/ns/pid").stat().st_ino
            status["processes"], status["app_processes"] = observe_apps(uid)
            status["violations"] = [key for key, values in status["app_processes"].items() if any(not p["protected"] for p in values)]
            return json.dumps(status)

        @dbus.service.method(BUS, in_signature="s", out_signature="s", sender_keyword="sender")
        @api_error
        def Register(self, payload: str, sender: str = "") -> str:
            uid = authorize(sender, True)
            if len(payload) > 65536:
                raise IsolationError("Application registry limit reached")
            data = json.loads(payload)
            if data.get("actions") is None:
                data.pop("actions", None)
            backend = data.pop("backend", "direct")
            value = validate_app(data, uid)
            validate_backend(backend, value)
            identifier = app_id(value["id"])
            previous = registry["apps"].get(identifier)
            if backend != "direct":
                # Previous daemons reject this unknown field at launch on downgrade.
                value["backend"] = backend
            if previous is not None and previous != value:
                raise IsolationError("Application identifier already enrolled with different settings")
            if previous is None and len(registry["apps"]) >= 128:
                raise IsolationError("Application registry limit reached")
            save_apps(uid, {**registry["apps"], identifier: value})
            tick()
            return identifier

        @dbus.service.method(BUS, in_signature="s", out_signature="", sender_keyword="sender")
        @api_error
        def SetBackend(self, payload: str, sender: str = "") -> None:
            uid = authorize(sender, True)
            if len(payload) > 256:
                raise IsolationError("Invalid backend request")
            data = json.loads(payload)
            identifier = app_id(data["id"])
            backend = data["backend"]
            validate_backend(backend, registry["apps"][identifier])
            if observe_apps(uid)[1][identifier]:
                raise IsolationError("Close all observed components before changing the profile")
            replacement = dict(registry["apps"][identifier])
            replacement.pop("backend", None)
            if backend != "direct":
                replacement["backend"] = backend
            save_apps(uid, {**registry["apps"], identifier: replacement})

        @dbus.service.method(BUS, in_signature="s", out_signature="", sender_keyword="sender")
        @api_error
        def Remove(self, identifier: str, sender: str = "") -> None:
            uid = authorize(sender, True)
            identifier = app_id(identifier)
            if identifier in registry["apps"]:
                if observe_apps(uid)[1][identifier]:
                    raise IsolationError("Close observed application components before removal")
                remaining = registry["apps"].copy()
                del remaining[identifier]
                save_apps(uid, remaining)
                remembered.pop(identifier, None)
                owned.pop(identifier, None)
            # Does not kill processes or tear down their guard.

        @dbus.service.method(BUS, in_signature="s", out_signature="", sender_keyword="sender")
        @api_error
        def Configure(self, payload: str, sender: str = "") -> None:
            nonlocal last_signature
            authorize(sender, True)
            if len(payload) > 8192:
                raise IsolationError("Configuration too large")
            # Validate in memory without letting the caller choose a root path.
            from ..common import CONFIG
            candidate = STATE/"candidate.json"
            atomic_json(candidate, json.loads(payload))
            config = load_config(candidate)
            candidate.unlink()
            engine.block()
            atomic_json(CONFIG, config, 0o644)
            engine.ensure(config)
            last_signature = None
            logging.getLogger().setLevel(config["log_level"])
            tick()

        @dbus.service.method(BUS, in_signature="b", out_signature="", sender_keyword="sender")
        @api_error
        def SetServiceAutostart(self, enabled: bool, sender: str = "") -> None:
            authorize(sender, True)
            run(["/usr/bin/systemctl", "enable" if enabled else "disable", "vpn-app-isolation.service"])
            # Changes boot activation only; current protection remains running.

        @dbus.service.method(BUS, in_signature="s", out_signature="u", sender_keyword="sender")
        @api_error
        def Launch(self, payload: str, sender: str = "") -> int:
            uid = authorize(sender, False)
            if len(payload) > 65536:
                raise IsolationError("Launch request too large")
            value = json.loads(payload)
            if set(value) - {"action"} != {"id", "files", "session"}:
                raise IsolationError("Invalid launch request")
            identifier = app_id(value["id"])
            if registry["apps"][identifier].get("backend", "direct") != "direct":
                raise IsolationError("Network-only launch refused for an offline profile")
            tick()
            health = inspect(engine, uid)
            # A blocked, intact namespace is safe to launch offline. Unknown integrity isn't.
            if health["state"] not in {"ACTIVE", "BLOCKED"}:
                engine.block()
                raise IsolationError("Isolation environment not verified; launch refused")
            app = validate_app(registry["apps"][identifier], uid)
            if "action" in value:
                app = {**app, "arguments": app.get("actions", {})[value["action"]]}
            identity = json.loads(engine.marker.read_text())["namespace_inode"]
            if any(not p["protected"] for p in observe_apps(uid)[1][identifier]):
                raise IsolationError("Close components running outside the managed environment first")
            process = launch(app, uid, value["files"], value["session"], namespace_inode=identity)
            children[process.pid] = (identifier, process)
            return process.pid

        @dbus.service.method(BUS, in_signature="", out_signature="s", sender_keyword="sender")
        @api_error
        def Diagnostics(self, sender: str = "") -> str:
            uid = authorize(sender, False)
            health = inspect(engine, uid)
            if not health.get("checks", {}).get("identity", False):
                engine.block()
                raise IsolationError("Runtime ownership unverified; namespace diagnostics refused")
            # Private detailed data remains in GUI unless allowlist-exported.
            identity = json.loads(engine.marker.read_text())["namespace_inode"]
            health.update(namespace_diagnostics(uid, identity))
            health["routes4"] = run(["/usr/sbin/ip", "-4", "route", "show", "table", "42760"])
            health["dns"] = Path("/etc/netns/vai-direct/resolv.conf").read_text()
            return json.dumps(health)

    name = dbus.service.BusName(BUS, bus=bus, do_not_queue=True)
    service = Service(name, OBJECT)
    loop = GLib.MainLoop()

    def stop() -> bool:
        try:
            if engine.marker.exists():
                engine.block()
        finally:
            loop.quit()
        return False

    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, stop)
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, stop)
    GLib.timeout_add_seconds(2, tick)
    tick()
    loop.run()
    _ = service
