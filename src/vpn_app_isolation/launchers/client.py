"""Unprivileged system bus client. Never fall back to ordinary execution."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from ..common import BUS, OBJECT, IsolationError, app_id
from ..daemon.launch import SAFE_SESSION


class Client:
    def call(self, method: str, payload: Any = None) -> Any:
        import dbus
        interface = dbus.Interface(dbus.SystemBus().get_object(BUS, OBJECT), BUS)
        function = getattr(interface, method)
        if method == "SetServiceAutostart":
            if type(payload) is not bool:
                raise IsolationError("Boolean service autostart required")
            return function(dbus.Boolean(payload), timeout=130)
        return function(str(payload) if method == "Remove" else json.dumps(payload), timeout=130) if payload is not None else function(timeout=15)

    def status(self) -> dict[str, Any]:
        try:
            return json.loads(str(self.call("Status")))
        except Exception as exc:
            return {"service": "unavailable", "state": "ERROR", "error": str(exc), "checks": {}, "apps": {}}

    def launch(self, identifier: str, files: list[str] | None = None, action: str | None = None) -> int:
        return int(self.call("Launch", {"id": app_id(identifier), "files": files or [], **({"action": action} if action else {}),
                   "session": {k: v for k, v in os.environ.items() if k in SAFE_SESSION}}))


def main() -> None:
    parser = argparse.ArgumentParser(description="Fail-closed isolated application launcher")
    parser.add_argument("--desktop-action")
    parser.add_argument("id")
    parser.add_argument("files", nargs="*")
    args = parser.parse_intermixed_args()
    try:
        client = Client()
        identifier = app_id(args.id)
        status = client.status()
        app = status.get("apps", {}).get(identifier)
        if app is None:
            raise IsolationError("Application or service unavailable")
        backend = status.get("backends", {}).get(identifier, "direct")
        if backend == "direct":
            client.launch(identifier, args.files, args.desktop_action)
        else:
            from .desktop import expand
            if backend not in {"offline", "wayland", "xwayland"} or args.files or app["environment"]:
                raise IsolationError("Offline activation requires a supported backend and brokered files")
            if status.get("app_processes", {}).get(identifier):
                raise IsolationError("Close existing instances before offline activation")
            command = [app["executable"], *expand(app["actions"][args.desktop_action] if args.desktop_action else app["arguments"], [], name=app["name"],
                       icon=app["icon"], desktop=app["desktop"])]
            program = "/usr/bin/vai-" + ("wayland" if backend == "xwayland" else backend)
            os.execv(program, [program, *(["--xwayland"] if backend == "xwayland" else []), identifier, *command])
    except Exception as exc:
        print(f"Isolated launch refused: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
