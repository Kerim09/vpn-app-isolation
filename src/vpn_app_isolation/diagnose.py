"""Read-only installed diagnostics. Default output excludes topology and user paths."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .common import CONFIG, IsolationError, run
from .launchers.client import Client

UNIT = "vpn-app-isolation.service"


def query(command: list[str]) -> str | None:
    try:
        return run(command, timeout=5).strip()
    except (IsolationError, OSError):
        return None


def qt_probe(backend: bool, detailed: bool) -> dict[str, Any]:
    import PySide6
    import shiboken6
    from PySide6.QtCore import QCoreApplication, QLibraryInfo, qVersion
    from PySide6.QtWidgets import QApplication, QWidget, QSystemTrayIcon
    from PySide6.QtGui import QIcon

    def mappings() -> list[str]:
        return sorted({line.split(maxsplit=5)[5] for line in Path('/proc/self/maps').read_text().splitlines()
                       if len(line.split(maxsplit=5)) == 6 and
                       any(token in line for token in ('libQt6', 'shiboken6', 'PySide6'))})

    before = mappings()
    app = QApplication([]) if backend else None
    if app is not None:
        window = QWidget()
        window.show()
        tray = QSystemTrayIcon(QIcon.fromTheme('network-vpn'), window)
        tray.show()
        app.processEvents()
    after = mappings()
    bundled = Path(PySide6.__file__).resolve().parent.parent
    result = {"pyside": PySide6.__version__, "shiboken": shiboken6.__version__, "qt": qVersion(),
              "platform": app.platformName() if app else "NOT RUN",
              "library_roots_consistent": all(Path(x).is_relative_to(bundled) for x in after)}
    if detailed:
        result.update(pyside_path=PySide6.__file__, shiboken_path=shiboken6.__file__,
                      plugins=QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath),
                      library_paths=QCoreApplication.libraryPaths(),
                      imported=before, initialized=after)
    if app is not None:
        tray.hide()
        window.close()
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gui', action='store_true', help='Probe the current Qt backend and tray as the desktop user')
    parser.add_argument('--details', action='store_true', help='Include local Qt paths. Keep output private')
    parser.add_argument('--output', type=Path, help='Write a new file with mode 0600')
    parser.add_argument("--prepare-ufw", action="store_true", help="Include read-only firewall compatibility observations")
    options = parser.parse_args()
    if os.geteuid() == 0 and options.gui:
        parser.error('GUI diagnostics must run as the desktop user')
    status = Client().status()
    checks = status.get('checks', {})
    autostart = Path('/etc/xdg/autostart/io.github.Kerim09.VpnAppIsolation.desktop')
    report = {"version": __version__, "python": sys.version.split()[0],
              "deb": query(['/usr/bin/dpkg-query', '-W', '-f=${Version}', 'vpn-app-isolation']),
              "unit": UNIT, "unit_state": query(['/usr/bin/systemctl', 'is-active', UNIT]),
              "xdg_autostart": autostart.is_file(), "network": status.get('state', 'UNKNOWN'),
              "ufw_runtime": status.get('ufw_state', 'UNKNOWN'),
              "checks": {key: checks[key] for key in
                         ('guard', 'identity', 'namespace', 'policy', 'forwarding', 'route', 'allow_set')
                         if type(checks.get(key)) is bool},
              "offline": "experimental", "strict_max": "unavailable",
              "offline_graphical": {
                  "weston_installed": Path("/usr/bin/weston").is_file(),
                  "active_grants": "NOT OBSERVED", "camera": "BLOCKED",
                  "microphone_modes": ["deny", "terminal-consent-1-to-120s", "manual-graphical-consent"],
                  "playback_modes": ["deny", "ALSA one-way PCM"],
                  "notification_modes": ["deny", "expiring text"],
                  "confirmed_linux_telemetry_rules": 0}}
    report["managed_processes"] = {
        "observed": sum(len(rows) for rows in status.get("app_processes", {}).values()),
        "outside_or_unknown": sum(not p.get("protected") for rows in status.get("app_processes", {}).values() for p in rows)}
    if options.details:
        report["app_processes"] = status.get("app_processes", {})
    report["offline_graphical"]["xwayland_installed"] = Path("/usr/bin/Xwayland").is_file()
    report["offline_graphical"]["renderer_sandbox"] = "UNCONFIRMED"
    if options.prepare_ufw:
        from .firewall.readiness import readiness
        report["ufw_preparation"] = readiness()
    try:
        report['config_schema'] = json.loads(CONFIG.read_text()).get('schema')
    except (OSError, ValueError, AttributeError):
        report['config_schema'] = None
    if options.details:
        report.update(python_executable=sys.executable, installation=str(Path(__file__).resolve().parent))
    try:
        report['qt'] = qt_probe(options.gui, options.details)
    except (ImportError, OSError):
        report['qt'] = {'observation': 'UNAVAILABLE'}
    output = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if options.output:
        try:
            fd = os.open(options.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'w') as stream:
                stream.write(output)
        except OSError as exc:
            parser.exit(2, f'Cannot save report: {exc}\n')
    else:
        print(output, end='')
    if status.get('service') == 'unavailable' or report['qt'].get('observation') == 'UNAVAILABLE':
        raise SystemExit(1)
