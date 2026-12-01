#!/usr/bin/python3
"""Exercise the real Qt window with synthetic service replies and private settings."""
import argparse
import os
from pathlib import Path
import sys
import tempfile
import time
from threading import Event

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[1] / 'src')
parser.add_argument('--vendor', type=Path)
parser.add_argument('--cycles', type=int, default=1000)
parser.add_argument('--interval-ms', type=int, default=30)
parser.add_argument('--min-seconds', type=int, default=0)
parser.add_argument('--native', action='store_true', help='Use the real KDE tray')
args = parser.parse_args()
sys.path.insert(0, str(args.source))
if args.vendor:
    sys.path.insert(0, str(args.vendor))

from PySide6.QtCore import QSettings, QTimer, Qt, qVersion
from PySide6.QtWidgets import QApplication, QSystemTrayIcon
from vpn_app_isolation.gui.main import Window

IDENTIFIER = 'a' * 24
APP = {'name': 'Synthetic fixture', 'method': 'manual', 'executable': '/usr/bin/true', 'icon': ''}
STATES = ('ACTIVE', 'BLOCKED', 'ERROR', 'UNCONFIGURED')
FIREWALL = ('ACTIVE', 'INACTIVE', 'UNAVAILABLE', 'UNKNOWN')


def resources():
    fields = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    return dict(rss_kib=int(fields['VmRSS'].split()[0]), threads=int(fields['Threads']),
                fds=len(os.listdir('/proc/self/fd')))


class Service:
    def __init__(self):
        self.calls = 0
        self.held = Event()
        self.release = Event()

    def status(self):
        self.calls += 1
        cycle = (self.calls - 1) % len(STATES)
        if self.calls > args.cycles:
            self.held.set()
            self.release.wait(10)
        elif self.calls % 13 == 0:
            time.sleep(.06)
        return {'state': STATES[cycle], 'ufw_state': FIREWALL[cycle],
                'apps': {IDENTIFIER: APP} if cycle != 3 else {}}


def main():
    qt = QApplication([])
    qt.setQuitOnLastWindowClosed(False)
    with tempfile.TemporaryDirectory() as directory:
        settings = QSettings(str(Path(directory)/'test.ini'), QSettings.Format.IniFormat)
        window = Window(settings)
        window.timer.stop()
        service = Service()
        window.client = service
        # Emulate an available tray for close-to-hide when running offscreen.
        if args.native:
            if not QSystemTrayIcon.isSystemTrayAvailable():
                raise SystemExit('BLOCKED: native tray unavailable')
        else:
            QSystemTrayIcon.isSystemTrayAvailable = staticmethod(lambda: True)
        before = resources()
        maximum = dict(before)
        windows = 0
        seen = 0
        cancelled = None

        def step():
            nonlocal windows, seen, cancelled
            if len(window.callbacks) > 5:
                os._exit(2)
            if service.held.is_set():
                cancelled = window.work(lambda: 1, lambda _: os._exit(3))
                qt.quit()
                return
            if window.poll is None and seen != service.calls:
                seen = service.calls
                if window.status['state'] != STATES[(seen - 1) % len(STATES)]:
                    os._exit(4)
                if seen % 10 == 0:
                    window.open_window()
                    window.close()
                    if window.isVisible():
                        os._exit(5)
                    windows += 1
                if seen % 100 == 0:
                    for key, value in resources().items():
                        maximum[key] = max(maximum[key], value)
            window.refresh()
            window.refresh()

        timer = QTimer()
        timer.timeout.connect(step)
        timer.setTimerType(Qt.TimerType.PreciseTimer)
        started = time.monotonic()
        timer.start(args.interval_ms)
        qt.exec()
        service.release.set()
        window.jobs.thread.join(timeout=2)
        if cancelled is None or not cancelled.cancelled() or window.jobs.thread.is_alive():
            raise SystemExit('FAIL: pending callback or worker remained after shutdown')
        elapsed = time.monotonic() - started
        assert elapsed >= args.min_seconds
        assert seen == args.cycles
        assert maximum['threads'] <= before['threads'] + 2
        assert maximum['fds'] <= before['fds'] + 10
        assert maximum['rss_kib'] <= before['rss_kib'] + 65536
        print(f'PASS: Qt {qVersion()} {qt.platformName()}, {seen} refreshes, {windows} close/reopen cycles')
        print(f'{elapsed:.1f} elapsed seconds. Before {before}, peak {maximum}, after {resources()}')


if __name__ == '__main__':
    main()
