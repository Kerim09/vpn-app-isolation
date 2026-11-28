#!/usr/bin/python3
"""Opt-in native GUI/tray probe; only own temporary settings and read-only bus calls.

Run as desktop user using a workspace-owned XDG_RUNTIME_DIR and an absolute
WAYLAND_DISPLAY (or existing DISPLAY for xcb). It briefly opens/closes its own
window, queries the real KDE StatusNotifierWatcher and never enrolls/launches apps.
"""
import argparse
import json
import os
from pathlib import Path
import sys


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-session',action='store_true')
    parser.add_argument('--state',type=Path,required=True)
    args=parser.parse_args()
    if not args.native_session or os.geteuid()==0:raise SystemExit('Explicit --native-session as desktop user required')
    args.state.mkdir(parents=True,mode=0o700,exist_ok=True)
    if args.state.is_symlink() or args.state.stat().st_uid!=os.getuid():raise SystemExit('Owned state directory required')
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
    import dbus
    from PySide6.QtCore import QTimer,QSettings
    from PySide6.QtWidgets import QApplication,QSystemTrayIcon
    from PySide6.QtDBus import QDBusConnection
    from vpn_app_isolation.gui.main import Window
    bus=dbus.SessionBus()
    if not bus.name_has_owner('org.kde.StatusNotifierWatcher'):
        raise SystemExit('BLOCKED: real KDE StatusNotifierWatcher absent')
    app=QApplication([]);app.setOrganizationName('VpnAppIsolationTests');app.setApplicationName('NativeTrayProbe')
    app.setQuitOnLastWindowClosed(False)
    settings=QSettings(str(args.state/'settings.ini'),QSettings.Format.IniFormat)
    settings.setValue('notifications',False)
    controller=dbus.Interface(bus.get_object('org.freedesktop.DBus','/org/freedesktop/DBus'),'org.freedesktop.DBus')
    window=Window(settings)
    results=[]
    def verdict(name,value):results.append({'name':name,'status':'PASS' if value else 'FAIL'})
    def probe():
        try:
            verdict('native system tray available',QSystemTrayIcon.isSystemTrayAvailable())
            watcher=dbus.Interface(bus.get_object('org.kde.StatusNotifierWatcher','/StatusNotifierWatcher'),'org.freedesktop.DBus.Properties')
            items=watcher.Get('org.kde.StatusNotifierWatcher','RegisteredStatusNotifierItems')
            # The session bus may be outside our sandbox PID namespace.
            # Compare both credentials as seen by that same bus, not os.getpid.
            wire_pid=int(controller.GetConnectionUnixProcessID(str(QDBusConnection.sessionBus().baseService())))
            own=False
            for item in items:
                try:
                    service=str(item).split('/',1)[0]
                    own=own or int(controller.GetConnectionUnixProcessID(service))==wire_pid
                except dbus.DBusException:pass
            verdict('own icon registered in actual KDE StatusNotifierWatcher',own)
            verdict('current tray icon is non-null',not window.tray.icon().isNull())
            window.open_window()
            QTimer.singleShot(250,close)
        except BaseException as exc:
            verdict('native probe exception: '+type(exc).__name__,False)
            finish()
    def close():
        window.close()
        verdict('close hides window and retains tray',window.isHidden() and window.tray.isVisible())
        verdict('all four GUI pages instantiated',window.pages.count()==4)
        finish()
    def finish():
        report={'type':'actual-native-session-source-gui','platform':os.environ.get('QT_QPA_PLATFORM','auto'),'checks':results,'limits':['No real login/reboot acceptance','No visual screenshot/human layout inspection','No protected MAX or root service changes']}
        path=args.state/'result.json';path.write_text(json.dumps(report,indent=2)+'\n');path.chmod(0o600)
        print(json.dumps(report),flush=True)
        window.tray.hide();app.quit()
    QTimer.singleShot(1000,probe)
    QTimer.singleShot(6000,finish)
    app.exec()
    raise SystemExit(0 if results and all(r['status']=='PASS' for r in results) else 1)


if __name__=='__main__':main()
