#!/usr/bin/python3
"""Real private D-Bus and null-sink audio acceptance in a disposable runner."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.wayland import connect_nested, run, terminate


def receiver(directory: Path) -> None:
    import dbus
    import dbus.service
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib

    DBusGMainLoop(set_as_default=True)
    name = 'org.freedesktop.Notifications'
    class Listener(dbus.service.Object):
        @dbus.service.method(name, in_signature="susssasa{sv}i", out_signature="u")
        def Notify(self, app, replaces, icon, title, body, actions, hints, timeout):
            assert app == title == "VPN App Isolation · " + "c" * 24
            assert replaces == 0 and not icon and not actions and not hints and timeout == 4000
            assert body == 'fixture &lt;img src=&quot;private&quot;&gt;'
            with (directory / 'notification').open('x') as out:
                out.write('received')
            return 82

    bus = dbus.SessionBus()
    listener = Listener(dbus.service.BusName(name, bus), '/org/freedesktop/Notifications')
    (directory / 'ready').touch()
    GLib.MainLoop().run()


PROBE = r"""
import dbus, errno, socket, struct, subprocess, time
from pathlib import Path
bus = dbus.SessionBus()
assert 'io.github.fixture.HostOnly' not in bus.list_names()
assert not Path('/dev/snd').exists() and not Path('/dev/video0').exists()
assert not Path('/run/user').exists()
try:
    socket.socket(socket.AF_UNIX)
except PermissionError:
    pass
else:
    raise RuntimeError('Unix relay reachable')
try:
    socket.create_connection(('192.0.2.1', 12345), .2)
except OSError as exc:
    assert exc.errno == errno.ENETUNREACH
else:
    raise RuntimeError('Unexpected egress')
for kind in (socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
    try:
        socket.socketpair(type=kind)
    except PermissionError:
        pass
    else:
        raise RuntimeError('Non-stream Unix pair permitted')
name='org.freedesktop.Notifications'
api=dbus.Interface(bus.get_object(name,'/org/freedesktop/Notifications'),name)
assert api.Notify('spoof',0,'/secret','fixture','<img src="private">',[],{},0)>0
try:
    api.Notify('spoof',82,'','replace','',[],{},0)
except dbus.DBusException as exc:
    assert exc.get_dbus_name() == 'org.freedesktop.DBus.Error.NotSupported'
else:
    raise RuntimeError('Foreign replacement accepted')
# Only the fixed-format playback stream is mounted. No ALSA capture PCM.
rec=subprocess.run(['/usr/bin/arecord','-D','default','-d','1','-t','raw','/tmp/capture'])
assert rec.returncode != 0
pcm=struct.pack('<hh', 4096, -4096)*96000
subprocess.run(['/usr/bin/aplay','-D','default','-t','raw','-f','S16_LE','-c','2','-r','48000'],
               input=pcm, check=True, timeout=10)
time.sleep(2)
"""


def main() -> None:
    if os.getuid() == 0:
        raise SystemExit("Unprivileged isolated desktop services fixture only")
    if len(sys.argv) == 3 and sys.argv[1] == '--receiver':
        receiver(Path(sys.argv[2]))
        return
    if len(sys.argv) == 1:
        # Never attach the fixture to the user's real bus.
        os.execv('/usr/bin/dbus-run-session', ['dbus-run-session', '--', sys.executable,
                 str(Path(__file__).resolve()), '--private-session'])
    if sys.argv[1:] != ['--private-session']:
        raise SystemExit('Unexpected arguments')
    import dbus
    import dbus.service
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        home = root / 'home'
        home.mkdir(mode=0o700)
        runtime = root / 'runtime'
        runtime.mkdir(mode=0o700)
        (runtime / 'pulse').mkdir(mode=0o700)
        server = str(runtime / 'pulse/native')
        env = {'PATH':'/usr/bin', 'HOME':str(home), 'XDG_RUNTIME_DIR':str(runtime)}
        from contextlib import ExitStack
        with ExitStack() as stack:
            def spawn(args, **kw):
                process = subprocess.Popen(args, **kw)
                stack.callback(terminate, process)
                return process

            marker = dbus.service.BusName('io.github.fixture.HostOnly', dbus.SessionBus())
            sink = spawn([sys.executable, __file__, '--receiver', tmp])
            audio = spawn(['/usr/bin/pulseaudio', '-n', '--daemonize=no', '--exit-idle-time=-1',
                           '--use-pid-file=no', '--load=module-null-sink sink_name=fixture',
                           '--load=module-native-protocol-unix socket='+server+' auth-anonymous=1'], env=env)
            parent = spawn(['/usr/bin/weston', '--no-config', '--backend=headless', '--renderer=pixman',
                            '--shell=kiosk', '--socket=wayland-7', '--idle-time=0'], env=env)
            with connect_nested(parent, runtime/'wayland-7'):
                pass
            for _ in range(100):
                if (root/'ready').exists() and Path(server).is_socket():
                    break
                assert sink.poll() is None and audio.poll() is None
                time.sleep(.05)
            output = stack.enter_context((root/'monitor').open('wb'))
            monitor = spawn(['/usr/bin/parec', '--server=unix:'+server, '--device=fixture.monitor',
                             '--format=s16le','--rate=48000','--channels=2','--raw'],
                             env=env, stdout=output)
            status = run(home, 'c'*24, ['/usr/bin/python3','-I','-c',PROBE], runtime, 'wayland-7',
                         notifications=True, playback=True)
            assert status == 0, f'Service probe exited {status}'
            assert (root/'notification').read_text() == 'received'
            assert monitor.poll() is None
            terminate(monitor)
            import struct
            assert struct.pack('<hh',4096,-4096)*16 in (root/'monitor').read_bytes()
    print('PASS: private notification delivery, identity, escaping, replacement denial and real PCM on null sink')


if __name__ == '__main__':
    main()
