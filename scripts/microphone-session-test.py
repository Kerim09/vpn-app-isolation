#!/usr/bin/python3
"""Exercise consent and live revocation against a synthetic PulseAudio sine source."""
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.wayland import connect_nested, run, terminate


CLIENT = r"""
import os, subprocess, time
from pathlib import Path
assert not Path('/dev/snd').exists() and not Path('/dev/video0').exists()
assert not Path('/runtime/playback').exists()
result = subprocess.run(['/usr/bin/arecord','-D','default','-d','1','-t','raw','-f','S16_LE',
                         '-c','1','-r','48000'], capture_output=True, timeout=5)
assert result.returncode == 0 and len(result.stdout) >= 90000 and any(result.stdout)
Path('/downloads/heard').touch()
while not Path('/downloads/check').exists():
    time.sleep(.025)
# Samples already retained by the application are outside the revocation guarantee.
fd = os.open('/runtime/microphone', os.O_RDONLY | os.O_NONBLOCK)
for _ in range(10):
    try:
        assert not os.read(fd, 65536), 'new samples after revocation'
    except BlockingIOError:
        pass
    time.sleep(.05)
"""


def case(root: Path, mode: str) -> None:
    home = root/mode
    home.mkdir(mode=0o700)
    address = 'unix:' + str(root/'runtime/pulse/native')
    def captures() -> list:
        return json.loads(subprocess.check_output(['/usr/bin/pactl', '--server='+address,
                          '--format=json', 'list', 'source-outputs'], timeout=3))
    master, slave = pty.openpty()
    try:
        process = subprocess.Popen(['/usr/bin/setsid', '--ctty', sys.executable, __file__,
                                   '--child', str(home), '5' if mode == 'expire' else '30'],
                                   stdin=slave, stdout=slave, stderr=slave)
        try:
            def read_until(token: bytes, timeout: int) -> None:
                received = b''
                deadline = time.monotonic() + timeout
                while token not in received and time.monotonic() < deadline:
                    if process.poll() is not None:
                        break
                    if select.select([master], [], [], .1)[0]:
                        received += os.read(master, 2048)
                if token not in received:
                    raise RuntimeError(f'{mode}: missing {token!r}: {received[-1200:]!r}')
            read_until(b'Type YES', 10)
            assert not captures()
            os.write(master, b'NO\n' if mode == 'deny' else b'YES\n')
            if mode == 'deny':
                assert process.wait(timeout=5) != 0 and not captures()
                return
            downloads = home/'.local/share/vpn-app-isolation/sandboxes'/('d'*24)/'downloads'
            for _ in range(120):
                if (downloads/'heard').exists():
                    break
                time.sleep(.025)
            assert (downloads/'heard').exists() and len(captures()) == 1
            if mode == 'revoke':
                os.write(master, b'\n')
            read_until(b'Capture stopped', 7)
            assert process.poll() is None
            for _ in range(30):
                if not captures():
                    break
                time.sleep(.05)
            assert not captures()
            (downloads/'check').touch()
            assert process.wait(timeout=5) == 0
        finally:
            terminate(process)
    finally:
        os.close(slave)
        os.close(master)


def main() -> None:
    if os.getuid() == 0:
        raise SystemExit("Unprivileged fixture only")
    if len(sys.argv) == 4 and sys.argv[1] == '--child':
        home = Path(sys.argv[2])
        raise SystemExit(run(home, 'd'*24, ['/usr/bin/python3', '-I', '-c', CLIENT],
                         home.parent/'runtime', 'wayland-7', microphone_seconds=int(sys.argv[3])))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        runtime = root/'runtime'
        runtime.mkdir(mode=0o700)
        (runtime/'pulse').mkdir(mode=0o700)
        env = {'PATH':'/usr/bin','XDG_RUNTIME_DIR':str(runtime), 'HOME':tmp}
        server = str(runtime/'pulse/native')
        audio = subprocess.Popen(['/usr/bin/pulseaudio','-n','--daemonize=no','--exit-idle-time=-1',
                         '--use-pid-file=no','--load=module-sine-source source_name=fixture',
                         '--load=module-native-protocol-unix socket='+server+' auth-anonymous=1'], env=env)
        try:
            parent = subprocess.Popen(['/usr/bin/weston','--no-config','--backend=headless',
                             '--renderer=pixman','--shell=kiosk','--socket=wayland-7','--idle-time=0'], env=env)
            try:
                with connect_nested(parent, runtime/'wayland-7'):
                    pass
                for mode in ('deny','revoke','expire'):
                    case(root, mode)
            finally:
                terminate(parent)
        finally:
            terminate(audio)
    print("PASS: synthetic microphone, denial, real ALSA samples, live revocation and expiry without client restart")


if __name__ == '__main__':
    main()
