#!/usr/bin/python3
"""Opt-in hosted VM compatibility probe of the pinned vendor DEB. No account or uplink."""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.offline import filter_fd, namespace_command
from vpn_app_isolation.wayland import connect_nested, nested_display, terminate

SHA256 = 'b62182541c63e68e763fde49af4825b7946d182f95a219051b4bd07310d98c4e'


def probe(deb: Path) -> str:
    with deb.open('rb') as package:
        if hashlib.file_digest(package, 'sha256').hexdigest() != SHA256:
            raise ValueError('Vendor DEB identity mismatch')
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        runtime = root/'runtime'
        runtime.mkdir(mode=0o700)
        # dpkg-deb extract invokes no vendor maintainer scripts.
        subprocess.run(['/usr/bin/dpkg-deb','-x',str(deb),str(root/'vendor')],check=True)
        package = root/'vendor/usr/share/max'
        parent = subprocess.Popen(['/usr/bin/weston','--no-config','--backend=headless',
                                   '--renderer=pixman','--shell=kiosk','--socket=wayland-7',
                                   '--idle-time=0'], env={'XDG_RUNTIME_DIR':str(runtime),
                                   'HOME':tmp,'PATH':'/usr/bin'}, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        stack.callback(terminate, parent)
        with connect_nested(parent, runtime/'wayland-7'):
            pass
        _, display = nested_display(stack, runtime, 'wayland-7')
        policy = filter_fd()
        stack.callback(os.close, policy)
        argv = namespace_command(policy, 'offline-max-probe')
        argv += ['--ro-bind',str(package),'/usr/share/max','--dir','/home',
                 '--setenv','HOME','/home','--setenv','XDG_RUNTIME_DIR','/runtime',
                 '--setenv','WAYLAND_SOCKET','0','--setenv','QT_QPA_PLATFORM','wayland',
                 '--setenv','PATH','/usr/bin','--chdir','/home','--','/usr/share/max/bin/max']
        # Return only fixed classifications. Raw program output stays in the VM.
        with tempfile.TemporaryFile(dir=root) as log:
            try:
                result = subprocess.run(argv,stdin=display,stdout=subprocess.DEVNULL,stderr=log,
                                        pass_fds=(policy,),cwd='/',env={'PATH':'/usr/bin'},timeout=12)
            except subprocess.TimeoutExpired:
                return 'NOT RUN: process survived observation interval. Window, login and renderer sandbox require verification.'
            log.seek(0)
            output = log.read(65536)
            if result.returncode and b'platform plugin' in output and b'wayland' in output:
                return 'BLOCKED: vendor process reported an unavailable Wayland QPA plugin.'
            if result.returncode and b'loading shared libraries' in output:
                return 'BLOCKED: dynamic loader reported a missing runtime library.'
            if result.returncode:
                return 'BLOCKED: protected startup exited with status '+str(result.returncode)+'.'
            return 'NOT RUN: process exited without a verified graphical surface.'


if __name__ == '__main__':
    if (len(sys.argv) != 3 or sys.argv[1] != '--disposable-vm' or os.getuid() == 0
            or os.environ.get('GITHUB_ACTIONS') != 'true'):
        raise SystemExit('Hosted disposable VM only')
    verdict = probe(Path(sys.argv[2]))
    print(verdict)
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
        summary.write('MAX 26.42.0 offline native Wayland launch — '+verdict+'\n')
