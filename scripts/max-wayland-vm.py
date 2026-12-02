#!/usr/bin/python3
"""Opt-in hosted VM compatibility probe of the pinned vendor DEB. No account or uplink."""
from contextlib import ExitStack
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.offline import filter_fd, namespace_command
from vpn_app_isolation.wayland import connect_nested, nested_display, terminate

SHA256 = 'b62182541c63e68e763fde49af4825b7946d182f95a219051b4bd07310d98c4e'


def loader_failure(output: bytes, code: int) -> str | None:
    match = re.search(rb"error while loading shared libraries: (lib[A-Za-z0-9_+.\-]{1,120}\.so(?:\.[0-9]+)*):", output)
    if code and match:
        name = match[1].decode("ascii")
        system = Path("/usr/lib/x86_64-linux-gnu", name).is_file()
        return f"BLOCKED: phase=ELF-loader exit={code} SONAME={name} guest_multiarch_present={system}"
    return None


def elf_inventory(package: Path) -> None:
    for relative in ("bin/max", "bin/max-service/bin/max-service", "libexec/QtWebEngineProcess"):
        file = package / relative
        if not file.is_file():
            continue
        tags = subprocess.check_output(["/usr/bin/readelf", "-dW", str(file)], env={"LC_ALL": "C"})
        needed = re.findall(rb"\(NEEDED\).*?\[(lib[A-Za-z0-9_.+\-]{1,120})\]", tags)
        print(json.dumps({"component": relative, "DT_NEEDED": [n.decode() for n in needed]}))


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
        elf_inventory(package)
        # Compare the default search and the bundle-only search inside the real
        # restricted mount view. --list resolves dependencies without launching the UI.
        for component, subdir in (("bin/max", "lib64"), ("bin/max-service/bin/max-service", "bin/max-service/lib64"),
                                  ("libexec/QtWebEngineProcess", "lib64")):
            for explicit in (False, True):
                policy = filter_fd()
                try:
                    argv = namespace_command(policy, "offline-elf") + ["--ro-bind", str(package), "/usr/share/max",
                        "--", "/lib64/ld-linux-x86-64.so.2"]
                    if explicit:
                        argv += ["--library-path", "/usr/share/max/" + subdir]
                    inspected = subprocess.run([*argv, "--list", "/usr/share/max/" + component],
                        stdin=subprocess.DEVNULL, capture_output=True, env={"PATH":"/usr/bin"},
                        cwd="/", pass_fds=(policy,), timeout=10)
                    reason = loader_failure(inspected.stderr, inspected.returncode)
                    print(json.dumps({"component": component, "explicit_vendor_path": explicit,
                        "phase": "dependency-resolution", "exit": inspected.returncode,
                        "failure": reason}), flush=True)
                finally:
                    os.close(policy)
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
                 '--setenv','LD_LIBRARY_PATH','/usr/share/max/lib64',
                 '--setenv','QT_DEBUG_PLUGINS','1','--setenv','WAYLAND_SOCKET','0','--setenv','QT_QPA_PLATFORM','wayland',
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
            missing = loader_failure(output, result.returncode)
            if missing:
                return missing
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
