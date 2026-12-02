#!/usr/bin/python3
"""Observe the pinned MAX bundle through the actual private X11 launcher in hosted CI."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vpn_app_isolation.wayland import connect_nested, terminate
from vpn_app_isolation.xwayland import run

SHA256 = "b62182541c63e68e763fde49af4825b7946d182f95a219051b4bd07310d98c4e"
# An empty runner-owned staging directory created in the disposable VM. The
# production client already mounts its distro library tree read-only.
STAGE = Path("/usr/lib/vai-vendor-observation")

CLIENT = r"""
import json, os, re, subprocess, tempfile, time
from pathlib import Path
base = Path('/usr/lib/vai-vendor-observation/usr/share/max')
env = {**os.environ, 'LD_LIBRARY_PATH': str(base/'lib64'), 'QT_PLUGIN_PATH': str(base/'plugins'),
       'QT_DEBUG_PLUGINS': '1', 'QTWEBENGINE_CHROMIUM_FLAGS': '--disable-gpu'}
report = {'mapped_window': False, 'renderer_sandbox': 'UNCONFIRMED'}
with tempfile.TemporaryFile(dir='/tmp') as log:
    proc = subprocess.Popen([str(base/'bin/max')], env=env, stdout=subprocess.DEVNULL, stderr=log)
    try:
        end = time.monotonic() + 15
        while proc.poll() is None and time.monotonic() < end:
            tree = subprocess.run(['/usr/bin/xwininfo', '-root', '-tree'], capture_output=True, timeout=2)
            for window in re.findall(rb'^\s+(0x[0-9a-f]+) ', tree.stdout, re.M):
                observation = subprocess.run(['/usr/bin/xwininfo', '-id', window], capture_output=True, timeout=2)
                if b'Map State: IsViewable' in observation.stdout:
                    report['mapped_window'] = True
            time.sleep(.15)
        report['exit_before_deadline'] = proc.poll()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    log.seek(0)
    data = log.read(512*1024)
    missing = re.search(rb'(lib[A-Za-z0-9._+\-]{1,100}\.so(?:\.\d+)*): cannot open shared object file', data)
    if missing:
        report['missing_soname'] = missing[1].decode()
    for key, token in [('qpa_error', b'platform plugin'), ('sandbox_error', b'No usable sandbox'),
                       ('xcb_connection_error', b'could not connect to display')]:
        report[key] = token in data
Path('/downloads/observation.json').write_text(json.dumps(report))
"""


def main() -> None:
    if sys.argv[1:2] != ["--disposable-vm"] or len(sys.argv) != 3 or os.getuid() == 0 or os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("Hosted disposable VM as an unprivileged user only")
    deb = Path(sys.argv[2])
    with deb.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != SHA256:
            raise ValueError("Unrecognized vendor package")
    if STAGE.is_symlink() or STAGE.stat().st_uid != os.getuid() or any(STAGE.iterdir()):
        raise ValueError("Expected an empty staging directory")
    subprocess.run(["/usr/bin/dpkg-deb", "-x", str(deb), str(STAGE)], check=True)
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        runtime = root/"runtime"
        runtime.mkdir(mode=0o700)
        parent = subprocess.Popen(["/usr/bin/weston", "--no-config", "--backend=headless",
            "--renderer=pixman", "--shell=kiosk", "--socket=wayland-7", "--idle-time=0"],
            env={"PATH": "/usr/bin", "HOME": directory, "XDG_RUNTIME_DIR": str(runtime)})
        stack.callback(terminate, parent)
        with connect_nested(parent, runtime/"wayland-7"):
            pass
        identity = "e"*24
        status = run(root, identity, ["/usr/bin/python3", "-I", "-c", CLIENT], runtime, "wayland-7")
        if status:
            raise RuntimeError(f"Private X11 probe exited with {status}")
        # Treat even the fixed-format receipt as untrusted and print only typed
        # allowlisted fields. The application shares its writable downloads.
        path = root/".local/share/vpn-app-isolation/sandboxes"/identity/"downloads/observation.json"
        import re
        import stat
        fd = os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("Invalid observation")
            fields = json.loads(stream.read(2048))
        verdict = {key: fields.get(key) is True for key in
                   ("mapped_window", "qpa_error", "sandbox_error", "xcb_connection_error")}
        if type(fields.get("exit_before_deadline")) is int:
            verdict["exit_before_deadline"] = max(-128, min(255, fields["exit_before_deadline"]))
        missing = fields.get("missing_soname")
        if isinstance(missing, str) and re.fullmatch(r"lib[A-Za-z0-9._+\-]{1,100}\.so(?:\.\d+)*", missing):
            verdict["missing_soname"] = missing
        print("Private XCB observation:", json.dumps(verdict), "renderer_sandbox=UNCONFIRMED")


if __name__ == "__main__":
    main()
