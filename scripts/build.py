#!/usr/bin/python3
"""Build an amd64 DEB and checksummed self-extracting installer without root."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import json
import zipfile
from pathlib import Path
import shutil
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT/'src/vpn_app_isolation/VERSION').read_text().strip()
NAME = 'vpn-app-isolation'
GUI_DEPENDENCIES = (ROOT/'packaging/gui-dependencies.txt').read_text().splitlines()
if len(set(GUI_DEPENDENCIES)) != len(GUI_DEPENDENCIES) or not all(re.fullmatch('[a-z0-9][a-z0-9+.-]*', x) for x in GUI_DEPENDENCIES):
    raise SystemExit('Invalid GUI dependency manifest')


def copy(source: str, dest: Path, mode: int = 0o644) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT/source, dest)
    dest.chmod(mode)


def build(out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    stage = ROOT/'build/deb'
    if stage.exists():
        shutil.rmtree(stage)
    (stage/'DEBIAN').mkdir(parents=True)
    base = stage/'usr/lib'/NAME
    lock = json.loads((ROOT/'packaging/wheels.lock.json').read_text())
    for wheel in lock:
        path = ROOT/'.local/wheels'/wheel['filename']
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != wheel['sha256']:
            raise SystemExit('Missing/invalid Qt wheel. Run: python3 scripts/fetch-wheels.py')
        with zipfile.ZipFile(path) as archive:
            if any(Path(n).is_absolute() or '..' in Path(n).parts for n in archive.namelist()):
                raise SystemExit('Unsafe wheel archive')
            archive.extractall(base/'vendor')
    shutil.copytree(ROOT/'src/vpn_app_isolation', base/'vpn_app_isolation', ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    shutil.copytree(ROOT/'packaging/third-party-licenses', base/'licenses')
    entrypoints = {'vpn-app-isolation':'gui.main', 'vai-launch':'launchers.client', 'vai-daemon':'daemon.service',
                   'vai-diagnose':'diagnose', 'vai-wayland':'wayland', 'vai-offline':'offline', 'vai-enter':'daemon.enter', 'vai-file':'file_exchange', 'vai-maintenance':'daemon.maintenance', 'vai-restore':'launchers.restore'}
    for name,module in entrypoints.items():
        path = stage/'usr/bin'/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text('#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "/usr/lib/vpn-app-isolation")\n'
                        +('sys.path.insert(0, "/usr/lib/vpn-app-isolation/vendor")\n' if name in ('vpn-app-isolation', 'vai-diagnose', 'vai-wayland') else '')
                        +f'from vpn_app_isolation.{module} import main\nmain()\n')
        path.chmod(0o755)
    files = {
      'systemd/vpn-app-isolation.service':'usr/lib/systemd/system/vpn-app-isolation.service',
      'polkit/io.github.Kerim09.vpn-app-isolation.policy':'usr/share/polkit-1/actions/io.github.Kerim09.vpn-app-isolation.policy',
      'polkit/io.github.Kerim09.VpnAppIsolation.conf':'usr/share/dbus-1/system.d/io.github.Kerim09.VpnAppIsolation.conf',
      'config/default.json':'etc/vpn-app-isolation/config.json',
      'assets/io.github.Kerim09.VpnAppIsolation.desktop':'usr/share/applications/io.github.Kerim09.VpnAppIsolation.desktop',
      'assets/io.github.Kerim09.VpnAppIsolation.svg':'usr/share/icons/hicolor/scalable/apps/io.github.Kerim09.VpnAppIsolation.svg',
      'assets/autostart.desktop':'etc/xdg/autostart/io.github.Kerim09.VpnAppIsolation.desktop',
      'LICENSE':'usr/share/doc/vpn-app-isolation/copyright',
      'THIRD_PARTY_NOTICES.md':'usr/share/doc/vpn-app-isolation/THIRD_PARTY_NOTICES.md',
    }
    for document in ['README.md','README.en.md','SECURITY.md','TEST_REPORT.md','AGENTS.md','PROJECT_SPEC.md','PROJECT_STATUS.md','ROADMAP.md','DECISIONS.md','CHANGELOG.md',*[str(p.relative_to(ROOT)) for p in sorted((ROOT/'docs').glob('*')) if p.suffix in {'.md','.json'}]]:
        if (ROOT/document).exists():
            files[document] = 'usr/share/doc/vpn-app-isolation/'+document
    for source,dest in files.items():
        copy(source,stage/dest)
    for source,dest in [('systemd/block.sh','usr/lib/vpn-app-isolation/block.sh'),
                        ('systemd/90-vpn-app-isolation','etc/NetworkManager/dispatcher.d/90-vpn-app-isolation')]:
        copy(source,stage/dest,0o755)
    for name in ['prerm','postinst','postrm']:
        copy('packaging/'+name,stage/'DEBIAN'/name,0o755)
    # Distro packages use apt-maintained ABI/security updates, constrained Qt6 API.
    (stage/'DEBIAN/control').write_text(f'''Package: {NAME}
Version: {VERSION}
Architecture: amd64
Maintainer: Kerim09 <128030854+Kerim09@users.noreply.github.com>
Depends: python3 (>= 3.12), python3-dbus, python3-gi, iproute2, nftables, ufw, network-manager, polkitd, systemd, util-linux, desktop-file-utils, {", ".join(GUI_DEPENDENCIES)}
Suggests: bubblewrap, libseccomp2, weston, xwayland, pulseaudio-utils, dbus-daemon
Section: net
Priority: optional
Homepage: https://github.com/Kerim09/vpn-app-isolation
Description: Experimental direct-only application network isolation
 Qt manager and guarded network namespace. NOT stable; see system test report.
''')
    (stage/'DEBIAN/conffiles').write_text('/etc/vpn-app-isolation/config.json\n/etc/xdg/autostart/io.github.Kerim09.VpnAppIsolation.desktop\n/etc/NetworkManager/dispatcher.d/90-vpn-app-isolation\n')
    for path in stage.rglob('*'):
        if path.is_dir():
            path.chmod(0o755)
        else:
            path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
        os.utime(path,(1795824000,1795824000))
    stage.chmod(0o755)
    target = out/f'{NAME}_{VERSION}_amd64.deb'
    subprocess.run(['/usr/bin/dpkg-deb','--root-owner-group','--build',str(stage),str(target)],check=True)
    return target


def installer(deb: Path, out: Path) -> Path:
    payload = ROOT/'build/payload'
    if payload.exists():
        shutil.rmtree(payload)
    payload.mkdir()
    shutil.copyfile(deb,payload/deb.name)
    for name in ['install.sh','uninstall.sh','update.sh']:
        shutil.copyfile(ROOT/name,payload/name)
        (payload/name).chmod(0o755)
    (payload/'VERSION').write_text(VERSION+'\n')
    digest = hashlib.sha256(deb.read_bytes()).hexdigest()
    (payload/'SHA256SUMS').write_text(f'{digest}  {deb.name}\n')
    archive = ROOT/'build/payload.tar.gz'
    def normalized(info: tarfile.TarInfo) -> tarfile.TarInfo:
        # Do not embed the builder's local UID/GID/account name in a release.
        info.uid = info.gid = 0
        info.uname = info.gname = 'root'
        info.mode = 0o755 if info.name.endswith('.sh') else 0o644
        info.mtime = 1795824000
        return info
    with tarfile.open(archive,'w:gz') as stream:
        for path in sorted(payload.iterdir()):
            stream.add(path,arcname=path.name,recursive=False,filter=normalized)
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    header = (ROOT/'packaging/installer-header.sh').read_text().replace('@PAYLOAD_SHA256@',sha).replace('@VERSION@',VERSION)
    target = out/f'VPN-App-Isolation-{VERSION}-Linux-x86_64-installer.run'
    target.write_bytes(header.encode()+archive.read_bytes())
    target.chmod(0o755)
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--deb-only',action='store_true')
    args = parser.parse_args()
    out = ROOT/'dist'
    deb = build(out)
    targets = [deb]
    if not args.deb_only:
        targets.append(installer(deb,out))
    (out/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in targets))
    print('\n'.join(str(path) for path in targets))


if __name__ == '__main__':
    main()
