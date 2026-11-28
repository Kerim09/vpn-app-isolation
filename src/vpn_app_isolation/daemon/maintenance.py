"""Local root package maintenance; deliberately absent from D-Bus API."""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import sys

from ..common import NFT_TABLE, NS, STATE, TABLE, VETH, IsolationError, run
from ..firewall.rules import ufw_permission
from ..networking.engine import Engine


def restore_launchers() -> None:
    registry_path = STATE/'applications.json'
    registry = json.loads(registry_path.read_text()) if registry_path.exists() else {}
    if registry.get('uid'):
        name = pwd.getpwuid(registry['uid']).pw_name
        run(['/usr/sbin/runuser','-u',name,'--','/usr/bin/vai-restore'],timeout=30)


def remove() -> None:
    if os.geteuid() != 0:
        raise IsolationError("Root package maintenance only")
    engine = Engine()
    if engine.marker.exists():
        record = json.loads(engine.marker.read_text())
        if record.get('phase') != 'ready':
            raise IsolationError('Partial network creation; manual repair required, refusing speculative deletion')
        current_boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if record.get('boot') == current_boot:
            engine.block()
            if run(['/usr/sbin/ip','netns','pids',NS]).strip():
                raise IsolationError('Close all isolated applications before uninstall. Guard remains blocked.')
            if (Path(f'/sys/class/net/{VETH}/ifindex').read_text().strip() != str(record.get('veth_index'))
                or Path(f'/run/netns/{NS}').stat().st_ino != record.get('namespace_inode')):
                raise IsolationError('Owned runtime identity changed; refuse deletion')
        restore_launchers()
        for name in record.get('ufw',[]):
            run(ufw_permission(name,delete=True))
        if record.get('boot') == current_boot:
            # Removing the veth first severs all packet paths; guard removed last.
            run(['/usr/sbin/ip','link','delete',VETH])
            run(['/usr/sbin/ip','netns','delete',NS])
            run(['/usr/sbin/ip','rule','delete','priority','100','iif',VETH,'lookup',TABLE])
            run(['/usr/sbin/ip','rule','delete','priority','101','iif',VETH,'unreachable'])
            run(['/usr/sbin/ip','route','flush','table',TABLE])
            run(['/usr/sbin/nft','delete','table','inet',NFT_TABLE])
        dns = Path('/etc/netns')/NS/'resolv.conf'
        dns.unlink(missing_ok=True)
        (dns.parent/"nsswitch.conf").unlink(missing_ok=True)
        if dns.parent.exists():
            dns.parent.rmdir()
        engine.marker.unlink()
    else:
        restore_launchers()


def main() -> None:
    if sys.argv[1:] != ['remove']:
        raise SystemExit('Usage: vai-maintenance remove (package manager only)')
    try:
        remove()
    except (IsolationError, OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
