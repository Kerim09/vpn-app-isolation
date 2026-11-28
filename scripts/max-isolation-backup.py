#!/usr/bin/python3
"""Read-only legacy MAX/UFW backup. Never stops units or restores global rules.

--check (default) records inventory only. --backup copies readable regular
legacy files and UFW files to a private root-owned directory. --verify compares
current bytes to a prior manifest without overwriting external changes.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import uuid


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    result=set()
    for root in ['/etc/systemd/system','/usr/local/bin','/usr/local/sbin','/etc/NetworkManager/dispatcher.d']:
        for p in Path(root).glob('*'):
            if any(x in p.name.lower() for x in ['msi','max','isolation']) and 'vpn-app-isolation' not in p.name:
                result.add(p)
    for name in ['before.rules','before6.rules','after.rules','after6.rules','user.rules','user6.rules','ufw.conf','sysctl.conf']:
        result.add(Path('/etc/ufw')/name)
    result.add(Path('/etc/default/ufw'))
    for p in Path('/etc/netns').glob('*'):
        if any(x in p.name.lower() for x in ['msi','max']):result.update(p.glob('*'))
    return sorted(result)


def protected(path):
    for p in [path,*path.parents]:
        if p.exists() and (p.is_symlink() or p.stat().st_uid!=0 or p.stat().st_mode&0o022):
            raise SystemExit('Root backup path must be root-owned and protected')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backup',action='store_true')
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--verify',type=Path)
    args=parser.parse_args();os.umask(0o077)
    if args.verify:
        protected(args.verify)
        manifest=json.loads((args.verify/'manifest.json').read_text())
        unchanged=True
        for item in manifest['files']:
            p=Path(item['path'])
            if item.get('sha256') and (not p.is_file() or p.is_symlink() or digest(p)!=item['sha256']):unchanged=False
        print('PASS: recorded legacy files unchanged' if unchanged else 'FAIL: external changes detected; no restoration performed')
        raise SystemExit(0 if unchanged else 1)
    if args.backup and os.geteuid()!=0:raise SystemExit('Root required only to read/copy protected files; no escalation attempted')
    base=Path('/var/lib/vpn-app-isolation/migration-backups') if os.geteuid()==0 else Path.cwd()/'.local/migration-backups'
    if os.geteuid()==0:protected(base)
    target=base/(datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    target.mkdir(parents=True,mode=0o700,exist_ok=False)
    files=[]
    for p in sources():
        item={'path':str(p)}
        try:
            info=p.lstat()
            if stat.S_ISLNK(info.st_mode):item.update(status='NOT COPIED',symlink=os.readlink(p))
            elif stat.S_ISREG(info.st_mode) and info.st_size<=4*1024*1024:
                data=p.read_bytes();item.update(status='PASS',sha256=hashlib.sha256(data).hexdigest(),mode=info.st_mode&0o777,uid=info.st_uid,gid=info.st_gid)
                if args.backup:
                    destination=target/'files'/p.relative_to('/');destination.parent.mkdir(parents=True,mode=0o700,exist_ok=True);destination.write_bytes(data);destination.chmod(0o600)
            else:item['status']='NOT COPIED'
        except OSError:item['status']='BLOCKED'
        files.append(item)
    report={'schema':1,'copied':args.backup,'files':files,'network_mutations':False,'rollback':'No system changes performed. Restore user overrides with migrate-max.py rollback. Never overwrite global UFW files if foreign changes occurred; compare this immutable backup manually.'}
    (target/'manifest.json').write_text(json.dumps(report,indent=2)+'\n');(target/'manifest.json').chmod(0o600)
    print('Private read-only inventory/backup saved:',target)


if __name__=='__main__':main()
