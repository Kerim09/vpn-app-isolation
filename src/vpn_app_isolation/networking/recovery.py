"""Journaled, ownership-checked cleanup. No paths or commands from D-Bus.

A creation intent reserves identifiers after a conflict check. Kernel ownership
uses a random table comment/veth alias and a random staging namespace binding.
Only root can mutate these objects; concurrent foreign administrator changes
are a conflict, never permission to delete by name alone.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
from typing import Any, Iterator

from ..common import NS, VETH, PEER, TABLE, NFT_TABLE, IsolationError, interface_name
from ..firewall.rules import ufw_permission


def owner(record: dict[str, Any]) -> str:
    token = record.get('token')
    if record.get('schema') != 2 or not isinstance(token,str) or not re.fullmatch('[a-f0-9]{32}',token):
        raise IsolationError('Unjournaled partial runtime; automatic adoption refused')
    return 'vpn-app-isolation:'+token


def staging(record: dict[str, Any]) -> str:
    owner(record)
    return 'vai-t'+record['token'][:20]


def staging_link(record: dict[str, Any]) -> str:
    owner(record)
    return "vt"+record["token"][:12]


@contextmanager
def locked(state: Path) -> Iterator[None]:
    state.mkdir(parents=True,mode=0o700,exist_ok=True)
    fd=os.open(state/'network.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def cleanup(engine: Any, record: dict[str, Any], *, keep_dns: bool = False, validate_only: bool = False) -> None:
    """Retryable cleanup: validate everything, sever veth first, guard last.

    The durable record survives every intermediate deletion. Absence is a valid
    retry result. A different alias/inode/rule or a live process is a conflict.
    """
    execute=engine.run
    current_boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    modern=record.get('schema')==2
    label=owner(record) if modern else None
    if not modern and record.get('phase')!='ready':
        raise IsolationError('Legacy partial runtime lacks ownership proof; refusing deletion')
    names=[NS,staging(record)] if modern else [NS]
    links=json.loads(execute(['/usr/sbin/ip','-j','-d','link','show']))
    candidates=[x for x in links if x['ifname'] in ({VETH,staging_link(record)} if modern else {VETH})]
    if len(candidates)>1:
        raise IsolationError('Both staging and published veth exist; conflict')
    link=candidates[0] if candidates else None
    tables=json.loads(execute(['/usr/sbin/nft','-j','list','ruleset']))['nftables']
    table=next((x['table'] for x in tables if x.get('table',{}).get('name')==NFT_TABLE and x['table'].get('family')=='inet'),None)
    same_boot=record.get('boot')==current_boot
    if table:
        if not same_boot:
            raise IsolationError('Runtime table survived a different boot; conflict')
        if modern:
            if table.get('comment')!=label:
                raise IsolationError('Guard ownership differs; refusing deletion')
        else:
            from ..daemon.diagnostics import guard_fingerprint
            actual=json.loads(execute(['/usr/sbin/nft','-j','list','table','inet',NFT_TABLE]))
            if guard_fingerprint(actual)!=record.get('guard_fingerprint'):
                raise IsolationError('Legacy guard identity changed')
        # Close egress even if later ownership/process validation refuses cleanup.
        try:
            engine.block()
        except IsolationError:
            # A damaged owned table may lack its set. An owned veth is severed
            # below before any attempt to delete/rebuild that table.
            pass
    if link:
        if not same_boot or link.get('linkinfo',{}).get('info_kind')!='veth':
            raise IsolationError('Veth type/boot conflict')
        temporary_link=modern and link['ifname']==staging_link(record)
        if modern and link.get('ifalias')!=label and not (temporary_link and not link.get('ifalias')):
            raise IsolationError('Veth ownership differs; refusing deletion')
        if record.get('veth_index') is not None and link['ifindex']!=record['veth_index']:
            raise IsolationError('Veth index changed')
        execute(['/usr/sbin/ip','link','set',link['ifname'],'down'])
    elif any(x['ifname']==PEER for x in links):
        raise IsolationError('Orphan peer without owned host veth; refusing adoption')
    bindings=[]
    for name in names:
        path=Path('/run/netns')/name
        if not path.exists():
            continue
        if not same_boot or path.is_symlink():
            raise IsolationError('Namespace boot/path conflict')
        # Only the publishing placeholder is not yet a namespace mount.
        if name==NS and not path.is_mount():
            if not modern or record.get('phase') not in {'creating','removing'} or path.stat().st_size!=0 or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o022:
                raise IsolationError('Unidentified namespace binding')
            bindings.append((name,False));continue
        inode=path.stat().st_ino
        if record.get('namespace_inode') is not None and inode!=record['namespace_inode']:
            raise IsolationError('Namespace inode changed')
        if name==NS and record.get('namespace_inode') is None:
            raise IsolationError('Published namespace lacks recorded inode')
        if execute(['/usr/sbin/ip','netns','pids',name]).strip():
            raise IsolationError('Close isolated processes before cleanup; guard remains closed')
        nslinks=json.loads(execute(['/usr/sbin/ip','-j','-d','-n',name,'link','show']))
        if any(x['ifname'] not in {'lo',PEER} for x in nslinks):
            raise IsolationError('Unexpected interface in namespace')
        bindings.append((name,True))
    rules=json.loads(execute(['/usr/sbin/ip','-j','-4','rule','show']))
    ours=[]
    for rule in rules:
        pref=rule.get('priority')
        if pref not in {100,101}:
            continue
        valid=rule.get('iif')==VETH and ((pref==100 and str(rule.get('table'))==TABLE) or (pref==101 and rule.get('action',rule.get('type'))=='unreachable'))
        if not same_boot or not valid:
            raise IsolationError('Reserved policy priority has a foreign rule')
        ours.append(pref)
    if len(set(ours))!=len(ours):
        raise IsolationError('Duplicate policy rules require diagnosis')
    ufw=record.get('ufw',[])
    if not isinstance(ufw,list) or len(ufw)>32:
        raise IsolationError('Invalid UFW ownership record')
    for name in ufw:
        interface_name(name)
    dns_dir=engine.namespace_root/NS
    if dns_dir.is_symlink() or (dns_dir.exists() and any(p.name not in {'resolv.conf','nsswitch.conf'} or p.is_symlink() or not p.is_file() for p in dns_dir.iterdir())):
        raise IsolationError('Unexpected per-namespace configuration; refusing cleanup')
    routes=json.loads(execute(['/usr/sbin/ip','-j','-4','route','show','table','all']))
    scoped=[x for x in routes if str(x.get('table'))==TABLE]
    if any(x.get('type')!='unreachable' and x.get('dev') not in ufw for x in scoped) or (scoped and not same_boot):
        raise IsolationError('Foreign route in reserved table')
    if validate_only:
        return
    # Every remaining destructive operation is idempotent after a crash.
    if link:
        execute(['/usr/sbin/ip','link','delete',link['ifname']])
    for name,mounted in bindings:
        if mounted:
            execute(['/usr/sbin/ip','netns','delete',name])
        else:
            (Path('/run/netns')/name).unlink(missing_ok=True)
    for pref in ours:
        execute(['/usr/sbin/ip','rule','delete','priority',str(pref),'iif',VETH,*(['lookup',TABLE] if pref==100 else ['unreachable'])])
    if scoped:
        execute(['/usr/sbin/ip','route','flush','table',TABLE])
    for name in ufw:
        execute(ufw_permission(name,delete=True))
    if table:
        execute(['/usr/sbin/nft','delete','table','inet',NFT_TABLE])
    if not keep_dns and dns_dir.exists():
        for path in dns_dir.iterdir():
            path.unlink()
        dns_dir.rmdir()
