"""Real SIGKILL at every observed mutation boundary, in the private Engine lab."""
from __future__ import annotations

import json
import os
from pathlib import Path
import signal
from typing import Any, Callable
from unittest.mock import patch


def crash_checks(engine: Any, config: dict, packet: Callable[[],bool], verdict: Callable, root: Path) -> None:
    from vpn_app_isolation.common import NS, run, atomic_json, IsolationError
    from vpn_app_isolation.networking import engine as implementation
    count=0
    limit=None
    def event() -> None:
        nonlocal count
        count+=1
        if count==limit:
            os.kill(os.getpid(),signal.SIGKILL)
    def execute(command,**kwargs):
        result=run(command,**kwargs)
        if '-j' not in command and not (command[0].endswith('sysctl') and '-n' in command) and not (command[0].endswith('ufw') and command[1:] in [['status'],['show','added']]):
            event()
        return result
    def journal(*args,**kwargs):
        atomic_json(*args,**kwargs);event()
    original_writer=implementation.write_namespace_file
    def writer(*args,**kwargs):
        original_writer(*args,**kwargs);event()
    def operation(name):
        candidate=implementation.Engine(engine.state,execute,namespace_root=engine.namespace_root)
        with patch.object(implementation,'atomic_json',journal),patch.object(implementation,'write_namespace_file',writer):
            getattr(candidate,name)(config) if name!='remove' else candidate.remove()
    for operation_name in ['ensure','reconcile','remove']:
        engine.ensure(config)
        if operation_name=='remove': engine.reconcile(config)
        count=0
        if operation_name=='ensure':
            engine.remove()
            count=0
        operation(operation_name)
        boundaries=count
        engine.remove()
        verdict(f'{operation_name} mutation boundaries enumerated',boundaries>0)
        for boundary in range(1,boundaries+1):
            if operation_name!='ensure':
                engine.ensure(config)
                if operation_name=='remove': engine.reconcile(config)
            child=os.fork()
            if child==0:
                count=0;limit=boundary
                try:
                    operation(operation_name)
                except BaseException:
                    os._exit(91)
                os._exit(92)
            _,status=os.waitpid(child,0)
            killed=os.WIFSIGNALED(status) and os.WTERMSIG(status)==signal.SIGKILL
            # This is the actual fixed ExecStopPost command, not a Python mock.
            run(['/bin/sh',str(root/'systemd/block.sh')])
            present=Path('/run/netns',NS).exists()
            closed=not packet() if present and Path('/run/netns',NS).is_mount() else True
            if operation_name=='remove':
                engine.remove();engine.remove()
                recovered=not engine.marker.exists()
            else:
                engine.ensure(config)
                offline=not packet()
                engine.reconcile(config)
                recovered=offline and packet()
                engine.remove();engine.remove()
            verdict(f'SIGKILL {operation_name} boundary {boundary}: closed and retryable',killed and closed and recovered)
    # Corruption tests exercise the real fallback when the guard's set/rules are
    # missing; no broad firewall flush is involved.
    engine.ensure(config);engine.reconcile(config)
    record=engine.marker.read_text()
    run(['/usr/sbin/nft','flush','chain','inet','vai_guard','forward'])
    rejected=False
    try: engine.ensure(config)
    except IsolationError: rejected=True
    verdict('damaged guard quarantines tagged veth',rejected and not packet())
    engine.remove();engine.ensure(config);engine.reconcile(config)
    record=engine.marker.read_text()
    engine.marker.write_text('{broken-json')
    rejected=False
    try: engine.ensure(config)
    except ValueError: rejected=True
    verdict('corrupt journal quarantines tagged veth',rejected and not packet())
    engine.marker.write_text(record)
    engine.remove();engine.remove()
    # A foreign replacement must survive refusal unchanged.
    engine.ensure(config)
    run(['/usr/sbin/ip','link','set','vai-host','alias','foreign-admin-object'])
    rejected=False
    try: engine.remove()
    except IsolationError: rejected=True
    links=json.loads(run(['/usr/sbin/ip','-j','-d','link','show','dev','vai-host']))
    verdict('foreign veth alias refuses deletion',rejected and links[0]['ifalias']=='foreign-admin-object')
    token=json.loads(engine.marker.read_text())['token']
    run(['/usr/sbin/ip','link','set','vai-host','alias','vpn-app-isolation:'+token])
    engine.remove();engine.remove()

    engine.ensure(config)
    run(['/usr/sbin/ip','netns','add','foreign-recovery'])
    foreign_inode=Path('/run/netns/foreign-recovery').stat().st_ino
    run(['/usr/bin/mount','--bind','/run/netns/foreign-recovery','/run/netns/'+NS])
    rejected=False
    try: engine.remove()
    except IsolationError: rejected=True
    verdict('foreign namespace rebind survives refused cleanup',rejected and Path('/run/netns/'+NS).stat().st_ino==foreign_inode and Path('/run/netns/foreign-recovery').exists())
    run(['/usr/bin/umount','/run/netns/'+NS]);engine.remove();engine.remove()
    run(['/usr/sbin/ip','netns','delete','foreign-recovery'])
    engine.ensure(config)
    run(['/usr/sbin/ip','rule','add','priority','100','iif','lo','lookup','12345'])
    rejected=False
    try: engine.remove()
    except IsolationError: rejected=True
    rules=json.loads(run(['/usr/sbin/ip','-j','-4','rule','show']))
    verdict('foreign policy rule survives refused cleanup',rejected and any(x.get('priority')==100 and x.get('iif')=='lo' for x in rules))
    run(['/usr/sbin/ip','rule','delete','priority','100','iif','lo','lookup','12345'])
    engine.remove();engine.remove()
