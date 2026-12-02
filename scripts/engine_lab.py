#!/usr/bin/python3
"""Fresh Engine lifecycle in a second, disposable nested kernel lab.

Only physical discovery is injected (synthetic veth is intentionally not physical).
All Engine kernel/UFW operations are real. DNS files use a trusted temporary root;
resolver mounting itself is tested separately by resolver_lab. Never invoked on
its own against the working host.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch


def main() -> None:
    if os.geteuid()!=0 or os.getpid()!=1:
        raise SystemExit('Nested disposable namespace lab only')
    root = Path(sys.argv[1]).resolve()
    sys.path.insert(0,str(root/'src'))
    sys.path.insert(0,str(root/'scripts'))
    os.umask(0o077)  # Match the installed service and service.main exactly.
    from vpn_app_isolation.common import NS, VETH, IsolationError, atomic_json, run
    from vpn_app_isolation.daemon.diagnostics import inspect, namespace_diagnostics
    from vpn_app_isolation.networking.discovery import Uplink
    from vpn_app_isolation.networking.engine import Engine
    run(['/usr/bin/mount','--make-rprivate','/'])
    run(['/usr/bin/mount','-t','tmpfs','-o','mode=0755','tmpfs','/run'])
    run(['/usr/bin/mount','-t','tmpfs','-o','mode=0755','tmpfs','/var/lib'])
    run(['/usr/sbin/ip','link','set','lo','up'])
    run(['/usr/sbin/sysctl','-qw','net.ipv4.ip_forward=1'])
    run(['/usr/sbin/ip','netns','add','engine-wan'])
    run(['/usr/sbin/ip','-n','engine-wan','link','set','lo','up'])
    run(['/usr/sbin/ip','link','add','engine-eth','type','veth','peer','name','engine-peer'])
    run(['/usr/sbin/ip','link','set','engine-peer','netns','engine-wan'])
    run(['/usr/sbin/ip','address','add','192.0.2.2/24','dev','engine-eth'])
    run(['/usr/sbin/ip','link','set','engine-eth','up'])
    run(['/usr/sbin/ip','-n','engine-wan','address','add','192.0.2.1/24','dev','engine-peer'])
    run(['/usr/sbin/ip','-n','engine-wan','link','set','engine-peer','up'])
    run(['/usr/sbin/ip','route','add','unreachable','default'])
    index = json.loads(run(['/usr/sbin/ip','-j','link','show','dev','engine-eth']))[0]['ifindex']
    up = Uplink('engine-eth',index,'ethernet','192.0.2.2','192.0.2.0/24','192.0.2.1',100)
    config = {'schema':1,'dns':['9.9.9.9'],'interfaces':[],'prefer':'metric','log_level':'INFO'}
    results = []
    def verdict(name: str, value: bool) -> None:
        item = {'name':'Engine: '+name,'status':'PASS' if value else 'FAIL'}
        results.append(item);print(item,flush=True)
    def packet() -> bool:
        code = '''import socket,sys
try:
 s=socket.create_connection(("192.0.2.1",18080),.5);data=s.recv(128);sys.exit(0 if data==b"engine-direct" else 1)
except OSError: sys.exit(1)
'''
        return subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',code],capture_output=True,timeout=3).returncode==0
    server_code = '''import socket
s=socket.socket();s.bind(("0.0.0.0",18080));s.listen();print("READY",flush=True)
while True:
 c,a=s.accept();c.sendall(b"engine-direct");c.close()
'''
    server = subprocess.Popen(['/usr/sbin/ip','netns','exec','engine-wan','/usr/bin/python3','-I','-c',server_code],stdout=subprocess.PIPE)
    try:
        import select
        if not select.select([server.stdout],[],[],3)[0] or server.stdout.readline().strip()!=b'READY':
            raise RuntimeError('Engine gateway responder failed')
        with tempfile.TemporaryDirectory(prefix='vai-engine-') as directory:
            base = Path(directory)
            shutil.copytree('/etc/ufw',base/'ufw')
            shutil.copyfile('/etc/default/ufw',base/'defaults')
            run(['/usr/bin/mount','--bind',str(base/'ufw'),'/etc/ufw'])
            run(['/usr/bin/mount','--bind',str(base/'defaults'),'/etc/default/ufw'])
            try:
                run(['/usr/sbin/ufw','--force','enable'])
                run(['/usr/sbin/ufw','default','deny','routed'])
                before = run(['/usr/sbin/ip','-j','route','show','default','table','main'])
                host_v6 = run(['/usr/sbin/sysctl','-n','net.ipv6.conf.all.disable_ipv6'])
                with patch('vpn_app_isolation.networking.engine.discover',return_value=([up],[])):
                    engine = Engine(Path('/var/lib/vpn-app-isolation'),namespace_root=base/'netns-config')
                    engine.ensure(config)
                    record = json.loads(engine.marker.read_text())
                    verdict('fresh ensure records exact ready ownership',record['phase']=='ready' and record['namespace_inode']==Path('/run/netns/'+NS).stat().st_ino)
                    engine.reconcile(config)
                    verdict('first reconciliation passes full live inspector',inspect(engine,0)['state']=='ACTIVE')
                    verdict('first packet uses direct engine route',packet())
                    import pwd
                    user = next(user for user in pwd.getpwall() if 1000 <= user.pw_uid < 65534 and user.pw_gid!=0)
                    def source_entry(command,**kwargs):
                        # Substitute only the installed entrypoint wrapper with
                        # the same source main; pin/drop and ss/ip are real.
                        if command[4] != '/usr/bin/vai-enter':
                            raise RuntimeError('Unexpected diagnostic entrypoint')
                        code = 'import sys;sys.path.insert(0,'+repr(str(root/'src'))+');sys.argv=["vai-enter",*'+repr(command[5:])+'];from vpn_app_isolation.daemon.enter import main;main()'
                        return run([*command[:4],'/usr/bin/python3','-I','-c',code],**kwargs)
                    from resolver_lab import PRIVATE_SETUP
                    reader = 'from pathlib import Path;assert "nameserver 9.9.9.9" in Path("/etc/resolv.conf").read_text();assert "hosts: files dns" in Path("/etc/nsswitch.conf").read_text();print("READABLE")'
                    parameters = [str(root/'src'),user.pw_uid,user.pw_gid,record['namespace_inode'],
                        str(base/'netns-config'/NS/'resolv.conf'),str(base/'netns-config'/NS/'nsswitch.conf'),reader,'unused']
                    readable = subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',PRIVATE_SETUP,json.dumps(parameters)],capture_output=True,text=True,timeout=8)
                    verdict('daemon-umask DNS/NSS bindings readable after UID drop',readable.returncode==0 and readable.stdout.strip()=='READABLE')
                    observed = namespace_diagnostics(user.pw_uid,record['namespace_inode'],execute=source_entry)
                    verdict('namespace diagnostics run through pinned unprivileged entry',set(observed)=={'connections','routes6'})
                    verdict('host default route unchanged',before==run(['/usr/sbin/ip','-j','route','show','default','table','main']))
                    netcmd = ['/usr/sbin/ip', 'netns', 'exec', NS]
                    v6 = run([*netcmd, '/usr/sbin/sysctl', '-n', 'net.ipv6.conf.vai-app.disable_ipv6',
                              'net.ipv6.conf.lo.disable_ipv6', 'net.ipv6.conf.all.forwarding'])
                    verdict('IPv6 enabled only for namespace loopback', v6.split() == ['1', '0', '0'] and
                            host_v6 == run(['/usr/sbin/sysctl','-n','net.ipv6.conf.all.disable_ipv6']))
                    rpc = ('import socket; s=socket.socket(socket.AF_INET6); s.bind(("::1",0)); s.listen(); '
                           'c=socket.create_connection(s.getsockname()[:2]); p,_=s.accept(); '
                           'c.sendall(b"rpc"); assert p.recv(3)==b"rpc"')
                    run([*netcmd, '/usr/bin/python3', '-I', '-c', rpc])
                    verdict('private IPv6 loopback TCP RPC', True)
                    engine.block()
                    verdict('stop revocation blocks existing runtime',inspect(engine,0)['state']=='BLOCKED' and not packet())
                    restarted = Engine(Path('/var/lib/vpn-app-isolation'),namespace_root=base/'netns-config')
                    restarted.ensure(config);restarted.reconcile(config)
                    verdict('restart reuses exact namespace safely',inspect(restarted,0)['state']=='ACTIVE' and Path('/run/netns/'+NS).stat().st_ino==record['namespace_inode'] and packet())
                    run(['/usr/sbin/ufw','--force','disable'])
                    restarted.reconcile(config)
                    health = inspect(restarted, 0)
                    verdict('inactive UFW is normal and forces Engine closed',
                            health['state']=='BLOCKED' and health['ufw_state']=='INACTIVE' and not packet())
                    run(['/usr/sbin/ufw','--force','enable']);restarted.reconcile(config)
                    verdict('UFW restoration recovers Engine direct path',inspect(restarted,0)['state']=='ACTIVE' and packet())
                    changed = {**record,'veth_index':record['veth_index']+1000}
                    atomic_json(restarted.marker,changed)
                    rejected = False
                    try:
                        restarted.ensure(config)
                    except IsolationError:
                        rejected = True
                    verdict('restart rejects changed ownership before connectivity',rejected and inspect(restarted,0)['state']=='ERROR' and not packet())
                    latest=json.loads(restarted.marker.read_text())
                    atomic_json(restarted.marker,{**latest,**record,'ufw':['engine-eth'],'phase':'creating'})
                    rejected = False
                    try:
                        restarted.ensure(config)
                    except IsolationError:
                        rejected = True
                    verdict('journaled incomplete creation automatically recovers closed',not rejected and inspect(restarted,0)['state']=='BLOCKED' and not packet())
                    restarted.remove();restarted.remove()
                    verdict('repeated removal is idempotent',not restarted.marker.exists())
                    from crash_lab import crash_checks
                    crash_checks(restarted,config,packet,verdict,root)
                    from uplink_lab import uplink_checks
                    uplink_checks(restarted,config,verdict)
                    from ipc_lab import ipc_checks
                    ipc_checks(restarted,config,verdict,root)
                    run(['/usr/sbin/ip','route','add','10.0.0.0/8','via','192.0.2.1','dev','engine-eth'])
                    try:
                        routes_before=run(['/usr/sbin/ip','-j','route','show','table','main'])
                        rejected=False
                        try:restarted.ensure(config)
                        except IsolationError:rejected=True
                        verdict('remote private aggregate refuses subnet allocation without changing main routes',rejected and not restarted.marker.exists() and not Path('/run/netns/'+NS).exists() and routes_before==run(['/usr/sbin/ip','-j','route','show','table','main']))
                    finally:
                        run(['/usr/sbin/ip','route','delete','10.0.0.0/8','via','192.0.2.1','dev','engine-eth'])
                    run(['/usr/sbin/nft','-f','-'],data='create table inet vai_guard { comment "foreign-fixture"; }\nadd set inet vai_guard physical { type iface_index; elements = { 1 }; }\n')
                    try:
                        foreign=run(['/usr/sbin/nft','-j','list','table','inet','vai_guard'])
                        rejected=False
                        try:restarted.block()
                        except IsolationError:rejected=True
                        run(['/bin/sh',str(root/'systemd/block.sh')])
                        verdict('unconfigured engine and stop hook preserve foreign reserved firewall',rejected and foreign==run(['/usr/sbin/nft','-j','list','table','inet','vai_guard']))
                    finally:
                        run(['/usr/sbin/nft','delete','table','inet','vai_guard'])
            finally:
                run(['/usr/bin/umount','/etc/default/ufw'])
                run(['/usr/bin/umount','/etc/ufw'])
        if any(item['status']=='FAIL' for item in results):
            raise SystemExit(1)
    finally:
        server.terminate();server.wait(timeout=3);server.stdout.close()


if __name__=='__main__':
    main()
