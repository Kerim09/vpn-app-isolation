#!/usr/bin/python3
"""Synthetic kernel integration lab. Uses private UFW files; does NOT certify physical NM or MAX."""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def main() -> None:
    root = Path(sys.argv[1]).resolve()
    sys.path.insert(0,str(root/'src'))
    sys.path.insert(0,str(root/'scripts'))
    from vpn_app_isolation.common import APP, HOST, NS, TABLE, VETH, run
    from vpn_app_isolation.firewall.rules import guard_create, guard_update, ufw_permission
    from vpn_app_isolation.networking.discovery import Uplink
    if os.geteuid() != 0 or os.getpid() != 1:
        raise SystemExit('Must run under vm-kernel-test.sh with PID/mount/net isolation')
    run(['/usr/bin/mount','--make-rprivate','/'])
    run(['/usr/bin/mount','-t','tmpfs','-o','mode=0755','tmpfs','/run'])
    run(['/usr/sbin/ip','link','set','lo','up'])
    run(['/usr/sbin/sysctl','-qw','net.ipv4.ip_forward=1'])
    run(['/usr/sbin/nft','-c','-f','-'],data=guard_create())
    run(['/usr/sbin/nft','-f','-'],data=guard_create())
    for name in [NS,'lab-wan','lab-vpn']:
        run(['/usr/sbin/ip','netns','add',name])
        run(['/usr/sbin/ip','-n',name,'link','set','lo','up'])
    for host,peer,namespace,local,remote in [
        (VETH,'vai-app',NS,HOST+'/30',APP+'/30'),
        ('lab-eth','wan-end','lab-wan','198.51.100.2/24','198.51.100.1/24'),
        ('lab-tun','vpn-end','lab-vpn','203.0.113.2/24','203.0.113.1/24')]:
        run(['/usr/sbin/ip','link','add',host,'type','veth','peer','name',peer])
        run(['/usr/sbin/ip','link','set',peer,'netns',namespace])
        run(['/usr/sbin/ip','address','add',local,'dev',host])
        run(['/usr/sbin/ip','link','set',host,'up'])
        run(['/usr/sbin/ip','-n',namespace,'address','add',remote,'dev',peer])
        run(['/usr/sbin/ip','-n',namespace,'link','set',peer,'up'])
    run(['/usr/sbin/ip','-n',NS,'route','add','default','via',HOST])
    run(['/usr/sbin/ip','route','add','default','via','203.0.113.1','dev','lab-tun'])
    run(['/usr/sbin/ip','rule','add','pref','100','iif',VETH,'lookup',TABLE])
    run(['/usr/sbin/ip','rule','add','pref','101','iif',VETH,'unreachable'])
    run(['/usr/sbin/ip','route','add','unreachable','default','table',TABLE,'metric','32767'])
    run(['/usr/sbin/ip','route','add','198.51.100.0/24','dev','lab-eth','table',TABLE])
    run(['/usr/sbin/ip','route','add','default','via','198.51.100.1','dev','lab-eth','table',TABLE,'metric','100'])
    index = int(json.loads(run(['/usr/sbin/ip','-j','link','show','dev','lab-eth']))[0]['ifindex'])
    up = Uplink('lab-eth',index,'ethernet','198.51.100.2','198.51.100.0/24','198.51.100.1',100)
    server = '''import socket,threading,time
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",18080));s.listen()
def tcp():
 while True:
  c,a=s.accept();c.sendall(b"direct");c.close()
def udp():
 u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);u.bind(("0.0.0.0",53))
 while True:
  d,a=u.recvfrom(2048);u.sendto(d,a)
threading.Thread(target=tcp,daemon=True).start();threading.Thread(target=udp,daemon=True).start();time.sleep(120)
'''
    servers = [subprocess.Popen(['/usr/sbin/ip','netns','exec',ns,'/usr/bin/python3','-I','-c',server],stdout=subprocess.DEVNULL) for ns in ['lab-wan','lab-vpn']]
    time.sleep(0.3)
    results = []
    def probe(label: str, *, allowed: bool, udp: bool = False, destination: str = '198.51.100.1') -> None:
        code = f'''import socket,sys
s=socket.socket(socket.AF_INET,{'socket.SOCK_DGRAM' if udp else 'socket.SOCK_STREAM'});s.settimeout(.6)
try:
 s.connect(({destination!r},{53 if udp else 18080}));{'s.send(b"dns-probe")' if udp else ''}
 data=s.recv(128);sys.exit(0 if data else 1)
except OSError: sys.exit(1)
'''
        proc = subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',code],capture_output=True)
        success = (proc.returncode == 0) == allowed
        results.append({'name':label,'status':'PASS' if success else 'FAIL'})
        print(results[-1],flush=True)
    try:
        probe('empty allow set blocks TCP',allowed=False)
        run(['/usr/sbin/nft','-f','-'],data=guard_update(up))
        probe('direct TCP despite host VPN default',allowed=True)
        probe('direct UDP port 53 transport',allowed=True,udp=True)
        # Real netlink JSON/routing inspector; ONLY UFW status is stubbed because
        # this private topology deliberately does not touch /etc/ufw.
        import tempfile
        from vpn_app_isolation.networking.engine import Engine
        from vpn_app_isolation.networking.identity import runtime_identity
        from vpn_app_isolation.daemon.diagnostics import guard_fingerprint, inspect
        with tempfile.TemporaryDirectory(prefix='vai-inspector-') as state:
            engine = Engine(Path(state))
            engine.active = up
            guard = json.loads(run(['/usr/sbin/nft','-j','list','table','inet','vai_guard']))
            engine.marker.write_text(json.dumps({'schema':1,'phase':'ready','guard_fingerprint':guard_fingerprint(guard),**runtime_identity()}))
            def inspector_execute(args,**kwargs):
                if args == ['/usr/sbin/ufw','status']:
                    return 'Status: active'  # Explicit simulation boundary.
                return run(args,**kwargs)
            health = inspect(engine,0,execute=inspector_execute)
            verified = health['state']=='ACTIVE'
            results.append({'name':'runtime route/guard JSON inspector (UFW status stubbed)','status':'PASS' if verified else 'FAIL'})
            print(results[-1],flush=True)
            if not verified:
                print({'checks':health['checks'],'error':health['error']},flush=True)
            from vpn_app_isolation.common import IsolationError
            def failed_route(args,**kwargs):
                if 'route' in args and 'get' in args:
                    raise IsolationError('Injected route inspection failure')
                return inspector_execute(args,**kwargs)
            failed = inspect(engine,0,execute=failed_route)
            results.append({'name':'failed final route query reports ERROR','status':'PASS' if failed['state']=='ERROR' and not failed['checks']['route'] else 'FAIL'})
            print(results[-1],flush=True)
        probe('unknown VPN destination through allowed physical route has no server',allowed=False,destination='203.0.113.1')
        # Deliberately select the forbidden interface in owned table. Guard must drop.
        run(['/usr/sbin/ip','route','add','203.0.113.0/24','dev','lab-tun','table',TABLE])
        probe('forbidden egress guard',allowed=False,destination='203.0.113.1')
        # Real UFW lifecycle, with config copied and bind-mounted privately.
        # Never let UFW write the runner's original /etc/ufw or /etc/default/ufw.
        import shutil
        with tempfile.TemporaryDirectory(prefix='vai-ufw-') as directory:
            private = Path(directory)
            shutil.copytree('/etc/ufw',private/'ufw')
            shutil.copyfile('/etc/default/ufw',private/'defaults')
            run(['/usr/bin/mount','--bind',str(private/'ufw'),'/etc/ufw'])
            run(['/usr/bin/mount','--bind',str(private/'defaults'),'/etc/default/ufw'])
            try:
                run(['/usr/sbin/ufw','--force','enable'])
                run(['/usr/sbin/ufw','default','deny','routed'])
                probe('UFW denies without owned route grant',allowed=False)
                run(ufw_permission('lab-eth'))
                run(ufw_permission('lab-eth'))  # Native idempotence.
                added = run(['/usr/sbin/ufw','show','added'])
                unique = sum('vpn-app-isolation' in line for line in added.splitlines()) == 1
                results.append({'name':'UFW owned grant is idempotent','status':'PASS' if unique else 'FAIL'})
                print(results[-1],flush=True)
                probe('UFW owned route grant allows direct TCP',allowed=True)
                from transition_lab import run_checks
                run_checks(root,up,results)
                run(ufw_permission('lab-eth',delete=True))
                probe('UFW exact owned grant removal',allowed=False)
                run(ufw_permission('lab-eth'))
                before = guard_fingerprint(json.loads(run(['/usr/sbin/nft','-j','list','table','inet','vai_guard'])))
                run(['/usr/sbin/ufw','reload'])
                after = guard_fingerprint(json.loads(run(['/usr/sbin/nft','-j','list','table','inet','vai_guard'])))
                results.append({'name':'UFW reload retains independent guard','status':'PASS' if before==after else 'FAIL'})
                print(results[-1],flush=True)
                probe('UFW reload preserves direct TCP',allowed=True)
                probe('UFW reload cannot allow forbidden VPN',allowed=False,destination='203.0.113.1')
                run(['/usr/sbin/ufw','--force','disable'])
                probe('UFW disable cannot allow forbidden VPN',allowed=False,destination='203.0.113.1')
            finally:
                run(['/usr/bin/umount','/etc/default/ufw'])
                run(['/usr/bin/umount','/etc/ufw'])
        run(['/usr/sbin/nft','-f','-'],data=guard_update(None))
        probe('guard revoke blocks TCP',allowed=False)
        probe('guard revoke blocks UDP',allowed=False,udp=True)
        run(['/usr/sbin/ip','route','delete','default','table',TABLE,'metric','100'])
        # Remove the connected test-server prefix as a real no-uplink
        # reconciliation does; otherwise that direct /24 legitimately stays reachable.
        run(['/usr/sbin/ip','route','delete','198.51.100.0/24','table',TABLE])
        run(['/usr/sbin/ip','route','delete','203.0.113.0/24','table',TABLE])
        run(['/usr/sbin/nft','-f','-'],data=guard_update(up))
        probe('unreachable default prevents main fallback',allowed=False)
        # Force rule 100 table to be empty; terminal rule 101 still blocks.
        run(['/usr/sbin/ip','route','flush','table',TABLE])
        probe('terminal policy prevents empty table fallback',allowed=False)
        # Credential and known Unix broker isolation on the same disposable runner.
        import pwd
        import socket
        import stat
        from vpn_app_isolation.daemon.enter import expected_prefix
        users = [u for u in pwd.getpwall() if 1000 <= u.pw_uid < 65534]
        if not users:
            raise RuntimeError('No regular VM user for credential test')
        user = users[0]
        Path('/run/dbus').mkdir(exist_ok=True)
        broker = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        broker.bind('/run/dbus/system_bus_socket')
        Path('/run/dbus/system_bus_socket').chmod(0o777)  # Make denial depend on the mask, not filesystem permissions.
        broker.listen()
        probe_code = '''import os,socket,sys
status=dict(line.split(":",1) for line in open("/proc/self/status") if ":" in line)
assert all(int(status[k].strip(),16)==0 for k in ["CapInh","CapPrm","CapEff","CapBnd","CapAmb"])
assert status["NoNewPrivs"].strip()=="1"
assert os.getuid()!=0 and os.getgid()!=0 and os.getgroups()==[]
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
try:
 s.connect("/run/dbus/system_bus_socket");sys.exit(1)
except OSError: pass
'''
        expected_inode = Path('/run/netns/'+NS).stat().st_ino
        arguments = [str(user.pw_uid),f'--namespace-inode={expected_inode}',*expected_prefix(user.pw_uid,user.pw_gid),'/usr/bin/python3','-I','-c',probe_code]
        enter_code = 'import sys;sys.path.insert(0,'+repr(str(root/'src'))+');sys.argv=["vai-enter",*'+repr(arguments)+'];from vpn_app_isolation.daemon.enter import main;main()'
        child = subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',enter_code],capture_output=True,text=True)
        isolated = child.returncode == 0 and stat.S_ISSOCK(Path('/run/dbus/system_bus_socket').stat().st_mode)
        results.append({'name':'permanent credentials/capabilities drop and private broker mask','status':'PASS' if isolated else 'FAIL'})
        print(results[-1],flush=True)
        if not isolated:
            print(child.stderr,flush=True)
        broker.close()
        # Rebind only the lab's named namespace to a different namespace. The
        # child must reject the stale verified inode before any application exec.
        run(['/usr/sbin/ip','netns','add','lab-replacement'])
        run(['/usr/bin/mount','--bind','/run/netns/lab-replacement','/run/netns/'+NS])
        try:
            wrong = subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',enter_code],capture_output=True,text=True)
            denied = wrong.returncode != 0 and 'Namespace identity changed' in wrong.stderr
            results.append({'name':'rebound namespace rejected by privileged child','status':'PASS' if denied else 'FAIL'})
            print(results[-1],flush=True)
        finally:
            run(['/usr/bin/umount','/run/netns/'+NS])
        restored = Path('/run/netns/'+NS).stat().st_ino == expected_inode
        results.append({'name':'original namespace binding restored after race test','status':'PASS' if restored else 'FAIL'})
        print(results[-1],flush=True)
        nested = subprocess.run(['/usr/bin/unshare','--mount','--net','--pid','--fork','--mount-proc',
            '/usr/bin/python3','-I',str(root/'scripts/engine_lab.py'),str(root)],capture_output=True,text=True,timeout=420)
        nested_cases = []
        for output in nested.stdout.splitlines():
            if output.startswith("{'name':"):
                case = ast.literal_eval(output);nested_cases.append(case);results.append(case);print(case,flush=True)
        if nested.returncode or not nested_cases:
            print(nested.stderr,flush=True)
            results.append({'name':'fresh Engine lifecycle completed','status':'FAIL'})
            print(results[-1],flush=True)
        print(json.dumps({'type':'synthetic-kernel-lab' ,'checks':results,'ufw':'private synthetic topology only','MAX':'NOT RUN','physical_hardware':'NOT RUN'},indent=2))
        if any(item['status']=='FAIL' for item in results):
            raise SystemExit(1)
    finally:
        for process in servers:
            process.terminate()
            process.wait(timeout=3)
        # Entire private network/mount namespace is destroyed by process exit.


if __name__ == '__main__':
    main()
