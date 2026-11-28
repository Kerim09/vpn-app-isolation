"""Real virtual uplink changes; only hardware/NM classification is a fixture."""
from __future__ import annotations
import json
import fcntl
import os
import socket
import stat
import struct
from pathlib import Path
import select
import subprocess
from unittest.mock import patch


def uplink_checks(engine,config,verdict):
    from vpn_app_isolation.common import NS,APP,TABLE,IsolationError,run
    from vpn_app_isolation.networking import discovery
    engine.ensure(config);engine.reconcile(config)
    original_physical=discovery.physical
    servers=[]
    try:
        for namespace,host,peer,prefix,gateway in [('engine-wifi','test-wifi','wifi-peer','192.0.3.2/24','192.0.3.1'),('engine-vpn','novel-vpn','vpn-peer','203.0.113.2/24','203.0.113.1')]:
            run(['/usr/sbin/ip','netns','add',namespace]);run(['/usr/sbin/ip','-n',namespace,'link','set','lo','up'])
            run(['/usr/sbin/ip','link','add',host,'type','veth','peer','name',peer]);run(['/usr/sbin/ip','link','set',peer,'netns',namespace])
            run(['/usr/sbin/ip','address','add',prefix,'dev',host]);run(['/usr/sbin/ip','link','set',host,'up'])
            run(['/usr/sbin/ip','-n',namespace,'address','add',gateway+'/24','dev',peer]);run(['/usr/sbin/ip','-n',namespace,'link','set',peer,'up'])
            endpoint='198.51.100.20' if namespace=='engine-wifi' else '198.51.100.9'
            run(['/usr/sbin/ip','-n',namespace,'address','add',endpoint+'/32','dev','lo'])
            code='import socket;s=socket.socket();s.bind(("0.0.0.0",18080));s.listen();print("READY",flush=True)\nwhile True:\n c,a=s.accept();c.sendall(b"UPLINK");c.close()'
            process=subprocess.Popen(['/usr/sbin/ip','netns','exec',namespace,'/usr/bin/python3','-I','-c',code],stdout=subprocess.PIPE)
            servers.append(process)
            if not select.select([process.stdout],[],[],3)[0] or process.stdout.readline().strip()!=b'READY': raise RuntimeError('Uplink peer startup')
        # The unknown VPN interface was born after Engine.ensure established the
        # guard, not pre-enumerated in its rules. Production classifier rejects it.
        verdict('new unknown virtual VPN rejected by real hardware classifier',not original_physical('novel-vpn','ethernet'))
        run(['/usr/sbin/ip','-n','engine-wan','address','add','198.51.100.20/32','dev','lo'])
        run(['/usr/sbin/ip','route','delete','unreachable','default'])
        run(['/usr/sbin/ip','route','add','default','via','192.0.2.1','dev','engine-eth','metric','100'])
        run(['/usr/sbin/ip','route','add','default','via','192.0.3.1','dev','test-wifi','metric','200'])
        run(['/usr/sbin/ip','route','add','default','via','203.0.113.1','dev','novel-vpn','metric','1'])
        def packet(address,inside=True):
            code='import socket,sys\ntry:\n s=socket.create_connection(('+repr(address)+',18080),.4);d=s.recv(128);sys.exit(0 if d in [b"UPLINK",b"engine-direct"] else 1)\nexcept OSError:sys.exit(1)'
            prefix=['/usr/sbin/ip','netns','exec',NS] if inside else []
            return subprocess.run([*prefix,'/usr/bin/python3','-I','-c',code],capture_output=True,timeout=3).returncode==0
        def observation(command,**kwargs):
            if command[0]=='/usr/bin/nmcli':return 'engine-eth:ethernet:connected\ntest-wifi:wifi:connected\nnovel-vpn:tun:connected\n'
            return run(command,**kwargs)
        def physical_fixture(name,kind):
            return (name,kind) in {('engine-eth','ethernet'),('test-wifi','wifi')}
        with patch.object(discovery,'run',side_effect=observation),patch.object(discovery,'physical',side_effect=physical_fixture),patch('vpn_app_isolation.networking.engine.discover',side_effect=discovery.discover):
            verdict('new VPN endpoint reachable from unchanged host routing',packet('198.51.100.9',False))
            engine.reconcile(config)
            verdict('Ethernet selected by real route metrics despite VPN default',engine.active.name=='engine-eth' and packet('198.51.100.20'))
            selected,unknown=discovery.discover(config)
            verdict('new unknown VPN observed and excluded', 'novel-vpn' in unknown and all(x.name!='novel-vpn' for x in selected))
            def drops():
                rules=json.loads(run(['/usr/sbin/nft','-j','list','table','inet','vai_guard']))['nftables']
                return sum(e['counter']['packets'] for x in rules if 'rule' in x and x['rule'].get('chain')=='forward' and any('drop' in y for y in x['rule'].get('expr',[])) for e in x['rule']['expr'] if 'counter' in e)
            before_drop=drops()
            run(['/usr/sbin/ip','route','add','198.51.100.9/32','via','203.0.113.1','dev','novel-vpn','table',TABLE])
            verdict('actual guard denies forced egress through newly born VPN with drop counter',not packet('198.51.100.9') and drops()>before_drop)
            engine.reconcile(config)
            # An actual kernel TUN device, not a veth merely named as a VPN.
            # Its character node lives in private /run; closing the fd removes
            # the nonpersistent interface. Raw frames stay only in memory.
            node=Path('/run/vai-test-tun-device');tun_fd=None
            try:
                os.mknod(node,stat.S_IFCHR|0o600,os.makedev(10,200))
                tun_fd=os.open(node,os.O_RDWR|os.O_NONBLOCK)
                fcntl.ioctl(tun_fd,0x400454ca,struct.pack('16sH22x',b'new-vpn-tun',0x0001|0x1000))
                run(['/usr/sbin/sysctl','-qw','net.ipv6.conf.new-vpn-tun.disable_ipv6=1'])
                run(['/usr/sbin/ip','address','add','203.0.114.2/32','dev','new-vpn-tun'])
                run(['/usr/sbin/ip','link','set','new-vpn-tun','up'])
                run(['/usr/sbin/ip','route','add','198.51.100.31/32','dev','new-vpn-tun'])
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as control:
                    control.sendto(b'vai-real-tun-outside-control',('198.51.100.31',19000))
                frame=os.read(tun_fd,65535) if select.select([tun_fd],[],[],1)[0] else b''
                kind=json.loads(run(['/usr/sbin/ip','-j','-d','link','show','dev','new-vpn-tun']))[0]['linkinfo']['info_kind']
                verdict('real newly created TUN carries outside positive control',kind=='tun' and b'vai-real-tun-outside-control' in frame and not original_physical('new-vpn-tun','ethernet'))
                run(['/usr/sbin/ip','route','add','198.51.100.31/32','dev','new-vpn-tun','table',TABLE])
                route=json.loads(run(['/usr/sbin/ip','-j','route','get','198.51.100.31','from',APP,'iif','vai-host']))
                before=drops()
                code='import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b"vai-real-tun-isolated-payload",("198.51.100.31",19000))'
                run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',code])
                captured=os.read(tun_fd,65535) if select.select([tun_fd],[],[],.4)[0] else b''
                verdict('real unknown TUN receives no isolated frame with actual guard drop',route[0]['dev']=='new-vpn-tun' and drops()>before and not captured)
            finally:
                if tun_fd is not None:os.close(tun_fd)
                node.unlink(missing_ok=True)
                engine.reconcile(config)
            run(['/usr/sbin/ip','link','set','engine-eth','down']);engine.reconcile(config)
            verdict('Ethernet loss switches real data path to conditional Wi-Fi',engine.active.name=='test-wifi' and packet('198.51.100.20'))
            run(['/usr/sbin/ip','link','set','engine-eth','up']);run(['/usr/sbin/ip','route','replace','default','via','192.0.2.1','dev','engine-eth','metric','100']);engine.reconcile(config)
            verdict('Ethernet return restores lower-metric data path',engine.active.name=='engine-eth' and packet('198.51.100.20'))
            engine.reconcile({**config,'prefer':'wifi'})
            verdict('user Wi-Fi preference overrides real metrics',engine.active.name=='test-wifi' and packet('198.51.100.20'))
            run(['/usr/sbin/ip','address','delete','192.0.2.2/24','dev','engine-eth']);run(['/usr/sbin/ip','address','add','192.0.2.22/24','dev','engine-eth'])
            run(['/usr/sbin/ip','-n','engine-wan','address','add','192.0.2.254/24','dev','engine-peer'])
            run(['/usr/sbin/ip','route','replace','default','via','192.0.2.254','dev','engine-eth','metric','100']);engine.reconcile(config)
            verdict('address and gateway renewal reconciles real kernel routes',engine.active.address=='192.0.2.22' and engine.active.gateway=='192.0.2.254' and packet('198.51.100.20'))
            run(['/usr/sbin/ip','link','set','engine-eth','down']);run(['/usr/sbin/ip','link','set','test-wifi','down']);engine.reconcile(config)
            verdict('loss of both simulated physical links cannot use live VPN',engine.active is None and not packet('198.51.100.9') and not packet('198.51.100.20'))
            run(['/usr/sbin/ip','link','set','test-wifi','up']);run(['/usr/sbin/ip','route','replace','default','via','192.0.3.1','dev','test-wifi','metric','200']);engine.reconcile(config)
            verdict('conditional Wi-Fi recovery restores direct packets',engine.active.name=='test-wifi' and packet('198.51.100.20'))
        engine.remove();engine.remove()
    finally:
        for process in servers:process.terminate();process.wait(timeout=3);process.stdout.close()
        for name in ['test-wifi','novel-vpn']:
            run(['/usr/sbin/ip','link','delete',name])
        for name in ['engine-wifi','engine-vpn']:run(['/usr/sbin/ip','netns','delete',name])
        run(['/usr/sbin/ip','link','set','engine-eth','up'])
        defaults=json.loads(run(['/usr/sbin/ip','-j','route','show','default']))
        if any(r.get('dev')=='engine-eth' and r.get('metric')==100 for r in defaults):
            run(['/usr/sbin/ip','route','delete','default','dev','engine-eth','metric','100'])
        run(['/usr/sbin/ip','address','delete','192.0.2.22/24','dev','engine-eth']);run(['/usr/sbin/ip','address','add','192.0.2.2/24','dev','engine-eth'])
        run(['/usr/sbin/ip','-n','engine-wan','address','delete','192.0.2.254/24','dev','engine-peer'])
        run(['/usr/sbin/ip','-n','engine-wan','address','delete','198.51.100.20/32','dev','lo'])
        run(['/usr/sbin/ip','route','replace','unreachable','default'])
