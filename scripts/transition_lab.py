"""Private-VM IPv6 and established-flow tests, called only by kernel_lab.

No host configuration writes or captures on the owner's real interfaces. Packet
samples stay in memory; reports contain only case names/verdicts. The caller has
already entered private mount/net/PID namespaces and mounted private UFW files.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import select
import socket
import subprocess
import threading
import time
import uuid
from typing import Any

from vpn_app_isolation.common import APP, NFT_TABLE, NS, PEER, TABLE, VETH, run
from vpn_app_isolation.firewall.rules import guard_update, ufw_permission
from vpn_app_isolation.networking.discovery import Uplink

SERVER = '''import socket,threading,sys,time
sockets=[]
def tcp(s):
 def client(c):
  try:
   while True:
    data=c.recv(4096)
    if not data: break
    c.sendall(data)
  except OSError: pass
  finally: c.close()
 while True:
  c,a=s.accept();threading.Thread(target=client,args=(c,),daemon=True).start()
def udp(s):
 while True:
  data,address=s.recvfrom(4096);s.sendto(data,address)
for family,address in [(socket.AF_INET,"0.0.0.0"),(socket.AF_INET6,"::")]:
 s=socket.socket(family,socket.SOCK_STREAM);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
 if family==socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
 s.bind((address,18082));s.listen();sockets.append(s);threading.Thread(target=tcp,args=(s,),daemon=True).start()
 u=socket.socket(family,socket.SOCK_DGRAM)
 if family==socket.AF_INET6: u.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
 u.bind((address,18083));sockets.append(u);threading.Thread(target=udp,args=(u,),daemon=True).start()
print("READY",flush=True);time.sleep(300)
'''

CLIENT = '''import socket,sys,time
kind,token=sys.argv[1:];udp=kind=="udp"
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
s.settimeout(.6);s.connect(("198.51.100.1",18083 if udp else 18082))
print("READY",flush=True);buffer=b"";number=0
for command in sys.stdin:
 if command.strip()=="quit": break
 number+=1;data=(token+":"+str(number)).encode();deadline=time.monotonic()+.6
 try:
  s.sendall(data if udp else data+b"\\n")
  while True:
   s.settimeout(max(.001,deadline-time.monotonic()))
   if udp:
    got=s.recv(4096)
    if got==data: break
   else:
    if b"\\n" not in buffer:
     more=s.recv(4096)
     if not more: raise OSError("closed")
     buffer+=more;continue
    got,buffer=buffer.split(b"\\n",1)
    if got==data: break
   if time.monotonic()>=deadline: raise TimeoutError()
  print("OK",flush=True)
 except OSError: print("BLOCKED",flush=True)
s.close()
'''


def line(process: subprocess.Popen[bytes], timeout: float = 3) -> str:
    if not process.stdout or not select.select([process.stdout], [], [], timeout)[0]:
        raise RuntimeError('Lab subprocess failed to respond before deadline')
    value = process.stdout.readline().decode().strip()
    if not value:
        raise RuntimeError('Lab subprocess exited unexpectedly')
    return value


def stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream:
            stream.close()


class Controller:
    def __init__(self, kind: str, token: str):
        self.process = subprocess.Popen(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',CLIENT,kind,token],
                                        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
        try:
            if line(self.process) != 'READY':
                raise RuntimeError('Client failed to initialize')
        except BaseException:
            stop(self.process)
            raise

    def step(self) -> str:
        self.process.stdin.write(b'probe\n')
        self.process.stdin.flush()
        return line(self.process)

    def close(self) -> None:
        stop(self.process)


class PacketWatch:
    """Actual AF_PACKET capture on the synthetic VPN, not a mocked counter."""
    def __init__(self, control: bytes, app: bytes):
        self.socket = socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3))
        self.socket.bind(('lab-tun',0))
        self.socket.settimeout(.05)
        self.needles = (control,app)
        self.counts = [0,0]
        self.lock = threading.Lock()
        self.finished = threading.Event()
        self.thread = threading.Thread(target=self._read,daemon=True)
        self.thread.start()

    def _read(self) -> None:
        while not self.finished.is_set():
            try:
                packet = self.socket.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                for index,needle in enumerate(self.needles):
                    if needle in packet:
                        self.counts[index] += 1

    def snapshot(self) -> tuple[int,int]:
        with self.lock:
            return tuple(self.counts)

    def close(self) -> None:
        self.finished.set()
        self.socket.close()
        self.thread.join(timeout=1)


def ipv6_drops() -> int:
    value = json.loads(run(['/usr/sbin/nft','-j','list','table','inet',NFT_TABLE]))
    matches = []
    for item in value['nftables']:
        rule = item.get('rule',{})
        expr = rule.get('expr',[])
        v6 = any(x.get('match',{}).get('left') == {'meta':{'key':'nfproto'}}
                 and x['match'].get('right') in ('ipv6',10) for x in expr)
        incoming = any(x.get('match',{}).get('left') == {'meta':{'key':'iifname'}}
                       and x['match'].get('right') == VETH for x in expr)
        if rule.get('chain') == 'forward' and v6 and incoming:
            matches.append(sum(x['counter'].get('packets',0) for x in expr if 'counter' in x))
    if len(matches) != 1:
        raise RuntimeError('Cannot identify scoped IPv6 drop counter')
    return matches[0]


def setup_ipv6() -> None:
    run(['/usr/sbin/sysctl','-qw','net.ipv6.conf.all.disable_ipv6=0','net.ipv6.conf.default.disable_ipv6=0','net.ipv6.conf.all.forwarding=1'])
    for namespace in (NS,'lab-wan','lab-vpn'):
        run(['/usr/sbin/ip','netns','exec',namespace,'/usr/sbin/sysctl','-qw','net.ipv6.conf.all.disable_ipv6=0','net.ipv6.conf.default.disable_ipv6=0'])
    for namespace,device,address in [(None,VETH,'2001:db8:100::1/64'),(NS,PEER,'2001:db8:100::2/64'),
                                     (None,'lab-eth','2001:db8:200::2/64'),('lab-wan','wan-end','2001:db8:200::1/64')]:
        command = ['/usr/sbin/ip',*(['-n',namespace] if namespace else []),'-6','address','add',address,'dev',device,'nodad']
        run(command)
    run(['/usr/sbin/ip','-n',NS,'-6','route','add','default','via','2001:db8:100::1'])
    run(['/usr/sbin/ip','-n','lab-wan','-6','route','add','2001:db8:100::/64','via','2001:db8:200::2'])
    # Host INPUT intentionally blocks NDP from the app veth. Static neighbors
    # make these tests reach FORWARD and verify its IPv6 drop independently.
    host = json.loads(run(['/usr/sbin/ip','-j','link','show','dev',VETH]))[0]['address']
    app = json.loads(run(['/usr/sbin/ip','-n',NS,'-j','link','show','dev',PEER]))[0]['address']
    run(['/usr/sbin/ip','-n',NS,'-6','neigh','replace','2001:db8:100::1','lladdr',host,'nud','permanent','dev',PEER])
    run(['/usr/sbin/ip','-6','neigh','replace','2001:db8:100::2','lladdr',app,'nud','permanent','dev',VETH])


def run_checks(root: Path, uplink: Uplink, results: list[dict[str,Any]]) -> None:
    if os.geteuid()!=0 or os.getpid()!=1:
        raise RuntimeError('Private VM kernel lab only')
    def verdict(name: str, success: bool) -> None:
        item = {'name':name,'status':'PASS' if success else 'FAIL'}
        results.append(item)
        print(item,flush=True)
    servers = []
    clients = []
    watch = None
    forced = False
    token = 'vai-app-'+uuid.uuid4().hex
    control = 'vai-control-'+uuid.uuid4().hex
    try:
        setup_ipv6()
        run(['/usr/sbin/ip','-n','lab-vpn','address','add','198.51.100.1/32','dev','lo'])
        for namespace in ('lab-wan','lab-vpn'):
            process = subprocess.Popen(['/usr/sbin/ip','netns','exec',namespace,'/usr/bin/python3','-I','-c',SERVER],
                                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
            servers.append(process)
            if line(process) != 'READY':
                raise RuntimeError('Echo server initialization failed')
        watch = PacketWatch(control.encode(),token.encode())
        control_socket = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        try:
            control_socket.settimeout(1)
            control_socket.sendto(control.encode(),('203.0.113.1',18083))
            verdict('outside-namespace VPN endpoint positive control',control_socket.recv(4096)==control.encode())
        finally:
            control_socket.close()
        deadline = time.monotonic()+1
        while watch.snapshot()[0]==0 and time.monotonic()<deadline:
            time.sleep(.01)
        verdict('VPN packet capture positive control',watch.snapshot()[0]>0)
        from resolver_lab import run_dns_checks
        run_dns_checks(root,uplink,token,control,verdict)
        probe6 = '''import socket,sys
udp=sys.argv[1]=="udp";s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
s.settimeout(.6)
try:
 s.connect(("2001:db8:200::1",18083 if udp else 18082));s.sendall(b"ipv6-probe");data=s.recv(4096)
 sys.exit(0 if data==b"ipv6-probe" else 2)
except OSError: sys.exit(1)
'''
        direct = subprocess.run(['/usr/bin/python3','-I','-c',probe6,'tcp'],capture_output=True,timeout=3)
        verdict('IPv6 endpoint reachable outside isolated namespace',direct.returncode==0)
        for kind in ('tcp','udp'):
            before = ipv6_drops()
            probe = subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',probe6,kind],capture_output=True,timeout=3)
            verdict('IPv6 '+kind.upper()+' blocked with actual drop counter',probe.returncode==1 and ipv6_drops()>before)
        for kind in ('tcp','udp'):
            client = Controller(kind,token+'-'+kind)
            clients.append(client)
            verdict('established '+kind.upper()+' direct positive control',client.step()=='OK')
        run(['/usr/sbin/nft','-f','-'],data=guard_update(None))
        for kind,client in zip(('TCP','UDP'),clients):
            verdict('closed guard blocks established '+kind,client.step()=='BLOCKED')
        run(['/usr/sbin/ufw','reload'])
        for kind,client in zip(('TCP','UDP'),clients):
            verdict('UFW reload cannot reopen closed established '+kind,client.step()=='BLOCKED')
        run(['/usr/sbin/nft','-f','-'],data=guard_update(uplink))
        run(['/usr/sbin/ip','route','add','198.51.100.1/32','via','203.0.113.1','dev','lab-tun','table',TABLE])
        forced = True
        route = json.loads(run(['/usr/sbin/ip','-j','route','get','198.51.100.1','from',APP,'iif',VETH]))
        verdict('route transition selects synthetic VPN as test premise',bool(route and route[0].get('dev')=='lab-tun'))
        for kind,client in zip(('TCP','UDP'),clients):
            verdict('unknown VPN route blocks established '+kind,client.step()=='BLOCKED')
        run(['/usr/sbin/ufw','--force','disable'])
        for kind,client in zip(('TCP','UDP'),clients):
            verdict('UFW disable cannot leak established '+kind,client.step()=='BLOCKED')
        time.sleep(.1)
        verdict('zero isolated payload packets captured on synthetic VPN',watch.snapshot()[1]==0)
        run(['/usr/sbin/ip','route','delete','198.51.100.1/32','table',TABLE])
        forced = False
        run(['/usr/sbin/ufw','--force','enable'])
        run(ufw_permission('lab-eth'))
        for client in clients:
            client.close()
        clients.clear()
        for kind in ('tcp','udp'):
            client = Controller(kind,token+'-recovered-'+kind)
            clients.append(client)
            verdict('new '+kind.upper()+' session recovers on allowed uplink',client.step()=='OK')
    finally:
        for client in clients:
            client.close()
        if watch:
            watch.close()
        for server in servers:
            stop(server)
        if forced:
            run(['/usr/sbin/ip','route','delete','198.51.100.1/32','table',TABLE])
        # Caller still owns private UFW bind mounts; restore its expected state.
        run(['/usr/sbin/ufw','--force','enable'])
        run(ufw_permission('lab-eth'))
        run(['/usr/sbin/nft','-f','-'],data=guard_update(uplink))
