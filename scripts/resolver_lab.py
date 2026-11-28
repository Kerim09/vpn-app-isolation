"""Actual libc DNS through per-child private resolver mounts in the VM lab.

DNS endpoints are controlled peers in private namespaces. No query can leave the
lab. The test exercises real getaddrinfo and broker masks after credential drop;
it does not certify NetworkManager DNS updates or the complete daemon lifecycle.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import select
import socket
import struct
import subprocess
import tempfile
from typing import Callable

from vpn_app_isolation.common import NS, TABLE, run
from vpn_app_isolation.daemon.enter import expected_prefix
from vpn_app_isolation.firewall.rules import guard_update
from vpn_app_isolation.networking.discovery import Uplink
from transition_lab import line, stop

DNS_SERVER = '''import socket,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("0.0.0.0",5454))
print("READY",flush=True)
while True:
 data,peer=s.recvfrom(4096)
 try:
  if len(data)<17 or struct.unpack("!H",data[4:6])[0]!=1: continue
  offset=12;labels=[]
  while data[offset]:
   size=data[offset]
   if size>63: raise ValueError()
   labels.append(data[offset+1:offset+size+1]);offset+=size+1
  offset+=1;kind,cls=struct.unpack("!HH",data[offset:offset+4]);end=offset+4
  if not labels or labels[-1].lower()!=b"invalid" or cls!=1: continue
  answer=b"\\xc0\\x0c"+struct.pack("!HHIH",1,1,0,4)+socket.inet_aton("198.51.100.42") if kind==1 else b""
  header=data[:2]+struct.pack("!HHHHH",0x8180,1,1 if answer else 0,0,0)
  s.sendto(header+data[12:end]+answer,peer);print("QUERY",flush=True)
 except (ValueError,IndexError,struct.error): continue
'''

DNS_PROBE = '''import socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
try:
 s.connect("/run/systemd/resolve/io.systemd.Resolve");print("BROKER_BYPASS",flush=True);sys.exit(2)
except OSError: pass
finally: s.close()
try:
 values=socket.getaddrinfo(sys.argv[1],None,socket.AF_INET,socket.SOCK_STREAM)
 assert {value[4][0] for value in values}=={"198.51.100.42"}
 print("RESOLVED",flush=True)
except socket.gaierror: print("BLOCKED",flush=True)
'''

PRIVATE_SETUP = '''import ctypes,json,os,sys
from pathlib import Path
source,uid,gid,inode,resolver,nss,program,name=json.loads(sys.argv[1])
libc=ctypes.CDLL(None,use_errno=True)
if libc.unshare(0x20000)!=0 or libc.mount(None,b"/",None,16384|(1<<18),None)!=0: raise SystemExit("Private resolver mount setup failed")
# /run is already a private tmpfs owned by the outer lab. A system resolv.conf
# symlink can point at a now-absent /run target; create only that private target.
p=Path("/etc/resolv.conf")
if p.is_symlink() and not p.exists():
 target=p.resolve()
 if not target.is_relative_to("/run"): raise SystemExit("Unexpected resolver symlink")
 target.parent.mkdir(parents=True,exist_ok=True)
 for parent in target.parents:
  if parent==Path("/run"): break
  parent.chmod(0o755)  # Emulate public resolved runtime directories under umask 0077.
 target.touch(mode=0o644);target.chmod(0o644)
for original,target in [(resolver,"/etc/resolv.conf"),(nss,"/etc/nsswitch.conf")]:
 if libc.mount(os.fsencode(original),os.fsencode(target),None,4096,None)!=0: raise SystemExit("Resolver bind mount failed")
sys.path.insert(0,source)
from vpn_app_isolation.daemon.enter import main,expected_prefix
sys.argv=["vai-enter",str(uid),"--namespace-inode="+str(inode),*expected_prefix(uid,gid),"/usr/bin/python3","-I","-c",program,name]
main()
'''


def run_dns_checks(root: Path, uplink: Uplink, token: str, control: str,
                   verdict: Callable[[str,bool],None]) -> None:
    if os.geteuid()!=0 or os.getpid()!=1:
        raise RuntimeError('Private VM resolver test only')
    users = [user for user in pwd.getpwall() if 1000 <= user.pw_uid < 65534 and user.pw_gid!=0]
    if not users:
        raise RuntimeError('No regular test user')
    user = users[0]
    servers = []
    forced = False
    broker = None
    broker_path = Path('/run/systemd/resolve/io.systemd.Resolve')
    try:
        for namespace in ('lab-wan','lab-vpn'):
            run(['/usr/sbin/ip','-n',namespace,'address','add','9.9.9.9/32','dev','lo'])
            commands = '''add table ip lab_dns
add chain ip lab_dns prerouting { type nat hook prerouting priority -100; policy accept; }
add rule ip lab_dns prerouting ip daddr 9.9.9.9 udp dport 53 redirect to :5454
'''
            run(['/usr/sbin/ip','netns','exec',namespace,'/usr/sbin/nft','-f','-'],data=commands)
            process = subprocess.Popen(['/usr/sbin/ip','netns','exec',namespace,'/usr/bin/python3','-I','-c',DNS_SERVER],
                                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
            servers.append(process)
            if line(process)!='READY':
                raise RuntimeError('Controlled DNS responder failed')
        # Prove the synthetic VPN DNS endpoint is functional. This unisolated
        # control follows the unchanged main-table default through lab-tun.
        name = control+'.invalid'
        question = b''.join(bytes([len(label)])+label.encode() for label in name.split('.'))+b'\0'+struct.pack('!HH',1,1)
        packet = struct.pack('!HHHHHH',0x1234,0x0100,1,0,0,0)+question
        route = json.loads(run(['/usr/sbin/ip','-j','route','get','9.9.9.9']))
        query = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        try:
            query.settimeout(2)
            query.sendto(packet,('9.9.9.9',53))
            reply = query.recv(4096)
            control_ok = reply[:2]==packet[:2] and reply.endswith(socket.inet_aton('198.51.100.42'))
        finally:
            query.close()
        verdict('outside DNS follows unchanged host VPN default',control_ok and route[0].get('dev')=='lab-tun' and line(servers[1])=='QUERY')
        broker_path.parent.mkdir(parents=True,exist_ok=True)
        broker = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        broker.bind(str(broker_path));broker.listen(8)
        broker_path.chmod(0o777)  # Deliberately reachable before the private mask.
        unmasked = subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/setpriv',
            *expected_prefix(user.pw_uid,user.pw_gid),'/usr/bin/python3','-I','-c',
            'import socket;s=socket.socket(socket.AF_UNIX);s.connect("/run/systemd/resolve/io.systemd.Resolve")'],capture_output=True,timeout=3)
        verdict('unmasked resolver broker reachable as desktop UID',unmasked.returncode==0)
        with tempfile.TemporaryDirectory(prefix='vai-resolver-') as directory:
            resolver = Path(directory)/'resolv.conf'
            resolver.write_text('nameserver 9.9.9.9\noptions timeout:1 attempts:1\n');resolver.chmod(0o644)
            nss = Path(directory)/'nsswitch.conf'
            original = Path('/etc/nsswitch.conf').read_text().splitlines()
            nss.write_text('\n'.join(x for x in original if not x.lstrip().startswith('hosts:'))+'\nhosts: files dns\n');nss.chmod(0o644)
            inode = Path('/run/netns/'+NS).stat().st_ino
            def lookup(suffix: str) -> str:
                params = [str(root/'src'),user.pw_uid,user.pw_gid,inode,str(resolver),str(nss),DNS_PROBE,token+'-'+suffix+'.invalid.']
                result = subprocess.run(['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',PRIVATE_SETUP,json.dumps(params)],capture_output=True,text=True,timeout=8)
                if result.returncode:
                    raise RuntimeError('Resolver child failed before completing probe: '+result.stderr)
                return result.stdout.strip()
            verdict('real getaddrinfo resolves with known broker masked',lookup('direct')=='RESOLVED')
            verdict('controlled direct resolver received real libc query',line(servers[0])=='QUERY')
            run(['/usr/sbin/nft','-f','-'],data=guard_update(None))
            verdict('closed guard blocks real libc DNS resolution',lookup('closed')=='BLOCKED')
            run(['/usr/sbin/nft','-f','-'],data=guard_update(uplink))
            run(['/usr/sbin/ip','route','add','9.9.9.9/32','via','203.0.113.1','dev','lab-tun','table',TABLE])
            forced = True
            verdict('unknown VPN route blocks real libc DNS resolution',lookup('forbidden')=='BLOCKED')
            verdict('controlled VPN resolver receives no isolated query',not select.select([servers[1].stdout],[],[],.1)[0])
            run(['/usr/sbin/ip','route','delete','9.9.9.9/32','table',TABLE]);forced=False
            verdict('real libc DNS recovers on allowed physical egress',lookup('recovered')=='RESOLVED' and line(servers[0])=='QUERY')
    finally:
        if forced:
            run(['/usr/sbin/ip','route','delete','9.9.9.9/32','table',TABLE])
        run(['/usr/sbin/nft','-f','-'],data=guard_update(uplink))
        if broker:
            broker.close()
            broker_path.unlink(missing_ok=True)
        for server in servers:
            stop(server)
