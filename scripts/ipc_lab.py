"""Actual proxy/Unix/D-Bus activation checks; all endpoints are private fixtures."""
from __future__ import annotations
import json
import os
from pathlib import Path
import pwd
import select
import signal
import subprocess
import tempfile
import time

PROXY_SERVER='''import socket,socketserver,threading
class HTTP(socketserver.BaseRequestHandler):
 def handle(self):
  self.request.recv(4096)
  with socket.create_connection(("192.0.2.1",18080),1) as upstream: body=upstream.recv(128)
  self.request.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: "+str(len(body)).encode()+b"\\r\\n\\r\\n"+body)
class SOCKS(socketserver.BaseRequestHandler):
 def handle(self):
  if self.request.recv(3)!=b"\\x05\\x01\\x00":return
  self.request.sendall(b"\\x05\\x00");self.request.recv(128)
  with socket.create_connection(("192.0.2.1",18080),1) as upstream: body=upstream.recv(128)
  self.request.sendall(b"\\x05\\x00\\x00\\x01"+b"\\x00"*6+body)
for port,handler in [(18081,HTTP),(18082,SOCKS)]:
 server=socketserver.ThreadingTCPServer(("0.0.0.0",port),handler);server.daemon_threads=True
 threading.Thread(target=server.serve_forever,daemon=True).start()
print("READY",flush=True);threading.Event().wait()
'''
UNIX_SERVER='''import json,os,socket,sys,threading
servers=[]
for path in json.loads(sys.argv[1]):
 s=socket.socket(socket.AF_UNIX);s.bind(path);os.chmod(path,0o777);s.listen();servers.append(s)
def serve(s):
 while True:
  c,a=s.accept()
  with socket.create_connection(("192.0.2.1",18080),1) as upstream: body=upstream.recv(128)
  c.sendall(b"UNIX-RELAY:"+body);c.close()
for s in servers:threading.Thread(target=serve,args=(s,),daemon=True).start()
print("READY",flush=True);threading.Event().wait()
'''


def ipc_checks(engine,config,verdict,root):
    from vpn_app_isolation.common import NS,run
    from resolver_lab import PRIVATE_SETUP
    engine.ensure(config);engine.reconcile(config)
    record=json.loads(engine.marker.read_text())
    user=next(u for u in pwd.getpwall() if 1000<=u.pw_uid<65534 and u.pw_gid!=0)
    processes=[];bus_pid=None;activation_pid=None
    def start(args):
        proc=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL);processes.append(proc)
        if not select.select([proc.stdout],[],[],4)[0] or proc.stdout.readline().strip()!=b'READY':raise RuntimeError('IPC fixture startup')
    def evaluate(program,inside):
        if inside:
            parameters=[str(root/'src'),user.pw_uid,user.pw_gid,record['namespace_inode'],str(engine.namespace_root/NS/'resolv.conf'),str(engine.namespace_root/NS/'nsswitch.conf'),program,'unused']
            args=['/usr/sbin/ip','netns','exec',NS,'/usr/bin/python3','-I','-c',PRIVATE_SETUP,json.dumps(parameters)]
        else:
            args=['/usr/bin/setpriv',f'--reuid={user.pw_uid}',f'--regid={user.pw_gid}','--clear-groups','--bounding-set=-all','--no-new-privs','/usr/bin/python3','-I','-c',program]
        result=subprocess.run(args,capture_output=True,text=True,timeout=5)
        return result.returncode==0 and result.stdout.strip()=='REACHABLE'
    try:
        start(['/usr/bin/python3','-I','-c',PROXY_SERVER])
        for address in ['127.0.0.1','10.203.254.1','192.0.2.2']:
            for protocol,port in [('HTTP CONNECT',18081),('SOCKS5',18082)]:
                request='s.sendall(b"CONNECT example.invalid:443 HTTP/1.1\\r\\n\\r\\n")' if port==18081 else 's.sendall(b"\\x05\\x01\\x00");assert s.recv(2)==b"\\x05\\x00";s.sendall(b"\\x05\\x01\\x00\\x01\\xc0\\x00\\x02\\x01\\x46\\xa0")'
                program='import socket\ntry:\n s=socket.create_connection(('+repr(address)+','+str(port)+'),.35);s.settimeout(.5);'+request+';data=s.recv(4096);print("REACHABLE" if b"engine-direct" in data else "DENIED")\nexcept OSError: print("DENIED")'
                verdict(protocol+' proxy positive control '+address,evaluate(program,False))
                probe='import socket\ntry:\n s=socket.create_connection(('+repr(address)+','+str(port)+'),.35);print("REACHABLE")\nexcept OSError:print("DENIED")'
                verdict(protocol+' proxy TCP connection blocked from isolated UID '+address,not evaluate(probe,True))
        paths=[f'/run/user/{user.pw_uid}/bus','/run/systemd/resolve/io.systemd.Resolve','/run/nscd/socket',f'/run/user/{user.pw_uid}/at-spi/bus','/run/vai-custom-relay']
        for name in paths+['/run/dbus/system_bus_socket']:
            for parent in Path(name).parents:
                if parent==Path('/run'):break
                parent.mkdir(parents=True,exist_ok=True);parent.chmod(0o755)
        start(['/usr/bin/python3','-I','-c',UNIX_SERVER,json.dumps(paths)])
        for path in paths:
            program='import socket\ntry:\n s=socket.socket(socket.AF_UNIX);s.settimeout(.4);s.connect('+repr(path)+');print("REACHABLE" if s.recv(128)==b"UNIX-RELAY:engine-direct" else "DENIED")\nexcept OSError:print("DENIED")'
            verdict('Unix positive control '+path,evaluate(program,False))
            if path=='/run/vai-custom-relay':
                verdict('documented custom filesystem Unix relay remains reachable (containment limit)',evaluate(program,True))
            else:verdict('known Unix broker masked '+path,not evaluate(program,True))
        with tempfile.TemporaryDirectory(prefix='vai-dbus-') as directory:
            base=Path(directory);services=base/'services';services.mkdir()
            marker=base/'activated.json'
            server=base/'activation.py'
            server.write_text('import dbus,dbus.service,json,os\nfrom dbus.mainloop.glib import DBusGMainLoop\nfrom gi.repository import GLib\nfrom pathlib import Path\nDBusGMainLoop(set_as_default=True)\nbus=dbus.bus.BusConnection("unix:path=/run/dbus/system_bus_socket")\nname=dbus.service.BusName("org.vai.Lab",bus)\nclass Echo(dbus.service.Object):\n @dbus.service.method("org.vai.Lab",in_signature="",out_signature="x")\n def Namespace(self):return Path("/proc/self/ns/net").stat().st_ino\nobj=Echo(bus,"/org/vai/Lab")\nPath('+repr(str(marker))+').write_text(json.dumps({"pid":os.getpid()}))\nGLib.MainLoop().run()\n')
            (services/'org.vai.Lab.service').write_text('[D-BUS Service]\nName=org.vai.Lab\nExec=/usr/bin/python3 -I '+str(server)+'\nUser=root\n')
            cfg=base/'bus.conf';cfg.write_text('<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth><policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/></policy><servicedir>'+str(services)+'</servicedir></busconfig>')
            output=run(['/usr/bin/dbus-daemon','--config-file='+str(cfg),'--fork','--print-pid'])
            bus_pid=int(output.strip())
            outside_inode=Path('/proc/self/ns/net').stat().st_ino
            program='import dbus\ntry:\n b=dbus.bus.BusConnection("unix:path=/run/dbus/system_bus_socket");b.start_service_by_name("org.vai.Lab");v=b.call_blocking("org.vai.Lab","/org/vai/Lab","org.vai.Lab","Namespace","",());print("REACHABLE" if int(v)=='+str(outside_inode)+' else "DENIED")\nexcept dbus.DBusException: print("DENIED")'
            verdict('actual D-Bus activation positive control executes outside app netns',evaluate(program,False))
            activation_pid=json.loads(marker.read_text())['pid'];os.kill(activation_pid,signal.SIGTERM);activation_pid=None;marker.unlink();time.sleep(.1)
            verdict('masked system D-Bus cannot activate out-of-namespace service',not evaluate(program,True) and not marker.exists())
        engine.remove();engine.remove()
    finally:
        if activation_pid:
            os.kill(activation_pid,signal.SIGTERM)
        if bus_pid:os.kill(bus_pid,signal.SIGTERM)
        for proc in processes:proc.terminate();proc.wait(timeout=3);proc.stdout.close()
