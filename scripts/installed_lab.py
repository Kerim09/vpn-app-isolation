"""Real package/systemd/NM/Polkit lifecycle inside the dedicated booted container."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import time

CHECKS=[]
ROOT=Path('/opt/source')
ART=Path('/opt/artifacts')


def command(args,check=True,timeout=90):
    result=subprocess.run(args,capture_output=True,text=True,check=False,timeout=timeout,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    if check and result.returncode:
        raise RuntimeError(Path(args[0]).name+' exit '+str(result.returncode)+': '+result.stderr[-900:]+' '+result.stdout[-900:])
    return result


def verdict(name,value):
    CHECKS.append({'name':name,'status':'PASS' if value else 'FAIL'})
    if not value: raise RuntimeError(name)


def active(name):
    for _ in range(30):
        if command(['systemctl','is-active',name],False).stdout.strip()=='active': return True
        time.sleep(.3)
    return False


def user_call(method,payload=None,username='vai-test'):
    code='import dbus,json; b=dbus.SystemBus();o=b.get_object("io.github.Kerim09.VpnAppIsolation","/io/github/Kerim09/VpnAppIsolation"); f=dbus.Interface(o,"io.github.Kerim09.VpnAppIsolation"); print(getattr(f,'+repr(method)+')(*'+repr([] if payload is None else [payload])+'))'
    return command(['runuser','-u',username,'--','/usr/bin/python3','-I','-c',code],False,20)


def component_lifecycle(base_app: dict) -> None:
    """Booted guest only. Run actual installed main + service with private IPv6 RPC."""
    root = Path('/opt/vai-component-fixture')
    root.mkdir()
    for binary in ('messenger', 'call-service'):
        shutil.copy2(Path('/usr/bin/python3').resolve(), root/binary)
    helper = (
        "import socket,sys,time; "
        "s=socket.create_connection(('::1',int(sys.argv[1]))); "
        "s.sendall(b'rpc'); time.sleep(45)"
    )
    main = (
        "import os,socket,subprocess,threading,time; from pathlib import Path; "
        "threading.Thread(target=time.sleep,args=(45,),daemon=True).start(); "
        "s=socket.socket(socket.AF_INET6); s.bind(('::1',0)); s.listen(); "
        f"child=subprocess.Popen([{str(root/'call-service')!r},'-I','-c',{helper!r},str(s.getsockname()[1])]); "
        "s.settimeout(8); p,_=s.accept(); assert p.recv(3)==b'rpc'; "
        "Path.home().joinpath('vai-rpc-received').touch(); child.wait()"
    )
    app = {**base_app, 'id':'d'*24, 'executable':str(root/'messenger'), 'arguments':['-I','-c',main]}
    verdict('register synthetic messenger', user_call('Register',json.dumps(app)).returncode == 0)
    def launch():
        return user_call('Launch',json.dumps({'id':app['id'],'files':[],'session':{}}))
    # The unprivileged ordinary instance must block the protected launch.
    with subprocess.Popen(['runuser','-u','vai-test','--',str(root/'messenger'),'-I','-c',
                           "import time;from pathlib import Path;Path.home().joinpath('vai-ordinary').touch();time.sleep(30)"]) as outside:
        try:
            for _ in range(80):
                if Path('/home/vai-test/vai-ordinary').exists(): break
                time.sleep(.05)
            refused = launch()
            verdict('preexisting host instance blocks launch',refused.returncode != 0 and
                    any(p['location'] == 'HOST' for p in json.loads(user_call('Status').stdout)['app_processes'][app['id']]))
        finally:
            outside.terminate()
            outside.wait(timeout=8)
    verdict('protected synthetic messenger starts', launch().returncode == 0)
    receipt = Path('/home/vai-test/vai-rpc-received')
    for _ in range(100):
        if receipt.is_file(): break
        time.sleep(.05)
    rows = json.loads(user_call('Status').stdout)['app_processes'][app['id']]
    verdict('component RPC on private IPv6 loopback', receipt.is_file())
    verdict('main and helper identities on actual managed netns', len(rows) == 2 and
            {p['executable'] for p in rows} == {str(root/'messenger'),str(root/'call-service')} and
            all(p['owned'] and p['location'] == 'MANAGED' for p in rows) and
            any(p['threads'] >= 2 for p in rows))
    stop = ("import sys;sys.path.insert(0,'/usr/lib/vpn-app-isolation');"
            "from vpn_app_isolation.launchers.client import Client;"
            "from vpn_app_isolation.launchers.restart import terminate_for_restart;"
            f"terminate_for_restart(Client().status(),{app['id']!r})")
    command(['runuser','-u','vai-test','--','/usr/bin/python3','-I','-c',stop])
    verdict('pidfd stop leaves no observed component', not json.loads(user_call('Status').stdout)['app_processes'][app['id']])
    verdict('remove stopped synthetic messenger', user_call('Remove',app['id']).returncode == 0)


def main():
    verdict('guest root permits unprivileged traversal',Path('/').stat().st_mode&0o005==0o005)
    version=(ROOT/'src/vpn_app_isolation/VERSION').read_text().strip()
    command(['useradd','-m','-u','1000','vai-test']);command(['useradd','-m','-u','1001','vai-other'])
    command(['systemctl','start','dbus','polkit','NetworkManager'])
    verdict('booted systemd, actual system bus, Polkit and NM',all(active(x) for x in ['dbus','polkit','NetworkManager']))
    command(['sysctl','-qw','net.ipv4.ip_forward=1'])
    command(['ufw','--force','enable'])
    command(['ufw','allow','54321/tcp','comment','vai-foreign-fixture'])
    command(['nft','add','table','inet','foreign_fixture'])
    config=Path('/etc/vpn-app-isolation/config.json')
    previous=(ART/'previous-version').read_text().strip()
    if previous not in {'0.1.1','0.1.2','0.2.0','0.2.1','0.2.2','clean'}:
        raise ValueError('Unexpected upgrade baseline')
    old=ART/f'VPN-App-Isolation-{previous}-Linux-x86_64-installer.run'
    new=ART/f'VPN-App-Isolation-{version}-Linux-x86_64-installer.run'
    clean = previous == 'clean'
    command(['/bin/bash', str(new if clean else old)], timeout=120)
    verdict('actual installer and running service', active('vpn-app-isolation'))
    value = json.loads(config.read_text())
    value['log_level'] = 'WARNING'
    config.write_text(json.dumps(value))
    old_inode = None
    if not clean:
        # Seed a genuine ready runtime before upgrading; no discovery mock.
        command(['/usr/bin/python3','-I','-c','import sys;sys.path.insert(0,"/usr/lib/vpn-app-isolation");from vpn_app_isolation.networking.engine import Engine;from vpn_app_isolation.common import load_config;Engine().ensure(load_config())'])
        old_inode = Path('/run/netns/vai-direct').stat().st_ino
        command(['/bin/bash',str(new)],timeout=120)
        verdict('actual upgrade preserves settings',active('vpn-app-isolation') and json.loads(config.read_text())['log_level']=='WARNING')
    registry=Path('/var/lib/vpn-app-isolation/applications.json')
    denied=user_call('Register','{}')
    verdict('live Polkit denies inactive unprivileged enrollment',denied.returncode!=0 and 'authorization denied' in denied.stderr)
    # An explicit VM-only rule exercises the authorized bus path. This does not
    # certify active Plasma-session authorization or an actual GUI auth agent.
    policy=Path('/etc/polkit-1/rules.d/00-vai-test.rules')
    policy.write_text('polkit.addRule(function(action,subject){if(action.id.indexOf("io.github.Kerim09.vpn-app-isolation.")===0 && (subject.user==="vai-test" || subject.user==="vai-other"))return polkit.Result.YES;});')
    command(['systemctl','restart','polkit']);verdict('Polkit fixture rule loaded',active('polkit'))
    app={'id':'a'*24,'name':'VM sleep fixture','executable':'/usr/bin/sleep','arguments':['infinity'],'environment':{},'desktop':'','desktop_id':'','icon':'','method':'manual','supported':True,'reason':''}
    enrolled=user_call('Register',json.dumps(app))
    verdict('actual D-Bus authorized enrollment',enrolled.returncode==0)
    status=user_call('Status')
    health=json.loads(status.stdout)
    inode = Path('/run/netns/vai-direct').stat().st_ino
    verdict('service verifies namespace with no physical uplink', health['state']=='BLOCKED'
            and (old_inode is None or inode == old_inode))
    old_inode = inode
    other=user_call('Register',json.dumps(app),'vai-other')
    verdict('actual authorized other UID rejected by daemon',other.returncode!=0 and 'one enrolled user' in other.stderr)
    launched=user_call('Launch',json.dumps({'id':app['id'],'files':[],'session':{}}))
    verdict('installed launcher starts user process offline',launched.returncode==0)
    pid=int(launched.stdout.strip());time.sleep(.3)
    proc=Path('/proc')/str(pid)
    text=(proc/'status').read_text()
    verdict('actual child UID namespace and capabilities',proc.joinpath('ns/net').stat().st_ino==old_inode and 'Uid:\t1000\t1000\t1000\t1000' in text and 'CapEff:\t0000000000000000' in text and 'CapBnd:\t0000000000000000' in text and 'NoNewPrivs:\t1' in text)
    daemon_pid=int(command(['systemctl','show','vpn-app-isolation','--property=MainPID','--value']).stdout)
    os.kill(daemon_pid,signal.SIGSTOP)
    helper=Path('/usr/lib/vpn-app-isolation/vpn_app_isolation/daemon/maintenance.py')
    saved_helper=helper.with_suffix('.ci-backup')
    helper.rename(saved_helper)
    try:
        command(['nft','add','element','inet','vai_guard','physical','{','1','}'])
        broken=command(['/bin/sh','/usr/lib/vpn-app-isolation/block.sh'],False)
        verdict('kernel stop revocation survives broken Python helper',broken.returncode!=0 and ('elements' not in command(['nft','list','set','inet','vai_guard','physical']).stdout or 'UP' not in json.loads(command(['ip','-j','link','show','dev','vai-host']).stdout)[0]['flags']))
    finally:
        saved_helper.rename(helper);os.kill(daemon_pid,signal.SIGCONT)
    override=Path('/etc/systemd/system/vpn-app-isolation.service.d')
    override.mkdir(parents=True,exist_ok=True)
    (override/'ci-restart.conf').write_text('[Service]\nRestart=no\n')
    command(['systemctl','daemon-reload'])
    daemon_pid=int(command(['systemctl','show','vpn-app-isolation','--property=MainPID','--value']).stdout)
    os.kill(daemon_pid,signal.SIGSTOP)
    command(['nft','add','element','inet','vai_guard','physical','{','1','}'])
    verdict('stop-hook test begins with nonempty guard set','elements' in command(['nft','list','set','inet','vai_guard','physical']).stdout)
    command(['systemctl','kill','--signal=KILL','--kill-whom=main','vpn-app-isolation'])
    for _ in range(40):
        if 'elements' not in command(['nft','list','set','inet','vai_guard','physical']).stdout:break
        time.sleep(.1)
    verdict('real ExecStopPost clears set after SIGKILL without restart','elements' not in command(['nft','list','set','inet','vai_guard','physical']).stdout and proc.exists())
    (override/'ci-restart.conf').unlink();override.rmdir()
    command(['systemctl','daemon-reload']);command(['systemctl','restart','vpn-app-isolation'])
    verdict('actual daemon restart retains child',active('vpn-app-isolation') and proc.exists())
    for service in ['ufw','NetworkManager','vpn-app-isolation']:
        command(['systemctl','restart',service]);verdict('actual service restart: '+service,active(service))
        verdict('guard survives restart: '+service,command(['nft','list','set','inet','vai_guard','physical']).returncode==0)
    command(['ufw','--force','disable']);time.sleep(3)
    status = json.loads(user_call('Status').stdout)
    verdict('installed daemon blocks with UFW inactive',status['state']=='BLOCKED' and status['ufw_state']=='INACTIVE')
    time.sleep(4.5)
    logs = command(['journalctl', '-u', 'vpn-app-isolation.service', '--since=-6 seconds', '--output=cat']).stdout
    verdict('inactive UFW does not spam reconciliation tracebacks', 'Traceback' not in logs)
    command(['ufw','--force','enable'])
    command(['/usr/bin/python3','-I',str(ROOT/'scripts/diagnose.py'),'--output','/var/lib/vpn-app-isolation/diagnostics/ci-readonly.json'])
    diagnosis=Path('/var/lib/vpn-app-isolation/diagnostics/ci-readonly.json')
    verdict('actual installed-system read-only diagnostic report',diagnosis.stat().st_mode&0o777==0o600 and json.loads(diagnosis.read_text())['read_only'])
    backup=command(['/usr/bin/python3','-I',str(ROOT/'scripts/max-isolation-backup.py'),'--backup']).stdout.strip().rsplit(' ',1)[1]
    command(['/usr/bin/python3','-I',str(ROOT/'scripts/max-isolation-backup.py'),'--verify',backup])
    verdict('actual protected legacy/UFW backup and unchanged verification',Path(backup,'manifest.json').exists())
    # Real installed Qt and singleton IPC, no native Plasma tray in container.
    runtime=Path('/run/user/1000');runtime.mkdir(parents=True,exist_ok=True);runtime.chmod(0o700);os.chown(runtime,1000,1000)
    gui_command=['runuser','-u','vai-test','--','env','QT_QPA_PLATFORM=offscreen','XDG_RUNTIME_DIR=/run/user/1000','/usr/bin/vpn-app-isolation','--tray']
    gui_log=Path('/report/gui.log').open('w')
    gui=subprocess.Popen(gui_command,stdout=gui_log,stderr=gui_log)
    try:
        for _ in range(40):
            if (runtime/'vpn-app-isolation.sock').exists(): break
            time.sleep(.1)
        second=command(gui_command[:-1],False,5)
        if gui.poll() is not None or second.returncode!=0:
            gui_log.flush()
            print(Path('/report/gui.log').read_text(),second.stderr,flush=True)
        verdict('installed GUI tray-mode singleton IPC',gui.poll() is None and second.returncode==0)
    finally:
        gui.terminate();gui.wait(timeout=5);gui_log.close()
    verdict('GUI exit leaves service protection running',active('vpn-app-isolation'))
    component_lifecycle(app)
    if clean:
        stress = command(['runuser','-u','vai-test','--','env','QT_QPA_PLATFORM=offscreen',
                          'XDG_RUNTIME_DIR=/run/user/1000','/usr/bin/python3','-X','faulthandler',
                          str(ROOT/'scripts/gui-stress-test.py'), '--source', '/usr/lib/vpn-app-isolation',
                          '--vendor', '/usr/lib/vpn-app-isolation/vendor', '--interval-ms', '1800', '--min-seconds', '1800'], timeout=2100)
        print(stress.stdout, flush=True)
        verdict('installed Python 3.14 Qt stress', '1000 refreshes, 100 close/reopen cycles' in stress.stdout)
        report = command(['runuser','-u','vai-test','--','env','QT_QPA_PLATFORM=offscreen',
                          'XDG_RUNTIME_DIR=/run/user/1000','/usr/bin/vai-diagnose','--gui'])
        diagnosed = json.loads(report.stdout)
        verdict('installed GUI diagnostics report Python 3.14 and bundled Qt',
                diagnosed['python'].startswith('3.14.') and diagnosed['qt']['library_roots_consistent'])
    autostart=Path('/etc/xdg/autostart/io.github.Kerim09.VpnAppIsolation.desktop').read_text()
    verdict('installed XDG tray autostart entry','--tray' in autostart and 'Exec=' in autostart)
    refused=command(['/usr/bin/vpn-app-isolation','--smoke-test'],False,5)
    verdict('installed GUI refuses root',refused.returncode!=0 and 'never root' in refused.stderr or refused.returncode!=0 and 'must not run as root' in refused.stderr)
    os.kill(pid,signal.SIGTERM)
    for _ in range(30):
        if not proc.exists(): break
        time.sleep(.1)
    command(['/bin/bash',str(new)],timeout=120)
    verdict('actual reinstall preserves enrollment and settings',active('vpn-app-isolation') and json.loads(registry.read_text())['uid']==1000 and json.loads(config.read_text())['log_level']=='WARNING')
    backups=Path('/var/lib/vpn-app-isolation/backups')
    if not clean:
        old_hash=next(a['sha256'] for a in json.loads((ROOT/f'docs/release-evidence-{previous}.json').read_text())['assets'] if a['name'].endswith('.deb'))
        rollback=next(p for p in backups.iterdir() if (p/'rollback.deb').exists() and hashlib.sha256((p/'rollback.deb').read_bytes()).hexdigest()==old_hash)
        command(['/bin/bash',str(ROOT/'update.sh'),'--rollback',str(rollback)],timeout=120)
        verdict('actual rollback installs previous package',command(['dpkg-query','-W','-f=${Version}','vpn-app-isolation']).stdout==previous and active('vpn-app-isolation'))
        command(['/bin/bash',str(new)],timeout=120)
    command(['/bin/bash',str(ROOT/'uninstall.sh'),'--purge'],timeout=120)
    verdict('actual uninstall removes owned runtime',not Path('/run/netns/vai-direct').exists() and not Path('/usr/bin/vai-daemon').exists())
    verdict('purge removes owned global autostart dispatcher and config',not Path('/etc/xdg/autostart/io.github.Kerim09.VpnAppIsolation.desktop').exists() and not Path('/etc/NetworkManager/dispatcher.d/90-vpn-app-isolation').exists() and not config.exists())
    verdict('uninstall preserves foreign UFW and nft rules','vai-foreign-fixture' in command(['ufw','show','added']).stdout and command(['nft','list','table','inet','foreign_fixture']).returncode==0)
    verdict('uninstall retains private backups',backups.exists())
    # A new current install after purge exercises the production schema-2 path,
    # not just legacy-ready reuse. Retained enrollment is intentional policy.
    command(['/bin/bash',str(new)],timeout=120)
    verdict('current package installs after full purge',active('vpn-app-isolation'))
    marker=Path('/var/lib/vpn-app-isolation/network.json')
    for _ in range(40):
        if marker.exists() and json.loads(marker.read_text()).get('phase')=='ready':break
        time.sleep(.1)
    modern=json.loads(marker.read_text())
    verdict('actual installed fresh runtime uses schema 2',modern.get('schema')==2 and modern.get('phase')=='ready' and json.loads(user_call('Status').stdout)['state']=='BLOCKED')
    live=user_call('Launch',json.dumps({'id':app['id'],'files':[],'session':{}}))
    verdict('actual current child enters fresh schema-2 namespace',live.returncode==0)
    live_pid=int(live.stdout.strip());time.sleep(.2)
    verdict('current child owns no network capabilities',Path('/proc',str(live_pid),'ns/net').stat().st_ino==modern['namespace_inode'] and 'CapEff:\t0000000000000000' in Path('/proc',str(live_pid),'status').read_text())
    refused=command(['/usr/bin/vai-maintenance','remove'],False)
    verdict('installed teardown preflight refuses live process',refused.returncode!=0 and marker.exists() and Path('/proc',str(live_pid)).exists())
    os.kill(live_pid,signal.SIGTERM)
    for _ in range(30):
        if not Path('/proc',str(live_pid)).exists():break
        time.sleep(.1)
    command(['systemctl','restart','vpn-app-isolation'])
    for label,source_file in [('resolver','resolv.conf'),('nss','nsswitch.conf')]:
        output=Path('/home/vai-test')/('vai-'+label+'-copy')
        probe={**app,'id':('b' if label=='resolver' else 'c')*24,'name':'UID-drop '+label+' fixture','executable':'/usr/bin/dd','arguments':['if=/etc/'+source_file,'of='+str(output),'status=none']}
        registered=user_call('Register',json.dumps(probe))
        copied=user_call('Launch',json.dumps({'id':probe['id'],'files':[],'session':{}}))
        for _ in range(30):
            if output.exists() and output.stat().st_size:break
            time.sleep(.1)
        verdict('production '+label+' bind readable after actual UID drop',registered.returncode==0 and copied.returncode==0 and output.exists() and output.stat().st_uid==1000 and output.read_bytes()==Path('/etc/netns/vai-direct',source_file).read_bytes())
    # Native system entry hidden by a legacy user override: actual narrow API
    # enrollment, blocked handover and registration rollback, no real MAX.
    native=Path('/usr/share/applications/vai-max-fixture.desktop')
    native.write_text('[Desktop Entry]\nType=Application\nName=MAX fixture\nExec=/usr/bin/true\nDBusActivatable=true\n')
    user_data=Path('/home/vai-test/.local/share/applications')
    user_data.mkdir(parents=True,exist_ok=True)
    for directory in [Path('/home/vai-test/.local'),user_data.parent,user_data]:os.chown(directory,1000,1000)
    legacy=user_data/native.name;legacy_text='[Desktop Entry]\nType=Application\nName=MAX legacy fixture\nExec=/usr/bin/false\n'
    legacy.write_text(legacy_text);os.chown(legacy,1000,1000)
    migration_args=['runuser','-u','vai-test','--','/usr/bin/python3','-I',str(ROOT/'scripts/migrate-max.py')]
    directory='/home/vai-test/max-handover-backup'
    command([*migration_args,'backup','--directory',directory])
    refusal = command([*migration_args,'prepare','--directory',directory],False)
    verdict('different effective executable requires review', refusal.returncode != 0 and legacy.read_text() == legacy_text)
    # A second transaction uses the actual supported user entry and its GPU flag.
    legacy_text = legacy_text.replace('/usr/bin/false', 'env QTWEBENGINE_CHROMIUM_FLAGS=--disable-gpu /usr/bin/true %U')
    legacy.write_text(legacy_text)
    directory += '-effective'
    command([*migration_args,'backup','--directory',directory])
    command([*migration_args,'prepare','--directory',directory])
    command([*migration_args,'prepare','--directory',directory])
    registered = json.loads(user_call('Status').stdout)['apps'][hashlib.sha256(native.name.encode()).hexdigest()[:24]]
    verdict('effective launcher environment and URL field retained', registered['arguments'] == ['%U'] and
            registered['environment'] == {'QTWEBENGINE_CHROMIUM_FLAGS': '--disable-gpu'})
    verdict('actual native preparation preserves shadowing legacy launcher',legacy.read_text()==legacy_text)
    handover=command([*migration_args,'apply','--directory',directory],False)
    verdict('actual offline migration refuses launcher handover',handover.returncode!=0 and legacy.read_text()==legacy_text)
    command([*migration_args,'rollback','--directory',directory])
    command([*migration_args,'rollback','--directory',directory])
    fixture_id=hashlib.sha256(native.name.encode()).hexdigest()[:24]
    verdict('actual prepared registration rollback is idempotent',fixture_id not in json.loads(user_call('Status').stdout)['apps'] and legacy.read_text()==legacy_text)
    # Model a crash before the ready commit with real owned resources present.
    # Metadata fault scheduling is explicit; the daemon/rollback/kernel are real.
    command(['systemctl','stop','vpn-app-isolation'])
    interrupted=json.loads(marker.read_text());interrupted['phase']='creating';marker.write_text(json.dumps(interrupted))
    command(['systemctl','start','vpn-app-isolation'])
    recovered={}
    for _ in range(50):
        if marker.exists():
            recovered=json.loads(marker.read_text())
            if recovered.get('phase')=='ready' and recovered.get('token')!=interrupted['token']:break
        time.sleep(.1)
    verdict('installed daemon recovers owned interrupted journal',recovered.get('phase')=='ready' and recovered.get('token')!=interrupted['token'] and json.loads(user_call('Status').stdout)['state']=='BLOCKED')
    command(['/bin/bash',str(ROOT/'uninstall.sh'),'--purge'],timeout=120)
    verdict('actual modern-runtime purge preserves foreign firewall',not marker.exists() and not Path('/run/netns/vai-direct').exists() and legacy.read_text()==legacy_text and 'vai-foreign-fixture' in command(['ufw','show','added']).stdout and command(['nft','list','table','inet','foreign_fixture']).returncode==0)
    policy.unlink()


if __name__=='__main__':
    # Validate before entering the poweroff/report finally block. Bind mounts
    # on the same filesystem are identified with mountinfo, not Path.is_mount.
    if os.geteuid()!=0 or Path('/proc/1/comm').read_text().strip()!='systemd' or not any(line.split()[4]=='/report' for line in Path('/proc/self/mountinfo').read_text().splitlines()):
        raise SystemExit('Booted disposable test container only; no action taken')
    try:
        main()
    except BaseException as exc:
        debug=[]
        for debug_command in [['ldd','/usr/lib/vpn-app-isolation/vendor/PySide6/Qt/lib/libQt6Gui.so.6'],['systemctl','list-jobs','--no-pager'],['systemctl','status','dbus','polkit','NetworkManager','vpn-app-isolation','--no-pager'],['journalctl','-b','-n','65','--no-pager']]:
            try:
                debug.append(command(debug_command,False,10).stdout)
            except Exception: pass
        if Path('/report/gui.log').exists():debug.append(Path('/report/gui.log').read_text())
        Path('/report/debug.txt').write_text('\n'.join(debug))
        CHECKS.append({'name':'lifecycle completion: '+type(exc).__name__+': '+str(exc)[-500:],'status':'FAIL'})
    finally:
        Path('/report/result.json').write_text(json.dumps({'type':'booted-private-systemd-container','checks':CHECKS,'limits':['no actual Plasma/MAX/physical interfaces','authorized bus path uses explicit VM-only Polkit rule']},indent=2)+'\n')
        command(['systemctl','poweroff'],False)
