"""Real package/systemd/NM/Polkit lifecycle inside the dedicated booted container."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import signal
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
    old=ART/'VPN-App-Isolation-0.1.1-Linux-x86_64-installer.run'
    new=ART/f'VPN-App-Isolation-{version}-Linux-x86_64-installer.run'
    command(['/bin/bash',str(old)],timeout=120)
    verdict('actual previous-version installer and running service',active('vpn-app-isolation'))
    value=json.loads(config.read_text());value['log_level']='WARNING';config.write_text(json.dumps(value))
    # Seed a genuine legacy ready runtime before upgrading; no discovery mock.
    command(['/usr/bin/python3','-I','-c','import sys;sys.path.insert(0,"/usr/lib/vpn-app-isolation");from vpn_app_isolation.networking.engine import Engine;from vpn_app_isolation.common import load_config;Engine().ensure(load_config())'])
    old_inode=Path('/run/netns/vai-direct').stat().st_ino
    command(['/bin/bash',str(new)],timeout=120)
    verdict('actual upgrade preserves settings and legacy runtime',active('vpn-app-isolation') and json.loads(config.read_text())['log_level']=='WARNING')
    registry=Path('/var/lib/vpn-app-isolation/applications.json')
    denied=user_call('Register','{}')
    verdict('live Polkit denies inactive unprivileged enrollment',denied.returncode!=0 and 'authorization denied' in denied.stderr)
    # An explicit VM-only rule exercises the authorized bus path. This does not
    # certify active Plasma-session authorization or an actual GUI auth agent.
    policy=Path('/etc/polkit-1/rules.d/00-vai-test.rules')
    policy.write_text('polkit.addRule(function(action,subject){if(action.id.indexOf("io.github.Kerim09.vpn-app-isolation.")===0 && (subject.user==="vai-test" || subject.user==="vai-other"))return polkit.Result.YES;});')
    command(['systemctl','restart','polkit']);verdict('Polkit fixture rule loaded',active('polkit'))
    app={'id':'a'*24,'name':'VM sleep fixture','executable':'/usr/bin/sleep','arguments':['300'],'environment':{},'desktop':'','desktop_id':'','icon':'','method':'manual','supported':True,'reason':''}
    enrolled=user_call('Register',json.dumps(app))
    verdict('actual D-Bus authorized enrollment',enrolled.returncode==0)
    status=user_call('Status')
    health=json.loads(status.stdout)
    verdict('service reuses exact legacy namespace offline',health['state']=='BLOCKED' and Path('/run/netns/vai-direct').stat().st_ino==old_inode)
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
        verdict('kernel stop revocation survives broken Python helper',broken.returncode!=0 and 'elements' not in command(['nft','list','set','inet','vai_guard','physical']).stdout)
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
    verdict('installed daemon blocks with UFW inactive',json.loads(user_call('Status').stdout)['state']=='BLOCKED')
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
        second=command(gui_command,False,5)
        if gui.poll() is not None or second.returncode!=0:
            gui_log.flush()
            print(Path('/report/gui.log').read_text(),second.stderr,flush=True)
        verdict('installed GUI tray-mode singleton IPC',gui.poll() is None and second.returncode==0)
    finally:
        gui.terminate();gui.wait(timeout=5);gui_log.close()
    verdict('GUI exit leaves service protection running',active('vpn-app-isolation'))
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
    old_hash=next(a['sha256'] for a in json.loads((ROOT/'docs/release-evidence-0.1.1.json').read_text())['assets'] if a['name'].endswith('.deb'))
    rollback=next(p for p in backups.iterdir() if (p/'rollback.deb').exists() and hashlib.sha256((p/'rollback.deb').read_bytes()).hexdigest()==old_hash)
    command(['/bin/bash',str(ROOT/'update.sh'),'--rollback',str(rollback)],timeout=120)
    verdict('actual rollback installs previous package',command(['dpkg-query','-W','-f=${Version}','vpn-app-isolation']).stdout=='0.1.1' and active('vpn-app-isolation'))
    command(['/bin/bash',str(new)],timeout=120)
    command(['/bin/bash',str(ROOT/'uninstall.sh'),'--purge'],timeout=120)
    verdict('actual uninstall removes owned runtime',not Path('/run/netns/vai-direct').exists() and not Path('/usr/bin/vai-daemon').exists())
    verdict('purge removes owned global autostart dispatcher and config',not Path('/etc/xdg/autostart/io.github.Kerim09.VpnAppIsolation.desktop').exists() and not Path('/etc/NetworkManager/dispatcher.d/90-vpn-app-isolation').exists() and not config.exists())
    verdict('uninstall preserves foreign UFW and nft rules','vai-foreign-fixture' in command(['ufw','show','added']).stdout and command(['nft','list','table','inet','foreign_fixture']).returncode==0)
    verdict('uninstall retains private backups',backups.exists())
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
        CHECKS.append({'name':'lifecycle completion: '+type(exc).__name__+': '+str(exc)[:180],'status':'FAIL'})
    finally:
        Path('/report/result.json').write_text(json.dumps({'type':'booted-private-systemd-container','checks':CHECKS,'limits':['no actual Plasma/MAX/physical interfaces','authorized bus path uses explicit VM-only Polkit rule']},indent=2)+'\n')
        command(['systemctl','poweroff'],False)
