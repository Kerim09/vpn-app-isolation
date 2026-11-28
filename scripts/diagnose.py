#!/usr/bin/python3
"""Read-only VPN App Isolation report. No probes, restarts or packet capture.

Raw reports contain local topology: keep private. --sanitized exports only fixed
check names/statuses and version, never command output or exception strings.
"""
from __future__ import annotations
import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess

COMMANDS={
 'service':['/usr/bin/systemctl','show','vpn-app-isolation.service','--property=ActiveState,SubState,MainPID,UnitFileState'],
 'ufw':['/usr/sbin/ufw','status','verbose'],
 'guard':['/usr/sbin/nft','-j','list','table','inet','vai_guard'],
 'links':['/usr/sbin/ip','-j','-d','link','show'],
 'rules4':['/usr/sbin/ip','-j','-4','rule','show'],
 'rules6':['/usr/sbin/ip','-j','-6','rule','show'],
 'routes4':['/usr/sbin/ip','-j','-4','route','show','table','all'],
 'routes6':['/usr/sbin/ip','-j','-6','route','show','table','all'],
 'namespaces':['/usr/sbin/ip','netns','list'],
 'nm':['/usr/bin/busctl','--system','--auto-start=no','get-property','org.freedesktop.NetworkManager','/org/freedesktop/NetworkManager','org.freedesktop.NetworkManager','State'],
 'resolved':['/usr/bin/busctl','--system','--auto-start=no','get-property','org.freedesktop.resolve1','/org/freedesktop/resolve1','org.freedesktop.resolve1.Manager','DNS'],
 'connections':['/usr/bin/ss','-tupn'],
 'forwarding':['/usr/sbin/sysctl','net.ipv4.ip_forward'],
 'polkit':['/usr/bin/systemctl','is-active','polkit.service'],
 'autostart':['/usr/bin/desktop-file-validate','/etc/xdg/autostart/io.github.Kerim09.VpnAppIsolation.desktop'],
 'version':['/usr/bin/dpkg-query','-W','-f=${Version}','vpn-app-isolation'],
 'status':['/usr/bin/busctl','--system','--auto-start=no','--json=short','call','io.github.Kerim09.VpnAppIsolation','/io/github/Kerim09/VpnAppIsolation','io.github.Kerim09.VpnAppIsolation','Status'],
}


def collect(execute=subprocess.run):
    checks={}
    for name,args in COMMANDS.items():
        try:
            result=execute(args,capture_output=True,text=True,timeout=12,check=False,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
            checks[name]={'status':'PASS' if result.returncode==0 else 'BLOCKED','exit':result.returncode,'stdout':result.stdout[:524288],'stderr':result.stderr[:4096]}
        except (OSError,subprocess.TimeoutExpired):
            checks[name]={'status':'BLOCKED'}
    # PASS above means the observation completed, not that isolation passed.
    report={'schema':1,'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'read_only':True,'packet_acceptance':'NOT RUN','observation_semantics':'PASS means query completed; inspect runtime_state and acceptance separately','checks':checks,'runtime_state':'UNKNOWN'}
    try:
        reply=json.loads(checks['status']['stdout'])
        health=json.loads(reply['data'][0])
        if health.get('state') in {'ACTIVE','BLOCKED','ERROR','UNCONFIGURED'}:
            report['runtime_state']=health['state']
    except (ValueError,KeyError,IndexError,TypeError): pass
    registry=Path('/var/lib/vpn-app-isolation/network.json')
    try:
        record=json.loads(registry.read_text())
        report['ownership_record']=record
        report['namespace_inode']=Path('/run/netns/vai-direct').stat().st_ino
        report['boot_matches']=record.get('boot')==Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    except (OSError,ValueError): report['ownership_observation']='BLOCKED'
    report['resolver_files']={}
    for name,path in {'system':'/etc/resolv.conf','isolated':'/etc/netns/vai-direct/resolv.conf','isolated_nss':'/etc/netns/vai-direct/nsswitch.conf'}.items():
        try:report['resolver_files'][name]=Path(path).read_text()[:65536]
        except OSError:report['resolver_files'][name]='BLOCKED'
    report['proxy_variable_names']=sorted(k for k in os.environ if 'proxy' in k.lower())
    report['limits']=['No external packets or active DNS queries generated','No root escalation attempted','No protection claim from successful read-only commands','No native Plasma or actual MAX acceptance inferred']
    return report


def sanitized(report):
    return {'schema':1,'read_only':True,'runtime_state':report['runtime_state'],'packet_acceptance':'NOT RUN','checks':{k:{'status':v['status']} for k,v in report['checks'].items()}}


def write_report(path:Path,report):
    path=path.absolute()
    if os.geteuid()==0:
        for parent in path.parents:
            if parent.exists() and (parent.is_symlink() or parent.stat().st_uid!=0 or parent.stat().st_mode&0o022):
                raise SystemExit('Root report requires a protected root-owned directory tree')
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    if path.parent.is_symlink() or path.parent.stat().st_uid!=os.geteuid():
        raise SystemExit('Report directory must be owned by this user and not a symlink')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream: json.dump(report,stream,indent=2,ensure_ascii=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--sanitized',action='store_true')
    args=parser.parse_args()
    os.umask(0o077)
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    base=Path('/var/lib/vpn-app-isolation/diagnostics') if os.geteuid()==0 else Path.cwd()/'.local/diagnostics'
    report=collect()
    write_report(args.output or base/f'diagnosis-{stamp}.json',sanitized(report) if args.sanitized else report)
    print('Read-only report saved locally (0600). Raw reports must not be uploaded.')


if __name__=='__main__': main()
