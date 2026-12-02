#!/usr/bin/python3
"""User-only staged MAX handover. Never stops/modifies legacy network isolation.

plan/backup are read-only except a private backup/report. prepare explicitly
enrolls a single native system MAX entry via existing Polkit/D-Bus, without
changing legacy networking or its launcher. apply requires
an already verified managed MAX process, no active discovered legacy service,
and an unchanged backup. --rollback restores only this tool's recorded changes.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from vpn_app_isolation.common import IsolationError, atomic_json, app_id
from vpn_app_isolation.launchers.client import Client
from vpn_app_isolation.launchers.desktop import Application, Overrides, discover, require_verified_process


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def inventory():
    apps=[a for a in discover() if 'max' in a.name.lower() or 'max' in a.desktop_id.lower()]
    units=[]
    for base in [Path('/etc/systemd/system'),Path.home()/'.config/systemd/user']:
        for p in base.glob('*.service'):
            if any(v in p.name.lower() for v in ['msi','max','isolation']):
                if p.name=='vpn-app-isolation.service': continue
                scope='--user' if base.is_relative_to(Path.home()) else '--system'
                result=subprocess.run(['/usr/bin/systemctl',scope,'is-active',p.name],capture_output=True,text=True,timeout=5)
                units.append({'unit':p.name,'scope':scope,'active':result.stdout.strip()=='active','sha256':sha(p) if p.is_file() else None})
    native=[a.json() for a in discover([Path('/usr/share/applications'),Path('/usr/local/share/applications')]) if ('max' in a.name.lower() or 'max' in a.desktop_id.lower()) and a.supported]
    return {'schema':1,'uid':os.getuid(),'applications':[a.json() for a in apps],'system_candidates':native,'legacy_units':units,'legacy_network_mutations':False,'limits':['Unknown/custom legacy mechanisms need manual review','No legacy service or network configuration is changed','Manual stopping of legacy mechanisms is outside this transaction']}


def transaction(directory:Path,mode:str, *, reviewed_legacy: bool = False):
    directory=directory.absolute()
    if mode=='backup':
        directory.mkdir(parents=True,mode=0o700,exist_ok=False)
        record=inventory();record['phase']='backed-up';record['overrides']=[]
        manager=Overrides()
        for app in record['applications']:
            target=manager.data/app['desktop_id']
            if target.is_symlink(): raise IsolationError('Symlink desktop override requires manual review')
            item={'id':app['id'],'desktop_id':app['desktop_id'],'before_sha256':sha(target),'mode':target.stat().st_mode&0o777 if target.exists() else None}
            if target.exists():
                saved=directory/(app['id']+'.desktop');shutil.copyfile(target,saved);saved.chmod(0o600)
            record['overrides'].append(item)
        atomic_json(directory/'manifest.json',record)
        return record
    if directory.is_symlink() or directory.stat().st_uid!=os.getuid() or directory.stat().st_mode&0o077:
        raise IsolationError('Private owned backup directory required')
    record=json.loads((directory/'manifest.json').read_text())
    if record['uid']!=os.getuid(): raise IsolationError('Backup UID mismatch')
    for item in record['overrides']:
        app_id(item['id'])
        if Path(item['desktop_id']).name!=item['desktop_id'] or not item['desktop_id'].endswith('.desktop'):
            raise IsolationError('Invalid saved desktop identifier')
        if item['before_sha256'] is not None and sha(directory/(item['id']+'.desktop'))!=item['before_sha256']:
            raise IsolationError('Migration backup changed')
    manager=Overrides()
    if mode=='prepare':
        current=inventory()
        if any(u['active'] for u in current['legacy_units']):
            raise IsolationError('Legacy service active; preparation never stops it')
        choices={a['id']:a for a in current.get('system_candidates',[]) if a['id'] in {i['id'] for i in record['overrides']}}
        if len(choices)!=1:
            raise IsolationError('Exactly one supported native MAX entry required; review the plan')
        identifier,candidate=next(iter(choices.items()))
        effective = next((a for a in current['applications'] if a['id'] == identifier), None)
        if effective and not effective['supported'] and not reviewed_legacy:
            raise IsolationError('Unsupported user launcher; review its private backup before selecting the native candidate')
        if effective and effective['supported']:
            if effective['executable'] != candidate['executable']:
                raise IsolationError('User launcher selects a different executable; review required')
            candidate = effective
        item = next(i for i in record['overrides'] if i['id'] == identifier)
        if sha(manager.data/item['desktop_id']) != item['before_sha256']:
            raise IsolationError('Desktop changed since backup')
        client=Client();health=client.status()
        if health.get('service')=='unavailable':raise IsolationError('Installed service unavailable')
        existing=health.get('apps',{}).get(identifier)
        if existing is not None and existing!=candidate:
            raise IsolationError('Existing manager registration differs; refuse replacement')
        previous=record.get('prepared')
        if previous and previous['app']!=candidate and record.get('phase')!='rolled-back':
            raise IsolationError('Another preparation is already recorded')
        introduced=previous['introduced'] if previous and record.get('phase')!='rolled-back' else existing is None
        record['prepared']={'app':candidate,'introduced':introduced}
        atomic_json(directory/'manifest.json',record)
        if existing is None:
            result=str(client.call('Register',candidate))
            if result!=identifier:raise IsolationError('Unexpected registration identifier')
        record['phase']='prepared';atomic_json(directory/'manifest.json',record)
        return record
    if mode=='rollback':
        prepared=record.get('prepared')
        client=Client() if prepared and prepared['introduced'] else None
        if client:
            health=client.status();identifier=prepared['app']['id']
            if health.get('service')=='unavailable' or health.get('app_processes',{}).get(identifier):
                raise IsolationError('Close managed MAX and restore service availability before registration rollback')
            current=health.get('apps',{}).get(identifier)
            if current is not None and current!=prepared['app']:
                raise IsolationError('Registration changed externally; refuse rollback removal')

        for item in record['overrides']:
            if not item.get('applied') and not item.get('intent'): continue
            manager.disable(item['id'])
            target=manager.data/item['desktop_id']
            if sha(target)!=item['before_sha256']:
                raise IsolationError('Rollback content differs; preserve backup for manual review')
            if target.exists() and item['mode'] is not None: target.chmod(item['mode'])
            item['applied']=False;item['intent']=False
            atomic_json(directory/'manifest.json',record)
        if client:
            if current is not None:client.call('Remove',identifier)
            prepared['introduced']=False
        record['phase']='rolled-back';atomic_json(directory/'manifest.json',record)
        return record
    if mode!='apply': raise IsolationError('Unknown mode')
    current=inventory()
    if any(u['active'] for u in current['legacy_units']):
        raise IsolationError('Legacy service active: handover requires separate reviewed maintenance window; it is not stopped automatically')
    client=Client();health=client.status()
    prepared=record.get('prepared')
    candidates={a.id:a for a in discover()}
    if prepared:
        app=Application(**prepared['app']);candidates[app.id]=app
        if health.get('apps',{}).get(app.id)!=app.json() or app.json() not in current['applications'] + current.get('system_candidates',[]):
            raise IsolationError('Prepared native MAX changed; review again')
    for item in record['overrides']:
        if prepared and item['id']!=prepared['app']['id']:continue
        if item.get('applied'): continue
        app=candidates.get(item['id'])
        if app is None or not app.supported: raise IsolationError('MAX entry absent or unsupported')
        saved=prepared['app'] if prepared else next(a for a in record['applications'] if a['id']==app.id)
        if app.json()!=saved:raise IsolationError('MAX desktop metadata changed since backup')
        if sha(manager.data/item['desktop_id'])!=item['before_sha256']:
            raise IsolationError('Desktop changed since backup')
        require_verified_process(health,app.id)
        # Preparation may explicitly enroll the native entry. First protected
        # launch/verification happens before this user-launcher handover.
        item['intent']=True;atomic_json(directory/'manifest.json',record)
        manager.enable(app, reviewed_override=item["before_sha256"])
        item['applied']=True;atomic_json(directory/'manifest.json',record)
    record['phase']='applied';atomic_json(directory/'manifest.json',record)
    return record


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['plan','backup','prepare','apply','rollback'],nargs='?',default='plan')
    parser.add_argument('--directory',type=Path)
    parser.add_argument('--reviewed-legacy', action='store_true',
                        help='Prepare the native candidate after reviewing a backed-up unsupported legacy launcher')
    args=parser.parse_args()
    if args.reviewed_legacy and args.mode != 'prepare':
        parser.error('--reviewed-legacy applies only to prepare')
    if os.geteuid()==0: raise SystemExit('Run as desktop user, never sudo')
    os.umask(0o077)
    try:
        if args.mode=='plan':
            report=inventory()
            if not args.directory: raise IsolationError('--directory required for private plan output')
            args.directory.mkdir(parents=True,mode=0o700,exist_ok=False)
            atomic_json(args.directory/'plan.json',report)
        else:
            if not args.directory: raise IsolationError('--directory required')
            transaction(args.directory,args.mode,reviewed_legacy=args.reviewed_legacy)
        print('Local migration transaction saved. Legacy isolation is unchanged; prepare enrolls only the new manager.')
    except (IsolationError,OSError,ValueError,KeyError) as exc: raise SystemExit(str(exc)) from exc


if __name__=='__main__': main()
