import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.launchers.desktop import Application,Overrides

ROOT=Path(__file__).resolve().parents[1]
def module(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

diag=module('diagnose_tool','diagnose.py')
migration=module('migration_tool','migrate-max.py')


class DiagnosticTests(unittest.TestCase):
    def test_report_commands_are_observations_and_export_excludes_outputs(self):
        calls=[]
        def execute(args,**kwargs):
            calls.append(args)
            if args[0].endswith('busctl'):
                return SimpleNamespace(returncode=0,stdout=json.dumps({'data':[json.dumps({'state':'BLOCKED','secret':'private'})]}),stderr='')
            return SimpleNamespace(returncode=1,stdout='PRIVATE_TOPOLOGY',stderr='PRIVATE_PATH')
        result=diag.collect(execute)
        self.assertEqual(result['runtime_state'],'BLOCKED')
        safe=json.dumps(diag.sanitized(result))
        self.assertNotIn('PRIVATE',safe);self.assertNotIn('secret',safe)
        for c in calls:
            if c[0].endswith('busctl'):self.assertIn('--auto-start=no',c)
            self.assertFalse(set(c)&{'restart','start','stop','enable','disable','add','delete','flush','exec','reset'})
        self.assertEqual(result['packet_acceptance'],'NOT RUN')

    def test_report_is_exclusive_and_private(self):
        with tempfile.TemporaryDirectory() as directory:
            target=Path(directory)/'report.json'
            diag.write_report(target,{'read_only':True})
            self.assertEqual(target.stat().st_mode&0o777,0o600)
            with self.assertRaises(FileExistsError):diag.write_report(target,{})


class MigrationTests(unittest.TestCase):
    def fixture(self,base):
        desktop=base/'installed.desktop';desktop.write_text('[Desktop Entry]\nType=Application\nName=MAX fixture\nExec=/usr/bin/true %U\nDBusActivatable=true\n')
        app=Application('a'*24,'MAX fixture','/usr/bin/true',['%U'],{},str(desktop),'max.desktop','','DEB/native',True,'')
        manager=Overrides(base/'applications',base/'overrides')
        manager.data.mkdir();target=manager.data/app.desktop_id
        target.write_text('original legacy user override\n');target.chmod(0o600)
        report={'schema':1,'uid':os.getuid(),'applications':[app.json()],'legacy_units':[]}
        health={'state':'ACTIVE','app_processes':{app.id:[{'protected':True}]},'apps':{app.id:app.json()}}
        return app,manager,target,report,health

    def test_backup_apply_rollback_preserves_bytes_mode_and_is_retryable(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);app,manager,target,report,health=self.fixture(base)
            original=target.read_bytes()
            with patch.object(migration,'inventory',return_value=report),patch.object(migration,'Overrides',return_value=manager),patch.object(migration,'discover',return_value=[app]),patch.object(migration,'Client',return_value=SimpleNamespace(status=lambda:health)):
                migration.transaction(base/'backup','backup')
                self.assertEqual(target.read_bytes(),original)
                migration.transaction(base/'backup','apply')
                self.assertIn('DBusActivatable=false',target.read_text())
                migration.transaction(base/'backup','apply')
                migration.transaction(base/'backup','rollback')
                migration.transaction(base/'backup','rollback')
                self.assertEqual(target.read_bytes(),original)
                self.assertEqual(target.stat().st_mode&0o777,0o600)

    def test_legacy_conflict_refuses_apply_without_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);app,manager,target,report,health=self.fixture(base)
            original=target.read_bytes()
            with patch.object(migration,'inventory',return_value=report),patch.object(migration,'Overrides',return_value=manager):
                migration.transaction(base/'backup','backup')
                report['legacy_units']=[{'active':True}]
                with self.assertRaisesRegex(IsolationError,'Legacy service active'):
                    migration.transaction(base/'backup','apply')
                self.assertEqual(target.read_bytes(),original)

    def test_missing_override_and_modified_original_backup_refuse_false_success(self):
        with tempfile.TemporaryDirectory() as d:
            app,manager,target,report,health=self.fixture(Path(d))
            manager.enable(app, reviewed_override=migration.sha(target));target.unlink()
            with self.assertRaisesRegex(IsolationError,'missing or changed'):manager.enable(app)
            (manager.state/app.id/'original.desktop').write_text('tampered')
            with self.assertRaisesRegex(IsolationError,'backup changed'):manager.disable(app.id)


class NativeMigrationPreparationTests(unittest.TestCase):
    fixture = MigrationTests.fixture
    def test_shadowed_native_entry_prepare_retry_apply_and_registration_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            from unittest.mock import MagicMock
            base=Path(d);app,manager,target,report,health=self.fixture(base)
            original=target.read_bytes()
            report['system_candidates']=[app.json()]
            report['applications']=[{**app.json(),'executable':'/usr/local/bin/legacy-max','supported':False,'reason':'legacy wrapper'}]
            health['apps']={};health['app_processes']={};health['service']='running'
            client=MagicMock();client.status.return_value=health
            def call(method,payload):
                if method=='Register':health['apps'][payload['id']]=payload;return payload['id']
                if method=='Remove':health['apps'].pop(payload,None)
            client.call.side_effect=call
            with patch.object(migration,'inventory',return_value=report),patch.object(migration,'Overrides',return_value=manager),patch.object(migration,'discover',return_value=[]),patch.object(migration,'Client',return_value=client):
                migration.transaction(base/'backup','backup')
                with self.assertRaisesRegex(IsolationError, 'review'):
                    migration.transaction(base/'backup','prepare')
                migration.transaction(base/'backup','prepare',reviewed_legacy=True);migration.transaction(base/'backup','prepare',reviewed_legacy=True)
                self.assertEqual(target.read_bytes(),original)
                self.assertTrue(json.loads((base/'backup/manifest.json').read_text())['prepared']['introduced'])
                health['app_processes'][app.id]=[{'protected':True}]
                migration.transaction(base/'backup','apply')
                self.assertIn('DBusActivatable=false',target.read_text())
                with self.assertRaisesRegex(IsolationError,'Close managed MAX'):
                    migration.transaction(base/'backup','rollback')
                health['app_processes'][app.id]=[]
                migration.transaction(base/'backup','rollback');migration.transaction(base/'backup','rollback')
                self.assertEqual(target.read_bytes(),original)
                self.assertNotIn(app.id,health['apps'])
                self.assertEqual([c.args[0] for c in client.call.call_args_list],['Register','Remove'])
