import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.networking.engine import Engine
from vpn_app_isolation.networking.recovery import owner, staging


class RecoverySafetyTests(unittest.TestCase):
    def test_random_ownership_schema_is_strict(self):
        record={'schema':2,'token':'a'*32}
        self.assertEqual(staging(record),'vai-t'+'a'*20)
        self.assertEqual(owner(record),'vpn-app-isolation:'+'a'*32)
        for value in [{},{'schema':1,'token':'a'*32},{'schema':2,'token':'x;command'}, {'schema':2,'token':2}]:
            with self.assertRaises(IsolationError): owner(value)

    def test_corrupt_state_quarantines_tagged_veth_without_deleting_anything(self):
        calls=[]
        def execute(command,**kwargs):
            calls.append(command)
            if command==['/usr/sbin/ip','-j','-d','link','show']:
                return json.dumps([{'ifname':'vai-host','ifindex':8,'ifalias':'vpn-app-isolation:'+'a'*32,'linkinfo':{'info_kind':'veth'}}])
            return ''
        with tempfile.TemporaryDirectory() as directory:
            engine=Engine(Path(directory),execute)
            for broken in ['{corrupt','[]','true','3','"scalar"']:
                engine.marker.write_text(broken)
                with self.assertRaises((ValueError,AttributeError)):
                    engine.ensure({})
                self.assertEqual(calls[-1],['/usr/sbin/ip','link','set','vai-host','down'])
        self.assertIn(['/usr/sbin/ip','link','set','vai-host','down'],calls)
        self.assertFalse(any('delete' in c or 'flush' in c for c in calls))

    def test_quarantine_never_adopts_untagged_foreign_link(self):
        calls=[]
        def execute(command,**kwargs):
            calls.append(command)
            return json.dumps([{'ifname':'vai-host','ifindex':9,'linkinfo':{'info_kind':'veth'}}])
        with tempfile.TemporaryDirectory() as directory:
            Engine(Path(directory),execute).quarantine()
        self.assertEqual(len(calls),1)

    def test_block_never_flushes_foreign_firewall_with_missing_or_different_ownership(self):
        calls=[]
        def execute(command,**kwargs):
            calls.append(command)
            if command==['/usr/sbin/nft','-j','list','table','inet','vai_guard']:
                return json.dumps({'nftables':[{'table':{'family':'inet','name':'vai_guard','comment':'foreign-fixture'}}]})
            if command==['/usr/sbin/ip','-j','-d','link','show']:
                return '[]'
            self.fail('Unexpected firewall/network mutation: '+repr(command))
        with tempfile.TemporaryDirectory() as directory:
            engine=Engine(Path(directory),execute)
            for record in [None,{'schema':2,'token':'a'*32,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}]:
                if record is not None:engine.marker.write_text(json.dumps(record))
                with self.assertRaises(IsolationError):engine.block()
        self.assertFalse(any('-f' in c or 'flush' in c for c in calls))

    def test_lock_released_when_creation_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            engine=Engine(Path(directory),lambda *a,**k:'[]')
            with patch.object(engine,'_ensure',side_effect=IsolationError('fault')):
                for _ in range(2):
                    with self.assertRaises(IsolationError): engine.ensure({})


class MaintenanceOrderTests(unittest.TestCase):
    def test_failed_teardown_preflight_preserves_user_launchers(self):
        from vpn_app_isolation.daemon import maintenance
        from unittest.mock import MagicMock
        engine=MagicMock();engine.marker.exists.return_value=True
        engine.preflight_remove.side_effect=IsolationError('Live namespace process')
        with patch.object(maintenance.os,'geteuid',return_value=0),patch.object(maintenance,'Engine',return_value=engine),patch.object(maintenance,'restore_launchers') as restore:
            with self.assertRaisesRegex(IsolationError,'Live namespace process'):maintenance.remove()
            restore.assert_not_called();engine.remove.assert_not_called()

    def test_restore_occurs_after_preflight_and_before_network_delete(self):
        from vpn_app_isolation.daemon import maintenance
        from unittest.mock import MagicMock
        events=[];engine=MagicMock();engine.marker.exists.return_value=False
        engine.preflight_remove.side_effect=lambda:events.append('preflight')
        engine.remove.side_effect=lambda:events.append('remove')
        with patch.object(maintenance.os,'geteuid',return_value=0),patch.object(maintenance,'Engine',return_value=engine),patch.object(maintenance,'restore_launchers',side_effect=lambda:events.append('restore')):
            maintenance.remove()
        self.assertEqual(events,['preflight','restore','remove'])


class LauncherInputShapeTests(unittest.TestCase):
    def test_file_arguments_require_a_list_before_field_expansion(self):
        from types import SimpleNamespace
        from vpn_app_isolation.daemon.launch import launch_command
        with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_gid=1000,pw_dir='/home/test',pw_name='test')):
            for value in ['file:///tmp/a',{},None]:
                with self.assertRaises(IsolationError):
                    launch_command({},1000,value,{},namespace_inode=42)


class ExecutableInspectionRaceTests(unittest.TestCase):
    def test_replaced_fifo_is_refused_without_blocking_privileged_validation(self):
        import os,subprocess,sys
        with tempfile.TemporaryDirectory() as directory:
            executable=Path(directory)/'fixture-executable'
            os.mkfifo(executable,0o700)
            source=Path(__file__).resolve().parents[1]/'src'
            code='import sys;sys.path.insert(0,'+repr(str(source))+')\nfrom pathlib import Path\nfrom unittest.mock import patch\nfrom types import SimpleNamespace\nfrom vpn_app_isolation.daemon.launch import validate_app\nfrom vpn_app_isolation.common import IsolationError\n'
            payload={'id':'a'*24,'name':'race fixture','executable':str(executable),'arguments':[],'environment':{},'desktop':'','desktop_id':'','icon':'','method':'manual','supported':True,'reason':''}
            code+='with patch.object(Path,"is_file",return_value=True),patch("pwd.getpwuid",return_value=SimpleNamespace(pw_dir='+repr(directory)+')):\n try:validate_app('+repr(payload)+',1000)\n except IsolationError:sys.exit(0)\n sys.exit(3)\n'
            result=subprocess.run([sys.executable,'-I','-c',code],capture_output=True,text=True,timeout=2)
            self.assertEqual(result.returncode,0,result.stderr)
