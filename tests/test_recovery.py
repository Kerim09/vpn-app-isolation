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

    def test_lock_released_when_creation_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            engine=Engine(Path(directory),lambda *a,**k:'[]')
            with patch.object(engine,'_ensure',side_effect=IsolationError('fault')):
                for _ in range(2):
                    with self.assertRaises(IsolationError): engine.ensure({})
