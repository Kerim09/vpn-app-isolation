"""Fault-injection tests: incomplete observations must never report protection."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.daemon import diagnostics
from vpn_app_isolation.networking.discovery import Uplink
from vpn_app_isolation.networking.engine import Engine


class DiagnosticsSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.engine = Engine(Path(self.temporary.name))
        self.uplink = Uplink('eth0', 7, 'ethernet', '198.51.100.2', '198.51.100.0/24', '198.51.100.1', 100)
        self.engine.active = self.uplink
        self.identity = {'boot':'test-boot','veth_index':11,'namespace_inode':99}
        self.guard = {'nftables':[{'set':{'name':'physical','type':'iface_index','elem':[7]}},
                                  {'rule':{'expr':[{'drop':None}]}}]}
        self.marker = {'schema':1,'phase':'ready', **self.identity,
                       'guard_fingerprint':diagnostics.guard_fingerprint(self.guard),'ufw':[]}
        self.save_marker()
        self.route_error = False
        self.patch_identity = patch.object(diagnostics, 'runtime_identity', create=True, return_value=self.identity)
        self.patch_identity.start()
        self.addCleanup(self.patch_identity.stop)

    def save_marker(self):
        self.engine.marker.write_text(json.dumps(self.marker))

    def execute(self, args, **kwargs):
        if args[0].endswith('nft'):
            return json.dumps(self.guard)
        if 'rule' in args:
            return json.dumps([{'priority':100,'iif':'vai-host','table':42760},
                               {'priority':101,'iif':'vai-host','action':'unreachable'}])
        if args == ['/usr/sbin/ufw','status']:
            return 'Status: active'
        if args[0].endswith('sysctl'):
            return '1'
        if 'route' in args and 'get' in args:
            if self.route_error:
                raise IsolationError('Injected route query failure')
            return json.dumps([{'dev':'eth0','gateway':'198.51.100.1','table':42760}])
        raise AssertionError(f'Unexpected command: {args}')

    def status(self):
        return diagnostics.inspect(self.engine,0,execute=self.execute)

    def test_complete_observations_report_active(self):
        self.assertEqual(self.status()['state'],'ACTIVE')

    def test_failed_final_route_probe_cannot_report_active(self):
        self.route_error = True
        result = self.status()
        self.assertEqual(result['state'],'ERROR')
        self.assertFalse(result['checks'].get('route',False))

    def test_namespace_replacement_refuses_launch_environment(self):
        self.marker['namespace_inode'] = 123
        self.save_marker()
        self.assertEqual(self.status()['state'],'ERROR')

    def test_veth_replacement_refuses_launch_environment(self):
        self.marker['veth_index'] = 123
        self.save_marker()
        self.assertEqual(self.status()['state'],'ERROR')

    def test_other_boot_refuses_launch_environment(self):
        self.marker['boot'] = 'older-boot'
        self.save_marker()
        self.assertEqual(self.status()['state'],'ERROR')

    def test_incomplete_creation_is_not_a_verified_runtime(self):
        self.marker['phase'] = 'creating'
        self.save_marker()
        self.assertEqual(self.status()['state'],'ERROR')

    def test_identity_query_failure_is_error_even_for_offline_namespace(self):
        self.engine.active = None
        self.guard['nftables'][0]['set']['elem'] = []
        self.marker['guard_fingerprint'] = diagnostics.guard_fingerprint(self.guard)
        self.save_marker()
        self.patch_identity.stop()
        with patch.object(diagnostics,'runtime_identity',side_effect=OSError('injected')):
            self.assertEqual(self.status()['state'],'ERROR')

    def test_verified_empty_guard_can_launch_offline(self):
        self.engine.active = None
        self.guard['nftables'][0]['set']['elem'] = []
        self.marker['guard_fingerprint'] = diagnostics.guard_fingerprint(self.guard)
        self.save_marker()
        result = self.status()
        self.assertEqual(result['state'],'BLOCKED')
        self.assertTrue(result['checks']['identity'])
        self.assertFalse(result['checks']['route'])


class PinnedDiagnosticsTests(unittest.TestCase):
    def test_fixed_namespace_tools_are_pinned_and_run_after_uid_drop(self):
        from types import SimpleNamespace
        calls = []
        def execute(command,**kwargs):
            calls.append(command)
            return 'read-only output'
        with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_dir='/home/test',pw_gid=1000,pw_name='test')):
            result = diagnostics.namespace_diagnostics(1000,99,execute)
        self.assertEqual(set(result),{'connections','routes6'})
        self.assertEqual(len(calls),2)
        for command in calls:
            self.assertIn('--namespace-inode=99',command)
            self.assertIn('--reuid=1000',command)
            self.assertIn('--bounding-set=-all',command)
            self.assertLess(command.index('--no-new-privs'),command.index('/usr/bin/env'))
        self.assertEqual(calls[0][-2:],['/usr/bin/ss','-tupn'])
        self.assertEqual(calls[1][-4:],['/usr/sbin/ip','-6','route','show'])
