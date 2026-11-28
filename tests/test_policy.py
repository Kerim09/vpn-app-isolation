import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError, interface_name, public_dns, load_config
from vpn_app_isolation.firewall.rules import guard_create, guard_update, ufw_permission
from vpn_app_isolation.networking.discovery import Uplink, physical
from vpn_app_isolation.networking.engine import Engine


class PolicyTests(unittest.TestCase):
    def engine(self, execute):
        from vpn_app_isolation.daemon.diagnostics import guard_fingerprint
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        guard={'nftables':[{'table':{'family':'inet','name':'vai_guard','comment':'vpn-app-isolation:'+'a'*32}}]}
        def observed(command,**kwargs):
            if command==['/usr/sbin/nft','-j','list','table','inet','vai_guard']:
                return json.dumps(guard)  # Explicit ownership observation fixture.
            return execute(command,**kwargs)
        engine=Engine(Path(temporary.name),observed)
        engine.marker.write_text(json.dumps({'schema':2,'phase':'ready','token':'a'*32,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'ufw':[],'guard_fingerprint':guard_fingerprint(guard)}))
        return engine

    def test_rejects_untrusted_interface_injection(self):
        for value in ['x; reboot', '../wg', '-eth', 'eth\n0', 'a'*16, '']:
            with self.assertRaises(IsolationError):
                interface_name(value)

    def test_dns_cannot_point_at_host_or_lan_proxy(self):
        for value in ['127.0.0.53', '10.0.0.1', '::1', '224.0.0.1', 'invalid']:
            with self.assertRaises(IsolationError):
                public_dns([value])
        self.assertEqual(public_dns(['9.9.9.9']), ['9.9.9.9'])

    def test_revoke_egress_on_any_reconcile_failure(self):
        calls = []
        def execute(args, **kwargs):
            calls.append((args, kwargs))
            if args[:3] == ['/usr/sbin/ip', 'route', 'flush']:
                raise IsolationError('injected failure')
            return ''
        engine = self.engine(execute)
        with self.assertRaises(IsolationError):
            engine.reconcile({})
        self.assertEqual(calls[0][1]['data'], guard_update(None))
        self.assertEqual(calls[-1][1]['data'], guard_update(None))
        self.assertIsNone(engine.active)

    def test_unreachable_installed_even_without_uplink(self):
        calls = []
        def execute(args, **kwargs):
            calls.append(args)
            if args[0].endswith('sysctl'):
                return '1'
            if args[0].endswith('ufw'):
                return 'Status: active'
            return ''
        with patch('vpn_app_isolation.networking.engine.discover', return_value=([], [])):
            self.engine(execute).reconcile({})
        self.assertTrue(any('unreachable' in x and 'default' in x for x in calls))
        self.assertFalse(any(x[0].endswith('ufw') and 'allow' in x for x in calls))

    def test_guard_blocks_ipv6_and_host_input_before_established(self):
        rules = guard_create()
        self.assertIn('input iifname "vai-host" counter drop', rules)
        self.assertIn('meta nfproto ipv6 counter drop', rules)
        self.assertLess(rules.index('ip saddr !='), rules.index('ct state established'))
        self.assertIn('meta oif @physical', rules)
        self.assertNotIn('wg0', rules)
        self.assertNotIn('flush ruleset', rules)

    def test_virtual_is_never_physical_without_sysfs_hardware(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root/'eth0').mkdir()
            (root/'eth0/type').write_text('1')
            self.assertFalse(physical('eth0', 'ethernet', root))
            (root/'eth0/device').mkdir()
            self.assertTrue(physical('eth0', 'ethernet', root))
            self.assertFalse(physical('eth0', 'tun', root))

    def test_named_ufw_permission(self):
        self.assertEqual(ufw_permission('eth0').count('vpn-app-isolation'), 1)
        command = ufw_permission('eth0', delete=True)
        self.assertEqual(command[2:5], ['route','delete','allow'])

    def test_configuration_rejects_unknown_keys(self):
        with tempfile.TemporaryDirectory() as name:
            p = Path(name)/'config.json'
            p.write_text('{"schema": 1, "shell": "root"}')
            with self.assertRaises(IsolationError):
                load_config(p)

    def test_allow_set_commit_is_last_after_routes_and_ufw(self):
        calls = []
        up = Uplink('eth0', 7, 'ethernet', '192.0.2.2', '192.0.2.0/24', '192.0.2.1', 100)
        def execute(args, **kwargs):
            calls.append((args, kwargs))
            if args[0].endswith('sysctl'):
                return '1'
            if args[0].endswith('ufw'):
                return 'Status: active'
            return ''
        with tempfile.TemporaryDirectory() as name:
            engine = self.engine(execute)
            with patch('vpn_app_isolation.networking.engine.discover', return_value=([up], [])):
                engine.reconcile({})
        self.assertEqual(calls[-1][1]['data'], guard_update(up))
        self.assertTrue(any('unreachable' in x[0] for x in calls))
        self.assertTrue(any('allow' in x[0] for x in calls))

    def test_ufw_disappearing_during_reconcile_keeps_guard_empty(self):
        up = Uplink('eth0', 7, 'ethernet', '192.0.2.2', '192.0.2.0/24', '192.0.2.1', 100)
        for readings in [('Status: inactive',), ('',), ('Status: active', 'Status: inactive')]:
            with self.subTest(readings=readings):
                observed = iter(readings)
                updates = []

                def execute(args, **kwargs):
                    if args == ['/usr/sbin/ufw', 'status']:
                        return next(observed)
                    if args[0].endswith('sysctl'):
                        return '1'
                    if 'data' in kwargs:
                        updates.append(kwargs['data'])
                    return ''

                engine = self.engine(execute)
                with patch('vpn_app_isolation.networking.engine.discover', return_value=([up], [])):
                    engine.reconcile({})
                self.assertEqual(updates, [guard_update(None)])
                self.assertIsNone(engine.active)


class StrictSchemaTests(unittest.TestCase):
    def test_dns_rejects_wrong_json_types(self):
        for value in ['9.9.9.9', {'9.9.9.9':True}, [9], None]:
            with self.assertRaises(IsolationError):
                public_dns(value)

class NftJSONTests(unittest.TestCase):
    def test_interface_index_names_resolve_without_widening_allowlist(self):
        from vpn_app_isolation.daemon.diagnostics import ifindices
        self.assertEqual(ifindices(['eth0'],resolve=lambda name:7),[7])
        self.assertEqual(ifindices([7]),[7])
        self.assertEqual(ifindices(['7']),[7])
        for values in [[0],[True],[{}],['bad; name']]:
            with self.assertRaises((IsolationError,OSError)):
                ifindices(values)


class FreshRoutingTableTests(unittest.TestCase):
    engine = PolicyTests.engine
    def test_first_reconciliation_materializes_missing_table_before_flush(self):
        table_exists = False
        flushed = False
        def execute(args, **kwargs):
            nonlocal table_exists,flushed
            if args[:4] == ['/usr/sbin/ip','route','replace','unreachable']:
                table_exists = True
            if args[:3] == ['/usr/sbin/ip','route','flush']:
                if not table_exists:
                    raise IsolationError('Missing FIB table')
                flushed = True
            if args[0].endswith('sysctl'):
                return '1'
            if args[0].endswith('ufw'):
                return 'Status: active'
            return ''
        with patch('vpn_app_isolation.networking.engine.discover',return_value=([],[])):
            engine = self.engine(execute)
            engine.reconcile({})
        self.assertTrue(flushed)
        self.assertIsNone(engine.active)
        self.assertEqual(engine.last_error,'No verified physical default route')


class PrivateAggregateConflictTests(unittest.TestCase):
    def test_explicit_remote_private_pool_cannot_be_shadowed_by_owned_subnet(self):
        for destination,conflict in [('10.0.0.0/8',True),('10.203.0.0/16',True),('0.0.0.0/1',False),('128.0.0.0/1',False)]:
            with self.subTest(destination=destination),tempfile.TemporaryDirectory() as directory:
                calls=[]
                def execute(command,**kwargs):
                    calls.append(command)
                    if command[0].endswith('ufw') or command[1:]==['netns','list']:return ''
                    if command[0].endswith('nft'):return '{"nftables":[]}'
                    if 'route' in command:return json.dumps([{'dst':destination,'table':254,'scope':'global','dev':'foreign-vpn','gateway':'192.0.2.1'}])
                    return '[]'
                engine=Engine(Path(directory),execute,namespace_root=Path(directory)/'netns')
                if conflict:
                    with self.assertRaisesRegex(IsolationError,'subnet overlaps'):engine._check_free()
                else:engine._check_free()
                self.assertFalse(any(set(command)&{'add','delete','flush','replace','set'} for command in calls))
