import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.daemon import enter
from vpn_app_isolation.networking import identity


class RuntimeOwnershipTests(unittest.TestCase):
    def test_netlink_identity_and_strict_marker_match(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            namespace = base/'namespace'
            namespace.write_text('synthetic namespace inode fixture')
            boot = base/'boot'
            boot.write_text('test-boot\n')
            def path(value):
                if str(value) == '/proc/sys/kernel/random/boot_id':
                    return boot
                if str(value) == '/run/netns':
                    return base
                return Path(value)
            namespace.rename(base/'vai-direct')
            def execute(args):
                self.assertEqual(args, ['/usr/sbin/ip','-j','-d','link','show','dev','vai-host'])
                return json.dumps([{'ifname':'vai-host','ifindex':11,'linkinfo':{'info_kind':'veth'}}])
            with patch.object(identity,'Path',side_effect=path):
                actual = identity.runtime_identity(execute)
            self.assertEqual(actual['boot'],'test-boot')
            self.assertEqual(actual['veth_index'],11)
            self.assertEqual(actual['namespace_inode'],(base/'vai-direct').stat().st_ino)
            record = {'schema':1,'phase':'ready',**actual}
            self.assertTrue(identity.matches_identity(record,actual))
            for key,value in [('namespace_inode',0),('namespace_inode',True),('veth_index',99),('boot','old'),('phase','creating')]:
                self.assertFalse(identity.matches_identity({**record,key:value},actual))

    def test_non_veth_cannot_be_adopted(self):
        def execute(args):
            return json.dumps([{'ifname':'vai-host','ifindex':11,'linkinfo':{'info_kind':'wireguard'}}])
        with self.assertRaises(IsolationError):
            identity.runtime_identity(execute)


class ChildNamespacePinTests(unittest.TestCase):
    def test_rebound_namespace_rejected_before_mount_or_exec(self):
        actual = Path('/proc/self/ns/net').stat().st_ino
        args = ['vai-enter','1000',f'--namespace-inode={actual+1}',*enter.expected_prefix(1000,1000),'/usr/bin/true']
        with (patch.object(enter.os,'geteuid',return_value=0),
              patch.object(enter.sys,'argv',args),
              patch('pwd.getpwuid',return_value=SimpleNamespace(pw_gid=1000)),
              patch.object(enter,'mask_brokers') as mounts,
              patch.object(enter.os,'execve') as execute):
            with self.assertRaisesRegex(SystemExit,'Namespace identity changed'):
                enter.main()
            mounts.assert_not_called()
            execute.assert_not_called()

    def test_correct_pin_keeps_permanent_drop_prefix(self):
        actual = Path('/proc/self/ns/net').stat().st_ino
        prefix = enter.expected_prefix(1000,1000)
        args = ['vai-enter','1000',f'--namespace-inode={actual}',*prefix,'/usr/bin/true']
        with (patch.object(enter.os,'geteuid',return_value=0),
              patch.object(enter.sys,'argv',args),
              patch('pwd.getpwuid',return_value=SimpleNamespace(pw_gid=1000)),
              patch.object(enter,'mask_brokers') as mounts,
              patch.object(enter.os,'execve') as execute):
            enter.main()
            mounts.assert_called_once_with(1000)
            self.assertEqual(execute.call_args.args[0],'/usr/bin/setpriv')
            self.assertEqual(execute.call_args.args[1][1:10],prefix)


class NamespaceConfigPermissionsTests(unittest.TestCase):
    def test_public_resolver_files_readable_under_daemon_private_umask(self):
        import os
        from vpn_app_isolation.networking.engine import write_namespace_file
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'resolv.conf'
            previous=os.umask(0o077)
            try:
                write_namespace_file(path,'nameserver 9.9.9.9\n')
                inode=path.stat().st_ino
                self.assertEqual(path.stat().st_mode & 0o777,0o644)
                path.chmod(0o600)
                write_namespace_file(path,'nameserver 149.112.112.112\n')
                self.assertEqual(path.stat().st_ino,inode)
                self.assertEqual(path.stat().st_mode & 0o777,0o644)
                self.assertIn('149.112.112.112',path.read_text())
            finally:
                os.umask(previous)


class NamespaceConfigPathSafetyTests(unittest.TestCase):
    def test_symlink_and_hardlink_sources_cannot_truncate_foreign_data(self):
        import os
        from vpn_app_isolation.networking.engine import write_namespace_file
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);foreign=base/'foreign';foreign.write_text('PRESERVE')
            alias=base/'resolv.conf';alias.symlink_to(foreign)
            with self.assertRaises(OSError):write_namespace_file(alias,'BAD')
            self.assertEqual(foreign.read_text(),'PRESERVE')
            alias.unlink();os.link(foreign,alias)
            with self.assertRaises(IsolationError):write_namespace_file(alias,'BAD')
            self.assertEqual(foreign.read_text(),'PRESERVE')
