from dataclasses import asdict
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.daemon.launch import launch_command
from vpn_app_isolation.launchers.desktop import Application, Overrides, discover, expand, parse_exec
from vpn_app_isolation.daemon.diagnostics import anonymize, guard_fingerprint


class LauncherTests(unittest.TestCase):
    def test_max_env_wrapper_and_field_codes_preserved(self):
        exe, args, env = parse_exec('env QTWEBENGINE_CHROMIUM_FLAGS=--disable-gpu /usr/bin/true %U')
        self.assertEqual(args, ['%U'])
        self.assertEqual(env['QTWEBENGINE_CHROMIUM_FLAGS'], '--disable-gpu')
        self.assertEqual(expand(args, ['max://example'], name='MAX', icon='', desktop='x'), ['max://example'])

    def test_no_shell_or_sandbox_disabling(self):
        for command in ["sh -c 'echo no'", '/usr/bin/true --no-sandbox', 'env LD_PRELOAD=/tmp/lib.so /usr/bin/true', '/usr/bin/true --file=%U']:
            with self.assertRaises(IsolationError):
                parse_exec(command)

    def test_field_codes_unicode_and_literal_percent(self):
        _, args, _ = parse_exec('/usr/bin/true "hello world" %% %c %i %k %F')
        self.assertEqual(expand(args, ['a b', 'ю'], name='Имя', icon='max', desktop='/x'),
                         ['hello world', '%', 'Имя', '--icon', 'max', '/x', 'a b', 'ю'])

    def test_override_restores_original_exact_bytes(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            data = root/'applications'
            data.mkdir()
            desktop = data/'max.desktop'
            original = '[Desktop Entry]\nType=Application\nName=MAX\nExec=/usr/bin/true %U\nDBusActivatable=true\nMimeType=x-scheme-handler/max;\n'
            desktop.write_text(original)
            app = discover([data])[0]
            overrides = Overrides(data, root/'state')
            overrides.enable(app)
            self.assertIn('DBusActivatable=false', desktop.read_text())
            self.assertIn('MimeType=x-scheme-handler/max;', desktop.read_text())
            self.assertIn('vai-launch', desktop.read_text())
            overrides.disable(app.id)
            self.assertEqual(desktop.read_text(), original)

    def test_external_override_changes_are_never_clobbered(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root/'system'
            source.mkdir()
            (source/'app.desktop').write_text('[Desktop Entry]\nType=Application\nName=A\nExec=/usr/bin/true\n')
            app = discover([source])[0]
            overrides = Overrides(root/'user', root/'state')
            overrides.enable(app)
            target = root/'user/app.desktop'
            target.write_text('user modification')
            with self.assertRaises(IsolationError):
                overrides.disable(app.id)
            self.assertEqual(target.read_text(), 'user modification')

    def test_drop_precedes_app_and_no_proxy_loader_in_root_environment(self):
        app = {'arguments': ['%U'], 'environment': {}, 'name': 'A', 'icon': '', 'desktop': '', 'executable': '/usr/bin/true'}
        from types import SimpleNamespace
        with patch('pwd.getpwuid', return_value=SimpleNamespace(pw_gid=1000, pw_dir='/home/example', pw_name='example')):
            command, env = launch_command(app, 1000, ['max://example'], {'WAYLAND_DISPLAY': 'wayland-0'}, namespace_inode=99)
            self.assertLess(command.index('--no-new-privs'), command.index('/usr/bin/true'))
            self.assertIn('--bounding-set=-all', command)
            self.assertIn('--namespace-inode=99', command)
            self.assertNotIn('LD_PRELOAD', env)
            self.assertNotIn('http_proxy', env)
            self.assertIn('/nonexistent/', env['DBUS_SESSION_BUS_ADDRESS'])
            with self.assertRaises(IsolationError):
                launch_command(app, 1000, [], {'LD_PRELOAD': '/evil'}, namespace_inode=99)
            with self.assertRaises(IsolationError):
                launch_command(app, 0, [], {}, namespace_inode=99)

    def test_export_is_allowlisted(self):
        result = anonymize({'state': 'ERROR', 'checks': {'guard': True}, 'uplink': {'gateway': 'PRIVATE'}, 'error': 'SECRET', 'connections': 'PRIVATE'})
        self.assertNotIn('PRIVATE', str(result))
        self.assertNotIn('SECRET', str(result))

    def test_guard_fingerprint_ignores_counters_but_not_rules(self):
        a = {'nftables': [{'rule': {'handle': 1, 'expr': [{'counter': {'packets': 10}}, {'drop': None}]}}]}
        b = {'nftables': [{'rule': {'handle': 2, 'expr': [{'counter': {'packets': 20}}, {'drop': None}]}}]}
        self.assertEqual(guard_fingerprint(a), guard_fingerprint(b))
        b['nftables'][0]['rule']['expr'][-1] = {'accept': None}
        self.assertNotEqual(guard_fingerprint(a), guard_fingerprint(b))

class MenuEnrollmentSafetyTests(unittest.TestCase):
    def test_menu_override_requires_observed_protected_process(self):
        from vpn_app_isolation.launchers.desktop import require_verified_process
        key = 'a'*24
        status = {'state':'ACTIVE','apps':{key:{'desktop':'/usr/share/applications/max.desktop'}},'app_processes':{key:[]}}
        with self.assertRaises(IsolationError):
            require_verified_process(status,key)
        status['app_processes'][key] = [{'protected':False}]
        with self.assertRaises(IsolationError):
            require_verified_process(status,key)
        status['app_processes'][key] = [{'protected':True}]
        require_verified_process(status,key)
        status['state'] = 'BLOCKED'
        with self.assertRaises(IsolationError):
            require_verified_process(status,key)

class RestartSelectionTests(unittest.TestCase):
    def test_restart_selects_children_without_unrelated_app(self):
        from vpn_app_isolation.launchers.restart import select_tree
        parent={'owned':True,'pid':100,'ppid':1,'protected':True}
        child={'owned':True,'pid':101,'ppid':100,'protected':True}
        unrelated={'pid':200,'ppid':1,'protected':True}
        status={'app_processes':{'key':[parent,child]},'processes':[parent,child,unrelated]}
        self.assertEqual([p['pid'] for p in select_tree(status,'key')],[101,100])
        parent['protected']=False
        with self.assertRaises(IsolationError):
            select_tree(status,'key')


class DesktopPrecedenceTests(unittest.TestCase):
    def test_effective_localized_entry_action_and_gpu_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            user, system = base/"user", base/"system"
            for root in (system, user):
                root.mkdir()
            (system/"app.desktop").write_text("[Desktop Entry]\nType=Application\nName=A\nExec=/usr/bin/true\n")
            prefix = "env QTWEBENGINE_CHROMIUM_FLAGS=--disable-gpu /usr/bin/true"
            entry = user/"app.desktop"
            original = ("[Desktop Entry]\nType=Application\nName=A\nName[ru]=Тест\n"
                        f"Exec={prefix} %U\nActions=Open;\nMimeType=text/plain;\n"
                        f"[Desktop Action Open]\nName=Open\nExec={prefix} \"with spaces\" %F\n")
            entry.write_text(original)
            manager = Overrides(user, base/"state")
            with self.assertRaises(IsolationError):
                manager.enable(discover([system])[0])
            app, = discover([user, system], language="ru")
            self.assertEqual(app.name, "Тест")
            self.assertEqual(app.actions["Open"], ["with spaces", "%F"])
            manager.enable(app)
            self.assertIn("--desktop-action=Open -- %F", entry.read_text())
            self.assertIn(" -- %U", entry.read_text())
            manager.disable(app.id)
            self.assertEqual(original, entry.read_text())

    def test_unsupported_entry_remains_blocked_after_registration(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = base/"app.desktop"
            source.write_text("[Desktop Entry]\nType=Application\nName=A\nExec=/usr/bin/true\n")
            app = discover([base])[0]
            source.write_text(source.read_text() + "Terminal=true\n")
            with self.assertRaises(IsolationError):
                Overrides(base/"user", base/"state").enable(app)
            self.assertFalse((base/"user/app.desktop").exists())
