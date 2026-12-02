"""In-process bus API tests with all authorization/network/launch effects mocked.
No bus messages, root operations or host networking changes occur.
"""
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from vpn_app_isolation.launchers.desktop import Application

try:
    import dbus
    import dbus.service
    from gi.repository import GLib
except ImportError:
    dbus = None


@unittest.skipIf(dbus is None, 'distro python3-dbus/gi required for API simulation')
class ServiceTests(unittest.TestCase):
    def test_sender_binding_polkit_denial_and_launch_schema(self):
        from vpn_app_isolation.daemon import service
        config = {'schema':1,'dns':['9.9.9.9'],'interfaces':[],'prefer':'metric','log_level':'INFO'}
        bus = Mock()
        bus.get_unix_user.return_value = 1000
        authority = Mock()
        authority.CheckAuthorization.return_value = (True,False,{})
        exported = []
        def capture(instance,*args,**kwargs):
            exported.append(instance)
        fake_engine = Mock()
        fake_engine.last_error = None
        fake_engine.marker.exists.return_value = False
        fake_engine.marker.read_text.return_value = '{"namespace_inode":99}'
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            mocked_launch = Mock(return_value=SimpleNamespace(pid=12345, poll=lambda: None))
            contexts = (patch.object(service,'STATE',root),
                  patch.object(service,'load_config',return_value=config),
                  patch.object(service,'Engine',return_value=fake_engine),
                  patch.object(service,'snapshot',return_value=[]),
                  patch.object(service,'discover',return_value=([],[])),
                  patch.object(service,'inspect',side_effect=lambda *x: {'state':'BLOCKED','checks':{},'processes':[]}),
                  patch.object(service,'run',return_value='enabled'),
                  patch.object(service,'launch',new=mocked_launch),
                  patch('vpn_app_isolation.daemon.launch.pwd.getpwuid',return_value=SimpleNamespace(pw_dir=name,pw_gid=1000,pw_name='test')),
                  patch.object(service.os,'geteuid',return_value=0),
                  patch.object(service.os,'umask'),
                  patch.object(dbus,'SystemBus',return_value=bus),
                  patch.object(dbus,'Interface',return_value=authority),
                  patch.object(dbus.service,'BusName',return_value=Mock()),
                  patch.object(dbus.service.Object,'__init__',capture),
                  patch.object(GLib,'MainLoop',return_value=Mock()),
                  patch.object(GLib,'unix_signal_add'),
                  patch.object(GLib,'timeout_add_seconds'))
            with ExitStack() as stack:
                for context in contexts:
                    stack.enter_context(context)
                service.main()
                self.assertEqual(len(exported),1)
                api = exported[0]
                self.assertEqual(api.Status(sender=':1.42').count('UNCONFIGURED'),1)
                app = Application('a'*24,'Test','/usr/bin/true',[],{},'','','','manual',True,'')
                import json
                api.Register(json.dumps(asdict(app)),sender=':1.42')
                self.assertTrue((root/'applications.json').exists())
                with self.assertRaisesRegex(dbus.DBusException, "already enrolled"):
                    api.Register(json.dumps({**asdict(app), "executable": "/usr/bin/false"}), sender=":1.42")
                with patch.object(service, "atomic_json", side_effect=OSError("disk full")):
                    with self.assertRaisesRegex(dbus.DBusException, "disk full"):
                        api.Remove(app.id, sender=":1.42")
                bus.get_unix_user.return_value = 1001
                with self.assertRaises(dbus.DBusException):
                    api.Remove(app.id,sender=':1.43')
                bus.get_unix_user.return_value = 1000
                authority.CheckAuthorization.return_value = (False,False,{})
                with self.assertRaises(dbus.DBusException):
                    api.Remove(app.id,sender=':1.42')
                authority.CheckAuthorization.return_value = (True,False,{})
                with self.assertRaises(dbus.DBusException):
                    api.Launch(json.dumps({'id':app.id,'files':[],'session':{},'root_command':'forbidden'}),sender=':1.42')
                mocked_launch.assert_not_called()
                result = api.Launch(json.dumps({'id':app.id,'files':[],'session':{}}),sender=':1.42')
                self.assertEqual(result,12345)
                api.SetServiceAutostart(False,sender=':1.42')
                service.run.assert_called_with(['/usr/bin/systemctl','disable','vpn-app-isolation.service'])
                self.assertEqual(mocked_launch.call_args.args[1],1000)
                self.assertEqual(mocked_launch.call_args.kwargs['namespace_inode'],99)
                mocked_launch.reset_mock()
                with self.assertLogs(service.LOG,level='ERROR'), patch.object(service,'inspect',return_value={'state':'ERROR'}):
                    with self.assertRaises(dbus.DBusException):
                        api.Launch(json.dumps({'id':app.id,'files':[],'session':{}}),sender=':1.42')
                mocked_launch.assert_not_called()
                fake_engine.block.assert_called()
                service.run.reset_mock()
                with patch.object(service,'inspect',return_value={'state':'ERROR','checks':{'identity':False}}):
                    with self.assertRaisesRegex(dbus.DBusException,'ownership unverified'):
                        api.Diagnostics(sender=':1.42')
                service.run.assert_not_called()
                self.assertEqual(authority.CheckAuthorization.call_args.args[0][0],'system-bus-name')
                bus.get_object.assert_called_once_with('org.freedesktop.PolicyKit1','/org/freedesktop/PolicyKit1/Authority',follow_name_owner_changes=True)
