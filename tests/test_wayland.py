from pathlib import Path
import os
import socket
import tempfile
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.wayland import parent_display, run


class WaylandTests(unittest.TestCase):
    def test_only_owned_socket_in_private_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as server:
            runtime = Path(directory)
            path = runtime / "wayland-3"
            server.bind(str(path))
            fd = parent_display(runtime, path.name)
            try:
                self.assertEqual(os.fstat(fd).st_ino, path.stat().st_ino)
            finally:
                os.close(fd)
            (runtime / 'wayland-4').symlink_to(path)
            (runtime / 'wayland-5').touch()
            for name in ('wayland-4', 'wayland-5', str(path), '../wayland-3', ''):
                with self.subTest(name=name), self.assertRaises(IsolationError):
                    parent_display(runtime, name)
            runtime.chmod(0o755)
            with self.assertRaises(IsolationError):
                parent_display(runtime, path.name)

    def test_no_display_or_disallowed_command_never_launches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch('subprocess.Popen') as launch:
            for cmd in (['/usr/bin/true'], ['/usr/bin/true', '--no-sandbox'], ['/usr/share/max/bin/max']):
                with self.assertRaises((IsolationError, FileNotFoundError)):
                    run(Path(tmp), 'f' * 24, cmd, Path(tmp), 'wayland-0')
            launch.assert_not_called()
