import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.offline import open_storage, run


class OfflineTests(unittest.TestCase):
    def test_pinned_storage_and_replaced_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            identity = "1" * 24
            with open_storage(home, identity) as storage:
                inode = os.fstat(storage["downloads"]).st_ino
            base = home / ".local/share/vpn-app-isolation/sandboxes" / identity
            self.assertEqual(inode, (base / "downloads").stat().st_ino)
            (base / "downloads").rename(base / "old")
            (base / "downloads").symlink_to(home)
            with self.assertRaises(OSError), open_storage(home, identity):
                self.fail("followed a replacement symlink")

    def test_private_mode_and_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            with self.assertRaises(IsolationError), open_storage(home, "../bad"):
                self.fail("accepted invalid ID")
            with open_storage(home, "a" * 24) as store:
                os.fchmod(store["data"], 0o755)
            with self.assertRaises(IsolationError), open_storage(home, "a" * 24):
                self.fail("accepted unsafe permissions")

    def test_root_refused(self) -> None:
        with patch("os.getuid", return_value=0), self.assertRaises(IsolationError):
            run(Path("/invalid"), "a" * 24, ["/usr/bin/true"])

    def test_single_attempt_private_fds_and_no_host_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch("os.getuid", return_value=os.stat(tmp).st_uid), \
             patch("subprocess.run", return_value=subprocess.CompletedProcess([], 9)) as launch:
            if os.getuid() == 0:
                self.skipTest("root prohibited for offline launch")
            with patch("vpn_app_isolation.offline.filter_fd", side_effect=lambda: os.memfd_create("fixture")):
                self.assertEqual(run(Path(tmp), "b" * 24, ["/usr/bin/true"]), 9)
            launch.assert_called_once()
            args = launch.call_args.args[0]
            kw = launch.call_args.kwargs
            for option in ("--unshare-net", "--disable-userns", "--clearenv", "--cap-drop", "--seccomp"):
                self.assertIn(option, args)
            self.assertNotIn("--share-net", args)
            self.assertEqual(kw["env"], {"PATH": "/usr/bin"})
            self.assertTrue(kw["close_fds"])
            for name in ("stdin", "stdout", "stderr"):
                self.assertEqual(kw[name], subprocess.DEVNULL)
