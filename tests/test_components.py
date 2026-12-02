"""Application attribution on a live synthetic tree and explicit namespace fixtures."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from vpn_app_isolation.daemon.processes import components, snapshot
from vpn_app_isolation.launchers.restart import select_tree
from vpn_app_isolation.common import IsolationError


def row(pid: int, parent: int, exe: str, start: str, group: str = "") -> dict:
    return dict(pid=pid, ppid=parent, start=start, session=1, cgroup=group, executable=exe)


class ComponentTests(unittest.TestCase):
    def test_real_main_child_and_threads_counted_once(self):
        with tempfile.TemporaryDirectory() as directory:
            main = Path(directory) / "messenger"
            shutil.copy2(sys.executable, main)
            script = (
                "import threading, subprocess, sys\n"
                "done = threading.Event()\n"
                "thread = threading.Thread(target=done.wait); thread.start()\n"
                "with subprocess.Popen(['/usr/bin/sleep', '30']) as child:\n"
                " print(child.pid, flush=True)\n"
                " try: sys.stdin.buffer.read(1)\n"
                " finally: child.terminate(); done.set()\n"
            )
            with subprocess.Popen([str(main), "-I", "-c", script], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, start_new_session=True) as app:
                try:
                    child = int(app.stdout.readline())
                    rows = components(snapshot(os.getuid()), str(main), sessions={app.pid})
                    self.assertEqual({r["pid"] for r in rows}, {app.pid, child})
                    parent = next(r for r in rows if r["pid"] == app.pid)
                    self.assertGreaterEqual(parent["threads"], 2)
                    self.assertTrue(all(r["owned"] for r in rows))
                    self.assertTrue(all("cmdline" not in r for r in rows))
                finally:
                    app.stdin.close()

    def test_reparented_helpers_and_reused_pids_have_distinct_evidence(self):
        group = "/app.slice/app-messenger@example.service"
        rows = [row(30, 1, "/pkg/main", "20", group),
                row(31, 1, "/pkg/service", "22", group),
                row(32, 31, "/shared/renderer", "22"),
                row(33, 1, "/shared/renderer", "23"),
                row(34, 1, "/helper", "42", "/app.slice/app-messenger-extra-123.scope"),
                row(35, 1, "/shared/renderer", "55")]
        rows[0].update(session=30, protected=True)
        for r in rows[1:]:
            r["protected"] = False
        result = components(rows, "/pkg/main", "messenger.desktop",
                            remembered={(33, "23"), (35, "54")}, sessions={30})
        self.assertEqual([(r["pid"], r["role"]) for r in result],
                         [(30, "main"), (31, "unit"), (32, "child"), (33, "observed")])
        with self.assertRaises(IsolationError):
            select_tree({"app_processes": {"app": result}}, "app")
        self.assertEqual([r["pid"] for r in result if r["owned"]], [30])

    def test_package_private_helper_remains_visible_after_main_exit(self):
        rows = [row(41, 1, "/pkg/bin/helper", "100"), row(42, 1, "/other/bin/helper", "105")]
        result = components(rows, "/pkg/bin/app", package=frozenset({"/pkg/bin/helper"}))
        self.assertEqual([(r["pid"], r["owned"]) for r in result], [(41, False)])

    def test_stop_rechecks_netns_after_pinning_and_never_signals_changed_tree(self):
        from unittest.mock import patch
        from vpn_app_isolation.launchers.restart import terminate_for_restart
        proc = dict(pid=100, ppid=1, session=100, net=99, start="9", protected=True, owned=True)
        ns = Path("/proc/self/ns/pid").stat().st_ino
        status = {"observer_pid_namespace": ns, "app_processes": {"key": [proc]}, "checks": {"identity": True}}
        changed = {**status, "app_processes": {"key": [{**proc, "start": "12"}]}}
        with (patch("os.getuid", return_value=1000), patch("os.pidfd_open", return_value=75),
              patch("os.close") as close, patch("signal.pidfd_send_signal") as send,
              patch("vpn_app_isolation.launchers.restart.Client.status", return_value=changed)):
            with self.assertRaises(IsolationError):
                terminate_for_restart(status, "key")
            send.assert_not_called()
            close.assert_called_once_with(75)
