import json
from pathlib import Path
import tempfile
import unittest

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.firewall.readiness import preview, readiness


class ReadinessTests(unittest.TestCase):
    def test_plan_counts_conflicts_without_exporting_rules_or_opening_ports(self):
        calls = []
        def execute(argv, **options):
            calls.append(argv)
            if argv[-2:] == ["rule", "show"]:
                return json.dumps([{"priority":100, "iif":"vai-host", "table":42760},
                                   {"priority":101, "iif":"foreign-name", "table":123}])
            if argv[-1] == "chains":
                return '{"nftables":[{"chain":{"hook":"forward","table":"foreign-name"}}]}'
            if argv[0].endswith("/ss"):
                return "foreign-name\n"
            if argv[-1] == "status":
                return "Status: inactive"
            if argv[0].endswith("/nmcli"):
                return "foreign-name:wireguard:connected"
            if argv[0].endswith("/systemctl"):
                raise IsolationError("permission")
            return "[]"
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)/"defaults"
            config.write_text('DEFAULT_FORWARD_POLICY="DROP"\nIPV6=yes\nIGNORED=private\n')
            report = readiness(execute, config, Path(directory))
        self.assertEqual(report["ufw"], "INACTIVE")
        self.assertEqual(report["policy_conflicts"], 1)
        self.assertEqual(report["external_forward_chains"], 1)
        self.assertEqual(report["vpn_devices"], 1)
        self.assertEqual(report["proposed_port_exceptions"], [])
        self.assertNotIn("foreign-name", json.dumps(report))
        self.assertIsNone(report["docker"])
        self.assertFalse(any("enable" in call for call in calls))
        self.assertTrue(preview(execute))
        self.assertEqual(calls[-1], ["/usr/sbin/ufw", "--dry-run", "enable"])
