import unittest

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.firewall.ufw import observe


class UfwTests(unittest.TestCase):
    def test_requires_exact_unambiguous_ufw_status(self):
        for text, state in [
            ('Status: inactive\n', 'INACTIVE'),
            ('Status: active\n\nRules follow', 'ACTIVE'),
            ('Status: active (exited)', 'UNKNOWN'),
            ('Status: inactive\nStatus: active', 'UNKNOWN'),
            ('', 'UNKNOWN'),
        ]:
            with self.subTest(text=text):
                self.assertEqual(observe(lambda _: text), state)

    def test_unavailable_is_distinct_from_inactive(self):
        def unavailable(_):
            raise IsolationError('permission denied')

        self.assertEqual(observe(unavailable), 'UNAVAILABLE')
