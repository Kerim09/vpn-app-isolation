from pathlib import Path
import unittest
from unittest.mock import patch

from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.microphone import selected_source


class SourceSelectionTests(unittest.TestCase):
    def test_refuse_unknown_monitors_and_network_sources(self) -> None:
        for response in ('[{"name":"in"}]', '[{"name":"in","monitor_source":"sink"}]',
                         '[{"name":"in","monitor_source":"","flags":["NETWORK"]}]', '[]'):
            with self.subTest(response=response), patch('subprocess.check_output', side_effect=['in',response]):
                with self.assertRaises(IsolationError):
                    selected_source('unix:/synthetic', Path('/synthetic'))

    def test_accept_identified_nonmonitor(self) -> None:
        with patch('subprocess.check_output', side_effect=['in','[{"name":"in","monitor_source":null,"flags":[]}]']):
            self.assertEqual(selected_source('unix:/synthetic', Path('/synthetic')), 'in')
