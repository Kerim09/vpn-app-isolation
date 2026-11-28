import os
from pathlib import Path
import tempfile
import unittest

from vpn_app_isolation.file_exchange import copy_selected, directory


class SelectedFileTests(unittest.TestCase):
    def test_single_file_copy_and_refusals(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base/'selected').write_bytes(b'fixture')
            (base/'symlink').symlink_to('selected')
            os.mkfifo(base/'fifo')
            with directory(base) as fd:
                copy_selected(fd, 'selected', fd, 'output', exporting=True)
                self.assertEqual((base/'output').read_bytes(), b'fixture')
                self.assertEqual((base/'output').stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    copy_selected(fd, 'selected', fd, 'output', exporting=True)
                for name in ('../selected', 'symlink', 'fifo'):
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        copy_selected(fd, name, fd, 'refused', exporting=True)
                os.link(base/'selected', base/'another')
                with self.assertRaises(ValueError):
                    copy_selected(fd, 'another', fd, 'refused', exporting=True)
                self.assertFalse((base/'refused').exists())
