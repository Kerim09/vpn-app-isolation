import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vpn_app_isolation.profiles import PRESETS, parse_profile, read_profile, write_profile


class ProfileTests(unittest.TestCase):
    def test_portable_roundtrip(self) -> None:
        with TemporaryDirectory() as temp:
            for name, profile in PRESETS.items():
                target = Path(temp) / name
                write_profile(target, profile)
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                self.assertEqual(read_profile(target), profile)
                with self.assertRaises(FileExistsError):
                    write_profile(target, profile)

    def test_reject_ambiguous_unknown_and_inconsistent_policies(self) -> None:
        for raw in [
            'null', '[]', '{}', '{"schema":true,"network":"direct","system":"off"}',
            '{"schema":1,"schema":1,"network":"direct","system":"off"}',
            '{"schema":1,"network":"host","system":"messenger"}',
            '{"schema":1,"network":{},"system":"restricted"}',
            '{"schema":1,"network":"offline","system":"off","executable":"/bin/sh"}',
            ' ' * 1025,
        ]:
            with self.subTest(raw=raw[:80]), self.assertRaises(ValueError):
                parse_profile(raw)

    def test_refuse_fifo_symlink_and_non_ascii(self) -> None:
        with TemporaryDirectory() as temp:
            target = Path(temp) / 'profile'
            os.mkfifo(target)
            with self.assertRaises(ValueError):
                read_profile(target)
            target.unlink()
            target.write_bytes(b'\xff')
            with self.assertRaises(ValueError):
                read_profile(target)
            alias = Path(temp) / 'alias'
            alias.symlink_to(target)
            with self.assertRaises(OSError):
                read_profile(alias)
