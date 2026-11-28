import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check-max-package.py"
spec = importlib.util.spec_from_file_location("max_package", SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class MaxPackageTests(unittest.TestCase):
    def test_hash_regular_and_refuse_special_files_or_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            (root / "bin/app").write_bytes(b"fixture")
            self.assertEqual(audit.digest(root, "bin/app"), hashlib.sha256(b"fixture").hexdigest())
            (root / "link").symlink_to(root / "bin")
            (root / "launch").symlink_to(root / "bin/app")
            os.mkfifo(root / "fifo")
            for path in ["link/app", "launch", "fifo", "missing"]:
                with self.subTest(path=path), self.assertRaises((ValueError, OSError)):
                    audit.digest(root, path)

    def test_review_changed_version_before_reading_components(self) -> None:
        with patch("sys.argv", [str(SCRIPT)]), patch.object(audit, "digest") as fingerprint:
            with patch.object(audit, "package_identity", return_value="install ok installed\tamd64\tnew"):
                self.assertEqual(audit.main(), 1)
                fingerprint.assert_not_called()
