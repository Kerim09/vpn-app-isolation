from pathlib import Path
import subprocess
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PackagingTests(unittest.TestCase):
    def test_help_and_dry_run_do_not_require_root(self):
        for script in ['install.sh','update.sh','uninstall.sh']:
            for mode in ['--help','--dry-run']:
                result = subprocess.run([str(ROOT/script),mode],capture_output=True,text=True)
                # check OS may be unsupported on CI runner; Ubuntu 24/26 succeeds.
                if 'Supported:' not in result.stderr:
                    self.assertEqual(result.returncode,0,result.stderr)

    def test_deb_code_is_protected_and_no_setuid(self):
        package = ROOT/'dist/vpn-app-isolation_0.1.0_amd64.deb'
        if not package.exists():
            self.skipTest('Build artifact not present')
        process = subprocess.Popen(['/usr/bin/dpkg-deb','--fsys-tarfile',str(package)],stdout=subprocess.PIPE)
        count = 0
        with tarfile.open(fileobj=process.stdout,mode='r|') as archive:
            for item in archive:
                self.assertEqual(item.uid,0)
                self.assertEqual(item.gid,0)
                self.assertFalse(item.mode & 0o022,item.name)
                self.assertFalse(item.mode & 0o6000,item.name)
                count += 1
        process.stdout.close()
        self.assertEqual(process.wait(),0)
        self.assertGreater(count,20)
