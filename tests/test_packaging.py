import io
import tempfile
import shutil
from pathlib import Path
import subprocess
import tarfile
import unittest

from vpn_app_isolation import __version__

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
        package = ROOT/f'dist/vpn-app-isolation_{__version__}_amd64.deb'
        if not package.exists():
            self.skipTest('Build artifact not present')
        process = subprocess.Popen(['/usr/bin/dpkg-deb','--fsys-tarfile',str(package)],stdout=subprocess.PIPE)
        count = 0
        verified_sources = 0
        with tarfile.open(fileobj=process.stdout,mode='r|') as archive:
            for item in archive:
                self.assertEqual(item.uid,0)
                self.assertEqual(item.gid,0)
                self.assertFalse(item.mode & 0o022,item.name)
                self.assertFalse(item.mode & 0o6000,item.name)
                prefix = 'usr/lib/vpn-app-isolation/vpn_app_isolation/'
                name = item.name.removeprefix('./')
                if item.isfile() and name.startswith(prefix):
                    source = ROOT/'src/vpn_app_isolation'/name[len(prefix):]
                    verified_sources += 1
                    self.assertTrue(source.is_file(),item.name)
                    self.assertEqual(archive.extractfile(item).read(),source.read_bytes(),item.name)
                count += 1
        process.stdout.close()
        self.assertEqual(process.wait(),0)
        self.assertGreater(count,20)
        expected_sources = [p for p in (ROOT/'src/vpn_app_isolation').rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc']
        self.assertEqual(verified_sources,len(expected_sources))

    def test_built_package_and_installer_use_current_version(self):
        package = ROOT/f'dist/vpn-app-isolation_{__version__}_amd64.deb'
        installer = ROOT/f'dist/VPN-App-Isolation-{__version__}-Linux-x86_64-installer.run'
        if not package.exists() or not installer.exists():
            self.skipTest('Current build artifacts not present')
        result = subprocess.run(['/usr/bin/dpkg-deb','--field',str(package),'Version'],capture_output=True,text=True,check=True)
        self.assertEqual(result.stdout.strip(),__version__)
        result = subprocess.run([str(installer),'--help'],capture_output=True,text=True,check=True)
        self.assertIn(__version__,result.stdout)

    def test_installer_payload_contains_only_release_files_and_root_metadata(self):
        installer = ROOT/f'dist/VPN-App-Isolation-{__version__}-Linux-x86_64-installer.run'
        if not installer.exists():
            self.skipTest('Current installer not present')
        header,payload = installer.read_bytes().split(b'\n__VAI_PAYLOAD_BELOW__\n',1)
        expected = {f'vpn-app-isolation_{__version__}_amd64.deb','install.sh','uninstall.sh','update.sh','VERSION','SHA256SUMS'}
        with tarfile.open(fileobj=io.BytesIO(payload),mode='r:gz') as archive:
            self.assertEqual(set(archive.getnames()),expected)
            for item in archive:
                self.assertTrue(item.isfile())
                self.assertEqual((item.uid,item.gid,item.uname,item.gname),(0,0,'root','root'))
                self.assertFalse(item.mode & 0o022)
            self.assertEqual(archive.extractfile('VERSION').read().decode().strip(),__version__)
            for name in ['install.sh','update.sh','uninstall.sh']:
                self.assertEqual(archive.extractfile(name).read(),(ROOT/name).read_bytes())


class InstallerMetadataSafetyTests(unittest.TestCase):
    def test_multiarch_check_requires_installed_target_or_all_architecture(self):
        import os
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)
            shutil.copyfile(ROOT/'install.sh',base/'install.sh')
            (base/'VERSION').write_text(__version__+'\n')
            (base/f'vpn-app-isolation_{__version__}_amd64.deb').touch()
            fixture=base/'fixture.bash'
            fixture.write_text('dpkg-deb() { printf "%s\\n" libfixture; }\ndpkg-query() {\n case "$*" in *\'${Architecture}\'*) printf "%s\\n" "$VAI_FIXTURE_DPKG";; *) printf "%s" installedinstalled;; esac\n}\n')
            for statuses,expected in [('amd64 installed\ni386 installed',0),('all installed',0),('i386 installed',1),('amd64 config-files\ni386 installed',1),('amd64 installed\ni386 config-files',0)]:
                with self.subTest(statuses=statuses):
                    result=subprocess.run(['/bin/bash',str(base/'install.sh'),'--check'],capture_output=True,text=True,env={**os.environ,'BASH_ENV':str(fixture),'VAI_FIXTURE_DPKG':statuses})
                    if 'Supported:' in result.stderr:self.skipTest('Ubuntu target only')
                    self.assertEqual(result.returncode,expected,result.stdout+result.stderr)

    def test_check_refuses_corrupt_local_package_instead_of_empty_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);shutil.copyfile(ROOT/'install.sh',base/'install.sh');(base/'install.sh').chmod(0o755)
            (base/'VERSION').write_text(__version__+'\n')
            (base/f'vpn-app-isolation_{__version__}_amd64.deb').write_text('corrupt artifact fixture')
            result=subprocess.run([str(base/'install.sh'),'--check'],capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)

    def test_extra_options_are_rejected_before_any_action(self):
        for script in ['install.sh','update.sh','uninstall.sh']:
            result=subprocess.run([str(ROOT/script),'--dry-run','--unexpected'],capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('Too many arguments',result.stderr)
