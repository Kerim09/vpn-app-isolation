#!/usr/bin/python3
"""Offline source checks. Deliberately never scans/prints private audit data."""
import ast
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
errors = []
files = [p for folder in ['src','scripts','tests'] for p in (root/folder).rglob('*.py')]
for path in files:
    try:
        tree = ast.parse(path.read_text(),filename=str(path))
        compile(tree,str(path),'exec')
        for node in ast.walk(tree):
            if isinstance(node,ast.Call):
                if any(k.arg == 'shell' and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):
                    errors.append(f'{path.relative_to(root)}: shell=True prohibited')
    except (SyntaxError,UnicodeError) as exc:
        errors.append(str(exc))
for path in list(root.glob('*.sh')) + list((root/'scripts').glob('*.sh')) + list((root/'systemd').glob('*.sh')) + list((root/'packaging').glob('*.sh')) + [root/'systemd/90-vpn-app-isolation'] + [root/'packaging'/name for name in ['prerm','postinst','postrm']]:
    proc = subprocess.run(['/bin/bash','-n',str(path)],capture_output=True,text=True)
    if proc.returncode:
        errors.append(path.name+': shell syntax failed')
for path in (root/'polkit').iterdir():
    try:
        ET.parse(path)
    except ET.ParseError:
        errors.append(path.name+': XML invalid')
for path in (root/'assets').glob('*.desktop'):
    proc = subprocess.run(['/usr/bin/desktop-file-validate',str(path)],capture_output=True,text=True)
    if proc.returncode:
        errors.append(path.name+': desktop invalid: '+proc.stderr)
# Inspect only explicitly tracked/staged content, never untracked home material.
proc = subprocess.run(['git','-C',str(root),'ls-files','-z'],capture_output=True,check=True)
for name in proc.stdout.decode().split('\0'):
    if not name:
        continue
    path = root/name
    if not path.is_file():
        continue
    if name.startswith(('.local/','.venv/','build/','dist/')):
        errors.append('Private/build file tracked: '+name)
    data = path.read_bytes()
    if re.search(rb'(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)',data):
        errors.append('Possible credential in tracked file: '+name)
if errors:
    print('\n'.join(errors),file=sys.stderr)
    raise SystemExit(1)
print(f'PASS: {len(files)} Python files, shell/XML/desktop checks, tracked credential scan')
