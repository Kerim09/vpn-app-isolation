#!/usr/bin/python3
"""Download pinned Qt binary dependencies, verify each exact wheel hash."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
output = root/'.local/wheels'
output.mkdir(parents=True,exist_ok=True)
lock = json.loads((root/'packaging/wheels.lock.json').read_text())
subprocess.run([sys.executable,'-m','pip','download','--only-binary=:all:','--no-deps',
    '--platform','manylinux_2_34_x86_64','--python-version','39','--implementation','cp','--abi','abi3',
    '--dest',str(output),'PySide6-Essentials==6.10.2','shiboken6==6.10.2'],check=True)
for item in lock:
    path = output/item['filename']
    if hashlib.sha256(path.read_bytes()).hexdigest() != item['sha256']:
        raise SystemExit('Wheel integrity mismatch: '+item['filename'])
print('Exact Qt wheel hashes verified.')
