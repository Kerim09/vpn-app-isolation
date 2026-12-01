#!/usr/bin/python3
"""Read-only comparison with the MAX Linux static audit, never starts MAX."""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

VERSION = "26.42.0"
# Relative to /usr/share. Do not discover files from an untrusted desktop entry.
AUDITED = {
    "max/bin/max": "2b0ca7925f1736e40cafc182e6245fea8333831951301563039266ae32475886",
    "max/bin/crashpad_handler": "0e6ca3ca09a4ea37f2fa3694519c15ff34a29d09916b83fa17f84d4fdccc39aa",
    "max/bin/max-service/bin/max-service": "a99eb62b78fe56965d7b1fbba946a35957786081e5d3497c577793e58ca4fb72",
    "max/libexec/QtWebEngineProcess": "ad8aa47d354af99198ae6e537420219775a9aaa043137a441bb22c8bf5f93e8c",
    "max/lib64/libtracer_crash_reporter.so": "6bde7fbf73c76a192c41b8af6ed2e97769091483f5b16df144db6e771f4b66d5",
    "max/lib64/libupdater_oneme.so": "10a4621f8b2e7b8d74c8000135108b138f1948ca44f0ff142d6d7f78faa98a27",
    "max/plugins/platforms/libqxcb.so": "15bbccde8ff47b4396d0ec31c6cdf8e16af29648a4acb2f26f83290ea322ac11",
    "applications/max.desktop": "39551288804be8fe3bedd1a958d3e75bc4b08888fe3b611ca6c317e1a3e809dc",
}


def digest(root: Path, relative: str) -> str:
    directories = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    directory = os.open(root, directories)
    try:
        path = Path(relative)
        for part in path.parts[:-1]:
            child = os.open(part, directories, dir_fd=directory)
            os.close(directory)
            directory = child
        # O_PATH pins the inode without opening a device or waiting on a FIFO.
        fd = os.open(path.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1024**3:
                raise ValueError("unsupported component type or size")
            checksum = hashlib.sha256()
            with open(f"/proc/self/fd/{fd}", "rb") as stream:
                remaining = info.st_size
                while remaining:
                    block = stream.read(min(remaining, 1024**2))
                    if not block:
                        raise ValueError("component truncated")
                    checksum.update(block)
                    remaining -= len(block)
            if os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
                raise ValueError("component changed during read")
            return checksum.hexdigest()
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def package_identity() -> str:
    query = "/usr/bin/dpkg-query"
    return subprocess.check_output(
        [query, "-W", "-f=${Status}\t${Architecture}\t${Version}", "max"],
        text=True, timeout=10, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        stderr=subprocess.DEVNULL,
    )


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        if package_identity() != f"install ok installed\tamd64\t{VERSION}":
            print("REVIEW REQUIRED: package status, version or architecture differs.")
            return 1
        changed = [path for path, expected in AUDITED.items()
                   if digest(Path("/usr/share"), path) != expected]
        if changed:
            print("REVIEW REQUIRED: changed components:", *changed, sep="\n")
            return 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"INCOMPLETE: {exc}", file=sys.stderr)
        return 2
    print(f"MATCH: MAX {VERSION} amd64 and {len(AUDITED)} audited component hashes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
