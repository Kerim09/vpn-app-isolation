#!/usr/bin/python3
"""Read-only comparison with the MAX Linux static audit, never starts MAX."""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

VERSION = "26.41.1"
# Relative to /usr/share. Do not discover files from an untrusted desktop entry.
AUDITED = {
    "max/bin/max": "27885d8b14c3625d2934b28548b0bd94f23a82700b03a7d91f261c90ecb1043e",
    "max/bin/crashpad_handler": "0e6ca3ca09a4ea37f2fa3694519c15ff34a29d09916b83fa17f84d4fdccc39aa",
    "max/bin/max-service/bin/max-service": "e6a819818f481b72a82092e665b5664c4e51356abd6b62f6228e032dfb561a79",
    "max/libexec/QtWebEngineProcess": "ad8aa47d354af99198ae6e537420219775a9aaa043137a441bb22c8bf5f93e8c",
    "max/lib64/libtracer_crash_reporter.so": "f80d03fe69d86223ee9fad4a465b83989a2f86c3a38e96fc8df5d061ceb11578",
    "max/lib64/libupdater_oneme.so": "7c4aaeeb3a37202ede29ee0fbe15f306504a3f136be3f8b279345b6552dfa688",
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
