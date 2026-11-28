"""Copy one explicitly selected regular file between the user and offline storage."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import pwd
import stat
from typing import Iterator


@contextmanager
def directory(path: Path) -> Iterator[int]:
    """Pin each component. A chooser path cannot redirect through a symlink."""
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Choose an absolute path without traversal')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def copy_selected(source: int, name: str, destination: int, target: str, *, exporting: bool) -> None:
    for component in (name, target):
        if component in ('', '.', '..') or '/' in component:
            raise ValueError('Choose one file')
    # Inspect a pinned inode without opening a device or waiting on a FIFO.
    ref = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=source)
    try:
        info = os.fstat(ref)
        if not stat.S_ISREG(info.st_mode) or (exporting and
                (info.st_uid != os.getuid() or info.st_nlink != 1)):
            raise ValueError('Expected a regular file of permitted ownership')
        with open(f'/proc/self/fd/{ref}', 'rb') as src:
            # An unnamed temporary file prevents partial visibility and symlink races.
            tmp = os.open('.', os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=destination)
            with os.fdopen(tmp, 'wb') as out:
                remaining = info.st_size
                while remaining:
                    block = src.read(min(1024 * 1024, remaining))
                    if not block:
                        raise ValueError('File changed during transfer')
                    out.write(block)
                    remaining -= len(block)
                if os.fstat(src.fileno()).st_ctime_ns != info.st_ctime_ns:
                    raise ValueError('File changed during transfer')
                out.flush()
                os.fsync(tmp)
                os.link(f'/proc/self/fd/{tmp}', target, dst_dir_fd=destination,
                        follow_symlinks=True)
    finally:
        os.close(ref)


def transfer(operation: str, identity: str, host_file: Path, sandbox_name: str) -> None:
    from .offline import open_storage
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise ValueError("Desktop user only")
    if operation not in ("import", "export"):
        raise ValueError("Unsupported file operation")
    with directory(host_file.parent) as parent, open_storage(
            Path(pwd.getpwuid(os.getuid()).pw_dir), identity) as storage:
        if operation == "import":
            copy_selected(parent, host_file.name, storage["downloads"], sandbox_name, exporting=False)
        else:
            copy_selected(storage["downloads"], sandbox_name, parent, host_file.name, exporting=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('import', 'export'))
    parser.add_argument('app_id')
    parser.add_argument('host_file', type=Path, help='absolute path selected by the user')
    parser.add_argument('sandbox_name', help='single filename in private downloads')
    args = parser.parse_args()
    try:
        transfer(args.operation, args.app_id, args.host_file, args.sandbox_name)
    except (ValueError, OSError, RuntimeError) as exc:
        parser.exit(1, f'Copy refused: {exc}\n')


if __name__ == '__main__':
    main()
