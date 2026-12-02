"""Unprivileged headless offline pilot for native commands on Ubuntu amd64."""
import argparse
from contextlib import ExitStack, contextmanager
import ctypes
import errno
import os
from pathlib import Path
import pwd
import subprocess
import signal
import socket
from typing import Iterator

from .common import IsolationError, app_id


STORAGE = ("home", "config", "data", "cache", "downloads")
DESTINATIONS = {name: "/" + name for name in STORAGE}
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW


@contextmanager
def open_storage(home: Path, identity: str) -> Iterator[dict[str, int]]:
    """Walk from the user's home by descriptor, refusing links and unsafe modes."""
    app_id(identity)
    with ExitStack() as stack:
        def register(fd: int, private: bool) -> int:
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or st.st_mode & (0o077 if private else 0o022):
                raise IsolationError("Unsafe sandbox storage ownership or permissions")
            return fd

        def child(parent: int, name: str, private: bool) -> int:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            return register(os.open(name, DIRECTORY, dir_fd=parent), private)

        directory = register(os.open(home, DIRECTORY), False)
        for name in (".local", "share", "vpn-app-isolation", "sandboxes", identity):
            directory = child(directory, name, name in ("sandboxes", identity))
        yield {name: child(directory, name, True) for name in STORAGE}


def filter_fd(*, unix_broker: bool = False, private_bus: bool = False) -> int:
    """Export a native libseccomp filter. Refuse sockets, cross-process and admin APIs."""
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise IsolationError("Cannot initialize libseccomp")
    try:
        names = ("socket socketpair io_uring_setup io_uring_register io_uring_enter "
                 "ptrace process_vm_readv process_vm_writev pidfd_getfd perf_event_open "
                 "bpf keyctl add_key request_key mount umount2 open_tree move_mount "
                 "fsopen fsconfig fsmount fspick mount_setattr setns unshare "
                 "open_by_handle_at userfaultfd").split()
        if unix_broker or private_bus:
            # SCMP_CMP_NE on the socket domain. libseccomp rejects foreign ABIs.
            class Comparison(ctypes.Structure):
                _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_uint),
                            ("datum", ctypes.c_uint64), ("unused", ctypes.c_uint64)]

            lib.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
                                                   ctypes.c_uint, ctypes.POINTER(Comparison)]
            for name in ("socket", "socketpair"):
                family = socket.AF_INET if private_bus and name == "socket" else socket.AF_UNIX
                domain = Comparison(0, 1, family, 0)
                number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
                if number < 0 or lib.seccomp_rule_add_array(ctx, 0x50000 | errno.EPERM, number,
                                                            1, ctypes.byref(domain)):
                    raise IsolationError("Cannot restrict compositor sockets")
                if private_bus and name == "socketpair":
                    # Permit connected stream pairs for D-Bus wakeups. A datagram
                    # endpoint could address a filesystem socket using sendto.
                    # Linux SOCK_TYPE_MASK is 0xf; flag bits (CLOEXEC/NONBLOCK)
                    # do not change the transport. Reject every type except 1.
                    for bit in (1, 2, 4, 8):
                        match = Comparison(1, 7, bit, 0 if bit == 1 else bit)
                        if lib.seccomp_rule_add_array(ctx, 0x50000 | errno.EPERM, number,
                                                      1, ctypes.byref(match)):
                            raise IsolationError("Cannot restrict private bus socket pairs")
                names.remove(name)
        for name in names:
            number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, number, 0):
                raise IsolationError("Cannot enforce syscall policy for " + name)
        fd = os.memfd_create("vai-offline-seccomp")
        if lib.seccomp_export_bpf(ctx, fd):
            os.close(fd)
            raise IsolationError("Cannot export syscall policy")
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    finally:
        lib.seccomp_release(ctx)


def validate_command(command: list[str]) -> None:
    if os.getuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise IsolationError("Run as the desktop user")
    if os.uname().machine != "x86_64" or not command or not command[0].startswith("/usr/bin/"):
        raise IsolationError("Expected a native /usr/bin command on amd64")
    if Path(command[0]).parent != Path("/usr/bin") or any("--no-sandbox" in arg or "--disable-setuid-sandbox" in arg for arg in command):
        raise IsolationError("Unsupported command")


def namespace_command(policy: int, hostname: str) -> list[str]:
    args = ["/usr/bin/setpriv", "--no-new-privs", "/usr/bin/bwrap",
            "--unshare-user", "--unshare-net", "--unshare-ipc", "--unshare-pid",
            "--unshare-uts", "--unshare-cgroup", "--disable-userns", "--cap-drop", "ALL",
            "--new-session", "--die-with-parent", "--hostname", hostname,
            "--clearenv", "--seccomp", str(policy)]
    for path in ("/usr/bin", "/usr/lib", "/usr/lib64"):
        args.extend(("--ro-bind", path, path, "--symlink", path[1:], "/" + Path(path).name))
    args.extend(("--dev", "/dev", "--tmpfs", "/tmp", "--perms", "0700", "--tmpfs", "/runtime"))
    return args


def run(home: Path, identity: str, command: list[str]) -> int:
    validate_command(command)
    with open_storage(home, identity) as storage, ExitStack() as stack:
        policy = filter_fd()
        stack.callback(os.close, policy)
        args = namespace_command(policy, "offline")
        for name, fd in storage.items():
            args.extend(("--bind-fd", str(fd), DESTINATIONS[name]))
        env = {"HOME": "/home", "XDG_CONFIG_HOME": "/config", "XDG_DATA_HOME": "/data",
               "XDG_CACHE_HOME": "/cache", "XDG_RUNTIME_DIR": "/runtime", "PATH": "/usr/bin"}
        for key, value in env.items():
            args.extend(("--setenv", key, value))
        args.extend(("--chdir", "/home", "--", *command))
        return subprocess.run(args, close_fds=True, pass_fds=(*storage.values(), policy),
                              cwd="/", env={"PATH": "/usr/bin"}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app_id", help="24 lowercase hexadecimal digits")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    def stop(signum: int, frame: object) -> None:
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, stop)
    try:
        result = run(Path(pwd.getpwuid(os.getuid()).pw_dir), args.app_id, args.command)
    except (IsolationError, OSError) as exc:
        parser.exit(1, f"Offline launch failed: {exc}\n")
    if result:
        parser.exit(1, f"Offline setup or command failed (status {result})\n")


if __name__ == "__main__":
    main()
