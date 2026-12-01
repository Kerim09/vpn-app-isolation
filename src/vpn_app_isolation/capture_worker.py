"""Unprivileged capture child. Arm the lifetime limits before opening audio."""
import ctypes
import os
import signal
import sys


def main() -> None:
    parent, duration, source, server = sys.argv[1:]
    if os.getuid() == 0 or not 1 <= int(duration) <= 120:
        raise SystemExit(1)
    if ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != int(parent):
        raise SystemExit(1)
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    signal.alarm(int(duration))
    os.execv("/usr/bin/parec", ["parec", "--raw", "--format=s16le", "--rate=48000", "--channels=1",
                                "--latency-msec=20", "--client-name=VPN App Isolation capture",
                                "--device=" + source, "--server=" + server])


if __name__ == "__main__":
    main()
