"""One-way stereo PCM playback for the offline graphical client."""
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess

from .common import IsolationError

PLAYBACK = """    playback.pcm {
        type plug
        slave {
            format S16_LE
            channels 2
            rate 48000
            pcm {
                type file
                slave.pcm { type null }
                file "/runtime/playback"
                format "raw"
            }
        }
    }
"""


CAPTURE = """    capture.pcm {
        type plug
        slave {
            format S16_LE
            channels 1
            rate 48000
            pcm {
                type file
                slave.pcm { type null }
                file "/dev/null"
                infile "/runtime/microphone"
                format "raw"
            }
        }
    }
"""


def configure_alsa(directory: Path, client: list[str], playback: bool, capture: bool) -> None:
    config = directory / "asound.conf"
    config.write_text("pcm.!default {\n    type asym\n" + (PLAYBACK if playback else "")
                      + (CAPTURE if capture else "") + "}\n")
    client += ["--ro-bind", str(config), "/broker/asound.conf",
               "--setenv", "ALSA_CONFIG_PATH", "/broker/asound.conf"]


def start_playback(stack: ExitStack, directory: Path, runtime: Path,
                   client: list[str]) -> subprocess.Popen:
    audio = directory / "samples"
    os.mkfifo(audio, 0o600)
    reader = os.open(audio, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    stack.callback(os.close, reader)
    keepalive = os.open(audio, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    stack.callback(os.close, keepalive)
    os.set_blocking(reader, True)
    audio.chmod(0o200)
    client += ["--ro-bind", str(audio), "/runtime/playback"]
    # The only host audio client is a playback stream with fixed raw encoding.
    # No audio server socket, credentials, command arguments or recording FD cross.
    server = runtime / "pulse/native"
    if not server.is_socket():
        raise IsolationError("Local PulseAudio-compatible playback server unavailable")
    return subprocess.Popen(["/usr/bin/setpriv", "--pdeathsig", "KILL", "/usr/bin/pacat",
                             "--playback", "--raw", "--format=s16le", "--rate=48000", "--channels=2",
                             "--client-name=VPN App Isolation", "--stream-name=Sandbox playback",
                             "--server=unix:" + str(server)], stdin=reader, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin",
                            "XDG_RUNTIME_DIR": str(runtime)}, cwd="/", close_fds=True)
