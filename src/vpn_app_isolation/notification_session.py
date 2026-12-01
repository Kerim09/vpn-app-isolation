"""Private notification service inside the offline client namespaces."""
import os
import subprocess
import sys
import tempfile

import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

NAME = "org.freedesktop.Notifications"
PATH = "/org/freedesktop/Notifications"
# Only loopback exists in this private network namespace. No activation dirs,
# system service includes, forwarding sockets or host configuration.
CONFIG = """<busconfig>
<listen>tcp:host=127.0.0.1,port=0,family=ipv4</listen>
<auth>ANONYMOUS</auth><allow_anonymous/>
<limit name="max_message_size">65536</limit>
<limit name="max_completed_connections">32</limit>
<policy context="default">
  <allow own="org.freedesktop.Notifications"/>
  <allow send_destination="org.freedesktop.DBus"/>
  <allow send_destination="org.freedesktop.Notifications"/>
  <allow send_requested_reply="true"/>
  <allow receive_sender="*"/>
</policy>
</busconfig>"""


class Notifications(dbus.service.Object):
    @dbus.service.method(NAME, in_signature="", out_signature="as")
    def GetCapabilities(self):
        return ["body"]

    @dbus.service.method(NAME, in_signature="", out_signature="ssss")
    def GetServerInformation(self):
        return ("VPN App Isolation", "VPN App Isolation", "1", "1.2")

    @dbus.service.method(NAME, in_signature="susssasa{sv}i", out_signature="u")
    def Notify(self, app, replaces, icon, summary, body, actions, hints, timeout):
        # The outer supervisor independently validates every packet. Nothing
        # supplied here can select a host notification ID, action, icon or URL.
        if replaces or actions:
            raise dbus.exceptions.DBusException("Unsupported notification operation",
                name="org.freedesktop.DBus.Error.NotSupported")
        message = (str(summary) + " " + str(body)).strip().encode()
        if not 0 < len(message) <= 1024:
            raise ValueError("Invalid text length")
        os.write(1, message)
        self.sequence = getattr(self, "sequence", 0) % 0xffffffff + 1
        return self.sequence

    @dbus.service.method(NAME, in_signature="u", out_signature="")
    def CloseNotification(self, identifier):
        raise dbus.exceptions.DBusException("Only expiring notifications are supported",
            name="org.freedesktop.DBus.Error.NotSupported")


def main() -> int:
    DBusGMainLoop(set_as_default=True)
    with tempfile.NamedTemporaryFile(dir="/runtime", mode="w") as config:
        config.write(CONFIG)
        config.flush()
        bus = subprocess.Popen(["/usr/bin/dbus-daemon", "--nofork", "--nopidfile",
                                "--config-file=" + config.name, "--print-address=1"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        try:
            address = bus.stdout.readline(512).decode().strip()
            if not address.startswith("tcp:host=127.0.0.1,"):
                raise RuntimeError("Private notification bus failed")
            connection = dbus.bus.BusConnection(address)
            name = dbus.service.BusName(NAME, bus=connection, do_not_queue=True)
            service = Notifications(name, PATH)
            app = subprocess.Popen(sys.argv[1:], env={**os.environ, "DBUS_SESSION_BUS_ADDRESS": address},
                                   stdout=subprocess.DEVNULL)
            try:
                loop = GLib.MainLoop()

                def check_alive() -> bool:
                    if app.poll() is None and bus.poll() is None:
                        return True
                    loop.quit()
                    return False

                GLib.timeout_add(100, check_alive)
                loop.run()
                return app.returncode if app.returncode is not None else 1
            finally:
                if app.poll() is None:
                    app.kill()
                app.wait()
                service.remove_from_connection()
        finally:
            bus.terminate()
            bus.wait()


if __name__ == "__main__":
    sys.exit(main())
