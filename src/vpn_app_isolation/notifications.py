"""One-way text messages from an isolated app to the user's notification server."""
import html
import socket
import time
import unicodedata


class NotificationSink:
    def __init__(self, identity: str):
        import dbus
        self.title = "VPN App Isolation · " + identity
        name = "org.freedesktop.Notifications"
        bus = dbus.SessionBus(private=True)
        self.bus = bus
        obj = bus.get_object(name, "/org/freedesktop/Notifications", introspect=False)
        self.notify = obj.get_dbus_method("Notify", name)
        self.next_message = 0.0

    def drain(self, source: socket.socket) -> None:
        # A fixed maximum per iteration also bounds compositor supervision latency.
        for _ in range(8):
            try:
                data = source.recv(1025, socket.MSG_DONTWAIT)
            except BlockingIOError:
                return
            if not data:
                return
            if len(data) > 1024 or time.monotonic() < self.next_message:
                continue
            try:
                message = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if not message.strip() or any(unicodedata.category(c).startswith("C") for c in message):
                continue
            self.next_message = time.monotonic() + 5
            self.notify(self.title, 0, "", self.title, html.escape(message), [], {}, 4000,
                        signature="susssasa{sv}i", timeout=2)

    def close(self) -> None:
        self.bus.close()
