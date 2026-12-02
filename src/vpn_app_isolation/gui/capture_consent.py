"""One trusted manual grant for the launch currently being prepared by this supervisor."""
from datetime import datetime
import secrets

from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QVBoxLayout

from ..common import IsolationError


class Consent:
    def __init__(self, identity: str, executable: str, source: str, seconds: int, language: str):
        self.qt = QApplication.instance() or QApplication([])
        self.qt.setQuitOnLastWindowClosed(False)
        ru = language == "ru"
        title = "Временный доступ к микрофону" if ru else "Temporary microphone access"
        self.window = QDialog()
        self.window.setWindowTitle("VPN App Isolation · " + title)
        self.window.setWindowIcon(QIcon.fromTheme("audio-input-microphone"))
        layout = QVBoxLayout(self.window)
        label = QLabel()
        label.setTextFormat(Qt.TextFormat.PlainText)
        instance = secrets.token_hex(4)
        label.setText(f"{executable}\n{identity} · {instance}\n{source} · {seconds} s\n"
                      + datetime.now().astimezone().isoformat(timespec="seconds"))
        layout.addWidget(label)
        deny = QPushButton("Запретить" if ru else "Deny")
        grant = QPushButton("Разрешить один раз" if ru else "Allow once")
        for button in (deny, grant):
            button.setAutoDefault(False)
            layout.addWidget(button)
        deny.setDefault(True)
        deny.clicked.connect(self.window.reject)
        grant.clicked.connect(self.window.accept)
        timeout = QTimer(self.window)
        timeout.setSingleShot(True)
        timeout.timeout.connect(self.window.reject)
        timeout.start(30000)
        if self.window.exec() != QDialog.DialogCode.Accepted:
            raise IsolationError("Microphone consent denied or expired")
        timeout.stop()
        deny.hide()
        grant.hide()
        revoke = QPushButton("Отозвать доступ" if ru else "Revoke access")
        revoke.clicked.connect(self.window.reject)
        layout.addWidget(revoke)
        self.window.show()

    def revoked(self) -> bool:
        self.qt.processEvents()
        return not self.window.isVisible()

    def close(self) -> None:
        self.window.close()
