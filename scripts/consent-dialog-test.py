#!/usr/bin/python3
"""Exercise the trusted Qt dialog with synthetic identity and no audio access."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QPushButton
from vpn_app_isolation.common import IsolationError
from vpn_app_isolation.gui.capture_consent import Consent


def main() -> None:
    qt = QApplication([])
    def click(text: str) -> None:
        dialog = qt.activeModalWidget()
        button, = [b for b in dialog.findChildren(QPushButton) if b.text() == text]
        button.click()

    for language, deny, grant, revoke in (("en", "Deny", "Allow once", "Revoke access"),
                                           ("ru", "Запретить", "Разрешить один раз", "Отозвать доступ")):
        args = ("a"*24, "/usr/bin/test-fixture", "fixture", 30, language)
        QTimer.singleShot(0, lambda: click(deny))
        try:
            Consent(*args)
        except IsolationError:
            pass
        else:
            raise AssertionError("Deny issued a grant")
        QTimer.singleShot(0, lambda: click(grant))
        consent = Consent(*args)
        assert not consent.revoked()
        button, = [b for b in consent.window.findChildren(QPushButton) if b.text() == revoke]
        button.click()
        assert consent.revoked()
        consent.close()
    print("PASS: trusted Qt denial, manual grant and revocation controls in RU and EN")


if __name__ == "__main__":
    main()
