"""User-owned portable policy editor."""
from pathlib import Path
from typing import Callable
from uuid import uuid4

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import (QComboBox, QDialog, QFileDialog, QFormLayout,
    QInputDialog, QLabel, QMessageBox, QPushButton, QWidget)

from ..profiles import PRESETS, Profile, parse_profile, read_profile, write_profile


class ProfileDialog(QDialog):
    def __init__(self, parent: QWidget, settings: QSettings, t: Callable[[str, str], str]):
        super().__init__(parent)
        self.settings = settings
        self.t = t
        self.setWindowTitle(t("Шаблоны профилей", "Profile templates"))
        layout = QFormLayout(self)
        note = QLabel(t("Шаблоны описывают желаемую политику. Профиль запуска "
                        "выбирается в настройках приложения.",
                        "Templates describe the requested policy. Select the launch backend "
                        "in the application settings."))
        note.setWordWrap(True)
        layout.addRow(note)
        self.profiles = QComboBox()
        for key, ru, en in [
            ("standard", "Стандартный", "Standard"), ("network", "Только сеть", "Network only"),
            ("restricted", "Ограниченное приложение", "Restricted application"),
            ("messenger", "Строгий мессенджер", "Strict messenger"),
            ("max", "MAX — строгая изоляция", "MAX — strict messenger"),
            ("custom", "Пользовательский", "Custom"),
        ]:
            self.profiles.addItem(t(ru, en), key)
        settings.beginGroup("profile_templates")
        try:
            for key in sorted(settings.childGroups()):
                self.profiles.addItem(str(settings.value(key + "/label", key)), key)
        finally:
            settings.endGroup()
        layout.addRow(t("Шаблон", "Template"), self.profiles)
        self.network = QComboBox()
        self.system = QComboBox()
        for value, ru, en in [("host", "Системная сеть", "Host network"),
                              ("direct", "Физический интерфейс", "Physical uplink"),
                              ("offline", "Без сети", "Offline")]:
            self.network.addItem(t(ru, en), value)
        for value, ru, en in [("off", "Отключена", "Off"), ("restricted", "Ограниченная", "Restricted"),
                              ("messenger", "Мессенджер", "Strict messenger")]:
            self.system.addItem(t(ru, en), value)
        layout.addRow(t("Сеть", "Network"), self.network)
        layout.addRow(t("Системная песочница", "System sandbox"), self.system)
        for ru, en, fn in [
            ("Сохранить копию", "Save a copy", self.copy), ("Сохранить изменения", "Save changes", self.save),
            ("Вернуть сохранённые значения", "Reload saved values", self.load),
            ("Импортировать", "Import", self.import_file), ("Экспортировать в новый файл", "Export to a new file", self.export_file),
            ("Удалить пользовательский шаблон", "Delete saved template", self.delete),
        ]:
            button = QPushButton(t(ru, en))
            button.clicked.connect(lambda checked=False, action=fn: self.perform(action))
            layout.addRow(button)
        self.profiles.currentIndexChanged.connect(lambda _: self.perform(self.load))
        self.load()

    def perform(self, action: Callable[[], None]) -> None:
        try:
            action()
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, self.windowTitle(), str(exc))

    def policy(self) -> Profile:
        return Profile(self.network.currentData(), self.system.currentData())

    def load(self) -> None:
        key = self.profiles.currentData()
        policy = PRESETS.get(key)
        if policy is None:
            policy = parse_profile(str(self.settings.value(f"profile_templates/{key}/policy", "")))
        self.network.setCurrentIndex(self.network.findData(policy.network))
        self.system.setCurrentIndex(self.system.findData(policy.system))

    def create(self, policy: Profile) -> None:
        name, ok = QInputDialog.getText(self, self.windowTitle(), self.t("Название копии", "Template name"))
        if not ok or not name.strip():
            return
        key = uuid4().hex
        label = name.strip()[:80]
        self.settings.setValue(f"profile_templates/{key}/label", label)
        self.settings.setValue(f"profile_templates/{key}/policy", policy.export())
        self.profiles.addItem(label, key)
        self.profiles.setCurrentIndex(self.profiles.count() - 1)

    def copy(self) -> None:
        self.create(self.policy())

    def save(self) -> None:
        key = self.profiles.currentData()
        if key in PRESETS:
            self.copy()
        else:
            self.settings.setValue(f"profile_templates/{key}/policy", self.policy().export())

    def delete(self) -> None:
        key = self.profiles.currentData()
        if key in PRESETS:
            raise ValueError(self.t("Встроенный шаблон", "Built-in template"))
        self.settings.remove(f"profile_templates/{key}")
        self.profiles.removeItem(self.profiles.currentIndex())

    def import_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, self.windowTitle(), "", "JSON (*.json)")
        if path:
            self.create(read_profile(Path(path)))

    def export_file(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, self.windowTitle(), "vpn-profile.json", "JSON (*.json)")
        if path:
            write_profile(Path(path), self.policy())
