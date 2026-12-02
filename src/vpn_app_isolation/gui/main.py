"""Qt 6 desktop manager. Network and bus work never blocks KDE startup."""
from __future__ import annotations

import argparse
from concurrent.futures import Future
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable

from PySide6.QtCore import QProcess, QSettings, QTimer, Qt, QLockFile, Slot
from PySide6.QtGui import QAction, QCloseEvent, QColor, QIcon, QPalette
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
    QFileDialog, QInputDialog, QFormLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QMainWindow, QMessageBox, QPushButton, QStackedWidget,
    QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget, QMenu)

from .jobs import Jobs
from .profiles import ProfileDialog
from .. import __version__
from ..common import CONFIG, IsolationError, load_config
from ..daemon.diagnostics import anonymize
from ..launchers.client import Client
from ..launchers.desktop import Application, Overrides, discover, read_application


class Window(QMainWindow):
    def __init__(self, settings: QSettings):
        super().__init__()
        self.settings = settings
        self.ru = settings.value('language', 'ru') == 'ru'
        self.client = Client()
        self.status: dict[str, Any] = {}
        self.available: list[Application] = []
        self.previous_state = ''
        self.last_violations: set[str] = set()
        self.service_boot_loaded = False
        self.setWindowTitle(f'VPN App Isolation · {__version__} experimental')
        self.resize(1130, 740)
        self.setWindowIcon(QIcon.fromTheme('network-vpn', QIcon('/usr/share/icons/hicolor/scalable/apps/io.github.Kerim09.VpnAppIsolation.svg')))
        frame = QWidget()
        layout = QHBoxLayout(frame)
        self.navigation = QListWidget()
        self.navigation.setFixedWidth(190)
        self.navigation.addItems([self.t('Обзор', 'Overview'), self.t('Приложения', 'Applications'),
                                  self.t('Настройки', 'Settings'), self.t('Диагностика', 'Diagnostics')])
        self.pages = QStackedWidget()
        layout.addWidget(self.navigation)
        layout.addWidget(self.pages, 1)
        self.setCentralWidget(frame)
        self.navigation.currentRowChanged.connect(self.pages.setCurrentIndex)
        self._overview()
        self._apps()
        self._settings()
        self._diagnostics()
        self.navigation.setCurrentRow(0)
        self.tray = QSystemTrayIcon(self.windowIcon(), self)
        menu = QMenu(self)
        self._action(menu, self.t('Открыть главное окно', 'Open window'), self.open_window)
        self._action(menu, self.t('Изолированные приложения', 'Isolated applications'), lambda: self.open_page(1))
        self.launch_menu = menu.addMenu(self.t('Запустить приложение', 'Launch application'))
        self._action(menu, self.t('Добавить приложение', 'Add application'), self.add_dialog)
        self._action(menu, self.t('Проверить изоляцию', 'Check isolation'), self.diagnose)
        self._action(menu, self.t('Настройки', 'Settings'), lambda: self.open_page(2))
        self._action(menu, self.t('О программе', 'About'), self.about)
        menu.addSeparator()
        self._action(menu, self.t('Выход', 'Quit'), QApplication.quit)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda reason: self.open_window() if reason == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.show()
        self.timer = QTimer(self)
        self.timer.setInterval(4000)
        self.timer.timeout.connect(self.refresh)
        self.timer.start()
        QTimer.singleShot(0, self.refresh)
        self.jobs = Jobs()
        self.callbacks: dict[Future[Any], tuple[Callable[[Any], Any], bool]] = {}
        self.poll: Future[Any] | None = None
        self.closing = False
        self.draining = False
        self.results = QTimer(self)
        self.results.setInterval(25)
        self.results.timeout.connect(self.collect)
        self.refresh_delay = QTimer(self)
        self.refresh_delay.setSingleShot(True)
        self.refresh_delay.timeout.connect(self.refresh)
        self.offline_app: str | None = None
        self.offline_backend: str | None = None
        self.offline_stop = False
        self.offline_restart = False
        self.offline = QProcess(self)
        self.offline.setStandardOutputFile(QProcess.nullDevice())
        self.offline.setStandardErrorFile(QProcess.nullDevice())
        self.offline.finished.connect(self.offline_finished)
        self.offline.errorOccurred.connect(self.offline_error)
        QApplication.instance().aboutToQuit.connect(self.shutdown)
        language = 'ru' if self.ru else 'en'
        self.work(lambda: discover(language=language), self.loaded_apps)
        self.apply_theme()

    def t(self, ru: str, en: str) -> str:
        return ru if self.ru else en

    def _action(self, menu: QMenu, text: str, function: Callable[..., Any]) -> None:
        action = QAction(text, self)
        action.triggered.connect(function)
        menu.addAction(action)

    def work(self, function: Callable[[], Any], callback: Callable[[Any], Any], *,
             quiet: bool = False) -> Future[Any] | None:
        if self.closing:
            return None
        future = self.jobs.submit(function) if len(self.callbacks) < 5 else None
        if future is None:
            if not quiet:
                self.statusBar().showMessage(self.t('Очередь занята', 'Background queue is busy'), 5000)
            return None
        self.callbacks[future] = (callback, quiet)
        if not self.draining:
            self.results.start()
        return future

    @Slot()
    def collect(self) -> None:
        self.results.stop()
        self.draining = True
        try:
            for future in tuple(self.callbacks):
                if self.closing or not future.done():
                    continue
                callback, quiet = self.callbacks.pop(future)
                if self.poll is future:
                    self.poll = None
                try:
                    callback(future.result())
                except Exception as exc:
                    if not quiet:
                        self.error(str(exc))
        finally:
            self.draining = False
            if self.callbacks and not self.closing:
                self.results.start()

    @Slot()
    def shutdown(self) -> None:
        if self.closing:
            return
        self.closing = True
        for timer in (self.timer, self.results, self.refresh_delay):
            timer.stop()
        self.callbacks.clear()
        self.poll = None
        self.tray.hide()
        if self.offline.state() != QProcess.ProcessState.NotRunning:
            self.offline.terminate()
            if not self.offline.waitForFinished(1500):
                self.offline.kill()
                self.offline.waitForFinished(500)
        self.jobs.close()

    def page(self, title: str) -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        layout = QVBoxLayout(page)
        label = QLabel(title)
        label.setStyleSheet('font-size: 25px; font-weight: 600; margin: 10px 0 18px 0;')
        layout.addWidget(label)
        self.pages.addWidget(page)
        return page, layout

    def button(self, text: str, action: Callable[..., Any], layout: Any) -> QPushButton:
        button = QPushButton(text)
        button.clicked.connect(action)
        button.setMinimumHeight(34)
        layout.addWidget(button)
        return button

    def _overview(self) -> None:
        _, layout = self.page(self.t('Управление изоляцией приложений', 'Application Isolation Management'))
        warning = QLabel(self.t('Предварительная версия. Системные испытания ещё не выполнены.',
                                'Experimental prerelease. System acceptance tests have not passed.'))
        warning.setWordWrap(True)
        warning.setStyleSheet('padding: 12px; border: 1px solid #c28a30; border-radius: 8px;')
        layout.addWidget(warning)
        form = QFormLayout()
        self.cards: dict[str, QLabel] = {}
        for key, ru, en in [('state','Сетевая защита','Network protection'),('service','Системная служба','System service'),('ufw','UFW','UFW'),
            ('guard','Защитный файрвол','Protective firewall'),('uplink','Физический интерфейс','Physical interface'),('gateway','Шлюз','Gateway'),
            ('vpn','VPN / неизвестные интерфейсы','VPN / unknown interfaces'),('count','Управляемых приложений','Managed applications'),
            ('test','Последняя системная проверка','Last system test')]:
            value = QLabel('—')
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setWordWrap(True)
            self.cards[key] = value
            form.addRow(self.t(ru,en), value)
        layout.addLayout(form)
        self.button(self.t('Быстрое добавление приложения', 'Quick Add Application'), self.add_dialog, layout)
        self.button(self.t('Обновить состояние', 'Refresh state'), self.refresh, layout)
        layout.addStretch()

    def _apps(self) -> None:
        _, layout = self.page(self.t('Приложения', 'Applications'))
        row = QHBoxLayout()
        self.button(self.t('Добавить', 'Add'), self.add_dialog, row)
        self.button(self.t('Настроить', 'Configure'), self.configure_selected, row)
        self.button(self.t('Запустить', 'Launch'), self.launch_selected, row)
        self.button(self.t('Остановить', 'Stop'), self.stop_selected, row)
        self.button(self.t('Перезапустить', 'Restart'), self.restart_selected, row)
        self.button(self.t('Проверить защиту', 'Check protection'), self.process_details, row)
        more = QPushButton(self.t('Ещё', 'More'))
        menu = QMenu(more)
        for ru, en, function in [
            ('Включить защищённый запуск из меню', 'Enable protected menu launch', self.enable_selected),
            ('Восстановить обычный запуск', 'Restore ordinary launcher', self.disable_selected),
            ('Шаблоны профилей', 'Profile templates', self.profile_templates),
            ('Соединения и маршруты', 'Connections and routes', self.diagnose),
            ('Передать файлы в песочницу', 'Copy files into sandbox', lambda: self.offline_file(False)),
            ('Получить файл из песочницы', 'Save file from sandbox', lambda: self.offline_file(True)),
            ('Удалить из списка', 'Remove from list', self.remove_selected)]:
            self._action(menu, self.t(ru, en), function)
        more.setMenu(menu)
        row.addWidget(more)
        layout.addLayout(row)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels([self.t('Приложение','Application'), self.t('Установка','Package'),
            self.t('Исполняемый файл','Executable'), self.t('Процессы (внутри / вне)','Processes (inside / outside)'), self.t('Сетевая защита','Network protection'),
            self.t('Маршрут / тест','Route / test')])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)
        note = QLabel(self.t('Перед запуском закройте прежний экземпляр. Ручной запуск бинарника обходит менеджер. '
            'Перезапуск завершает только наблюдаемое дерево процессов этого приложения.',
            'Close an existing instance first. Manual binary launch bypasses this manager. '
            'Restart terminates only the observed process tree of this application.'))
        note.setWordWrap(True)
        layout.addWidget(note)

    def profile_templates(self) -> None:
        ProfileDialog(self, self.settings, self.t).exec()

    def _settings(self) -> None:
        _, layout = self.page(self.t('Настройки', 'Settings'))
        form = QFormLayout()
        self.language = QComboBox()
        self.language.addItem('Русский', 'ru')
        self.language.addItem('English', 'en')
        self.language.setCurrentIndex(0 if self.ru else 1)
        form.addRow(self.t('Язык (после перезапуска)','Language (restart GUI)'), self.language)
        self.theme = QComboBox()
        for ru,en,value in [('Системная KDE','KDE system','system'),('Светлая','Light','light'),('Тёмная','Dark','dark')]:
            self.theme.addItem(self.t(ru,en), value)
        self.theme.setCurrentIndex(max(0, self.theme.findData(self.settings.value('theme','system'))))
        form.addRow(self.t('Тема','Theme'), self.theme)
        self.autostart = QCheckBox(self.t('Запускать в трее при входе','Start in tray at login'))
        target = Path.home()/'.config/autostart/io.github.Kerim09.VpnAppIsolation.desktop'
        self.autostart.setChecked(not target.exists() or 'Hidden=true' not in target.read_text())
        form.addRow(self.autostart)
        self.notifications = QCheckBox(self.t('Уведомления об ошибках','Error notifications'))
        self.notifications.setChecked(self.settings.value('notifications', True, type=bool))
        form.addRow(self.notifications)
        try:
            config = load_config()
        except (OSError, ValueError, IsolationError):
            config = {'dns':['9.9.9.9','149.112.112.112'], 'interfaces':[], 'prefer':'metric', 'log_level':'INFO'}
        self.dns = QLineEdit(', '.join(config['dns']))
        form.addRow('DNS IPv4', self.dns)
        self.interfaces = QLineEdit(', '.join(config['interfaces']))
        self.interfaces.setPlaceholderText(self.t('Пусто — все проверенные физические','Empty — all verified physical interfaces'))
        form.addRow(self.t('Разрешённые интерфейсы','Allowed interfaces'), self.interfaces)
        self.preference = QComboBox()
        for label,value in [('Metric','metric'),('Ethernet','ethernet'),('Wi-Fi','wifi')]:
            self.preference.addItem(label,value)
        self.preference.setCurrentIndex(max(0,self.preference.findData(config['prefer'])))
        form.addRow(self.t('Приоритет','Preference'),self.preference)
        self.loglevel = QComboBox()
        self.loglevel.addItems(['ERROR','WARNING','INFO','DEBUG'])
        self.loglevel.setCurrentText(config['log_level'])
        form.addRow(self.t('Журналирование','Log level'), self.loglevel)
        layout.addLayout(form)
        self.button(self.t('Сохранить настройки GUI','Save GUI settings'), self.save_gui, layout)
        self.button(self.t('Применить сетевую политику (Polkit)','Apply network policy (Polkit)'), self.save_network, layout)
        self.service_boot = QCheckBox(self.t('Автозапуск службы при загрузке','Service autostart at boot'))
        self.service_boot.setChecked(True)
        layout.addWidget(self.service_boot)
        self.button(self.t('Применить автозапуск службы (Polkit)','Apply service autostart (Polkit)'),
            self.save_service_autostart,layout)
        layout.addStretch()

    def _diagnostics(self) -> None:
        _, layout = self.page(self.t('Диагностика', 'Diagnostics'))
        row = QHBoxLayout()
        self.button(self.t('Проверить','Inspect'), self.diagnose, row)
        from .readiness import prepare
        self.button(self.t('Подготовить UFW', 'Prepare UFW'), lambda: prepare(self), row)
        self.button(self.t('Журнал','Journal'), self.journal, row)
        self.button(self.t('Экспорт без адресов','Export without addresses'), self.export, row)
        layout.addLayout(row)
        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText(self.t('Маршруты и соединения здесь локальные. Экспорт содержит только статусы проверок.',
            'Routes and connections are private. Export contains check statuses only.'))
        layout.addWidget(self.details)

    def refresh(self) -> None:
        if self.poll is None:
            self.poll = self.work(self.client.status, self.received, quiet=True)

    def received(self, status: dict[str, Any]) -> None:
        self.status = status
        state = status.get('state','ERROR')
        if not self.service_boot_loaded and isinstance(status.get('service_autostart'),bool):
            self.service_boot.setChecked(status['service_autostart'])
            self.service_boot_loaded = True
        states = {'ACTIVE':self.t('Активна · проверка среды','Active · runtime checks'),
                  'BLOCKED':self.t('Сеть заблокирована','Network blocked'),
                  'ERROR':self.t('Ошибка / нет подтверждения защиты','Error / protection unverified'),
                  'UNCONFIGURED':self.t('Приложения не настроены','No apps enrolled')}
        checks = status.get('checks',{})
        uplink = status.get('uplink') or {}
        ufw = status.get('ufw_state', 'UNKNOWN')
        network_state = states.get(state, state)
        if ufw == 'INACTIVE' and state == 'BLOCKED':
            network_state = self.t('UFW выключен. Сетевой доступ изолированных приложений заблокирован для предотвращения утечек через VPN.',
                                   'UFW is disabled. Isolated applications have no network access to prevent VPN leaks.')
        self.cards['state'].setWordWrap(True)
        values = {'state':network_state,'service':status.get('service','—'),
             'ufw':{'ACTIVE': self.t('Включён', 'Active'), 'INACTIVE': self.t('Выключен', 'Inactive'),
                   'UNAVAILABLE': self.t('Недоступен', 'Unavailable')}.get(ufw, self.t('Неизвестно', 'Unknown')),'guard':str(checks.get('guard','UNKNOWN')),
            'uplink':uplink.get('name','—'),'gateway':uplink.get('gateway','—'),
            'vpn':', '.join(status.get('vpn_or_unknown',[])) or '—','count':str(len(status.get('apps',{}))),
            'test':status.get('last_test','NOT RUN')}
        for key,value in values.items():
            self.cards[key].setText(self.status_label(value))
        icons = {'ACTIVE':'security-high','BLOCKED':'network-disconnect','ERROR':'dialog-error','UNCONFIGURED':'security-low'}
        self.tray.setIcon(QIcon.fromTheme(icons.get(state,'dialog-error')))
        self.tray.setToolTip(f"VPN App Isolation · {values['state']} · UFW {values['ufw']}")
        if self.previous_state == 'ACTIVE' and state != 'ACTIVE' and self.notifications.isChecked():
            self.tray.showMessage('VPN App Isolation', states.get(state,state), QSystemTrayIcon.MessageIcon.Warning)
        violations = set(status.get('violations',[]))
        if violations - self.last_violations and self.notifications.isChecked():
            self.tray.showMessage('VPN App Isolation',self.t('Компоненты вне сетевой изоляции', 'Components outside network isolation') + ' · ' +
                                  ', '.join(status['apps'][key]['name'] for key in sorted(violations - self.last_violations) if key in status.get('apps', {})),QSystemTrayIcon.MessageIcon.Critical)
        self.last_violations = violations
        self.previous_state = state
        selected = self.table.currentItem()
        selected_id = selected.data(Qt.ItemDataRole.UserRole) if selected is not None else None
        menu_entries = {key: app['name'] for key, app in status.get('apps', {}).items()}
        if getattr(self, '_menu_entries', None) != menu_entries:
            self._menu_entries = menu_entries
            self.launch_menu.clear()
            for key, name in menu_entries.items():
                action = self.launch_menu.addAction(name)
                action.triggered.connect(lambda checked=False, identifier=key: self.launch_id(identifier))
        self.table.setRowCount(0)
        for identifier, app in status.get('apps',{}).items():
            row = self.table.rowCount()
            self.table.insertRow(row)
            procs = status.get('app_processes',{}).get(identifier,[])
            protection = self.process_state(procs, state)
            inside = sum(p.get("protected") is True for p in procs)
            count = f"{len(procs)} ({inside} / {len(procs)-inside})"
            fields = [app['name'], app['method'], app['executable'], count, protection,
                      uplink.get('name', '—') + ' / ' + self.status_label(status.get("last_test", "NOT RUN"))]
            for column,text in enumerate(fields):
                item = QTableWidgetItem(text)
                item.setData(Qt.ItemDataRole.UserRole,identifier)
                if column == 0:
                    item.setIcon(QIcon(app['icon']) if app['icon'].startswith('/') else QIcon.fromTheme(app['icon']))
                self.table.setItem(row,column,item)
            if selected_id == identifier:
                self.table.selectRow(row)

    def loaded_apps(self, apps: list[Application]) -> None:
        self.available = apps


    def selected(self) -> str:
        row = self.table.currentRow()
        if row < 0:
            raise IsolationError(self.t('Выберите приложение','Select an application'))
        return str(self.table.item(row,0).data(Qt.ItemDataRole.UserRole))

    def add_dialog(self) -> None:
        self.open_window()
        dialog = QDialog(self)
        dialog.setWindowTitle(self.t('Установленные приложения','Installed applications'))
        dialog.resize(740,520)
        layout = QVBoxLayout(dialog)
        search = QLineEdit()
        search.setPlaceholderText(self.t('Поиск','Search'))
        layout.addWidget(search)
        listing = QListWidget()
        for app in self.available:
            item = QListWidgetItem(f"{app.name} · {app.method}" + (f" — {app.reason}" if not app.supported else ''))
            item.setIcon(QIcon(app.icon) if app.icon.startswith("/") else QIcon.fromTheme(app.icon))
            item.setToolTip(f"{app.executable}\n{app.desktop}")
            if app.id in self.status.get("apps", {}):
                item.setText(item.text() + self.t(" · Уже добавлено", " · Already enrolled"))
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
            item.setData(Qt.ItemDataRole.UserRole, app)
            listing.addItem(item)
        layout.addWidget(listing)
        search.textChanged.connect(lambda text: [listing.item(i).setHidden(text.lower() not in listing.item(i).text().lower()) for i in range(listing.count())])
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        for ru, en, action in [
            ("Добавить исполняемый файл", "Select executable", self.manual_add),
            ("Выбрать desktop-файл", "Select desktop entry", self.manual_desktop)]:
            button = QPushButton(self.t(ru, en))
            button.clicked.connect(lambda checked=False, fn=action: (dialog.reject(), fn()))
            layout.addWidget(button)
        listing.setCurrentRow(0)
        if dialog.exec() == QDialog.DialogCode.Accepted and listing.currentItem() and not listing.currentItem().isHidden() and listing.currentItem().flags() & Qt.ItemFlag.ItemIsEnabled:
            self.register(listing.currentItem().data(Qt.ItemDataRole.UserRole))

    def register(self, app: Application) -> None:
        if not app.supported:
            self.error(app.reason)
            return
        if app.id in self.status.get("apps", {}):
            self.error(self.t("Приложение уже добавлено", "Application already enrolled"))
            return
        backend = self.choose_backend(asdict(app), "direct")
        if backend is None:
            return
        client = self.client
        def operation() -> Any:
            client.call('Register', {**app.json(), "backend": backend})
            # Enrollment never replaces an existing launcher. Test a managed
            # process first, then enable the menu override as a separate action.
            return client.status()
        self.work(operation, self.received)

    def manual_add(self) -> None:
        name,_ = QFileDialog.getOpenFileName(self,self.t('Исполняемый файл','Executable'),'/usr/bin')
        if not name:
            return
        app = Application(hashlib.sha256(name.encode()).hexdigest()[:24],Path(name).name,
            str(Path(name).resolve()),[],{},'','', 'application-x-executable','manual',True,'')
        self.register(app)

    def manual_desktop(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, self.t("Выбрать desktop-файл", "Select desktop entry"),
                                              "/usr/share/applications", "*.desktop")
        if path:
            try:
                entry = next((app for app in self.available if app.desktop == path), None)
                candidate = entry or read_application(Path(path), Path(path).name)
                effective = next((a for a in self.available if a.desktop_id == candidate.desktop_id), None)
                if effective and effective.desktop != path:
                    raise IsolationError(self.t("Этот launcher перекрыт другим XDG-файлом. Выберите запись из списка.",
                                                "This launcher is shadowed. Select the effective entry from the list."))
                self.register(candidate)
            except Exception as exc:
                self.error(str(exc))

    def status_label(self, value: str) -> str:
        labels = {"running": ("Работает", "Running"), "unavailable": ("Недоступно", "Unavailable"),
                  "True": ("Проверен", "Verified"), "False": ("Не подтверждено", "Unverified"),
                  "UNKNOWN": ("Неизвестно", "Unknown"), "NOT RUN": ("Не проверено", "Not tested"),
                  "BLOCKED": ("Заблокировано", "Blocked")}
        return self.t(*labels[value]) if value in labels else value

    def process_state(self, rows: list[dict], state: str) -> str:
        if not rows:
            return self.t("Не запущено", "Not running")
        locations = {p.get("location", "UNKNOWN") for p in rows}
        if locations == {"HOST"}:
            return self.t("Вне сетевой изоляции", "Outside network isolation")
        if locations == {"OTHER"}:
            return self.t("Стороннее сетевое пространство", "Other network namespace")
        if "MANAGED" in locations and len(locations) > 1:
            return self.t("Частичная сетевая изоляция", "Partial network isolation")
        if locations == {"MANAGED"} and state in {"BLOCKED", "ACTIVE"}:
            return (self.t("Компоненты в сетевой изоляции", "Observed components in network isolation")
                    if state == "ACTIVE" else self.t("Изолировано, сеть заблокирована", "Isolated, network blocked"))
        return self.t("Защита не подтверждена", "Protection unverified")

    def choose_backend(self, app: dict, current: str) -> str | None:
        choices = {"direct": self.t("Только сетевая изоляция · без VPN", "Network isolation only · direct")}
        if Path(app["executable"]).parent == Path("/usr/bin") and not app["environment"]:
            choices["offline"] = self.t("Консольная песочница без сети", "Offline console sandbox")
            choices["wayland"] = self.t("Графическая песочница без сети · Wayland", "Offline graphical sandbox · Wayland")
            choices["xwayland"] = self.t("Графическая песочница без сети · XWayland", "Offline graphical sandbox · XWayland")
        dialog = QDialog(self)
        dialog.setWindowTitle(self.t("Настройки изоляции приложения", "Application isolation settings"))
        form = QFormLayout(dialog)
        def field(ru: str, en: str, text: str) -> None:
            value = QLabel()
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setWordWrap(True)
            value.setText(text)
            form.addRow(self.t(ru, en), value)
        field("Приложение", "Application", app["name"])
        field("Исполняемый файл", "Executable", app["executable"])
        if app.get("desktop"):
            field("Запись меню", "Desktop entry", app["desktop"])
        profile = QComboBox()
        for key, label in choices.items():
            profile.addItem(label, key)
        profile.setCurrentIndex(profile.findData(current))
        form.addRow(self.t("Профиль запуска", "Launch profile"), profile)
        limits = QLabel()
        limits.setWordWrap(True)
        form.addRow(self.t("Разрешения", "Permissions"), limits)
        def describe() -> None:
            value = profile.currentData()
            if value == "direct":
                message = self.t("Маршрут через физический Wi-Fi или Ethernet при доступном UFW. "
                                 "Доступ к домашнему каталогу, камере, звуку и экрану определяется сеансом пользователя.",
                                 "Physical Wi-Fi or Ethernet with active UFW. Home, camera, audio and display access follow desktop session permissions.")
            else:
                message = self.t("Внешняя сеть, камера и общий буфер обмена закрыты. Файлы передаются через /downloads.",
                                 "External networking, camera and host clipboard are blocked. Files are exchanged through /downloads.")
                if value == "wayland":
                    message += self.t(" При запуске можно выбрать вывод звука, временную запись и текстовые уведомления.",
                                      " At launch you can select playback, timed capture and text notifications.")
                required = ["bwrap"] + (["weston"] if value in {"wayland", "xwayland"} else [])
                if value == "xwayland":
                    required.append("Xwayland")
                missing = [name for name in required if not (Path("/usr/bin") / name).is_file()]
                if missing:
                    message += self.t(" Для запуска требуется: ", " Missing at launch: ") + ", ".join(missing)
            limits.setText(message)
        profile.currentIndexChanged.connect(describe)
        describe()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        return profile.currentData() if dialog.exec() == QDialog.DialogCode.Accepted else None

    def configure_selected(self) -> None:
        try:
            identifier = self.selected()
            backend = self.choose_backend(self.status["apps"][identifier], self.status.get("backends", {}).get(identifier, "direct"))
            if backend and backend != self.status.get("backends", {}).get(identifier, "direct"):
                self.work(lambda: self.client.call("SetBackend", {"id": identifier, "backend": backend}),
                          lambda _: self.refresh())
        except Exception as exc:
            self.error(str(exc))

    def process_details(self) -> None:
        try:
            identifier = self.selected()
        except IsolationError as exc:
            self.error(str(exc))
            return
        def display(status: dict) -> None:
            self.received(status)
            if identifier not in status.get("apps", {}):
                self.error(self.t("Нет данных приложения", "Application data unavailable"))
                return
            rows = status.get("app_processes", {}).get(identifier, [])
            self.open_page(3)
            self.details.setPlainText(self.process_state(rows, status["state"]) + "\n" +
                                      json.dumps(rows, indent=2, ensure_ascii=False))
        self.work(self.client.status, display)

    def stop_selected(self) -> None:
        self.manage_selected(False)

    def enable_selected(self) -> None:
        try:
            from ..launchers.desktop import require_verified_process
            identifier = self.selected()
            client = self.client
            def operation() -> Any:
                status = client.status()
                require_verified_process(status, identifier)
                app = Application(**status['apps'][identifier])
                Overrides().enable(app)
                return status
            self.work(operation,self.received)
        except Exception as exc:
            self.error(str(exc))

    def disable_selected(self) -> None:
        try:
            identifier = self.selected()
            def restore() -> None:
                status = self.client.status()
                if identifier not in status.get("app_processes", {}) or status["app_processes"][identifier]:
                    raise IsolationError("Close observed components and verify service availability before restoring")
                Overrides().disable(identifier)
            self.work(restore, lambda _: self.refresh())
        except Exception as exc:
            self.error(str(exc))

    def restart_selected(self) -> None:
        self.manage_selected(True)

    def manage_selected(self, restart: bool) -> None:
        try:
            identifier = self.selected()
            if self.status.get("backends", {}).get(identifier, "direct") != "direct":
                if self.offline_app != identifier or self.offline.state() != QProcess.ProcessState.Running:
                    raise IsolationError(self.t("Этот экземпляр должен завершить запустивший его процесс.",
                                                "Close this instance using its original supervisor."))
                self.offline_stop = True
                self.offline_restart = restart
                self.offline.terminate()
                return
            client = self.client
            def operation() -> Any:
                from ..launchers.restart import terminate_for_restart
                terminate_for_restart(client.status(),identifier)
                if restart:
                    fresh = client.status()
                    if identifier not in fresh.get("apps", {}) or fresh.get("app_processes", {}).get(identifier):
                        raise IsolationError("Cannot verify complete shutdown")
                    return client.launch(identifier)
                return None
            self.work(operation,lambda _:self.refresh_delay.start(1000))
        except Exception as exc:
            self.error(str(exc))

    def remove_selected(self) -> None:
        try:
            identifier = self.selected()
            client = self.client

            def remove() -> None:
                client.call('Remove', identifier)
                Overrides().disable(identifier)

            self.work(remove, lambda _: self.refresh())
        except Exception as exc:
            self.error(str(exc))

    def launch_graphical(self, identifier: str | None = None) -> None:
        try:
            identifier = identifier or self.selected()
            application = self.status['apps'][identifier]
            if (Path(application['executable']).parent != Path("/usr/bin") or application['environment']
                    or not application['supported']):
                raise IsolationError(self.t(
                    "Для этого режима требуется Wayland-клиент из /usr/bin.",
                    "This mode requires a Wayland client from /usr/bin."))
        except (IsolationError, KeyError) as exc:
            self.error(str(exc))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(self.t("Графическая песочница без внешней сети", "Offline graphical sandbox"))
        layout = QFormLayout(dialog)
        note = QLabel(self.t(
            "Камера закрыта. Временный доступ к микрофону требует отдельного подтверждения при запуске. "
            "Выбранные файлы доступны через /downloads. Для изменения разрешений завершите запуск.",
            "Camera access is blocked. Temporary microphone access requires separate confirmation at launch. "
            "Selected files are available in /downloads. End the session to change permissions."))
        note.setWordWrap(True)
        layout.addRow(note)
        playback = QCheckBox(self.t("Разрешить вывод звука ALSA", "Allow ALSA playback"))
        notifications = QCheckBox(self.t("Разрешить текстовые уведомления", "Allow text notifications"))
        microphone = QComboBox()
        microphone.addItem(self.t("Закрыт", "Denied"), 0)
        for seconds in (30, 60, 120):
            microphone.addItem(self.t(f"Запросить на {seconds} с", f"Request for {seconds} s"), seconds)
        layout.addRow(self.t("Микрофон", "Microphone"), microphone)
        layout.addRow(playback)
        layout.addRow(notifications)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            options = []
            if microphone.currentData():
                options += ["--microphone-seconds", str(microphone.currentData()), "--consent-language", "ru" if self.ru else "en"]
            if playback.isChecked():
                options.append("--playback")
            if notifications.isChecked():
                options.append("--notifications")
            self.launch_sandbox("wayland", options, identifier)

    def launch_offline(self) -> None:
        self.launch_sandbox("offline", [])

    def launch_sandbox(self, backend: str, options: list[str], identifier: str | None = None) -> None:
        from ..launchers.desktop import expand
        try:
            identifier = identifier or self.selected()
            app = self.status['apps'][identifier]
            if not app['supported'] or app['environment'] or app['method'] not in {'manual', 'DEB/native'}:
                raise IsolationError(self.t('Тип запуска не поддерживается', 'Unsupported launch configuration'))
            command = [app['executable'], *expand(app['arguments'], [], name=app['name'],
                       icon=app['icon'], desktop=app['desktop'])]
            if backend == "wayland" and Path(command[0]).parent != Path("/usr/bin"):
                raise IsolationError(self.t(
                    "Пилот поддерживает нативные команды /usr/bin.",
                    "The pilot supports native /usr/bin commands."))
            if self.offline.state() != QProcess.ProcessState.NotRunning:
                raise IsolationError(self.t('Автономная команда уже запущена', 'An offline command is already running'))
            package_root = str(Path(__file__).resolve().parents[2])
            self.offline.setStandardInputFile(QProcess.nullDevice())
            module = "vpn_app_isolation.wayland" if backend == "wayland" else "vpn_app_isolation.offline"
            self.offline_app = identifier
            self.offline_backend = self.status.get("backends", {}).get(identifier)
            self.offline_stop = self.offline_restart = False
            self.offline.start(sys.executable, ['-I', '-c',
                f'import sys; sys.path[:0] = sys.argv[1:3]; del sys.argv[1:3]; from {module} import main; main()',
                package_root, str(Path(package_root) / 'vendor'), *options, identifier, *command])
        except Exception as exc:
            self.error(str(exc))

    @Slot(int, QProcess.ExitStatus)
    def offline_finished(self, code: int, status: QProcess.ExitStatus) -> None:
        identifier, self.offline_app = self.offline_app, None
        if self.closing:
            return
        if self.offline_stop:
            if self.offline_restart and identifier:
                if self.offline_backend in {"offline", "wayland", "xwayland"} and self.status.get("backends", {}).get(identifier) == self.offline_backend:
                    self.launch_id(identifier)
                else:
                    self.error(self.t("Профиль изменён. Выберите запуск вручную.", "Profile changed. Select launch manually."))
            return
        if code or status != QProcess.ExitStatus.NormalExit:
            self.error(self.t('Ошибка песочницы или команды', 'Sandbox or command failed') + f' ({code})')
        else:
            self.statusBar().showMessage(self.t('Автономная команда завершена', 'Offline command completed'), 6000)

    @Slot(QProcess.ProcessError)
    def offline_error(self, status: QProcess.ProcessError) -> None:
        if not self.closing and status == QProcess.ProcessError.FailedToStart:
            self.error(self.offline.errorString())

    def offline_file(self, exporting: bool) -> None:
        from ..file_exchange import transfer
        try:
            identifier = self.selected()
            if exporting:
                name, ok = QInputDialog.getText(self, self.t('Изолированные загрузки', 'Sandbox downloads'),
                    self.t('Имя файла в /downloads', 'Filename in /downloads'))
                if not ok or not name:
                    return
                if name in {'.', '..'} or Path(name).name != name:
                    raise IsolationError(self.t('Укажите только имя файла', 'Enter a single filename'))
                path, _ = QFileDialog.getSaveFileName(self, self.t('Сохранить в новый файл', 'Save to a new file'), name)
            else:
                paths, _ = QFileDialog.getOpenFileNames(self, self.t('Файлы для песочницы', 'Choose files for the sandbox'))
                if paths:
                    def import_files() -> int:
                        for selected in paths:
                            transfer("import", identifier, Path(selected), Path(selected).name)
                        return len(paths)
                    self.work(import_files, lambda count: self.statusBar().showMessage(
                        self.t("Передано файлов", "Files copied") + f" · {count}", 6000))
                return
            if path:
                self.work(lambda: transfer('export' if exporting else 'import', identifier, Path(path), name),
                    lambda _: self.statusBar().showMessage(self.t('Копирование завершено', 'File copied'), 6000))
        except Exception as exc:
            self.error(str(exc))

    def launch_selected(self) -> None:
        try:
            self.launch_id(self.selected())
        except Exception as exc:
            self.error(str(exc))

    def launch_id(self, identifier: str) -> None:
        backend = self.status.get("backends", {}).get(identifier, "direct")
        if backend != "direct":
            def verified(status: dict) -> None:
                if identifier not in status.get("apps", {}) or status.get("backends", {}).get(identifier) != backend:
                    raise IsolationError(self.t("Профиль недоступен", "Profile unavailable"))
                if status.get("app_processes", {}).get(identifier):
                    raise IsolationError(self.t("Закройте работающие компоненты приложения", "Close existing application components"))
                self.received(status)
                if backend == "wayland":
                    if not Path("/usr/bin/weston").is_file():
                        raise IsolationError(self.t("Отсутствует пакет weston", "Missing package: weston"))
                    self.launch_graphical(identifier)
                elif backend == "xwayland":
                    for binary in ("weston", "Xwayland"):
                        if not (Path("/usr/bin") / binary).is_file():
                            raise IsolationError(self.t("Отсутствует пакет ", "Missing package: ") + binary.lower())
                    self.launch_sandbox("wayland", ["--xwayland"], identifier)
                elif backend == "offline":
                    self.launch_sandbox("offline", [], identifier)
                else:
                    raise IsolationError(self.t("Неизвестный профиль", "Unknown profile"))
            self.work(self.client.status, verified)
            return
        client = self.client
        self.work(lambda: client.launch(identifier), lambda _: self.refresh_delay.start(1000))

    def diagnose(self) -> None:
        self.open_page(3)
        client = self.client
        self.work(lambda: str(client.call('Diagnostics')),
            lambda value: self.details.setPlainText(json.dumps(json.loads(value),indent=2,ensure_ascii=False)))

    def journal(self) -> None:
        from ..common import run
        self.open_page(3)
        self.work(lambda: run(['/usr/bin/journalctl','-u','vpn-app-isolation.service','-n','100','--no-pager']), self.details.setPlainText)

    def export(self) -> None:
        name,_ = QFileDialog.getSaveFileName(self,self.t('Обезличенный отчёт','Anonymized report'),'vai-diagnostics.json','JSON (*.json)')
        if name:
            Path(name).write_text(json.dumps(anonymize(self.status), indent=2))
            Path(name).chmod(0o600)

    def save_gui(self) -> None:
        self.settings.setValue('language',self.language.currentData())
        self.settings.setValue('theme',self.theme.currentData())
        self.settings.setValue('notifications',self.notifications.isChecked())
        directory = Path.home()/'.config/autostart'
        directory.mkdir(parents=True,exist_ok=True)
        (directory/'io.github.Kerim09.VpnAppIsolation.desktop').write_text(
            '[Desktop Entry]\nType=Application\nName=VPN App Isolation\nExec=/usr/bin/vpn-app-isolation --tray\n'
            +'Hidden='+('false' if self.autostart.isChecked() else 'true')+'\n')
        self.apply_theme()

    def save_service_autostart(self) -> None:
        enabled = self.service_boot.isChecked()
        client = self.client
        self.work(lambda: client.call('SetServiceAutostart',enabled),lambda _:self.refresh())

    def save_network(self) -> None:
        value = {'schema':1,'dns':[x.strip() for x in self.dns.text().split(',') if x.strip()],
                 'interfaces':[x.strip() for x in self.interfaces.text().split(',') if x.strip()],
                 'prefer':self.preference.currentData(),'log_level':self.loglevel.currentText()}
        client = self.client
        self.work(lambda: client.call('Configure',value), lambda _: self.refresh())

    def apply_theme(self) -> None:
        app = QApplication.instance()
        theme = self.settings.value('theme','system')
        if theme == 'system':
            app.setPalette(app.style().standardPalette())
        else:
            palette = QPalette()
            dark = theme == 'dark'
            for role,color in [(QPalette.ColorRole.Window,'#232629' if dark else '#eff0f1'),
                (QPalette.ColorRole.WindowText,'#eff0f1' if dark else '#232629'),
                (QPalette.ColorRole.Base,'#1b1e20' if dark else '#ffffff'),
                (QPalette.ColorRole.Text,'#eff0f1' if dark else '#232629'),
                (QPalette.ColorRole.Button,'#31363b' if dark else '#eff0f1'),
                (QPalette.ColorRole.ButtonText,'#eff0f1' if dark else '#232629'),
                (QPalette.ColorRole.Highlight,'#3daee9')]:
                palette.setColor(role,QColor(color))
            app.setPalette(palette)

    def error(self, message: str) -> None:
        QMessageBox.warning(self,'VPN App Isolation',message)

    def about(self) -> None:
        QMessageBox.about(self,'VPN App Isolation',f'{__version__} · MIT · Experimental\nhttps://github.com/Kerim09/vpn-app-isolation\n'
            +self.t('IPv4 direct-only; IPv6 блокируется. Ограничения IPC: SECURITY.md.','IPv4 direct-only; IPv6 blocked. IPC limitations: SECURITY.md.'))

    def open_page(self, index: int) -> None:
        self.navigation.setCurrentRow(index)
        self.open_window()

    def open_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event: QCloseEvent) -> None:
        if QSystemTrayIcon.isSystemTrayAvailable():
            event.ignore()
            self.hide()
        else:
            event.accept()
            QApplication.quit()


def main() -> None:
    if os.getuid() == 0:
        raise SystemExit('GUI must not run as root')
    parser = argparse.ArgumentParser()
    parser.add_argument('--tray',action='store_true')
    parser.add_argument('--smoke-test',action='store_true',help='Offscreen GUI startup test; no network changes')
    args = parser.parse_args()
    app = QApplication(sys.argv[:1])
    app.setOrganizationName('Kerim09')
    app.setApplicationName('VpnAppIsolation')
    app.setQuitOnLastWindowClosed(False)
    runtime = os.environ.get('XDG_RUNTIME_DIR')
    if not runtime or not Path(runtime).is_dir() or Path(runtime).stat().st_uid != os.getuid():
        raise SystemExit('A user-owned XDG_RUNTIME_DIR is required')
    lock = QLockFile(str(Path(runtime)/'vpn-app-isolation.lock'))
    lock.setStaleLockTime(0)
    socket_path = str(Path(runtime)/'vpn-app-isolation.sock')
    if not lock.tryLock(100):
        if args.tray:
            return
        socket = QLocalSocket()
        socket.connectToServer(socket_path)
        if socket.waitForConnected(500):
            socket.write(b'open')
            socket.waitForBytesWritten(500)
            return
        raise SystemExit("Cannot lock singleton or reach the running instance")
    QLocalServer.removeServer(socket_path)
    server = QLocalServer()
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    if not server.listen(socket_path):
        raise SystemExit('Cannot create singleton socket')
    window = Window(QSettings())
    def activate() -> None:
        connection = server.nextPendingConnection()
        if connection is not None:
            connection.disconnectFromServer()
            connection.deleteLater()
            window.open_window()
    server.newConnection.connect(activate)
    if not args.tray:
        window.show()
    if args.smoke_test:
        QTimer.singleShot(1500,app.quit)
    try:
        code = app.exec()
    finally:
        window.shutdown()
    raise SystemExit(code)


if __name__ == '__main__':
    main()
