# VPN App Isolation

Кандидат **v0.2.3** добавляет универсальный выбор приложения, просмотр дочерних процессов и диагностику готовности UFW. Строгий онлайн-профиль остаётся заблокированным. [Изменения и ограничения](docs/RELEASE_NOTES_0.2.3.md)

**0.2.2 — экспериментальная графическая offline-песочница.** Новый `vai-wayland` запускает нативное приложение через вложенный Weston. Вывод звука, текстовые уведомления и временная запись микрофона проверены с искусственными устройствами. Строгий онлайн-профиль MAX заблокирован. [Возможности и ограничения](docs/PERMISSIONS.md) · [Аудит MAX](docs/MAX_LINUX_SECURITY_AUDIT.md)

Менеджер прямого сетевого выхода приложений для Ubuntu: выбранные приложения запускаются в отдельном network namespace и могут выходить через проверенные физические Ethernet/Wi-Fi. Остальная система сохраняет свою маршрутизацию, включая VPN.

**0.2.2 — экспериментальный prerelease. Обязательные системные тесты не выполнены. Не заменяйте существующую изоляцию MAX на рабочей машине до испытаний в отдельной VM.** [Результаты](TEST_REPORT.md) · [Ограничения безопасности](SECURITY.md) · [English](README.en.md).

Реализованы исходный код сетевого ядра с fail-closed порядком операций, выделенная таблица маршрутов и терминальный запрет fallback, UFW route permissions, отдельный nft drop guard/NAT, отключение IPv6 для изолированной группы, фиксированный DNS, системная D-Bus/Polkit-служба, непривилегированный Qt6 GUI, трей, XDG Autostart и обратимые desktop overrides. Проверки GUI и unit-тесты доступны без root; предыдущие синтетические проверки ядра/UFW выполнены, но реальная работа MAX и физических подключений ещё не подтверждена.

В 0.1.1 исправлены первый запуск таблицы маршрутизации и права файлов DNS/NSS при сбросе UID. Ошибка любой проверки среды закрывает запуск. Служба сверяет boot ID, inode namespace и ifindex veth; launcher повторно проверяет inode после входа в namespace.

В 0.1.2 добавлены автоматический откат незавершённого создания и повторяемое удаление с проверкой владельца. Журнал, namespace, veth и guard связаны проверяемыми идентификаторами; чужие ресурсы не принимаются за свои. Повреждение журнала/guard блокирует принадлежащий проекту veth. Старое частичное состояние без доказательств владения автоматически не принимается.

Проверены 156 сценария с реальным ядром/UFW, включая 46 SIGKILL, переключения условных интерфейсов, новый VPN, DNS, HTTP/SOCKS и D-Bus activation. Физическая классификация двух виртуальных uplink задана тестовым стендом. Произвольный filesystem Unix-посредник остаётся возможным обходом для намеренно вредоносного приложения того же UID. Это не проверка реального MAX или физических интерфейсов.

GUI содержит обзор состояния, список приложений, настройки и диагностику. MAX автоматически ищется в XDG desktop entries и предлагается добавить. Native/DEB — первый поддерживаемый путь реализации. Flatpak, Snap и AppImage отображаются с причиной отказа. Добавлен код перезапуска наблюдаемого дерева процессов от пользователя через pidfd (реальная проверка MAX ожидается); per-app namespace, multi-user и принудительное блокирование ручного запуска бинарника пока отсутствуют.

## Установка и проверка

Ubuntu 26.04/24.04 amd64; NetworkManager, systemd, UFW, Plasma Wayland/X11. Проверена сборка на 26.04; совместимость 24.04 требует runtime-тестов. Qt 6.10.2 включён в бинарный пакет с фиксированными хешами, см. [сторонние лицензии](THIRD_PARTY_NOTICES.md).

Скачайте `.run` и `SHA256SUMS` из [Releases](https://github.com/Kerim09/vpn-app-isolation/releases), сверяйте суммы в каталоге загрузки:

```bash
sha256sum --ignore-missing -c SHA256SUMS
chmod +x VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run
./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run --dry-run
./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run --check
# Только в подготовленной тестовой системе:
sudo ./VPN-App-Isolation-0.2.2-Linux-x86_64-installer.run
vpn-app-isolation
```

`--check` возвращает ненулевой код при недостающих зависимостях. `--dry-run` ничего системного не меняет. GUI не запускать через sudo. Установщик не включает UFW, не меняет глобальный forwarding и не переносит MAX автоматически. До настройки администратором этих prerequisites сетевой выход остаётся заблокирован. Подробности: [установка, обновление, откат и удаление](docs/INSTALL.md).

## Разработка

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/fetch-wheels.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/check.py
python3 scripts/build.py
```

Для исходного GUI: `PYTHONPATH=src .venv/bin/python -m vpn_app_isolation.gui.main`. Не включайте приложения рабочей системы из экспериментального исходного запуска. [Архитектура](docs/ARCHITECTURE.md), [тестирование](docs/TESTING.md), [дорожная карта](ROADMAP.md), [статус](PROJECT_STATUS.md), [полное ТЗ](PROJECT_SPEC.md), [решения](DECISIONS.md).

Диагностика read-only: `python3 scripts/audit.py --output .local/audit/manual.json`. Файл содержит приватные сведения, не прикладывайте его в GitHub. GUI экспортирует только allowlist статусов, без адресов, путей, PID, соединений и журналов.

Лицензия исходников MIT. Выбор физического интерфейса не исключает VPN на роутере. Namespace не обеспечивает полную изоляцию от намеренно вредоносного приложения с доступом к IPC; прямой ручной запуск вне менеджера не контролируется.

Read-only диагностика: `python3 scripts/diagnose.py` (локальный отчёт 0600, без сетевых проб и перезапуска служб). Для публикации только allowlist: `python3 scripts/diagnose.py --sanitized`. [Безопасная установка, приёмка и полный откат](docs/ACCEPTANCE_UBUNTU.md), [подготовка миграции MAX и резервные копии](docs/MIGRATION_MAX.md). Миграционные скрипты не отключают существующую сетевую изоляцию.

Дополнительно прошли 61 unit/package-тестов, 46 проверок установленной системы в отдельном systemd-контейнере и по 5 нативных проверок GUI в KDE Wayland и XWayland. [Точные результаты](docs/ci-evidence-0.1.2.json), [GUI](docs/gui-evidence-0.1.2.json). Prepare миграции требует явного вызова/Polkit и находит native entry под старым пользовательским override; старый launcher сохраняется до подтверждённого ACTIVE запуска.

See [GUI stability](docs/GUI_STABILITY.md), [diagnostics](docs/DIAGNOSTICS.md) and [UFW readiness](docs/UFW_SETUP.md) for the 0.2.1 stabilization work.
