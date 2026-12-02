# VPN App Isolation — полное техническое задание

Источник: запрос владельца проекта от 2026-11-28. Все требования обязательны; статус реализации ведётся отдельно. Этот документ описывает целевой продукт, а не обещает готовность версии 0.1.0.

## 1. Роль и порядок работы
Ведущий разработчик, Linux-архитектор, специалист по сетевой безопасности, DevOps и QA должен автономно создать полноценное приложение Ubuntu, реальные файлы и готовые компоненты, подготовить установку, тестирование, сопровождение и GitHub. Самостоятельно выбирать обоснованные решения, изучать документацию и существующие реализации, исправлять ошибки и выполнять доступные тесты. Не ограничиваться советами. Не отключать песочницу и не обходить ограничения. Для root/недоступных действий готовить проверяемые скрипты пользователю и продолжать независимые задачи.

## 2. Окружение
Каталог `~/projects/vpn-app-isolation`; Ubuntu 26.04 LTS и совместимость 24.04 LTS, x86_64, KDE Plasma 6, Wayland и X11, NetworkManager, systemd, UFW, AmneziaWG/WireGuard/OpenVPN и другие VPN. Первое приложение MAX: автоматически обнаруживать установку, executable и desktop-файлы.

## 3. Цель
Универсальный GUI-менеджер приложений, которым запрещён VPN. Только разрешённые физические Wi-Fi/Ethernet. Запрещены AmneziaWG, WireGuard, OpenVPN, TUN/TAP, другие VPN, неизвестные виртуальные интерфейсы по умолчанию и системные/локальные прокси, ведущие в VPN. Не использовать списки IP серверов приложений как основной механизм. Fail-closed: при отсутствии прямой сети доступ исчезает, перехода в VPN нет. Маршрутизация остальных приложений не изменяется.

## 4. Первоначальный аудит
До разработки и системных изменений read-only проверить Ubuntu, kernel, KDE, NetworkManager; physical/virtual links; IPv4/IPv6 routes и policy rules; UFW/nftables/iptables; namespaces; VPN clients/rules; DNS/resolved/proxies; MAX и способы запуска; остатки MSI Split/msi-wan/msi-vpn; изоляционные systemd units/scripts; Docker/LXC и конфликтующие сети. Ничего не удалять/изменять. Старую изоляцию MAX не удалять до проверки новой. Недоступные проверки вынести в read-only скрипт. Результаты хранить локально и исключать чувствительные данные из Git.

## 5. Архитектура
Предпочтение netns, VETH, PBR, UFW, отдельный NAT, NM Dispatcher, systemd, Polkit, D-Bus, Python3, PySide6/Qt6, journald. Обосновать окончательный выбор. Отдельный namespace на приложение или группу с одинаковой политикой; оценить per-app вариант. Отдельная direct routing table без fallback main. Позитивный allowlist физических интерфейсов. Автопереключение Ethernet/Wi-Fi по доступности и метрикам с пользовательскими приоритетами. Обработать DHCP, IP/gateway/Wi-Fi changes, Ethernet up/down, VPN on/off/reconnect/new interface, suspend/resume, NM restart, reboot.

## 6. UFW и безопасность
Максимум через UFW, при необходимости managed blocks before.rules/before6.rules или документированный механизм. Без конкурирующего firewall, кроме минимального guard при невозможности fail-closed на UFW reload с обоснованием взаимодействия. Запрещены ufw reset, flush чужих iptables/nft, необоснованная глобальная policy, дубли, удаление пользовательских правил, поломка Docker/LXC/VPN. Проверять FORWARD ordering, ESTABLISHED/RELATED, отсутствие утечек при reload/stop/offline. IPv4/IPv6; если безопасного IPv6 нет, блокировать только isolated apps. Исключить DNS через VPN, проверить proxies. Ограничить доступ к host networking через D-Bus, portals, Unix IPC где возможно. Не давать сетевые admin capabilities, не отключать Electron/Chromium sandbox.
GUI не root; минимальная системная служба, ограниченный D-Bus и Polkit. Нет unrestricted NOPASSWD, произвольных root commands. Проверять параметры/пути/IDs. Root code — в защищённых каталогах. Документировать модель и границы, не обещать защиту от malicious local app при открытых IPC. VPN на роутере не распознаётся гарантированно выбором физического интерфейса.

## 7. GUI
Современный KDE стиль. Главная: daemon, UFW, leak protection, active physical/gateway, VPN interfaces, isolated count, last verification. Приложения: icon/name/executable/install method/isolation/running processes/network protection/route/last test. Действия: add/discover/manual executable, enable/disable/remove, isolated launch/restart/check/connections. XDG discovery; DEB/AppImage/Flatpak/Snap с явным отказом неподдерживаемых безопасных запусков, без ложной защиты.
Настройки: tray autostart, service autostart, physical interface selection, Ethernet/Wi-Fi priorities, DNS, violation notifications, log level, RU/EN, light/dark/KDE system theme. Диагностика: namespaces, policy, UFW, IPv4/6 routes, DNS, processes/children/bypass paths, journal, anonymized export. Статусы основаны на фактах, не только config.

## 8. Трей
По аналогии Click&Paste, автозапуск при входе KDE в фоне без окна. Иконки: protection active/no direct link/error/disabled. Меню: open/apps/launch/add/check/settings/about/exit. Закрыть окно = hide to tray. Exit GUI не отключает защиту. Single instance. KDE notifications при нарушении. XDG Autostart, при необходимости user unit graphical-session.target. Не ждать VPN/DNS/network при старте KDE.

## 9. Запуск приложений
Безопасный launcher и desktop overrides; сохранять исходные аргументы, field codes. Учитывать menu/shortcuts/pinned/MIME/URL/D-Bus activation/single-instance/children/preexisting processes. Не менять сторонние binaries. Предпочитать user XDG overrides; при ошибке среды обычного запуска нет. Remove восстанавливает исходный запуск. Проверять реальную netns membership. Документировать manual binary bypass и предотвращать случайный обход где возможно; не обещать arbitrary launch enforcement без соответствующего механизма.

## 10. MAX
Первый реальный тест, autodiscovery и предложение добавить при первом GUI запуске. Проверять main/children, реальные TCP/UDP, DNS, IPv6/routes, VPN on/off, Ethernet/Wi-Fi switching, no-direct blocking, menu KDE, isolation after app update. Один external IP не доказательство.

## 11. Установка/обновление
Изучить https://github.com/Kerim09/clickpaste и доступную локальную копию (не менять), его installer/releases/tray/autostart. Создать install.sh/uninstall.sh/update.sh/build script/.run/DEB/SHA256SUMS/install-remove-update docs. Имя первого .run: `VPN-App-Isolation-0.1.0-Linux-x86_64-installer.run`.
Installer: Ubuntu compatibility/user/dependencies checks, install GUI/daemon/Polkit/desktop/icons/autostart, backups, repeat install/update preserving settings, safe rollback, no root GUI, no unprotected errors, --help/--check/--dry-run. Не curl|bash. Удалять только собственные ресурсы, восстанавливать launches; не удалять UFW/user rules/VPN/foreign services.

## 12. Структура
Модульный typed Python, централизованные ошибки, тесты и фиксированные зависимости/build rules. Логичные gui/daemon/networking/firewall/launchers/config/systemd/polkit/packaging/scripts/tests/docs/assets/.github/workflows (Python-пакеты могут быть под src).

## 13. Постоянный контекст
В корне AGENTS.md (constraints/security/build/test/docs), PROJECT_SPEC.md (все требования), ROADMAP.md (stages/dependencies/priorities/status), PROJECT_STATUS.md (version/stage/done/open/components/test results/problems/next step/commands/GitHub/last verified commit), CHANGELOG.md, DECISIONS.md, TEST_REPORT.md (real/simulated/blocked), SECURITY.md, README.md RU, README.en.md EN. Обновлять после значимых этапов; контекст восстанавливается независимо от чата.

## 14. Этапы
0 audit/research/spec/plan; 1 network/fail-closed; 2 UFW/routes/DNS/NM; 3 daemon/D-Bus/Polkit; 4 apps/launcher/desktop; 5 GUI/tray/autostart; 6 diagnostics/monitor/notifications; 7 installer/DEB/update/remove; 8 complex/security tests; 9 GitHub publication. Для каждого задачи, зависимости, acceptance criteria; работать последовательно, незавершённое явно фиксировать.

## 15. Тестирование
Unit/integration/system tests; временные namespaces/отдельная среда, без destructive host experiments. Обязательная матрица: Wi-Fi only/Ethernet only/both, VPN on/off/reconnect/new unknown VPN, gateway change, direct loss, IPv4/IPv6/DNS/TCP/UDP, system/local proxies, UFW restart/disable, NM restart, daemon stop, GUI crash, reboot, suspend/resume, app update, manager reinstall/full uninstall, MAX KDE menu, children, preexisting instance. Проверять отсутствие VPN трафика маршрутами, firewall counters, connections и packet capture при полномочиях; transition/leak windows отдельно. Не имитировать успех. PASS/FAIL/BLOCKED/NOT RUN. Root tests — safe user script с expected results. До обязательных system tests продукт не stable.

## 16. Git/GitHub
В начале gh auth status и gh api user --jq '.login'. Только Kerim09; repo Kerim09/vpn-app-isolation. Не публиковать под другой учёткой. Использовать имеющуюся auth, не запрашивать/выводить/сохранять токен. Не менять global git/gh. Новый публичный repo после sensitive review; existing inspect/no history overwrite. main, meaningful commits, semver, MIT, Actions (code/tests/build; minimal permissions), releases. Не коммитить токены/пароли/SSH keys/certs/private keys/VPN configs/local IPs/personal routes/connections/raw logs/user configs/auth/backups. .gitignore, перед push status/diff/staged/secret check. No force push. Release v0.1.0 после нужных тестов с .run/DEB/checksums/notes. Если обязательные tests заблокированы — source + при необходимости prerelease с явными ограничениями.

## 17. Сохранение прогресса
После этапа tests; update roadmap/status/test report/decisions; commit; checked push if GitHub available; next concrete step. До исчерпания контекста сохранить всё. Важные решения не оставлять только в чате.

## 18. Ограничения
Не отключать sandbox и не dangerously-bypass-approvals-and-sandbox; не root bypass. Не менять working network без prepared test/rollback. Не удалять проекты, не менять Click&Paste/Keenetic/VPN. Не подменять tests предположениями/неподтверждённые features. После плана сразу implementation. При блокировках фиксировать и продолжать независимое.

## 19. Результат
Полный project: working net core, GUI apps, no VPN, Ethernet/Wi-Fi, fail-closed, UFW, daemon/tray/autostart/diagnostics, .run/DEB/docs/tests/GitHub/release соответствующего readiness. Начать аудитом/Click&Paste/gh/context, затем реализация. Автономно в доступных правах.

## 20. Продолжение системной приёмки после v0.1.1

Дополнительные обязательные задачи владельца: завершить автоматическое восстановление незавершённого создания; проверить идемпотентность создания/удаления/восстановления; реальные аварийные завершения на критических этапах и fail-closed повреждённых/частичных состояний; расширить тесты с ядром/UFW; проверить QEMU/KVM или иной доступный изолированный стенд без изменений хоста; автоматизировать условные Ethernet/Wi-Fi/VPN, включая новый неизвестный VPN; проверить настоящие перезапуски UFW/NM/daemon; проверить localhost/Unix/DNS/HTTP/SOCKS/D-Bus activation; полный доступный install/update/rollback/remove; максимально проверить native tray/XDG Autostart/Polkit; дополнительный аудит root-службы/launcher; единый безопасный read-only диагностический скрипт с локальным отчётом; отдельный staged MAX handover с backup/conflict checks/full rollback своих изменений. Старую рабочую изоляцию MAX не менять; UFW/Amnezia/NM/Docker/LXC сохранить. Выполнить доступные тесты, исправить ошибки, обновить постоянный контекст и выпустить v0.1.2 prerelease с .run/DEB/SHA256SUMS при наличии исправлений. Не останавливаться из-за отсутствия физического стенда; PASS/FAIL/BLOCKED/NOT RUN разделять. Итог содержит точные команды установки, приёмки и полного безопасного отката.

## v0.2.0

[Обязательные этапы и критерии системной песочницы](docs/V0.2_REQUIREMENTS.md) дополняют сетевую спецификацию.

## v0.2.1 — стабилизация

Сохранить контракт v0.2.0, стабилизировать P0 lifecycle Qt и fail-closed, затем проверить UFW и межсистемную совместимость. Обязательная матрица включает установленный пакет Ubuntu 24.04 и Ubuntu 26.04/Python 3.14, GUI и tray Wayland/XWayland, потерю/задержку daemon, стресс 1000 refresh / 100 close/reopen и длительный режим 30 минут, upgrade из 0.2.0, rollback и новую сессию. Диагностика по умолчанию read-only и обезличена. Источник первопричины каждого нативного падения отмечать отдельно. План включения UFW проверять на disposable VM, учитывая Docker, LXC, AmneziaVPN, Thunderbird, MAX и независимые nftables/iptables-nft policies. До аппаратной проверки выпускается только prerelease.

## v0.2.2 · графический этап

v0.2.1 (1710c40, документация 621abf3) — контрольная точка стабилизации. Сохранить весь контракт v0.2.0. Развивать строгий MAX через вложенный Wayland, положительно проверенный direct-only netns, независимые разрешения, отзыв во время захвата, собственные уведомления и выбранные файлы. Подтверждать необязательную Linux-телеметрию раздельными опытами без TLS MITM. Проверять финальный установленный пакет длительным прогоном GUI. Аппаратная матрица и действующая старая изоляция остаются отдельными условиями перехода.

## 0.2.3 · уточнение требований

Главная страница универсальна, MAX остаётся отдельным тестовым профилем. Учитывать вспомогательные процессы, отдельные потоки, повторное использование PID, безопасный перезапуск и переопределение desktop entry. Отдельная приёмка требуется для частного XWayland, WebEngine, GUI-согласия, UFW и полного дерева в сетевой и системной песочнице.
