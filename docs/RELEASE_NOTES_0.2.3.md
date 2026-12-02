# 0.2.3 · Experimental

В главном окне и трее используется общий выбор приложений. «Быстрое добавление приложения» открывает поиск по XDG-записям, ручной выбор desktop-файла или executable. Профиль сохраняется в реестре службы. Доступность графического режима зависит от вложенного Weston. Для частного X11 дополнительно нужен пакет xwayland. Открытие произвольного файла в offline-профиле через MIME блокируется. Выбранные файлы передаются отдельной операцией через /downloads.

Quick Add, profile selection and process details apply to any enrolled native application. The daemon checks all observed components before a direct launch. Stop uses desktop-user pidfds and requires corroborated managed session membership. Foreign or unidentifiable instances require the user to close them. User desktop overrides retain reviewed arguments, actions, MIME associations and the supported GPU compatibility setting. Manual binary, user service and session restore launches can still start an ordinary instance.

«Диагностика → Подготовить UFW» выполняет предварительное обследование. Открытие порта требует отдельной проверки потребности службы. Применение и откат администратор репетирует в VM. [Подготовка UFW](UFW_SETUP.md)

Camera and host clipboard access remain closed. Native Wayland supports manual timed microphone consent in a trusted dialog and a terminal diagnostic mode. Private X11 uses a dedicated server with a cookie and an isolated IPv4 loopback relay. Strict online, real MAX calls, hardware capture and coexistence on the physical network await acceptance. [Security model](SANDBOX_ARCHITECTURE.md) · [Test results](../TEST_REPORT.md)

Установка и обновление выполняются после проверки SHA256SUMS для скачанных файлов и проверки установщика с --check и --dry-run. Откат использует резервную копию соответствующей установки. Миграция данных и действующей авторизации MAX требует отдельной приёмки. [Установка и откат](INSTALLATION.md) · [Миграция](MIGRATION_MAX.md) · [Диагностика](DIAGNOSTICS.md)
