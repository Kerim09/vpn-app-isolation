# Системная песочница / System sandbox

Экспериментальный `vai-offline` запускает одну headless-команду из /usr/bin от пользователя. Это отдельная точка входа. Пример для тестового приложения после установки сборки разработки:

```sh
vai-offline 0123456789abcdef01234567 /usr/bin/touch /downloads/example
```

Успешный запуск создаёт файл в `~/.local/share/vpn-app-isolation/sandboxes/0123456789abcdef01234567/downloads/`. Для независимой проверки с временным хранилищем выполните `python3 scripts/offline-session-test.py` обычным пользователем. Нулевой код возврата означает прохождение конкретных проверок сценария. Сборка без поддержки user namespaces или обязательных параметров bwrap возвращает ошибку.

## Execution boundary

1. A desktop user selects the application identifier and command. The offline entry point requires an unprivileged UID. It opens each storage component relative to a pinned parent directory descriptor, refuses symlinks and checks ownership and permissions. Separate home, config, data, cache and downloads directories persist across invocations. Reserve a different ID for each trust domain. The user and administrator control the initial storage contents. Keep foreign mounts and hardlinks out of those directories.
2. A fixed setpriv invocation enables NoNewPrivileges before Bubblewrap. Only storage descriptors and the native libseccomp filter descriptor pass to Bubblewrap. Standard streams use /dev/null. The child starts with a new session and explicit environment. A nonzero status terminates the request.
3. Bubblewrap creates private mount, user, network, PID, IPC, UTS and cgroup namespaces, drops capabilities and disables nested user namespaces. The mount list includes read-only /usr/bin, /usr/lib and /usr/lib64, private app directories, new /tmp and /runtime, and Bubblewrap's basic /dev. The command has no procfs or sysfs mount. Installed executables and libraries can reveal software versions. CPU characteristics, kernel behavior, usage timing and resource exhaustion remain concerns. A cgroup namespace does not assign resource limits.
4. The amd64 libseccomp filter denies socket creation, socketpair, io_uring, ptrace, process memory APIs, pidfd_getfd, BPF, keyring and administrative mount operations. There is no user/system D-Bus, PipeWire, portal, compositor, notification or clipboard endpoint in the mount policy. This pilot cannot make calls or display a messenger window.
5. Runtime prerequisites include /usr/bin/setpriv, /usr/bin/bwrap with descriptor bind mounts and nested-userns disabling, libseccomp2, and a host policy allowing Bubblewrap to create its namespaces. Hosts with older bwrap builds may lack mandatory options. Failure leaves the application stopped. The manager neither installs AppArmor exceptions nor changes sysctls. [Bubblewrap project](https://github.com/containers/bubblewrap)

## Статус интеграции

Сетевой launcher v0.1.2 и offline CLI имеют разные контракты. Offline создаёт отдельную сеть без маршрута наружу. Для строгого мессенджера требуется другой путь запуска после проверки inode защищённого netns и постоянного сброса привилегий. До допуска такого пути нужны проверка сохранения netns у дочерних процессов, отдельная политика LAN, проверка каждого медиапосредника, файлового и графического интерфейса. Переход между контрактами при ошибке запрещён. Встроенная песочница Chromium должна сохраняться. Этот offline-пилот с запрещёнными вложенными user namespaces предназначен для обычных консольных программ.
