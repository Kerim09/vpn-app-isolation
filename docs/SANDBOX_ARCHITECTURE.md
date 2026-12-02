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

## 0.2.2 · Graphical offline sessions

`vai-wayland` runs native /usr/bin clients that accept a preconnected Wayland display. It first pins the session owner's socket in a private runtime directory. A separate Bubblewrap instance starts Weston with the Wayland backend, Pixman renderer, kiosk shell and no user configuration. Weston sees its parent display, the distribution runtime, keyboard layouts and its own temporary directory. The client gets a connection to this new compositor on stdin through WAYLAND_SOCKET. The broker and client each have fresh mount, network, PID, user, IPC, UTS and cgroup namespaces, NoNewPrivileges, a seccomp filter and dropped capabilities. No host X11, clipboard manager, D-Bus, input device or graphics device is mounted. A broker startup failure refuses launch. Broker death terminates the client sandbox. The client can observe input to its own window, affect its nested display, exhaust resources and attack protocol implementations. Weston, libwayland, the kernel and the trusted side of each enabled mediator are in the trusted computing base.

Обычный графический запуск запрещает создание сокетов. При выборе уведомлений единственная сеть приложения — loopback внутри нового namespace. Частная шина слушает TCP на 127.0.0.1. Клиенту доступны IPv4 и соединённые потоковые Unix-пары. Датаграммные Unix-пары, новые Unix-сокеты, io_uring и переход в другой namespace запрещены. У частной шины нет каталога активируемых служб. Наружу передаётся только ограниченный текст. Посредник задаёт заголовок, идентификатор приложения, срок и частоту. Внешние ID, actions, icon и hints приложению недоступны. Приложение может подделывать текст внутри собственного уведомления.

The ALSA playback endpoint is a one-way raw PCM FIFO. A trusted pacat writes to the local PulseAudio-compatible server. The optional CLI microphone grant asks on the controlling terminal, identifies the application and a named local non-monitor source, and starts a separate recorder. Enter revokes the grant. A kernel timer bounds capture to 1–120 seconds. Supervisor death kills the recorder. Revocation waits for the recorder and drains buffered pipe data. Audio the client already received stays with the client. A fresh grant needs a new session. Camera and PipeWire graph access remain blocked. GUI launches allow no capture. PulseAudio-only or portal-only clients require separate integration.

The file chooser and vai-file copy selected regular files into or out of /downloads. The persistent storage ID identifies a trust domain. Never reuse it across untrusted apps. The nested compositor gets no access to this storage. The joined direct-only namespace, LAN filtering, Chromium renderer sandbox and actual MAX workflows remain separate acceptance gates. The graphical pilot always creates an offline network namespace.

## Private X11 offline pilot

A trusted bootstrap creates an IPv4 loopback listener inside the client netns and sends its descriptor once to the isolated server supervisor. The supervisor relays bytes to a dedicated rootful Xwayland; the application receives no control-channel descriptor. Xwayland receives a nested Weston connection. Only Weston receives the host display connection. Each launch uses a new cookie and distinct net, PID, mount and IPC namespaces. The client has no filesystem or abstract Unix socket creation. Renderer user namespaces and real MAX XCB compatibility remain unverified. [Xwayland architecture](https://wayland.freedesktop.org/docs/book/Xwayland.html)

Direct-only IPv6 is available on ::1 inside the owned namespace for component RPC. The veth and new interfaces retain IPv6 disablement, forwarding is off in this namespace and the independent host guard drops forwarded IPv6. Shared vai-direct is still one trust group. The offline X11 listener uses the client’s separate IPv4 loopback.
