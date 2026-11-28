# Разрешения / Permissions

| Resource | Network-only | Offline pilot | Strict messenger target |
|---|---|---|---|
| User files | Host user permissions | Private app directories, explicit single-file copy | Selected documents via trusted picker |
| Network | Direct-only, subject to documented IPC boundary | Separate network namespace, socket creation denied | Physical uplink, LAN denied including special IPv4/IPv6 destinations |
| Camera / microphone | Desktop policy | No device or media broker | Independent consent and effective revocation |
| Playback | Desktop policy | Unavailable | Playback-only broker connection |
| Notifications | Limited by existing session bus masks | Unavailable | Authenticated own notifications only |
| Screen / clipboard | Desktop session policy | No display socket | Restricted Wayland globals, explicit transfer |
| System and session bus | Known sockets masked | No host runtime mount | Minimal method-specific brokers |

В offline-пилоте файл передаётся вручную командой vai-file import APP_ID /absolute/file name. Обратное копирование использует vai-file export APP_ID /absolute/new-file name. Приложение видит копию в /downloads. Имя назначения должно быть свободно. Файловая система назначения должна поддерживать O_TMPFILE. Команда работает от пользователя и не запускает файл. Диалог портала, временные медиаразрешения и индикаторы фактического захвата ожидают интеграции.

The Camera portal exposes AccessCamera followed by OpenPipeWireRemote. That interface grants a PipeWire connection for camera access. A verified application identity, restricted node visibility and an observed end to capture after revocation are still required before offering “ask” in the manager. Microphone authorization and playback require separate policy and tests. [Camera portal API](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Camera.html)
