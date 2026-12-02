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

## Graphical offline pilot · 0.2.2

| Ресурс / resource | Default | Available operation | Evidence and change |
|---|---|---|---|
| Wayland | Dedicated nested Weston | Software-rendered surface | Real shm frame callbacks in the CI VM. A new session gets a new compositor |
| File exchange | Private HOME and downloads | Explicit copy through manager or vai-file | Positive selected-file and hidden personal-file controls. No restart |
| Notifications | Denied | Expiring text through a private bus | Real D-Bus receiver in CI. No host notification history, actions or replacement. Choose at launch |
| Playback | Denied | ALSA default playback to a write-only PCM stream | Samples measured on a virtual sink. Choose at launch |
| Microphone | Denied | CLI terminal consent for one identified source, 1–120 s | Active synthetic recording, refusal, timer expiry and manual revocation checked. Revocation works while the client continues. Start a new session for a new grant |
| Camera | BLOCKED | No device or portal FD | Verified camera identity, restricted PipeWire nodes and live frame cutoff still required |
| Telemetry | External network unavailable in this pilot | Zero confirmed optional Linux rules | Online functional comparisons require synthetic MAX accounts |

Проверка возможностей машины начинается с `vai-diagnose`. Диагностика отличает наличие Weston от наблюдения активного разрешения. Для камеры следующий этап — доверенный клиент Camera portal, который оставляет PipeWire remote у себя, проверяет доступные узлы и прекращает передачу кадров при отзыве. Общая шина или медиа-сокет сделали бы доступными лишние ресурсы. Политики WirePlumber и доступ к узлам зависят от версии графа и менеджера сеанса. [Camera portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Camera.html) · [PipeWire permissions](https://docs.pipewire.org/page_access.html) · [WirePlumber access](https://pipewire.pages.freedesktop.org/wireplumber/daemon/configuration/access.html)

## 0.2.3 · ручное разрешение

Для нативного Wayland пользователь может запросить запись на 30, 60 или 120 секунд перед одним запуском. Доверенный процесс показывает источник, команду и срок. Закрытие диалога до выдачи означает отказ, после выдачи — отзыв. Терминальная проверка доступна отдельно. Автоматические запросы от MAX, выдача видео, доступ к буферу и выдача разрешения через трей остаются недоступны.
