# MAX Linux — аудит пакета / package audit

**2026-11-28 · max 26.41.1 · amd64 · DEB.** Проверены файлы установленного пакета через dpkg-query, apt-cache policy, file, readelf -d и sha256sum. В локальном индексе APT версия есть в download.max.ru/linux/deb stable/main, кандидат обновления 26.42.0. Источник первоначальной установки неизвестен. Данные пользователя, работающий сеанс и сеть не исследовались.

## Подтверждено статически / confirmed package contents

Главный ELF использует Qt 6 Quick, Multimedia, Network, WebSockets, Positioning, WebView и Qt WebEngine. Пакет содержит QtWebEngineProcess, отдельный max-service, crashpad_handler, библиотеки звонков, PulseAudio, ALSA, D-Bus, libnotify, обновления и отчётов о сбоях. Desktop-файл запускает /usr/share/max/bin/max с %U, регистрирует схему max, объявляет D-Bus activation и поддержку уведомлений. Проверка списка файлов пакета не обнаружила ASAR или исполняемого файла с именем Electron. Проверка sandbox должна включать дочерние процессы Qt WebEngine и службы звонков.

| Файл | SHA-256 |
|---|---|
| /usr/share/max/bin/max | 27885d8b14c3625d2934b28548b0bd94f23a82700b03a7d91f261c90ecb1043e |
| /usr/share/max/bin/max-service/bin/max-service | e6a819818f481b72a82092e665b5664c4e51356abd6b62f6228e032dfb561a79 |
| /usr/share/max/bin/crashpad_handler | 0e6ca3ca09a4ea37f2fa3694519c15ff34a29d09916b83fa17f84d4fdccc39aa |
| /usr/share/max/libexec/QtWebEngineProcess | ad8aa47d354af99198ae6e537420219775a9aaa043137a441bb22c8bf5f93e8c |
| /usr/share/max/lib64/libtracer_crash_reporter.so | f80d03fe69d86223ee9fad4a465b83989a2f86c3a38e96fc8df5d061ceb11578 |
| /usr/share/max/lib64/libupdater_oneme.so | 7c4aaeeb3a37202ede29ee0fbe15f306504a3f136be3f8b279345b6552dfa688 |
| /usr/share/applications/max.desktop | 39551288804be8fe3bedd1a958d3e75bc4b08888fe3b611ca6c317e1a3e809dc |

## Возможности и гипотезы / capabilities and hypotheses

Библиотеки updater и crash reporter и модуль QML MeStatisticModule дают основания отдельно проверить обновления, диагностику и события использования. Неизвестны их активация, состав данных, адресаты и возможность отключения без потери функций. Подтверждённых необязательных сетевых правил для Linux — 0.

Предоставленный fork и его исходный проект разбирают Android-пакет ru.oneme.app, разрешения AndroidManifest и классы MyTracker. Связанная статья описывает статический разбор APK. Android-разрешения и Google Advertising ID неприменимы как модель разрешений Ubuntu. Наличие соответствующего Linux SDK, идентификаторов или отправки событий остаётся гипотезой. [Fork](https://github.com/holzip/MAX-deep-analysis-of-the-messenger/tree/e7b0f180997f819540b91fa7ba24f202ffe8908d), [исходный отчёт](https://github.com/KARENKING112/max-deep-analysis-of-the-messenger/tree/f879fdf1f9fccf27bba8d2797869d57b51a61416), [разбор APK](https://habr.com/ru/articles/938518/).

## Не проверено / NOT RUN

| Объект наблюдения | Требуемый эксперимент на отдельном стенде |
|---|---|
| Домашний каталог, другие приложения, браузеры, mount points, журналы, процессы, окружение, hardware identifiers | Запустить с искусственным профилем, проверить обращения к приманкам и отказ доступа |
| Камера, микрофон, вывод звука, Bluetooth, ввод, clipboard, геолокация | Сопоставить действия пользователя с наблюдениями доверенного compositor и медиасервера, проверить отзыв во время звонка |
| IPC, порталы, файлы, уведомления, активация, дочерние процессы | Проверить namespace, cgroup и разрешённые сервисы при запуске, открытии ссылки и повторном запуске |
| DNS, протоколы, назначения, локальные службы, сетевые интерфейсы | Раздельно измерить простой, вход, обмен сообщениями, загрузки, звонки и проверку обновления с тестовыми аккаунтами |
| Скачиваемые компоненты, идентификация устройства, обязательность операций | Сопоставить действия с изменениями собственного хранилища и повторить сценарий при выборочном отказе |

**English.** Installed MAX 26.41.1 is a native Qt 6 application with Qt WebEngine, a call service and packaged crash-reporting and update components. Runtime observations, permissions, syscall traces, network destinations, update behavior and optional telemetry remain unverified. The hashes identify this inspected installation. Repeat the inventory after each update, then test with synthetic accounts on an isolated machine before granting additional permissions.

### Повторная проверка / recheck

Run `python3 scripts/check-max-package.py` as the desktop user. Exit 0 means the installed amd64 version and the seven selected files match this audit. Exit 1 requires review of a version or content change. Exit 2 means the comparison could not be completed. The check is a read-only snapshot of selected package components. It provides neither a signature check for the entire package nor a launch-time integrity guarantee. После обновления повторить аудит новых файлов, desktop-активации, процессов и разрешений до утверждения нового эталона.

## 2026-12-01 · MAX 26.42.0 amd64

В установленном пакете изменились главный ELF, max-service, crash reporter library и updater. Восемь выбранных файлов совпали с отдельной копией DEB из репозитория производителя. SHA-256 DEB по индексу APT и скачанным байтам — `b62182541c63e68e763fde49af4825b7946d182f95a219051b4bd07310d98c4e`. Текущие хеши отдельных файлов проверяет `python3 scripts/check-max-package.py`; таблица выше сохраняет исторические наблюдения для 26.41.1. На рабочей машине исполняемый файл MAX для аудита не запускался.

Both the main application and max-service bundle Qt 6.11.0. Each platforms/ directory lists only libqxcb.so. Wayland integration libraries and shell plugins are present, but a packaged native Wayland QPA platform plugin was not found. qt.conf selects the bundled prefix. The desktop entry declares %U and D-Bus activation. MeStatisticModule names a navigation handler. These observations establish potential dependencies and measurement targets. They do not establish which events are sent. The Android fork remains at e7b0f18. Linux optional analytics destinations confirmed: **0**. [Android analysis](https://github.com/holzip/MAX-deep-analysis-of-the-messenger/tree/e7b0f180997f819540b91fa7ba24f202ffe8908d)

| Функция | Проверяемый минимум для Linux | Что измерить в отдельной VM |
|---|---|---|
| Вход, сообщения, повторный вход | Интерфейс, DNS/TLS, приватное состояние | Тестовый аккаунт, повторный запуск, доставку и сетевые назначения |
| Голосовые сообщения | Отдельный вход PCM и отправка | Появление и прекращение потока при записи, отказ и повторную отправку |
| Аудиозвонок | Независимые вход/выход, двусторонняя сеть | Сигнализацию, UDP/TCP fallback, ICE/STUN/TURN, отзыв во время разговора |
| Видеозвонок | Предыдущие ресурсы плюс выбранная камера | Видимость узлов, последний новый кадр после отзыва, отзыв при живом процессе |
| Уведомления и фон | Служба собственного процесса, узкий Notify | Приём при закрытом окне и отказ подмены чужого уведомления |
| Отправка и приём файлов | Копия выбранного файла, приватные загрузки | Отказ для соседних файлов и экспорт без перезаписи |
| Обновления, статистика, crash reporting | Обязательность неизвестна | Раздельные idle, вход, сообщения и звонки с одной изменённой политикой и положительным контролем |

Этот минимум — гипотезы для функциональных испытаний. Контент общих TLS-соединений, DoH, прямые IP и QUIC нельзя классифицировать по одному DNS-запросу. Внешние списки доменов Android в сетевой политике Linux не используются. The opt-in MAX vendor observation workflow extracts the hash-pinned DEB in a disposable Ubuntu VM and attempts an offline native Wayland launch without accounts or capture permissions. Only a fixed classification is reported.

The pinned executable reached its dynamic loader in the [offline Ubuntu VM](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46635515414). Startup was BLOCKED by a missing runtime library before window creation. The classifier did not preserve the library name. Next collect the missing SONAME only, verify its package and repeat the isolated probe before testing QPA and WebEngine.

## 0.2.3 · component identity

Read-only dpkg metadata on the development host reports MAX 26.42.0. The effective native desktop entry retains %U and the reviewed --disable-gpu environment setting. The owner previously observed a separate max-service child in the same application unit and host netns. Local RPC and a calls settings path suggest a role in calls; full purpose is UNCONFIRMED. No account data, command-line identifiers or connection addresses are required for attribution.

The earlier reproducible loader failure is **libQt6QuickControls2.so.6**, exit 127, in the pinned Ubuntu 26.04 offline guest. The DEB contains both the SONAME symlink and its Qt 6.11.0 target in the vendor lib64 directory. DT_RPATH on bin/max includes $ORIGIN/../lib64. The guest lacked the system multiarch copy. These observations point to runtime path resolution; installing an unrelated system Qt would mix runtimes. The comparison probe tests a bundle-only library search under the same restricted mount view. [VM observation](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46649069969)

With an explicit vendor lib64 path, the next missing SONAME on native Wayland and private XCB was libpulse.so.0 (exit 127). That guest lacked the distribution PulseAudio client library. The private server was reachable by its synthetic control client, but MAX itself did not map a window. The next guest includes libpulse0; a client library by itself grants no access to an audio server. [VM observation](https://github.com/Kerim09/vpn-app-isolation/actions/runs/46940514416)
