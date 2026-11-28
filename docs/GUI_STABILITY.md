# GUI stability / Стабильность GUI

The reported Ubuntu 26.04.1 crashes were SIGSEGV in Qt event dispatch and SIGABRT in allocator/Shiboken frames. Both root causes remain **UNCONFIRMED**. The old per-request QRunnable created a QObject signal carrier on the GUI thread and allowed Python references to be released on a pool thread. This is a concrete ownership risk in the application. Shiboken 6.10.2 already contains the fix for concurrent retrieval of the same method override (PYSIDE-3246). The distro Python and pinned Qt/PySide6/Shiboken6 6.10.2 were retained. [Upstream Shiboken release notes](https://doc.qt.io/qtforpython-6/release_notes/shiboken6_release_notes.html#id17)

A single Python I/O worker handles plain data. A parented Qt timer drains results on the main thread, with at most five outstanding callbacks and one pending status poll. Shutdown stops timers, clears callbacks and cancels queued work. An already dispatched synchronous D-Bus request may finish in the daemon. The GUI does not wait for the entire authorization timeout. Offline jobs run through a child QProcess, leaving the polling worker free. The tray menu remains owned by the window and is rebuilt only when enrolled names change.

Для теста с установленными библиотеками открыть приватный каталог внутри .local с правами 0700 и использовать его как XDG_RUNTIME_DIR:

```sh
QT_QPA_PLATFORM=offscreen /usr/bin/python3 -X faulthandler scripts/gui-stress-test.py \
  --source /usr/lib/vpn-app-isolation --vendor /usr/lib/vpn-app-isolation/vendor
```

Для прогона длительностью не менее 30 минут добавить `--interval-ms 1800`. Короткий прогон использует синтетические ответы, включая задержки, ошибки, состояния UFW и выход при ожидающем запросе. Реальный Wayland и XWayland проверяются отдельно через `scripts/gui-session-test.py`. См. [TESTING.md](TESTING.md).
