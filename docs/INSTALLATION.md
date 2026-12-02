# Установка и откат / Installation and rollback · 0.2.3

[Команды проверки, установки, обновления с 0.2.0–0.2.2 и отката](INSTALL.md) · [MAX handover](MIGRATION_MAX.md). Existing enrollments retain their network-only launch policy. The graphical pilot is a separate offline launch. Use a disposable VM for installation and acceptance.

Скачайте все три файла одного выпуска в пустой каталог и запустите `sha256sum -c SHA256SUMS`, затем `bash VPN-App-Isolation-0.2.3-Linux-x86_64-installer.run --check` и `--dry-run`. При обновлении закройте рабочие экземпляры и GUI. Для временного доступа к микрофону потребуется доверенный Wayland-сеанс или терминал. X11 offline дополнительно требует Xwayland. Включение UFW и миграция launcher выполняются отдельно.
