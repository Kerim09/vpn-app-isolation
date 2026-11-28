# Installation / Установка 0.2.0

[Package installation, upgrade, rollback and removal](INSTALL.md) and [staged MAX migration](MIGRATION_MAX.md) cover the existing network enrollment. Run ./install.sh --check and ./install.sh --dry-run before an opt-in disposable-VM installation. The lifecycle CI now uses the published 0.1.2 installer as its upgrade baseline. Existing enrollment retains network-only behavior. Ordinary package removal preserves per-user offline storage. Поддержка переноса авторизации в строгую среду ожидает испытания на отдельном тестовом аккаунте.
