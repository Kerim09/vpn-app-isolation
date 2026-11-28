# Troubleshooting / Устранение неполадок

Use `systemctl status vpn-app-isolation.service --no-pager` and `vai-diagnose`. The binary name vai-daemon identifies the privileged process. The service unit is vpn-app-isolation.service.

При UFW INACTIVE оставьте сетевой доступ управляемого приложения заблокированным до проверки совместимости. См. [процедуру подготовки](UFW_SETUP.md). При падении Qt сохраните обезличенные код сигнала, версии и стек и повторите [GUI-проверку](GUI_STABILITY.md) с приватными настройками. Установка глобального PySide6 для приложения с vendored Qt не требуется.
