# Diagnostics / Диагностика

`vai-diagnose` prints structured JSON without instantiating QApplication. It includes the actual package and runtime versions, daemon state, observed UFW state, allowlisted protection checks and bundled Qt versions. `vai-diagnose --gui --details` opens a diagnostic window and tray, then inspects library mappings before and after initialization. Run the latter in the target graphical session as the desktop user. `--output FILE` creates a new file with mode 0600. Exit 0 means the main observations completed, 1 indicates daemon or Qt observation unavailable, and 2 indicates bad arguments or report creation failure.

Подробные Qt paths и вывод старого root-аудита хранить локально. `scripts/diagnose.py --sanitized` полезен для сетевых наблюдений без сырых маршрутов и системных идентификаторов. Для анализа падения локально использовать `coredumpctl info`, faulthandler и отладчик. Публиковать только обезличенную сводку.
