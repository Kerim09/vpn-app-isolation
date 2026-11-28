# UFW readiness / Подготовка UFW

При выключенном UFW пригодность среды для direct-only не подтверждается. Демон закрывает допуск на собственном guard. Состояние systemd active (exited) описывает службу. Фактическая политика определяется через `LC_ALL=C ufw status verbose`.

1. Начать с локальной консоли и read-only отчёта `python3 scripts/diagnose.py --sanitized`. Администратор на отдельном стенде сверяет `ufw show added`, `ufw --dry-run enable`, sysctl IPv4 forwarding, IPv4/IPv6 routes/rules, локальные соединения и сокеты через ss, DNS, физические/VPN uplinks, conntrack и списки таблиц. Полные выводы хранить локально в каталоге 0700.
2. Описать обязательные сервисы и направления. Отдельно проверить SSH, loopback-порты Docker, DHCP/DNS и пересылку LXC, маршруты VPN и две существующие изоляции. Если безопасные исключения неизвестны, включение на хосте заблокировано. Каждое исключение проверять с точным интерфейсом, источником, назначением, протоколом и портом. Универсальный FORWARD ACCEPT не требуется.
3. Сохранить UFW config в приватную копию и сделать снимок disposable VM. На стенде применить минимальные проверенные правила, включить UFW и выполнить тесты связи и защит. Повторить disable/enable/reload и перезапуски сетевых служб. Проверить физический выход и IPv6/DNS из namespace отдельно.
4. При отказе связи на стенде использовать консоль и восстановить снимок VM. При отдельно утверждённом переносе на хост иметь локальную консоль и план отмены собственных UFW-изменений. Восстановление всего nftables/iptables ruleset поверх работающих служб недопустимо.

The readiness procedure is gated on real coexistence evidence. The daemon neither enables UFW nor overrides other firewall policies. See [compatibility and residual limits](FIREWALL_COMPATIBILITY.md).
