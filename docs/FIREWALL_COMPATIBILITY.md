# Firewall compatibility / Совместимость

An ACCEPT in one nftables base chain allows traversal to continue. A drop in a later chain still denies the packet. The project guard is a drop guard tied to its veth and the verified physical interface index. UFW supplies forward permission. Foreign iptables-nft or native nftables policies may still block forwarding and NAT. VPN OUTPUT rules and FORWARD rules cover different paths.

Рабочие AmneziaVPN, Docker, LXC, Thunderbird WAN и прежняя изоляция MAX остаются под управлением их владельцев. Приёмка проверяет отдельно маркировки и приоритеты, DNS и IPv6, NAT, FORWARD, established/related, контейнерные DNS/DHCP и localhost-порты. Все аппаратные наблюдения и правила хоста остаются локальными. Синтетический стенд проверяет guard и сохранение чужих правил. Реальное совместное использование компонентов требует отдельного прогона.

UFW enable/disable/reload, VPN and container reconnects are transition tests. A successful dry run only shows command construction. Polling and a recheck before publishing the allow set reduce observation races. They cannot make external firewall changes atomic with the project's guard. Direct-only egress remains independently restricted to physical interfaces.
