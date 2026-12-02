"""Read-only UFW preparation dialog. All observations run on the manager worker."""
from PySide6.QtWidgets import QDialog, QVBoxLayout, QLabel, QPushButton, QPlainTextEdit

from ..firewall.readiness import preview, readiness


def prepare(window) -> None:
    t = window.t
    dialog = QDialog(window)
    dialog.setWindowTitle(t("Подготовить UFW", "Prepare UFW"))
    layout = QVBoxLayout(dialog)
    note = QLabel(t("Проверьте входящие подключения и пересылку. Слушающий порт сам по себе не требует исключения. "
                    "Потребности VPN, виртуальных машин и контейнеров нужно проверить в их конфигурации.",
                    "Review inbound and forwarded traffic. A listening port alone does not require an exception. "
                    "Check the requirements of VPNs, virtual machines and containers in their configuration."))
    note.setWordWrap(True)
    layout.addWidget(note)
    report = QPlainTextEdit()
    report.setReadOnly(True)
    layout.addWidget(report)
    labels = {"ufw": "UFW", "rules4": "IPv4 · " + t("правила", "rules"), "rules6": "IPv6 · " + t("правила", "rules"),
              "routes4": "IPv4 · " + t("маршруты", "routes"), "routes6": "IPv6 · " + t("маршруты", "routes"),
              "firewall_chains": t("Цепочки файрвола", "Firewall chains"),
              "listeners_tcp": t("Слушающие TCP-сокеты", "TCP listeners"), "listeners_udp": t("Слушающие UDP-сокеты", "UDP listeners"),
              "physical_candidates": t("Подключённые физические интерфейсы", "Connected physical interfaces"),
              "vpn_devices": t("Туннели по данным NetworkManager", "Tunnels reported by NetworkManager"),
              "external_forward_chains": t("Внешние цепочки пересылки", "Other forwarding chains"),
              "policy_conflicts": t("Конфликты приоритетов маршрутизации", "Routing priority conflicts"),
              "thunderbird_namespace_present": t("Пространство Thunderbird", "Thunderbird namespace")}
    states = {"ACTIVE": t("Включён", "Active"), "INACTIVE": t("Выключен", "Inactive"),
              "UNAVAILABLE": t("Недоступно", "Unavailable"), "UNKNOWN": t("Неизвестно", "Unknown")}
    def show(data: dict) -> None:
        lines = []
        for key in (*labels, "NetworkManager", "docker", "lxc", "vmware"):
            value = data[key]
            if value is None:
                value = t("Нет данных", "Unavailable")
            elif type(value) is bool:
                value = t("Да", "Yes") if value else t("Нет", "No")
            lines.append(f"{labels.get(key, key)}  {states.get(value, value)}")
        lines.extend(f"{k}  {v}" for k, v in data["defaults"].items())
        lines.append(t("Предлагаемых исключений для портов: 0. Репетиция включения и отката — на копии системы.",
                       "Proposed port exceptions: 0. Rehearse activation and rollback on a system clone."))
        lines.append(t("Для VAI требуется пересылка от выделенного veth к проверенному физическому интерфейсу. "
                       "Проверьте входящие подключения из LAN, опубликованные порты контейнеров, DHCP/DNS гостевых сетей и VPN до и после включения. "
                       "При потере доступа верните snapshot тестовой машины.",
                       "VAI requires forwarding from its veth to the verified physical uplink. "
                       "Test LAN services, published container ports, guest DHCP/DNS and VPN connectivity before and after activation. "
                       "Restore the test VM snapshot if connectivity is lost."))
        report.setPlainText("\n".join(lines))
    window.work(readiness, show)
    dry = QPushButton(t("Проверить команду включения (dry-run)", "Preview activation (dry run)"))
    dry.clicked.connect(lambda: window.work(preview, lambda ok: report.appendPlainText(
        t("Команда проверена", "Preview completed") if ok else t("Предпросмотр недоступен. В VM: sudo ufw --dry-run enable",
                                                                "Preview unavailable. In the VM: sudo ufw --dry-run enable"))))
    layout.addWidget(dry)
    dialog.resize(630, 520)
    dialog.exec()
