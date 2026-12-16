# class FirewallRule:
#     _total_rules_created: int = 0
#     SUPPORTED_PROTOCOLS: set[str] = {"TCP", "UDP", "ICMP", "ANY"}
#     DEFAULT_POLICY: str = "BLOCK"

#     def __init__(
#         self,
#         source_ip: str,
#         destination_ip: str,
#         protocol: str,
#         port_range: tuple[int, int],
#         action: str,
#         priority: int,
#         rule_id: str | None = None,
#     ):
#         if not self.validate_ip(source_ip):
#             raise ValueError(f"Невалідна source_ip: {source_ip}")
#         if not self.validate_ip(destination_ip):
#             raise ValueError(f"Невалідна destination_ip: {destination_ip}")

#         protocol_upper = protocol.strip().upper()
#         if protocol_upper not in self.SUPPORTED_PROTOCOLS:
#             raise ValueError(f"Непідтримуваний протокол: {protocol}")

#         action_upper = action.strip().upper()
#         if action_upper not in {"ALLOW", "BLOCK"}:
#             raise ValueError(f"Невалідна дія: {action}")

#         if (
#             not isinstance(port_range, tuple)
#             or len(port_range) != 2
#             or not all(isinstance(p, int) and 0 <= p <= 65535 for p in port_range)
#             or port_range[0] > port_range[1]
#         ):
#             raise ValueError(f"Невалідний діапазон портів: {port_range}")

#         FirewallRule._total_rules_created += 1
#         self.rule_id = rule_id if rule_id else f"RULE-{FirewallRule._total_rules_created:03d}"
#         self.source_ip = source_ip.strip()
#         self.destination_ip = destination_ip.strip()
#         self.protocol = protocol_upper
#         self.port_range = port_range
#         self.action = action_upper
#         self.priority = priority 
#         self._hit_count: int = 0

#     @property
#     def priority(self) -> int:
#         return self._priority

#     @priority.setter
#     def priority(self, value: int) -> None:
#         if not isinstance(value, int) or isinstance(value, bool) or not (1 <= value <= 1000):
#             raise ValueError("Пріоритет має бути цілим числом від 1 до 1000.")
#         self._priority = value

#     @property
#     def hit_count(self) -> int:
#         return self._hit_count

#     def register_hit(self) -> None:
#         self._hit_count += 1

#     def match(self, packet_ip: str, packet_port: int, packet_protocol: str) -> bool:
#         proto_match = self.protocol == "ANY" or self.protocol == packet_protocol.upper()
#         ip_match = self.source_ip == "ANY" or self._ip_matches(self.source_ip, packet_ip)
#         port_match = self.port_range[0] <= packet_port <= self.port_range[1]

#         if proto_match and ip_match and port_match:
#             self.register_hit()
#             return True
#         return False

#     @staticmethod
#     def _ip_matches(rule_ip: str, packet_ip: str) -> bool:
#         if "/" in rule_ip:
#             prefix = rule_ip.split("/")[0].rsplit(".", 1)[0]
#             return packet_ip.startswith(prefix + ".")
#         return rule_ip == packet_ip

#     @staticmethod
#     def validate_ip(ip_str: str) -> bool:
#         ip_str = ip_str.strip()
#         if ip_str.upper() == "ANY":
#             return True

#         cidr = None
#         if "/" in ip_str:
#             parts_cidr = ip_str.split("/")
#             if len(parts_cidr) != 2:
#                 return False
#             ip_part, cidr_part = parts_cidr
#             if not cidr_part.isdigit() or not (0 <= int(cidr_part) <= 32):
#                 return False
#             cidr = cidr_part
#         else:
#             ip_part = ip_str

#         octets = ip_part.split(".")
#         if len(octets) != 4:
#             return False

#         for octet in octets:
#             if not octet.isdigit():
#                 return False
#             num = int(octet)
#             if not (0 <= num <= 255):
#                 return False
#         return True

#     @classmethod
#     def from_config_string(cls, config_line: str) -> "FirewallRule":
#         try:
#             parts = [p.strip() for p in config_line.split("|")]
#             if len(parts) != 5:
#                 raise ValueError("Невірна кількість секцій у рядку конфігурації.")

#             action = parts[0]
#             ips = [ip.strip() for ip in parts[1].split("->")]
#             if len(ips) != 2:
#                 raise ValueError("Невірний формат IP-адрес (очікується 'src -> dst').")
#             src_ip, dst_ip = ips

#             protocol = parts[2]

#             ports = parts[3].split(":")
#             if len(ports) != 2:
#                 raise ValueError("Невірний формат портів (очікується 'min:max').")
#             port_range = (int(ports[0]), int(ports[1]))

#             if not parts[4].lower().startswith("priority:"):
#                 raise ValueError("Відсутній блок 'Priority:'.")
#             priority = int(parts[4].split(":")[1].strip())

#             return cls(src_ip, dst_ip, protocol, port_range, action, priority)
#         except Exception as e:
#             raise ValueError(f"Помилка парсингу '{config_line.strip()}': {e}") from e

#     @classmethod
#     def get_total_rules(cls) -> int:
#         return cls._total_rules_created

#     def __lt__(self, other: object) -> bool:
#         if not isinstance(other, FirewallRule):
#             return NotImplemented
#         return self.priority < other.priority

#     def __add__(self, other: object) -> "FirewallRule":
#         if not isinstance(other, FirewallRule):
#             return NotImplemented
#         if self.protocol != other.protocol or self.action != other.action:
#             raise ValueError("Можна об'єднувати лише правила з однаковим протоколом та дією.")

#         new_ports = (
#             min(self.port_range[0], other.port_range[0]),
#             max(self.port_range[1], other.port_range[1]),
#         )
#         new_priority = min(self.priority, other.priority)
#         new_src = self.source_ip if self.source_ip == other.source_ip else "ANY"
#         new_dst = self.destination_ip if self.destination_ip == other.destination_ip else "ANY"

#         return FirewallRule(new_src, new_dst, self.protocol, new_ports, self.action, new_priority)

#     def __str__(self) -> str:
#         return (
#             f"[Prio {self.priority}] {self.action} {self.protocol} "
#             f"{self.source_ip} -> {self.destination_ip} "
#             f"(Ports: {self.port_range[0]}-{self.port_range[1]}) | Hits: {self.hit_count}"
#         )

#     def __repr__(self) -> str:
#         return f"FirewallRule(id={self.rule_id!r}, action={self.action!r}, prio={self.priority})"


# def main():
#     config_filename = "firewall_rules.txt"
#     report_filename = "firewall_report.txt"

#     sample_config = [
#         "ALLOW | 192.168.1.50 -> 10.0.0.5 | TCP | 80:80 | Priority: 10\n",
#         "ALLOW | 192.168.1.50 -> 10.0.0.5 | TCP | 443:443 | Priority: 20\n",
#         "BLOCK | 10.0.0.99 -> ANY | UDP | 53:53 | Priority: 5\n",
#         "ALLOW | 192.168.1.0/24 -> ANY | ICMP | 0:65535 | Priority: 50\n",
#         "BLOCK | 999.168.1.1 -> ANY | TCP | 22:22 | Priority: 15\n",  # Помилка: невалідна IP
#         "ALLOW | 172.16.0.10 -> 10.0.0.2 | UDP | 1000:2000 | Priority: 30\n",
#         "INVALID_LINE\n",  # Помилка: синтаксис
#         "BLOCK | ANY -> ANY | TCP | 23:23 | Priority: 100\n",
#     ]
#     with open(config_filename, "w", encoding="utf-8") as f:
#         f.writelines(sample_config)

#     active_rules: list[FirewallRule] = []
#     print("--- Зчитування конфігурації ---")
#     with open(config_filename, "r", encoding="utf-8") as f:
#         for line_num, line in enumerate(f, 1):
#             if not line.strip():
#                 continue
#             try:
#                 rule = FirewallRule.from_config_string(line)
#                 active_rules.append(rule)
#             except ValueError as err:
#                 print(f"[ПОПЕРЕДЖЕННЯ] Рядок {line_num}: {err}")


#     active_rules.sort()

 
#     merged = False
#     for i in range(len(active_rules)):
#         for j in range(i + 1, len(active_rules)):
#             r1, r2 = active_rules[i], active_rules[j]
#             if r1.action == r2.action and r1.protocol == r2.protocol:
#                 combined_rule = r1 + r2
#                 active_rules.remove(r1)
#                 active_rules.remove(r2)
#                 active_rules.append(combined_rule)
#                 merged = True
#                 print(f"\n[ОПТИМІЗАЦІЯ] Об'єднано правила {r1.rule_id} та {r2.rule_id} у {combined_rule.rule_id}")
#                 break
#         if merged:
#             break

#     active_rules.sort()

 
#     test_packets = [
#         ("192.168.1.50", 80, "TCP"),
#         ("192.168.1.50", 443, "TCP"),
#         ("10.0.0.99", 53, "UDP"),
#         ("192.168.1.15", 8, "ICMP"),
#         ("8.8.8.8", 8080, "TCP"),  
#         ("172.16.0.10", 1500, "UDP"),
#     ]

#     print("\n--- Симуляція трафіку ---")
#     for pkt_ip, pkt_port, pkt_proto in test_packets:
#         matched_rule = None
#         for rule in active_rules:
#             if rule.match(pkt_ip, pkt_port, pkt_proto):
#                 matched_rule = rule
#                 break
#         if matched_rule:
#             print(f"Пакет ({pkt_ip}:{pkt_port} {pkt_proto}) -> {matched_rule.action} (Правило {matched_rule.rule_id})")
#         else:
#             print(f"Пакет ({pkt_ip}:{pkt_port} {pkt_proto}) -> {FirewallRule.DEFAULT_POLICY} (Політика за замовчуванням)")


#     print(f"\nВсього створено об'єктів FirewallRule за сесію: {FirewallRule.get_total_rules()}")


#     with open(report_filename, "w", encoding="utf-8") as f:
#         f.write("ЗВІТ РОБОТИ FIREWALL\n" + "=" * 60 + "\n")
#         for rule in active_rules:
#             f.write(f"{rule} | Спрацювань (hit_count): {rule.hit_count}\n")
#     print(f"Звіт успішно збережено у '{report_filename}'.")


# if __name__ == "__main__":
#     main()