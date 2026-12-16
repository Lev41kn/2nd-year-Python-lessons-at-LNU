import csv
import json
from collections import Counter, defaultdict


class BaseVuln:
    def __init__(self, vuln_id: str, asset_name: str, cvss_score: float, patched: bool = False):
        if not vuln_id or not isinstance(vuln_id, str):
            raise ValueError("vuln_id має бути непрожнім рядком.")
        if not asset_name or not isinstance(asset_name, str):
            raise ValueError("asset_name має бути непорожнім рядком.")
        self.vuln_id = vuln_id.strip()
        self.asset_name = asset_name.strip()
        self.cvss_score = cvss_score
        self.patched = patched



    @property
    def cvss_score(self) -> float:
        return self._cvss_score
    @cvss_score.setter
    def cvss_score(self, value: int | float) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not (0.0 <= float(value) <= 10.0):
            raise ValueError(f"cvss_score має бути числом від 0.0 до 10.0, отримано: {value}")
        self._cvss_score = float(value)
    @property
    def patched(self) -> bool:
        return self._patched
    @patched.setter
    def patched(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise ValueError("patched приймає лише значення типу bool.")
        self._patched = value
    @property
    def remediation_priority(self) -> float:
        if self.patched:
            return 0.0
        return round(self.cvss_score * 10, 1)




    def __lt__(self, other: object) -> bool:
        if not isinstance(other, BaseVuln):
            return NotImplemented
        return self.remediation_priority < other.remediation_priority
    def __gt__(self, other: object) -> bool:
        if not isinstance(other, BaseVuln):
            return NotImplemented
        return self.remediation_priority > other.remediation_priority
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, BaseVuln):
            return NotImplemented
        return self.vuln_id == other.vuln_id and self.remediation_priority == other.remediation_priority
    def to_dict(self) -> dict:
        return {
            "vuln_type": "BaseVuln",
            "vuln_id": self.vuln_id,
            "asset_name": self.asset_name,
            "cvss_score": self.cvss_score,
            "patched": self.patched,
        }
    def __str__(self) -> str:
        status = "PATCHED" if self.patched else f"PRIO: {self.remediation_priority}"
        return f"[{self.__class__.__name__}] {self.vuln_id} | Актив: {self.asset_name} | CVSS: {self.cvss_score} | {status}"
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(vuln_id={self.vuln_id!r}, cvss={self.cvss_score}, patched={self.patched})"


class WebVuln(BaseVuln):
    def __init__(
        self,
        vuln_id: str,
        asset_name: str,
        cvss_score: float,
        endpoint: str,
        auth_required: bool,
        owasp_category: str,
        patched: bool = False,
    ):
        super().__init__(vuln_id, asset_name, cvss_score, patched)
        self.endpoint = endpoint.strip()
        if not isinstance(auth_required, bool):
            raise TypeError("auth_required має бути значенням типу bool.")
        self.auth_required = auth_required
        self.owasp_category = owasp_category.strip()

    @property
    def remediation_priority(self) -> float:
        if self.patched:
            return 0.0
        base = super().remediation_priority
        if not self.auth_required:
            base = min(115.0, base + 15.0)
        return round(base, 1)

    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update(
            {
                "vuln_type": "WebVuln",
                "endpoint": self.endpoint,
                "auth_required": self.auth_required,
                "owasp_category": self.owasp_category,
            }
        )
        return data

    def __str__(self) -> str:
        return f"{super().__str__()} | Endpoint: {self.endpoint} (Auth: {self.auth_required}, {self.owasp_category})"


class DependencyVuln(BaseVuln):
    def __init__(
        self,
        vuln_id: str,
        asset_name: str,
        cvss_score: float,
        package_name: str,
        installed_version: str,
        fixed_version: str | None = None,
        patched: bool = False,
    ):
        super().__init__(vuln_id, asset_name, cvss_score, patched)
        self.package_name = package_name.strip()
        self.installed_version = installed_version.strip()
        self.fixed_version = fixed_version.strip() if fixed_version else None

    @property
    def remediation_priority(self) -> float:
        if self.patched:
            return 0.0
        base = super().remediation_priority
        if self.fixed_version:
            base += 10.0
        return round(base, 1)

    def to_dict(self) -> dict:
        data = super().to_dict()
        data.update(
            {
                "vuln_type": "DependencyVuln",
                "package_name": self.package_name,
                "installed_version": self.installed_version,
                "fixed_version": self.fixed_version,
            }
        )
        return data

    def __str__(self) -> str:
        fix_str = self.fixed_version if self.fixed_version else "немає"
        return f"{super().__str__()} | Пакет: {self.package_name} ({self.installed_version} -> {fix_str})"


class VulnInventory:
    def __init__(self, items: list[BaseVuln] | None = None):
        self._items: list[BaseVuln] = []
        if items:
            for item in items:
                self._validate_item(item)
                self._items.append(item)

    @staticmethod
    def _validate_item(item: object) -> None:
        if not isinstance(item, BaseVuln):
            raise TypeError("Елемент має бути екземплярм BaseVuln або його підкласу.")

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self):
        return iter(self._items)

    def __getitem__(self, key: int | slice | str) -> "BaseVuln | VulnInventory":
        if isinstance(key, int):
            return self._items[key]
        if isinstance(key, slice):
            return VulnInventory(self._items[key])
        if isinstance(key, str):
            for item in self._items:
                if item.vuln_id == key:
                    return item
            raise KeyError(f"Вразливість із ID '{key}' не знайдено.")
        raise TypeError("Індекс має бути int, slice або str.")

    def __contains__(self, item: object) -> bool:
        if isinstance(item, str):
            return any(v.vuln_id == item for v in self._items)
        if isinstance(item, BaseVuln):
            return any(v == item for v in self._items)
        return False

    def __iadd__(self, other: "BaseVuln | VulnInventory") -> "VulnInventory":
        if isinstance(other, BaseVuln):
            self._items.append(other)
        elif isinstance(other, VulnInventory):
            self._items.extend(other._items)
        else:
            raise TypeError("Можна додати лише BaseVuln або VulnInventory.")
        return self

    def __add__(self, other: "VulnInventory") -> "VulnInventory":
        if not isinstance(other, VulnInventory):
            raise TypeError("Оператор + підтримує лише об'єднання двох VulnInventory.")
        return VulnInventory(self._items + other._items)

    def load_from_csv(self, filepath: str) -> None:
        try:
            with open(filepath, "r", encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f, delimiter=";", skipinitialspace=True)
                for row_num, row in enumerate(reader, 2):
                    try:
                        v_type = (row.get("vuln_type") or "").strip()
                        v_id = (row.get("vuln_id") or "").strip()
                        asset = (row.get("asset_name") or "").strip()
                        cvss = float(row.get("cvss_score", ""))
                        patched = (row.get("patched") or "False").strip().lower() == "true"

                        if v_type == "BaseVuln":
                            obj = BaseVuln(v_id, asset, cvss, patched)
                        elif v_type == "WebVuln":
                            auth = (row.get("auth_required") or "True").strip().lower() == "true"
                            obj = WebVuln(
                                v_id,
                                asset,
                                cvss,
                                row.get("endpoint", "/"),
                                auth,
                                row.get("owasp_category", "Unknown"),
                                patched,
                            )
                        elif v_type == "DependencyVuln":
                            fixed = (row.get("fixed_version") or "").strip() or None
                            obj = DependencyVuln(
                                v_id,
                                asset,
                                cvss,
                                row.get("package_name", "unknown"),
                                row.get("installed_version", "0.0"),
                                fixed,
                                patched,
                            )
                        else:
                            raise ValueError(f"Невідомий тип вразливості: '{v_type}'")

                        self._items.append(obj)
                    except (ValueError, TypeError, KeyError) as e:
                        print(f"[ПОПЕРЕДЖЕННЯ CSV] Рядок {row_num} пропущено: {e}")
        except (OSError, UnicodeDecodeError, csv.Error) as e:
            print(f"[ПОМИЛКА CSV] Не вдалося прочитати '{filepath}': {e}")

    def save_to_json(self, filepath: str) -> None:
        data = [item.to_dict() for item in self._items]
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=4)
    def load_from_json(self, filepath: str) -> None:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
            print(f"[ПОМИЛКА JSON] Не вдалося прочитати '{filepath}': {e}")
            return

        if not isinstance(data, list):
            print("[ПОМИЛКА JSON] Очікувався JSON-масив записів.")
            return

        self._items.clear()
        for idx, entry in enumerate(data):
            try:
                if not isinstance(entry, dict):
                    raise TypeError("Запис JSON має бути словником.")
                v_type = entry.get("vuln_type")
                if v_type == "BaseVuln":
                    obj = BaseVuln(entry["vuln_id"], entry["asset_name"], entry["cvss_score"], entry["patched"])
                elif v_type == "WebVuln":
                    obj = WebVuln(
                        entry["vuln_id"],
                        entry["asset_name"],
                        entry["cvss_score"],
                        entry["endpoint"],
                        entry["auth_required"],
                        entry["owasp_category"],
                        entry["patched"],
                    )
                elif v_type == "DependencyVuln":
                    obj = DependencyVuln(
                        entry["vuln_id"],
                        entry["asset_name"],
                        entry["cvss_score"],
                        entry["package_name"],
                        entry["installed_version"],
                        entry.get("fixed_version"),
                        entry["patched"],
                    )
                else:
                    raise ValueError(f"Невідомий vuln_type у JSON: {v_type}")
                self._items.append(obj)
            except (ValueError, TypeError, KeyError) as e:
                print(f"[ПОПЕРЕДЖЕННЯ JSON] Запис #{idx} пропущено: {e}")
    def filter_vulns(
        self,
        min_priority: float | None = None,
        only_unpatched: bool = False,
        vuln_type: str | None = None,
    ) -> "VulnInventory":
        result = []
        for item in self._items:
            if min_priority is not None and item.remediation_priority < min_priority:
                continue
            if only_unpatched and item.patched:
                continue
            if vuln_type is not None and item.__class__.__name__.lower() != vuln_type.strip().lower():
                continue
            result.append(item)
        return VulnInventory(result)
    def sort_by(self, field: str, descending: bool = True) -> "VulnInventory":
        key_map = {
            "priority": lambda v: v.remediation_priority,
            "cvss": lambda v: v.cvss_score,
            "asset": lambda v: v.asset_name.lower(),
        }
        if field not in key_map:
            raise ValueError(f"Непідтримуване поле сортування: '{field}'. Доступні: {list(key_map.keys())}")
        return VulnInventory(sorted(self._items, key=key_map[field], reverse=descending))
    def group_by_asset(self) -> dict[str, list[BaseVuln]]:
        grouped: dict[str, list[BaseVuln]] = defaultdict(list)
        for item in self._items:
            grouped[item.asset_name].append(item)
        return dict(grouped)
    def count_by_type(self) -> dict[str, int]:
        return dict(Counter(item.__class__.__name__ for item in self._items))

    def print_table(self) -> None:
        if not self._items:
            print("Записи відсутні.")
            return

        print(
            f"{'Тип':<16} {'ID':<12} {'Актив':<18} {'CVSS':>5} "
            f"{'Пріоритет':>10} {'Статус':<8} {'Додатково':<48}"
        )
        print("-" * 125)
        for item in self._items:
            if isinstance(item, WebVuln):
                details = f"{item.endpoint}; auth={item.auth_required}; {item.owasp_category}"
            elif isinstance(item, DependencyVuln):
                fixed = item.fixed_version if item.fixed_version else "немає"
                details = f"{item.package_name}; {item.installed_version} -> {fixed}"
            else:
                details = "-"
            status = "PATCHED" if item.patched else "ACTIVE"
            print(
                f"{item.__class__.__name__:<16} {item.vuln_id:<12} "
                f"{item.asset_name:<18} {item.cvss_score:>5.1f} "
                f"{item.remediation_priority:>10.1f} {status:<8} {details:<48}"
            )


def create_sample_csv(filepath: str) -> None:
    rows = [
        ["vuln_type", " vuln_id", " asset_name", " cvss_score", " patched", " endpoint", " auth_required", " owasp_category", " package_name", " installed_version", " fixed_version"],
        ["BaseVuln", " VULN-101", " db-prod-01", " 7.5", " False", "", "", "", "", "", ""],
        ["WebVuln", " VULN-102", " portal-web", " 9.1", " False", " /api/v1/login", " False", " A01:Broken Access Control", "", "", ""],
        ["DependencyVuln", " VULN-103", " billing-service", " 8.2", " False", "", "", "", " openssl", " 1.1.1k", " 1.1.1w"],
        ["WebVuln", " VULN-104", " portal-web", " 6.5", " True", " /admin/settings", " True", " A03:Injection", "", "", ""],
        ["DependencyVuln", " VULN-105", " auth-worker", " 9.8", " False", "", "", "", " log4j-core", " 2.14.1", " 2.17.1"],
        ["UnknownType", " VULN-999", " test-srv", " 5.0", " False", "", "", "", "", "", ""],
        ["BaseVuln", " VULN-998", " test-srv", " 15.5", " False", "", "", "", "", "", ""],
    ]
    with open(filepath, "w", encoding="utf-8", newline="") as f:
        csv.writer(f, delimiter=";", lineterminator="\n").writerows(rows)


def main():
    csv_path = "vulns.csv"
    json_path = "vulns.json"
    create_sample_csv(csv_path)

    inventory = VulnInventory()
    inventory.load_from_csv(csv_path)

    while True:
        print("\n" + "=" * 50)
        print("МЕНЕДЖЕР ВРАЗЛИВОСТЕЙ ТА АКТИВІВ (МЕНЮ)")
        print("1. Показати всі вразливості")
        print("2. Пошук за ID або зріз колекції (перевірка __getitem__ та __contains__)")
        print("3. Фільтрувати вразливості")
        print("4. Сортувати вразливості (priority / cvss / asset)")
        print("5. Групувати за активами та порахувати за типами")
        print("6. Позначити вразливість як виправлену (patched = True)")
        print("7. Зберегти у JSON та перезавантажити з JSON")
        print("8. Перевірити оператори + та +=")
        print("0. Вихід")
        choice = input("Оберіть дію: ").strip()

        try:
            if choice == "1":
                print(f"\nУсього записів: {len(inventory)}")
                inventory.print_table()

            elif choice == "2":
                vid = input("Введіть ID (наприклад, VULN-102): ").strip()
                if vid in inventory:
                    print("Знайдено:", inventory[vid])
                else:
                    print(f"ID '{vid}' відсутній у колекції.")
                sub_inv = inventory[:2]
                print(f"Перші 2 елементи через зріз (тип {type(sub_inv).__name__}, довжина {len(sub_inv)}):")
                for v in sub_inv:
                    print("  *", v)

            elif choice == "3":
                min_p_raw = input("Мінімальний пріоритет (Enter щоб пропустити): ").strip()
                min_p = float(min_p_raw) if min_p_raw else None
                unpatched = input("Тільки невиправлені? (y/n): ").strip().lower() == "y"
                v_type = input("Тип класу (BaseVuln/WebVuln/DependencyVuln або Enter): ").strip() or None

                filtered = inventory.filter_vulns(min_p, unpatched, v_type)
                print(f"\nЗнайдено {len(filtered)} записів:")
                filtered.print_table()

            elif choice == "4":
                field = input("Поле сортування (priority / cvss / asset): ").strip().lower()
                desc = input("За спаданням? (y/n): ").strip().lower() == "y"
                sorted_inv = inventory.sort_by(field, desc)
                sorted_inv.print_table()

            elif choice == "5":
                print("\nСтатистика за типами класів:", inventory.count_by_type())
                print("Групування за активами:")
                for asset, vulns in inventory.group_by_asset().items():
                    print(f"  Актив '{asset}' ({len(vulns)} шт.):")
                    for v in vulns:
                        print(f"    -> {v.vuln_id} (Пріоритет: {v.remediation_priority})")

            elif choice == "6":
                vid = input("Введіть ID вразливості для патчингу: ").strip()
                vuln = inventory[vid]
                vuln.patched = True
                print("Оновлено:", vuln)

            elif choice == "7":
                inventory.save_to_json(json_path)
                print(f"Збережено у '{json_path}'. Завантажуємо назад...")
                restored = VulnInventory()
                restored.load_from_json(json_path)
                print(f"Відновлено {len(restored)} поліморфних об'єктів:")
                for v in restored:
                    print(" -", v)

            elif choice == "8":
                extra = VulnInventory([BaseVuln("VULN-201", "mail-srv", 5.5)])
                combined = inventory + extra
                print(f"Довжина нової колекції (inventory + extra): {len(combined)}, початкової: {len(inventory)}")
                inventory += BaseVuln("VULN-202", "vpn-gw", 8.9)
                print(f"Після inventory += BaseVuln нова довжина: {len(inventory)}")

            elif choice == "0":
                print("Роботу завершено.")
                break
            else:
                print("Невідома команда.")
        except Exception as e:
            print(f"[ПОМИЛКА] {e}")


if __name__ == "__main__":
    main()