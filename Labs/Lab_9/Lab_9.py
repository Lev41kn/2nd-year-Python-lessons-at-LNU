from collections import Counter, defaultdict

class CyberThreat:
    def __init__(self, name: str, discovery_year: int, author:str, category: str):
        self.name = name.strip()
        self.discovery_year = discovery_year
        self.author = author.strip()
        self.category = category.strip()


    @property 
    def discovery_year(self) -> int:
        return self._discovery_year

    @discovery_year.setter
    def discovery_year(self, value: int) -> None:
        if not isinstance(value, int) or value > 2026 or value < 1970:
            raise ValueError(f"Некоректний рік виявлення: {value} (має бути <= 2026).")
        self._discovery_year = value


class AttackVector:
    def __init__(self, technique: str, target_platform: str):
        self.technique = technique.strip()
        self.target_platform = target_platform.strip()


class Exploit(CyberThreat, AttackVector):
    def __init__(
        self,
        name: str,
        discovery_year: int,
        author: str,
        category: str,
        technique: str,
        target_platform: str,
        cvss: float,
        payload_kb: float,
        price_usd: float,
    ):        
        CyberThreat.__init__(self, name, discovery_year, author, category)
        AttackVector.__init__(self, technique, target_platform)
        self.cvss = cvss
        self.payload_kb = payload_kb
        self.price_usd = price_usd

    @property
    def cvss(self) -> float:
        return self._cvss

    @cvss.setter
    def cvss(self, value: float) -> None:
        if not isinstance(value, (int, float)) or not (0.0 <= float(value) <= 10.0):
            raise ValueError(f"Оцінка CVSS має бути від 0.0 до 10.0, отримано: {value}")
        self._cvss = float(value)

    @property
    def payload_kb(self) -> float:
        return self._payload_kb

    @payload_kb.setter
    def payload_kb(self, value: float) -> None:
        if not isinstance(value, (int, float)) or float(value) <= 0:
            raise ValueError(f"Розмір payload має бути додатним, отримано: {value}")
        self._payload_kb = float(value)

    @property
    def price_usd(self) -> float:
        return self._price_usd

    @price_usd.setter
    def price_usd(self, value: float) -> None:
        if not isinstance(value, (int, float)) or float(value) <= 0:
            raise ValueError(f"Вартість має бути додатною, отримано: {value}")
        self._price_usd = float(value)


    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Exploit):
            return NotImplemented
        return self.cvss < other.cvss

    def __str__(self) -> str:
        return (
            f"{self.name:<15} | {self.discovery_year:<4} | {self.author:<15} | "
            f"{self.category:<11} | {self.technique:<16} | {self.target_platform:<12} | "
            f"{self.cvss:<4.1f} | {self.payload_kb:<8.1f} | ${self.price_usd:>10,.2f}"
            )
    
class ThreatDatabase:
    def __init__(self):
        self.exploits: list[Exploit] = []

    def load_from_file(self, filepath: str) -> None:
        with open(filepath, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    parts = [p.strip() for p in line.split(";")]
                    if len(parts) != 9:
                        raise ValueError("Очікується 9 полів, розділених ';'")
                    exp = Exploit(
                        name=parts[0],
                        discovery_year=int(parts[1]),
                        author=parts[2],
                        category=parts[3],
                        technique=parts[4],
                        target_platform=parts[5],
                        cvss=float(parts[6]),
                        payload_kb=float(parts[7]),
                        price_usd=float(parts[8]),
                    )
                    self.exploits.append(exp)
                except Exception as e:
                    print(f"[ПОМИЛКА] Рядок {line_num} пропущено: {e}")

    @staticmethod
    def print_table(items: list[Exploit], title: str = "БАЗА ВРАЗЛИВОСТЕЙ") -> None:
        print(f"\n=== {title} ===")
        header = (
            f"{'Назва':<15} | {'Рік':<4} | {'Автор':<15} | {'Категорія':<11} | "
            f"{'Техніка':<16} | {'Платформа':<12} | {'CVSS':<4} | {'Payload':<8} | {'Вартість':>11}"
        )
        print(header)
        print("-" * len(header))
        for item in items:
            print(item)

    def filter_by_technique(self, technique: str) -> list[Exploit]:
        return [e for e in self.exploits if e.technique.lower() == technique.strip().lower()]

    def get_sorted_by_cvss_and_year(self) -> list[Exploit]:
        return sorted(self.exploits, key=lambda e: (e.cvss, e.discovery_year), reverse=True)

    def get_most_expensive(self) -> Exploit | None:
        return max(self.exploits, key=lambda e: e.price_usd, default=None)

    def get_smallest_payload_critical(self) -> Exploit | None:
        filtered = [e for e in self.exploits if e.cvss <= 9.0]
        return min(filtered, key=lambda e: e.payload_kb, default=None)

    def run_analytics(self) -> None:
        print("\n=== АНАЛІТИКА БАЗИ ЗАГРОЗ ===")
        if not self.exploits:
            print("База порожня.")
            return

        cat_prices: dict[str, list[float]] = defaultdict(list)
        for e in self.exploits:
            cat_prices[e.category].append(e.price_usd)

        print("1. Середня вартість експлойтів за категоріями:")
        for cat, prices in cat_prices.items():
            avg_price = sum(prices) / len(prices)
            print(f"   - {cat}: ${avg_price:,.2f}")

   
        platform_counts = Counter(e.target_platform for e in self.exploits)
        top_platform, count = platform_counts.most_common(1)[0]
        print(f"\n2. Найпоширеніша цільова платформа: {top_platform} ({count} згадок)")


        year_stats: dict[int, list[float]] = defaultdict(list)
        for e in self.exploits:
            year_stats[e.discovery_year].append(e.price_usd)

        print("\n3. Зведена статистика по роках виявлення:")
        for year in sorted(year_stats.keys()):
            prices = year_stats[year]
            print(f"   - {year} рік: кількість = {len(prices)}, сумарна вартість = ${sum(prices):,.2f}")    
            


def main():
    db_file = "threats_data.txt"
    sample_data = (
        "WannaCry; 2017; Lazarus Group; Ransomware; SMB Exploit; Windows; 9.8; 340.5; 150000\n"
        "Log4Shell; 2021; Unknown; RCE; JNDI Injection; Web-додатки; 10.0; 12.4; 250000\n"
        "Pegasus; 2016; NSO Group; Spyware; Zero-Click; iOS/Android; 9.8; 512.0; 1000000\n"
        "SQLi-Bank; 2023; FIN7; Data Breach; SQL Injection; Web-додатки; 8.6; 4.2; 45000\n"
        "PhishDrop; 2024; APT28; Spyware; Phishing; Windows; 7.5; 85.0; 30000\n"
        "DirtyPipe; 2022; Max Kellermann; PrivEsc; Buffer Overflow; Linux; 7.8; 18.0; 60000\n"
    )
    with open(db_file, "w", encoding="utf-8") as f:
        f.write(sample_data)

    db = ThreatDatabase()
    db.load_from_file(db_file)

    db.print_table(db.exploits, "УСІ ЗАРЕЄСТРОВАНІ ЕКСПЛОЙТИ")

   
    tech = "SQL Injection"
    db.print_table(db.filter_by_technique(tech), f"ФІЛЬТР ЗА ТЕХНІКОЮ: {tech}")

    db.print_table(db.get_sorted_by_cvss_and_year(), "СОРТУВАННЯ ЗА СПАДАННЯМ CVSS ТА РОКУ")

    most_exp = db.get_most_expensive()
    smallest_pay = db.get_smallest_payload_critical()
    print(f"\nНайдорожчий експлойт: {most_exp.name} (${most_exp.price_usd:,.2f})" if most_exp else "")
    print(
        f"Найменший Payload (CVSS <= 9.0): {smallest_pay.name} ({smallest_pay.payload_kb} КБ, CVSS {smallest_pay.cvss})"
        if smallest_pay
        else ""
    )


    db.run_analytics()


if __name__ == "__main__":
    main()