from __future__ import annotations

import csv
import itertools
import io
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen


LEGITIMATE_DOMAINS = [
    "google.com",
    "microsoft.com",
    "apple.com",
    "github.com",
    "amazon.com",
    "paypal.com",
    "stripe.com",
    "netflix.com",
    "instagram.com",
    "facebook.com",
    "office.com",
    "outlook.com",
    "coinbase.com",
    "binance.com",
    "dropbox.com",
    "dhl.com",
    "wellsfargo.com",
    "bankofamerica.com",
]

LEGITIMATE_PATHS = [
    "",
    "/",
    "/about",
    "/contact",
    "/support",
    "/help",
    "/security",
    "/account",
    "/login",
    "/docs",
    "/pricing",
    "/download",
    "/blog/security-updates",
]

LEGITIMATE_FREE_HOSTS = [
    "project-docs.github.io",
    "open-source-demo.pages.dev",
    "company-status.netlify.app",
    "team-dashboard.vercel.app",
    "product-help.web.app",
]

PHISHING_HOSTS = [
    "login-verify-{brand}-secure.{tld}",
    "{brand}-account-update.{tld}",
    "{brand}.security-check.{tld}",
    "verify-{brand}-billing.{tld}",
    "{brand}-signin-confirm.{tld}",
    "account-{brand}-limited.{tld}",
    "{brand}-wallet-recovery.{tld}",
    "support-{brand}-case-{digits}.{tld}",
    "{brand}-com-login.{tld}",
    "secure-{brand}-auth.{tld}",
]

GENERIC_PHISHING_HOSTS = [
    "login-verify-account-security.{tld}",
    "secure-account-update.{tld}",
    "verify-account-login.{tld}",
    "billing-payment-confirm.{tld}",
    "password-reset-session.{tld}",
    "account-security-check.{tld}",
    "signin-verify-update.{tld}",
    "urgent-account-notice.{tld}",
    "www-{brand}-secure.{tld}",
    "{brand}-support-auth.{tld}",
]

PHISHING_PATHS = [
    "/login",
    "/verify",
    "/account/update",
    "/billing/confirm",
    "/signin/session",
    "/security-check",
    "/password/reset",
    "/wallet/recover",
    "/invoice/payment",
    "/confirm?session={digits}",
    "/update?redirect=https%3A%2F%2F{brand}.com",
]

PHISHING_TLDS = ["xyz", "top", "click", "site", "live", "shop", "info", "world", "monster"]
BRANDS = ["google", "microsoft", "paypal", "apple", "amazon", "netflix", "office", "outlook", "coinbase", "binance"]
USER_AGENT = "LinkScopeModelTrainer/3.0"
URLHAUS_ONLINE_CSV = "https://urlhaus.abuse.ch/downloads/csv_online/"
PHISHING_DATABASE_ACTIVE = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt"
TRANCO_TOP_ZIP = "https://tranco-list.eu/top-1m.csv.zip"


def generate_rows() -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []

    for domain, path in itertools.product(LEGITIMATE_DOMAINS, LEGITIMATE_PATHS):
        rows.append((f"https://www.{domain}{path}", "legitimate"))
        rows.append((f"https://{domain}{path}", "legitimate"))

    for domain in LEGITIMATE_DOMAINS:
        rows.append((f"https://support.{domain}/help", "legitimate"))
        rows.append((f"https://accounts.{domain}/login", "legitimate"))
        rows.append((f"https://{domain}/security/checkup", "legitimate"))

    for host in LEGITIMATE_FREE_HOSTS:
        rows.append((f"https://{host}/", "legitimate"))
        rows.append((f"https://{host}/docs", "legitimate"))
        rows.append((f"https://{host}/status", "legitimate"))

    for index, (brand, tld, host_template, path_template) in enumerate(
        itertools.product(BRANDS, PHISHING_TLDS, PHISHING_HOSTS, PHISHING_PATHS),
        start=1001,
    ):
        digits = str(index)
        host = host_template.format(brand=brand, tld=tld, digits=digits)
        path = path_template.format(brand=brand, digits=digits)
        scheme = "http" if index % 3 else "https"
        rows.append((f"{scheme}://{host}{path}", "phishing"))

    for index, brand in enumerate(BRANDS, start=2001):
        rows.append((f"http://192.168.{index % 255}.{(index * 7) % 255}/{brand}/login", "phishing"))
        rows.append((f"https://xn--{brand}-secure-{index}.com/login", "phishing"))
        rows.append((f"http://bit.ly/{brand}-verify-{index}", "phishing"))
        rows.append((f"https://{brand}-login-check.web.app/account/verify", "phishing"))
        rows.append((f"https://{brand}-secure-update.pages.dev/login", "phishing"))

    for index, (tld, host_template, path_template) in enumerate(
        itertools.product(PHISHING_TLDS, GENERIC_PHISHING_HOSTS, PHISHING_PATHS),
        start=3001,
    ):
        digits = str(index)
        host = host_template.format(brand="account", tld=tld)
        path = path_template.format(brand="account", digits=digits)
        scheme = "http" if index % 2 else "https"
        rows.append((f"{scheme}://{host}{path}", "phishing"))

    rows.extend(_public_malicious_rows())
    rows.extend(_public_legitimate_rows())
    return rows


def _fetch_text(url: str, timeout: int = 45) -> str:
    request = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", errors="replace")


def _public_malicious_rows(max_rows: int = 12000) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []

    try:
        text = _fetch_text(URLHAUS_ONLINE_CSV)
        reader = csv.DictReader(line for line in text.splitlines() if line and not line.startswith("#"))
        for row in reader:
            url = (row.get("url") or "").strip()
            if url:
                rows.append((url, "phishing"))
            if len(rows) >= max_rows // 2:
                break
    except Exception as exc:
        print(f"Skipped URLhaus feed: {exc}")

    try:
        text = _fetch_text(PHISHING_DATABASE_ACTIVE)
        for line in text.splitlines():
            url = line.strip()
            if url and not url.startswith("#"):
                rows.append((url, "phishing"))
            if len(rows) >= max_rows:
                break
    except Exception as exc:
        print(f"Skipped Phishing.Database feed: {exc}")

    return rows


def _public_legitimate_rows(max_domains: int = 6000) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    try:
        request = Request(TRANCO_TOP_ZIP, headers={"User-Agent": USER_AGENT})
        with urlopen(request, timeout=60) as response:
            data = response.read()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            csv_name = next(name for name in archive.namelist() if name.endswith(".csv"))
            with archive.open(csv_name) as file:
                text = file.read().decode("utf-8", errors="replace")
        for line in text.splitlines():
            parts = line.split(",", 1)
            if len(parts) != 2:
                continue
            domain = parts[1].strip().lower()
            if not domain or "." not in domain:
                continue
            rows.append((f"https://{domain}", "legitimate"))
            rows.append((f"https://www.{domain}", "legitimate"))
            if len(rows) >= max_domains * 2:
                break
    except Exception as exc:
        print(f"Skipped Tranco feed: {exc}")
    return rows


def main() -> None:
    output = Path(__file__).resolve().parent / "data" / "urls.csv"
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = _dedupe(generate_rows())
    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["url", "label"])
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {output}")


def _dedupe(rows: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen: set[str] = set()
    deduped: list[tuple[str, str]] = []
    for url, label in rows:
        key = url.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        deduped.append((url, label))
    return deduped


if __name__ == "__main__":
    main()
