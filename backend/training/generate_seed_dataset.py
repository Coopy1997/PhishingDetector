from __future__ import annotations

import csv
import itertools
from pathlib import Path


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


def generate_rows() -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []

    for domain, path in itertools.product(LEGITIMATE_DOMAINS, LEGITIMATE_PATHS):
        rows.append((f"https://www.{domain}{path}", "legitimate"))
        rows.append((f"https://{domain}{path}", "legitimate"))

    for domain in LEGITIMATE_DOMAINS:
        rows.append((f"https://support.{domain}/help", "legitimate"))
        rows.append((f"https://accounts.{domain}/login", "legitimate"))
        rows.append((f"https://{domain}/security/checkup", "legitimate"))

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

    for index, (tld, host_template, path_template) in enumerate(
        itertools.product(PHISHING_TLDS, GENERIC_PHISHING_HOSTS, PHISHING_PATHS),
        start=3001,
    ):
        digits = str(index)
        host = host_template.format(tld=tld)
        path = path_template.format(brand="account", digits=digits)
        scheme = "http" if index % 2 else "https"
        rows.append((f"{scheme}://{host}{path}", "phishing"))

    return rows


def main() -> None:
    output = Path(__file__).resolve().parent / "data" / "urls.csv"
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = generate_rows()
    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["url", "label"])
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {output}")


if __name__ == "__main__":
    main()
