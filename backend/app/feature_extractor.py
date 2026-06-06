from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List
from urllib.parse import parse_qs, unquote, urlparse


SUSPICIOUS_KEYWORDS: List[str] = [
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "bank",
    "wallet",
    "crypto",
    "password",
    "signin",
    "confirm",
    "billing",
    "invoice",
    "payment",
    "paypal",
    "gift",
    "reward",
    "free",
    "urgent",
    "access",
    "auth",
    "authenticate",
    "blocked",
    "claim",
    "limited",
    "locked",
    "mfa",
    "recover",
    "restore",
    "suspended",
    "unlock",
    "validate",
]

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "s.id",
    "rb.gy",
    "lnkd.in",
    "trib.al",
}

RISKY_FILE_EXTENSIONS = {
    ".apk",
    ".bat",
    ".cmd",
    ".com",
    ".dll",
    ".dmg",
    ".exe",
    ".hta",
    ".iso",
    ".jar",
    ".js",
    ".lnk",
    ".docm",
    ".xlsm",
    ".pptm",
    ".msi",
    ".ps1",
    ".scr",
    ".vbs",
    ".wsf",
    ".zip",
}

SUSPICIOUS_TLDS = {
    "best",
    "bid",
    "buzz",
    "cam",
    "cc",
    "cf",
    "click",
    "club",
    "country",
    "download",
    "fit",
    "gq",
    "icu",
    "info",
    "kim",
    "link",
    "live",
    "loan",
    "lol",
    "men",
    "ml",
    "monster",
    "party",
    "pw",
    "quest",
    "rest",
    "review",
    "shop",
    "site",
    "sucks",
    "tk",
    "top",
    "wang",
    "win",
    "work",
    "world",
    "xyz",
}

BRAND_KEYWORDS = {
    "amazon",
    "apple",
    "bankofamerica",
    "binance",
    "coinbase",
    "facebook",
    "github",
    "google",
    "instagram",
    "microsoft",
    "netflix",
    "office",
    "outlook",
    "paypal",
    "stripe",
}

OFFICIAL_BRAND_DOMAINS = {
    "amazon": {"amazon.com"},
    "apple": {"apple.com"},
    "bankofamerica": {"bankofamerica.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "facebook": {"facebook.com", "fb.com"},
    "github": {"github.com"},
    "google": {"google.com"},
    "instagram": {"instagram.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "outlook.com", "microsoftonline.com"},
    "netflix": {"netflix.com"},
    "office": {"office.com", "office365.com", "microsoftonline.com"},
    "outlook": {"outlook.com", "live.com", "microsoftonline.com"},
    "paypal": {"paypal.com"},
    "stripe": {"stripe.com"},
}

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "has_https",
    "has_http",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "special_char_ratio",
    "num_subdomains",
    "has_ip_address",
    "has_at_symbol",
    "has_double_slash_redirect",
    "has_port",
    "num_query_params",
    "has_suspicious_keyword",
    "suspicious_keyword_count",
    "has_url_shortener",
    "tld_length",
    "entropy_score",
    "contains_punycode",
    "contains_percent_encoding",
    "contains_login_keyword",
    "contains_verify_keyword",
    "contains_secure_keyword",
    "contains_update_keyword",
    "contains_account_keyword",
    "contains_bank_keyword",
    "contains_crypto_keyword",
    "path_depth",
    "has_suspicious_tld",
    "contains_brand_keyword",
    "brand_keyword_in_subdomain",
    "has_repeated_chars",
    "contains_url_in_query",
    "domain_entropy_score",
    "hostname_digit_ratio",
    "brand_impersonation_domain",
    "max_label_length",
    "average_label_length",
    "has_long_label",
    "has_many_subdomains",
    "has_risky_file_extension",
    "query_contains_email",
    "path_contains_email",
    "has_repeated_path_segments",
    "decoded_url_length",
    "decoded_contains_url",
    "has_nonstandard_port",
    "is_official_brand_domain",
    "suspicious_keyword_density",
    "domain_hyphen_ratio",
    "domain_digit_ratio",
    "has_mixed_digit_letter_label",
    "hostname_starts_with_www_dash",
    "uses_free_hosting_pattern",
    "brand_similarity_domain",
]


def _normalize_url(url: str) -> str:
    value = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        return f"http://{value}"
    return value


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 4)


def _is_ip_address(hostname: str) -> bool:
    ipv4 = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    return bool(re.match(ipv4, hostname))


def _has_port(parsed_netloc: str) -> bool:
    host_port = parsed_netloc.rsplit("@", 1)[-1]
    return ":" in host_port and not host_port.endswith(":")


def _has_repeated_chars(value: str) -> bool:
    return bool(re.search(r"(.)\1{3,}", value))


def _has_repeated_path_segments(path: str) -> bool:
    segments = [segment.lower() for segment in path.split("/") if segment]
    return len(segments) != len(set(segments))


def _has_risky_file_extension(path: str) -> bool:
    lowered = path.lower()
    return any(lowered.endswith(extension) for extension in RISKY_FILE_EXTENSIONS)


def _registrable_domain(hostname: str) -> str:
    parts = [part for part in hostname.lower().strip(".").split(".") if part]
    if len(parts) < 2:
        return hostname.lower()
    return ".".join(parts[-2:])


def _brand_impersonation(hostname: str, brand_hits: List[str]) -> bool:
    domain = _registrable_domain(hostname)
    for brand in brand_hits:
        if domain not in OFFICIAL_BRAND_DOMAINS.get(brand, set()):
            return True
    return False


def _brand_similarity(hostname: str) -> bool:
    domain_label = _registrable_domain(hostname).split(".", 1)[0].replace("-", "")
    if not domain_label:
        return False
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if _registrable_domain(hostname) in official_domains:
            continue
        official_labels = {domain.split(".", 1)[0].replace("-", "") for domain in official_domains}
        if any(_levenshtein(domain_label, official_label) <= 1 for official_label in official_labels):
            return True
        if brand in domain_label and _registrable_domain(hostname) not in official_domains:
            return True
    return False


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for index_a, char_a in enumerate(a, start=1):
        current = [index_a]
        for index_b, char_b in enumerate(b, start=1):
            insert = current[index_b - 1] + 1
            delete = previous[index_b] + 1
            replace = previous[index_b - 1] + (char_a != char_b)
            current.append(min(insert, delete, replace))
        previous = current
    return previous[-1]


def _is_official_brand_domain(hostname: str, brand_hits: List[str]) -> bool:
    domain = _registrable_domain(hostname)
    return any(domain in OFFICIAL_BRAND_DOMAINS.get(brand, set()) for brand in brand_hits)


def _has_mixed_digit_letter_label(labels: List[str]) -> bool:
    for label in labels:
        if re.search(r"[a-z]", label) and re.search(r"\d", label):
            return True
    return False


def _uses_free_hosting_pattern(hostname: str) -> bool:
    free_hosts = (
        "000webhostapp.com",
        "blogspot.com",
        "firebaseapp.com",
        "github.io",
        "pages.dev",
        "netlify.app",
        "vercel.app",
        "web.app",
        "weebly.com",
        "wixsite.com",
    )
    return hostname.endswith(free_hosts)


def extract_url_features(url: str) -> Dict[str, float]:
    normalized = _normalize_url(url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = normalized.lower()
    decoded_url = unquote(normalized)
    decoded_payload = unquote(" ".join([path, query]))
    decoded_lower = decoded_payload.lower()
    hostname_parts = [part for part in hostname.split(".") if part]
    tld = hostname_parts[-1] if hostname_parts else ""
    labels = [part for part in hostname_parts if part]
    special_chars = re.findall(r"[^a-zA-Z0-9]", normalized)
    digits = re.findall(r"\d", normalized)
    keyword_hits = [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in url_lower]
    brand_hits = [brand for brand in BRAND_KEYWORDS if brand in hostname]
    subdomain_text = ".".join(hostname_parts[:-2]) if len(hostname_parts) > 2 else ""
    hostname_digits = re.findall(r"\d", hostname)
    max_label_length = max((len(label) for label in labels), default=0)
    average_label_length = round(sum(len(label) for label in labels) / max(len(labels), 1), 4)
    email_pattern = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"

    features: Dict[str, float] = {
        "url_length": len(normalized),
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "has_https": int(parsed.scheme.lower() == "https"),
        "has_http": int(parsed.scheme.lower() == "http"),
        "num_dots": normalized.count("."),
        "num_hyphens": normalized.count("-"),
        "num_digits": len(digits),
        "digit_ratio": round(len(digits) / max(len(normalized), 1), 4),
        "num_special_chars": len(special_chars),
        "special_char_ratio": round(len(special_chars) / max(len(normalized), 1), 4),
        "num_subdomains": max(len(hostname_parts) - 2, 0),
        "has_ip_address": int(_is_ip_address(hostname)),
        "has_at_symbol": int("@" in normalized),
        "has_double_slash_redirect": int("//" in normalized.split("://", 1)[-1]),
        "has_port": int(_has_port(netloc)),
        "num_query_params": len(parse_qs(query, keep_blank_values=True)),
        "has_suspicious_keyword": int(bool(keyword_hits)),
        "suspicious_keyword_count": len(keyword_hits),
        "has_url_shortener": int(hostname in URL_SHORTENERS),
        "tld_length": len(tld),
        "entropy_score": _entropy(normalized),
        "contains_punycode": int("xn--" in hostname),
        "contains_percent_encoding": int(bool(re.search(r"%[0-9a-fA-F]{2}", normalized))),
        "contains_login_keyword": int("login" in url_lower or "signin" in url_lower),
        "contains_verify_keyword": int("verify" in url_lower or "confirm" in url_lower),
        "contains_secure_keyword": int("secure" in url_lower),
        "contains_update_keyword": int("update" in url_lower),
        "contains_account_keyword": int("account" in url_lower),
        "contains_bank_keyword": int("bank" in url_lower),
        "contains_crypto_keyword": int("crypto" in url_lower or "wallet" in url_lower),
        "path_depth": len([part for part in path.split("/") if part]),
        "has_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "contains_brand_keyword": int(bool(brand_hits)),
        "brand_keyword_in_subdomain": int(any(brand in subdomain_text for brand in BRAND_KEYWORDS)),
        "has_repeated_chars": int(_has_repeated_chars(hostname)),
        "contains_url_in_query": int(bool(re.search(r"https?%3a|https?://|www\.", query.lower()))),
        "domain_entropy_score": _entropy(hostname),
        "hostname_digit_ratio": round(len(hostname_digits) / max(len(hostname), 1), 4),
        "brand_impersonation_domain": int(_brand_impersonation(hostname, brand_hits)),
        "max_label_length": max_label_length,
        "average_label_length": average_label_length,
        "has_long_label": int(max_label_length >= 24),
        "has_many_subdomains": int(max(len(hostname_parts) - 2, 0) >= 3),
        "has_risky_file_extension": int(_has_risky_file_extension(path)),
        "query_contains_email": int(bool(re.search(email_pattern, query))),
        "path_contains_email": int(bool(re.search(email_pattern, path))),
        "has_repeated_path_segments": int(_has_repeated_path_segments(path)),
        "decoded_url_length": len(decoded_url),
        "decoded_contains_url": int(bool(re.search(r"https?://|https?%3a|www\.", decoded_lower))),
        "has_nonstandard_port": int(parsed.port is not None and parsed.port not in {80, 443}),
        "is_official_brand_domain": int(_is_official_brand_domain(hostname, brand_hits)),
        "suspicious_keyword_density": round(len(keyword_hits) / max(len(hostname_parts) + len([part for part in path.split("/") if part]), 1), 4),
        "domain_hyphen_ratio": round(hostname.count("-") / max(len(hostname), 1), 4),
        "domain_digit_ratio": round(len(hostname_digits) / max(len(hostname), 1), 4),
        "has_mixed_digit_letter_label": int(_has_mixed_digit_letter_label(labels)),
        "hostname_starts_with_www_dash": int(hostname.startswith("www-")),
        "uses_free_hosting_pattern": int(_uses_free_hosting_pattern(hostname)),
        "brand_similarity_domain": int(_brand_similarity(hostname)),
    }

    return {name: features[name] for name in FEATURE_NAMES}


def feature_vector(url: str) -> List[float]:
    features = extract_url_features(url)
    return [float(features[name]) for name in FEATURE_NAMES]
