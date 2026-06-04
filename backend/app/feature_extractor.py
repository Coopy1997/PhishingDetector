from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List
from urllib.parse import parse_qs, urlparse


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


def extract_url_features(url: str) -> Dict[str, float]:
    normalized = _normalize_url(url)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = normalized.lower()
    hostname_parts = [part for part in hostname.split(".") if part]
    tld = hostname_parts[-1] if hostname_parts else ""
    special_chars = re.findall(r"[^a-zA-Z0-9]", normalized)
    digits = re.findall(r"\d", normalized)
    keyword_hits = [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in url_lower]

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
    }

    return {name: features[name] for name in FEATURE_NAMES}


def feature_vector(url: str) -> List[float]:
    features = extract_url_features(url)
    return [float(features[name]) for name in FEATURE_NAMES]
