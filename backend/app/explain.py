from __future__ import annotations

from typing import Dict, List


def build_reasons(features: Dict[str, float]) -> List[str]:
    reasons: List[str] = []

    if features["has_https"]:
        reasons.append("The URL uses HTTPS.")
    else:
        reasons.append("The URL does not use HTTPS.")

    if features["url_length"] > 90:
        reasons.append("The URL is unusually long.")
    elif features["url_length"] < 55:
        reasons.append("URL length is normal.")

    if features["num_subdomains"] >= 3:
        reasons.append("The domain contains several subdomains.")

    if features["has_ip_address"]:
        reasons.append("The URL uses an IP address instead of a domain name.")

    if features["has_at_symbol"]:
        reasons.append("The URL contains an @ symbol, which is often suspicious.")

    if features["has_url_shortener"]:
        reasons.append("The URL uses a known shortening service.")

    if features["suspicious_keyword_count"]:
        reasons.append("Suspicious keyword pattern detected in the URL.")

    if features["num_hyphens"] >= 3:
        reasons.append("The domain or path contains multiple hyphens.")

    if features["contains_percent_encoding"]:
        reasons.append("The URL contains percent-encoded characters.")

    if features["entropy_score"] > 4.7:
        reasons.append("The URL has a high randomness score.")

    if len(reasons) == 1 and features["has_https"]:
        reasons.append("No major suspicious URL patterns were detected.")

    return reasons[:6]

