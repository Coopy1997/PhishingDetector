from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from app.domain_intelligence import DomainIntelligence
from app.page_inspector import InspectionResult


@dataclass
class Evidence:
    category: str
    label: str
    severity: str
    points: float

    def to_dict(self) -> Dict[str, object]:
        return {
            "category": self.category,
            "label": self.label,
            "severity": self.severity,
            "points": round(self.points, 1),
        }


def calculate_score(
    features: Dict[str, float],
    inspection: InspectionResult,
    domain: DomainIntelligence,
    model_probability: float,
    model_source: str,
) -> Dict[str, object]:
    evidence: List[Evidence] = []

    add = evidence.append
    if not features.get("has_https"):
        add(Evidence("transport", "URL does not use HTTPS", "high", 12))
    if features.get("has_ip_address"):
        add(Evidence("url", "Host is an IP address", "high", 14))
    if features.get("has_at_symbol"):
        add(Evidence("url", "URL contains @ symbol", "high", 12))
    if features.get("has_url_shortener"):
        add(Evidence("url", "Known URL shortener", "medium", 9))
    if features.get("has_suspicious_tld"):
        add(Evidence("url", "TLD is commonly abused", "medium", 8))
    if features.get("uses_free_hosting_pattern") and features.get("has_suspicious_keyword"):
        add(Evidence("url", "Free hosting used with account-warning language", "high", 12))
    if features.get("brand_impersonation_domain"):
        add(Evidence("url", "Major brand used outside official domain", "critical", 18))
    if features.get("brand_similarity_domain"):
        add(Evidence("domain", "Domain resembles a major brand", "critical", 36))
    if features.get("brand_keyword_in_subdomain"):
        add(Evidence("url", "Brand appears in subdomain", "high", 12))
    if features.get("hostname_starts_with_www_dash"):
        add(Evidence("url", "Hostname starts with misleading www-", "medium", 6))
    if features.get("contains_url_in_query"):
        add(Evidence("url", "Query contains another URL", "high", 22))
    if features.get("decoded_contains_url"):
        add(Evidence("url", "Encoded URL hides another website", "high", 20))
    if features.get("contains_percent_encoding"):
        add(Evidence("url", "URL contains encoded characters", "medium", 6))
    if features.get("contains_punycode"):
        add(Evidence("url", "Punycode hostname detected", "high", 14))
    if features.get("has_nonstandard_port"):
        add(Evidence("url", "URL uses an unusual port", "medium", 7))
    if features.get("has_many_subdomains"):
        add(Evidence("url", "Many subdomains in address", "medium", 6))
    if features.get("has_long_label"):
        add(Evidence("url", "Very long domain label", "medium", 7))
    if features.get("has_risky_file_extension"):
        add(Evidence("url", "Link points to a risky file type", "critical", 25))
    if features.get("query_contains_email") or features.get("path_contains_email"):
        add(Evidence("url", "URL contains an email address", "medium", 8))
    if features.get("has_repeated_path_segments"):
        add(Evidence("url", "Repeated URL path sections", "low", 3))
    if features.get("has_mixed_digit_letter_label") and features.get("domain_digit_ratio", 0) > 0.08:
        add(Evidence("url", "Domain mixes letters and numbers", "medium", 5))
    if features.get("path_depth", 0) >= 5:
        add(Evidence("url", "Deep URL path", "medium", 5))
    if features.get("entropy_score", 0) > 4.7:
        add(Evidence("url", "High URL randomness", "medium", 6))
    if features.get("suspicious_keyword_count", 0) >= 2:
        add(Evidence("url", "Multiple suspicious keywords", "medium", min(12, features["suspicious_keyword_count"] * 4)))
    if features.get("suspicious_keyword_density", 0) >= 0.45:
        add(Evidence("url", "High concentration of warning words", "medium", 8))

    if inspection.blocked:
        add(Evidence("network", "Private/local target blocked", "critical", 25))
    if not inspection.reachable:
        add(Evidence("network", "Site could not be fully inspected", "medium", 8))
    if inspection.redirect_count >= 3:
        add(Evidence("network", "Long redirect chain", "medium", 8))
    if "cross_domain_redirect" in inspection.risk_factors:
        add(Evidence("network", "Redirects across domains", "high", 11))
    if inspection.tls_valid is False:
        add(Evidence("transport", "TLS certificate invalid or missing", "high", 14))
    if inspection.tls_days_remaining is not None and inspection.tls_days_remaining < 14:
        add(Evidence("transport", "TLS certificate expires soon", "low", 4))

    if inspection.password_fields:
        add(Evidence("page", "Password fields detected", "medium", 8))
    if inspection.credential_fields >= 2:
        add(Evidence("page", "Credential-like fields detected", "medium", 6))
    if inspection.external_form_actions:
        add(Evidence("page", "Form submits to external domain", "critical", 18))
    if inspection.insecure_form_actions:
        add(Evidence("page", "Form submits insecurely", "critical", 16))
    if inspection.meta_refresh:
        add(Evidence("page", "Meta refresh redirect", "medium", 7))
    if inspection.brand_mismatch:
        add(Evidence("page", "Page text mentions brand on mismatched domain", "critical", 18))
    if inspection.iframes_count:
        add(Evidence("page", "Embedded iframe content", "low", 3))
    if inspection.external_scripts >= 12:
        add(Evidence("page", "Many external scripts", "low", 4))
    if "risky_download" in inspection.risk_factors:
        add(Evidence("page", "Potential executable/download response", "critical", 20))

    if not domain.dns_resolves:
        add(Evidence("domain", "Domain does not resolve in public DNS", "medium", 8))
    if "missing_ns_records" in domain.risk_factors:
        add(Evidence("domain", "Missing nameserver records", "medium", 8))
    if domain.suspicious_brand_similarity:
        add(Evidence("domain", "Domain resembles a major brand", "critical", 50))
    if domain.domain_age_days is not None and domain.domain_age_days < 14:
        add(Evidence("domain", "Very new domain", "critical", 18))
    elif domain.domain_age_days is not None and domain.domain_age_days < 90:
        add(Evidence("domain", "Recently registered domain", "medium", 10))
    if "missing_dmarc" in domain.risk_factors:
        add(Evidence("domain", "Mail domain lacks DMARC", "low", 3))
    if "rdap_unavailable" in domain.risk_factors and not domain.dns_resolves:
        add(Evidence("domain", "Registration data unavailable", "low", 3))

    if model_source == "fallback heuristic":
        add(Evidence("model", "Heuristic model probability", "low", model_probability * 8))
    else:
        add(Evidence("model", "URL model phishing probability", "medium", model_probability * 24))

    positive_offsets = 0.0
    if features.get("has_https"):
        positive_offsets += 4
    if inspection.reachable and inspection.status_code and 200 <= inspection.status_code < 400:
        positive_offsets += 5
    if inspection.tls_valid:
        positive_offsets += 5
    if inspection.forms_count == 0 and inspection.password_fields == 0:
        positive_offsets += 4
    if domain.dns_resolves:
        positive_offsets += 3
    if domain.domain_age_days and domain.domain_age_days > 365:
        positive_offsets += 6
    if domain.has_dmarc:
        positive_offsets += 3
    if features.get("is_official_brand_domain"):
        positive_offsets += 8

    category_scores: Dict[str, float] = {}
    for item in evidence:
        category_scores[item.category] = category_scores.get(item.category, 0) + item.points

    raw_risk = max(1.0, min(99.0, sum(item.points for item in evidence) - positive_offsets))
    risk_score = int(round(raw_risk))
    trust_score = 100 - risk_score
    confidence = _confidence(inspection, domain, len(evidence))

    return {
        "risk_score": risk_score,
        "trust_score": trust_score,
        "probability": round(risk_score / 100, 4),
        "confidence": confidence,
        "category_scores": {key: round(value, 1) for key, value in sorted(category_scores.items())},
        "evidence": [item.to_dict() for item in sorted(evidence, key=lambda entry: entry.points, reverse=True)[:18]],
        "positive_offsets": round(positive_offsets, 1),
    }


def _confidence(inspection: InspectionResult, domain: DomainIntelligence, evidence_count: int) -> str:
    quality = 0
    if inspection.checked:
        quality += 1
    if inspection.reachable:
        quality += 2
    if domain.dns_resolves:
        quality += 1
    if domain.rdap_available:
        quality += 1
    if evidence_count >= 4:
        quality += 1
    if quality >= 5:
        return "High"
    if quality >= 3:
        return "Medium"
    return "Low"
