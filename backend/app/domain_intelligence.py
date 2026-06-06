from __future__ import annotations

import json
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Dict, Iterable, List
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import dns.exception
import dns.resolver


TIMEOUT_SECONDS = 5.0
BRAND_DOMAINS = {
    "amazon": {"amazon.com"},
    "apple": {"apple.com"},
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


@dataclass
class DomainIntelligence:
    domain: str
    registrable_domain: str
    dns_resolves: bool = False
    a_records: List[str] = field(default_factory=list)
    aaaa_records: List[str] = field(default_factory=list)
    mx_records: List[str] = field(default_factory=list)
    ns_records: List[str] = field(default_factory=list)
    caa_records: List[str] = field(default_factory=list)
    has_spf: bool = False
    has_dmarc: bool = False
    rdap_available: bool = False
    domain_age_days: int | None = None
    registration_status: List[str] = field(default_factory=list)
    suspicious_brand_similarity: List[str] = field(default_factory=list)
    risk_factors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    positives: List[str] = field(default_factory=list)
    risk_adjustment: float = 0.0

    def add_warning(self, warning: str, adjustment: float, factor: str) -> None:
        if warning not in self.warnings:
            self.warnings.append(warning)
        if factor not in self.risk_factors:
            self.risk_factors.append(factor)
        self.risk_adjustment += adjustment

    def add_positive(self, positive: str) -> None:
        if positive not in self.positives:
            self.positives.append(positive)

    def to_dict(self) -> Dict[str, object]:
        return {
            "domain": self.domain,
            "registrable_domain": self.registrable_domain,
            "dns_resolves": self.dns_resolves,
            "a_records": self.a_records,
            "aaaa_records": self.aaaa_records,
            "mx_records": self.mx_records,
            "ns_records": self.ns_records,
            "caa_records": self.caa_records,
            "has_spf": self.has_spf,
            "has_dmarc": self.has_dmarc,
            "rdap_available": self.rdap_available,
            "domain_age_days": self.domain_age_days,
            "registration_status": self.registration_status,
            "suspicious_brand_similarity": self.suspicious_brand_similarity,
            "risk_factors": self.risk_factors,
            "warnings": self.warnings,
            "positives": self.positives,
            "risk_adjustment": round(max(-0.12, min(0.60, self.risk_adjustment)), 4),
        }


def analyze_domain(url: str) -> DomainIntelligence:
    hostname = (urlparse(_normalize_target(url)).hostname or "").lower().strip(".")
    registrable = _registrable_domain(hostname)
    return _analyze_domain_cached(hostname, registrable)


@lru_cache(maxsize=512)
def _analyze_domain_cached(hostname: str, registrable: str) -> DomainIntelligence:
    intelligence = DomainIntelligence(domain=hostname, registrable_domain=registrable)
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = TIMEOUT_SECONDS
    resolver.timeout = TIMEOUT_SECONDS

    intelligence.a_records = _resolve_records(resolver, hostname, "A")
    intelligence.aaaa_records = _resolve_records(resolver, hostname, "AAAA")
    intelligence.mx_records = _resolve_records(resolver, registrable, "MX")
    intelligence.ns_records = _resolve_records(resolver, registrable, "NS")
    intelligence.caa_records = _resolve_records(resolver, registrable, "CAA")
    txt_records = _resolve_records(resolver, registrable, "TXT")
    dmarc_records = _resolve_records(resolver, f"_dmarc.{registrable}", "TXT")

    intelligence.dns_resolves = bool(intelligence.a_records or intelligence.aaaa_records)
    intelligence.has_spf = any("v=spf1" in record.lower() for record in txt_records)
    intelligence.has_dmarc = any("v=dmarc1" in record.lower() for record in dmarc_records)
    intelligence.suspicious_brand_similarity = _brand_similarity(registrable)

    if intelligence.dns_resolves:
        intelligence.add_positive("The domain resolves in public DNS.")
    else:
        intelligence.add_warning("The domain does not currently resolve in public DNS.", 0.10, "dns_not_resolving")

    if intelligence.ns_records:
        intelligence.add_positive("The registered domain has nameserver records.")
    else:
        intelligence.add_warning("The registered domain has no nameserver records.", 0.10, "missing_ns_records")

    if intelligence.suspicious_brand_similarity:
        intelligence.add_warning("The domain is visually similar to a major brand domain.", 0.32, "typosquatting_similarity")

    if intelligence.mx_records:
        intelligence.add_positive("The registered domain has MX records.")
    if intelligence.has_spf:
        intelligence.add_positive("The registered domain publishes an SPF record.")
    if intelligence.has_dmarc:
        intelligence.add_positive("The registered domain publishes a DMARC record.")
    if not intelligence.has_dmarc and intelligence.mx_records:
        intelligence.add_warning("The domain receives mail but no DMARC record was found.", 0.04, "missing_dmarc")

    _apply_rdap(intelligence)
    intelligence.risk_adjustment = max(-0.12, min(0.60, intelligence.risk_adjustment))
    return intelligence


def _normalize_target(url: str) -> str:
    value = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = f"https://{value}"
    return value


def _resolve_records(resolver: dns.resolver.Resolver, name: str, record_type: str) -> List[str]:
    try:
        answers = resolver.resolve(name, record_type, raise_on_no_answer=False)
    except (dns.exception.DNSException, socket.gaierror):
        return []
    records = []
    for answer in answers:
        records.append(str(answer).strip().strip('"'))
    return records[:12]


def _apply_rdap(intelligence: DomainIntelligence) -> None:
    try:
        request = Request(
            f"https://rdap.org/domain/{intelligence.registrable_domain}",
            headers={"User-Agent": "LinkScopeTrustChecker/2.1"},
        )
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            data = json.loads(response.read(200_000).decode("utf-8", errors="replace"))
    except Exception:
        intelligence.add_warning("Domain registration age could not be verified.", 0.03, "rdap_unavailable")
        return

    intelligence.rdap_available = True
    intelligence.registration_status = [str(item) for item in data.get("status", [])][:8]
    created = _extract_created_date(data.get("events", []))
    if not created:
        return

    age_days = (datetime.now(timezone.utc) - created).days
    intelligence.domain_age_days = max(age_days, 0)
    if age_days < 14:
        intelligence.add_warning("The domain appears to be very newly registered.", 0.20, "very_new_domain")
    elif age_days < 90:
        intelligence.add_warning("The domain appears to be recently registered.", 0.10, "new_domain")
    elif age_days > 365:
        intelligence.add_positive("The domain has been registered for more than one year.")


def _extract_created_date(events: Iterable[dict]) -> datetime | None:
    for event in events:
        action = str(event.get("eventAction", "")).lower()
        if action in {"registration", "registered"}:
            value = event.get("eventDate")
            if not value:
                continue
            try:
                return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except ValueError:
                return None
    return None


def _brand_similarity(domain: str) -> List[str]:
    label = domain.split(".", 1)[0].replace("-", "")
    hits: List[str] = []
    for brand, official_domains in BRAND_DOMAINS.items():
        if domain in official_domains:
            continue
        for official in official_domains:
            official_label = official.split(".", 1)[0].replace("-", "")
            distance = _levenshtein(label, official_label)
            if distance <= 1 or (official_label in label and domain not in official_domains):
                hits.append(official)
    return sorted(set(hits))[:6]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            insert = current[j - 1] + 1
            delete = previous[j] + 1
            replace = previous[j - 1] + (char_a != char_b)
            current.append(min(insert, delete, replace))
        previous = current
    return previous[-1]


def _registrable_domain(hostname: str) -> str:
    parts = [part for part in hostname.lower().strip(".").split(".") if part]
    if len(parts) < 2:
        return hostname.lower()
    return ".".join(parts[-2:])
