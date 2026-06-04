from __future__ import annotations

import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup


MAX_BYTES = 800_000
TIMEOUT_SECONDS = 8.0
USER_AGENT = "PhishingDetectorPortfolio/2.0 security-check"


@dataclass
class InspectionResult:
    checked: bool = False
    reachable: bool = False
    blocked: bool = False
    final_url: str | None = None
    status_code: int | None = None
    redirect_count: int = 0
    content_type: str = ""
    page_title: str = ""
    tls_valid: bool | None = None
    tls_days_remaining: int | None = None
    forms_count: int = 0
    password_fields: int = 0
    external_form_actions: int = 0
    insecure_form_actions: int = 0
    external_links: int = 0
    scripts_count: int = 0
    external_scripts: int = 0
    missing_security_headers: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    positives: List[str] = field(default_factory=list)
    risk_adjustment: float = 0.0

    def to_dict(self) -> Dict[str, object]:
        return {
            "checked": self.checked,
            "reachable": self.reachable,
            "blocked": self.blocked,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "redirect_count": self.redirect_count,
            "content_type": self.content_type,
            "page_title": self.page_title,
            "tls_valid": self.tls_valid,
            "tls_days_remaining": self.tls_days_remaining,
            "forms_count": self.forms_count,
            "password_fields": self.password_fields,
            "external_form_actions": self.external_form_actions,
            "insecure_form_actions": self.insecure_form_actions,
            "external_links": self.external_links,
            "scripts_count": self.scripts_count,
            "external_scripts": self.external_scripts,
            "missing_security_headers": self.missing_security_headers,
            "risk_adjustment": round(self.risk_adjustment, 4),
        }


def _normalize_target(url: str) -> str:
    value = url.strip()
    if not value.startswith(("http://", "https://")):
        value = f"https://{value}"
    return value


def _is_public_hostname(hostname: str) -> bool:
    if not hostname or hostname in {"localhost", "0.0.0.0"}:
        return False
    try:
        addresses = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return True
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return False
    return True


def _tls_days_remaining(hostname: str, port: int = 443) -> int | None:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=TIMEOUT_SECONDS) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
        not_after = cert.get("notAfter")
        if not not_after:
            return None
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return max((expires - datetime.now(timezone.utc)).days, 0)
    except Exception:
        return None


def _security_headers(headers: httpx.Headers) -> List[str]:
    required = {
        "strict-transport-security": "Strict-Transport-Security",
        "content-security-policy": "Content-Security-Policy",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
    }
    return [label for key, label in required.items() if key not in headers]


def _same_host(a: str, b: str) -> bool:
    return (urlparse(a).hostname or "").lower() == (urlparse(b).hostname or "").lower()


def inspect_url(url: str) -> InspectionResult:
    target = _normalize_target(url)
    parsed = urlparse(target)
    result = InspectionResult(checked=True)

    if parsed.scheme not in {"http", "https"}:
        result.blocked = True
        result.warnings.append("Only HTTP and HTTPS links can be checked.")
        result.risk_adjustment += 0.18
        return result

    if not _is_public_hostname(parsed.hostname or ""):
        result.blocked = True
        result.warnings.append("The target resolves to a private or local network address and was not fetched.")
        result.risk_adjustment += 0.12
        return result

    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=TIMEOUT_SECONDS,
            max_redirects=5,
            headers={"User-Agent": USER_AGENT},
            verify=True,
        ) as client:
            response = client.get(target)
    except httpx.ConnectError:
        result.warnings.append("The website could not be reached.")
        result.risk_adjustment += 0.10
        return result
    except httpx.ConnectTimeout:
        result.warnings.append("The website timed out during connection.")
        result.risk_adjustment += 0.12
        return result
    except httpx.TooManyRedirects:
        result.warnings.append("The website redirects too many times.")
        result.risk_adjustment += 0.18
        return result
    except httpx.HTTPError as exc:
        if "CERTIFICATE" in str(exc).upper() or "SSL" in str(exc).upper():
            result.tls_valid = False
            result.warnings.append("TLS certificate validation failed.")
            result.risk_adjustment += 0.22
        else:
            result.warnings.append("The website returned a network error during inspection.")
            result.risk_adjustment += 0.10
        return result

    result.reachable = True
    result.final_url = str(response.url)
    result.status_code = response.status_code
    result.redirect_count = len(response.history)
    result.content_type = response.headers.get("content-type", "")
    result.missing_security_headers = _security_headers(response.headers)

    final_parsed = urlparse(result.final_url)
    if final_parsed.scheme == "https":
        result.tls_valid = True
        result.tls_days_remaining = _tls_days_remaining(final_parsed.hostname or "")
        result.positives.append("The final page uses HTTPS with a valid certificate.")
    else:
        result.tls_valid = False
        result.warnings.append("The final page is not served over HTTPS.")
        result.risk_adjustment += 0.18

    if result.redirect_count:
        result.warnings.append(f"The link redirects {result.redirect_count} time(s) before landing.")
        result.risk_adjustment += min(0.04 * result.redirect_count, 0.16)

    if not _same_host(target, result.final_url):
        result.warnings.append("The link lands on a different domain after redirects.")
        result.risk_adjustment += 0.12

    if response.status_code >= 500:
        result.warnings.append("The server returned an error response.")
        result.risk_adjustment += 0.06
    elif response.status_code < 400:
        result.positives.append("The page responded successfully.")

    if result.missing_security_headers:
        result.warnings.append("Some common security headers are missing.")
        result.risk_adjustment += min(0.025 * len(result.missing_security_headers), 0.10)
    else:
        result.positives.append("Common security headers are present.")

    body = response.content[:MAX_BYTES]
    if "html" not in result.content_type.lower():
        result.warnings.append("The target did not return a normal HTML page.")
        result.risk_adjustment += 0.04
        return result

    soup = BeautifulSoup(body, "html.parser")
    title = soup.find("title")
    result.page_title = title.get_text(strip=True)[:160] if title else ""
    forms = soup.find_all("form")
    result.forms_count = len(forms)
    result.password_fields = len(soup.find_all("input", {"type": "password"}))
    result.scripts_count = len(soup.find_all("script"))

    for form in forms:
        action = form.get("action") or result.final_url
        action_url = urljoin(result.final_url, action)
        if not _same_host(result.final_url, action_url):
            result.external_form_actions += 1
        if urlparse(action_url).scheme != "https":
            result.insecure_form_actions += 1

    for link in soup.find_all("a", href=True):
        href = urljoin(result.final_url, link["href"])
        if not _same_host(result.final_url, href):
            result.external_links += 1

    for script in soup.find_all("script", src=True):
        src = urljoin(result.final_url, script["src"])
        if not _same_host(result.final_url, src):
            result.external_scripts += 1

    if result.password_fields:
        result.warnings.append("The page contains password input fields.")
        result.risk_adjustment += 0.10
    if result.external_form_actions:
        result.warnings.append("At least one form submits to a different domain.")
        result.risk_adjustment += 0.20
    if result.insecure_form_actions:
        result.warnings.append("At least one form submits over an insecure connection.")
        result.risk_adjustment += 0.18
    if result.external_scripts >= 12:
        result.warnings.append("The page loads many external scripts.")
        result.risk_adjustment += 0.07
    if result.forms_count == 0 and result.password_fields == 0:
        result.positives.append("No login or password form was detected in the fetched page.")

    result.risk_adjustment = max(-0.10, min(0.45, result.risk_adjustment))
    return result
