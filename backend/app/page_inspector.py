from __future__ import annotations

import gzip
import ipaddress
import re
import socket
import ssl
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.parser import Parser
from typing import Dict, Iterable, List
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup


MAX_BYTES = 900_000
MAX_REDIRECTS = 5
TIMEOUT_SECONDS = 7.0
USER_AGENT = "LinkScopeTrustChecker/2.1"

SECURITY_HEADERS = {
    "strict-transport-security": "Strict-Transport-Security",
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
}

BRANDS = {
    "amazon": {"amazon.com", "amazon.co.uk"},
    "apple": {"apple.com"},
    "bankofamerica": {"bankofamerica.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "dhl": {"dhl.com"},
    "dropbox": {"dropbox.com"},
    "facebook": {"facebook.com", "fb.com"},
    "github": {"github.com"},
    "google": {"google.com"},
    "instagram": {"instagram.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "outlook.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com"},
    "stripe": {"stripe.com"},
    "wellsfargo": {"wellsfargo.com"},
}

CREDENTIAL_WORDS = {"password", "passwd", "pwd", "login", "signin", "email", "username", "user", "account"}
RISKY_CONTENT_TYPES = {
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/vnd.microsoft.portable-executable",
}


@dataclass
class FetchResult:
    url: str
    status_code: int
    headers: Dict[str, str]
    body: bytes
    ip_address: str
    tls_valid: bool | None = None
    tls_days_remaining: int | None = None


@dataclass
class InspectionResult:
    checked: bool = False
    reachable: bool = False
    blocked: bool = False
    final_url: str | None = None
    status_code: int | None = None
    redirect_count: int = 0
    redirect_chain: List[str] = field(default_factory=list)
    resolved_ip: str = ""
    content_type: str = ""
    content_length: int = 0
    page_title: str = ""
    tls_valid: bool | None = None
    tls_days_remaining: int | None = None
    forms_count: int = 0
    password_fields: int = 0
    credential_fields: int = 0
    hidden_inputs: int = 0
    external_form_actions: int = 0
    insecure_form_actions: int = 0
    external_links: int = 0
    scripts_count: int = 0
    external_scripts: int = 0
    iframes_count: int = 0
    meta_refresh: bool = False
    brand_mentions: List[str] = field(default_factory=list)
    brand_mismatch: bool = False
    missing_security_headers: List[str] = field(default_factory=list)
    risk_factors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    positives: List[str] = field(default_factory=list)
    risk_adjustment: float = 0.0

    def add_warning(self, message: str, adjustment: float, factor: str | None = None) -> None:
        if message not in self.warnings:
            self.warnings.append(message)
        if factor and factor not in self.risk_factors:
            self.risk_factors.append(factor)
        self.risk_adjustment += adjustment

    def add_positive(self, message: str) -> None:
        if message not in self.positives:
            self.positives.append(message)

    def to_dict(self) -> Dict[str, object]:
        return {
            "checked": self.checked,
            "reachable": self.reachable,
            "blocked": self.blocked,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "redirect_count": self.redirect_count,
            "redirect_chain": self.redirect_chain,
            "resolved_ip": self.resolved_ip,
            "content_type": self.content_type,
            "content_length": self.content_length,
            "page_title": self.page_title,
            "tls_valid": self.tls_valid,
            "tls_days_remaining": self.tls_days_remaining,
            "forms_count": self.forms_count,
            "password_fields": self.password_fields,
            "credential_fields": self.credential_fields,
            "hidden_inputs": self.hidden_inputs,
            "external_form_actions": self.external_form_actions,
            "insecure_form_actions": self.insecure_form_actions,
            "external_links": self.external_links,
            "scripts_count": self.scripts_count,
            "external_scripts": self.external_scripts,
            "iframes_count": self.iframes_count,
            "meta_refresh": self.meta_refresh,
            "brand_mentions": self.brand_mentions,
            "brand_mismatch": self.brand_mismatch,
            "missing_security_headers": self.missing_security_headers,
            "risk_factors": self.risk_factors,
            "risk_adjustment": round(max(-0.15, min(0.70, self.risk_adjustment)), 4),
        }


def inspect_url(url: str) -> InspectionResult:
    result = InspectionResult(checked=True)
    current_url = _normalize_target(url)

    for hop in range(MAX_REDIRECTS + 1):
        parsed = urlparse(current_url)
        if parsed.scheme not in {"http", "https"}:
            result.blocked = True
            result.add_warning("Only HTTP and HTTPS links can be checked.", 0.18, "unsupported_protocol")
            return _finalize(result)

        if not parsed.hostname:
            result.blocked = True
            result.add_warning("The URL does not contain a valid hostname.", 0.18, "invalid_hostname")
            return _finalize(result)

        try:
            fetch = _fetch_once(current_url)
        except BlockedTarget as exc:
            result.blocked = True
            result.add_warning(str(exc), 0.20, "blocked_network_target")
            return _finalize(result)
        except ssl.SSLError:
            result.tls_valid = False
            result.final_url = current_url
            result.add_warning("TLS certificate validation failed.", 0.24, "tls_validation_failed")
            return _finalize(result)
        except socket.timeout:
            result.final_url = current_url
            result.add_warning("The website timed out during inspection.", 0.14, "timeout")
            return _finalize(result)
        except OSError:
            result.final_url = current_url
            result.add_warning("The website could not be reached.", 0.12, "unreachable")
            return _finalize(result)

        _merge_fetch(result, fetch)

        location = fetch.headers.get("location")
        if fetch.status_code in {301, 302, 303, 307, 308} and location:
            if hop == MAX_REDIRECTS:
                result.add_warning("The website redirects too many times.", 0.22, "redirect_limit")
                return _finalize(result)
            next_url = urljoin(current_url, location)
            result.redirect_chain.append(next_url)
            result.redirect_count += 1
            if not _same_registrable_domain(current_url, next_url):
                result.add_warning("The link redirects to a different domain.", 0.13, "cross_domain_redirect")
            current_url = next_url
            continue

        break

    result.reachable = True
    _inspect_response(result, fetch)
    return _finalize(result)


class BlockedTarget(RuntimeError):
    pass


def _normalize_target(url: str) -> str:
    value = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = f"https://{value}"
    return value


def _fetch_once(url: str) -> FetchResult:
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    ip = _resolve_public_ip(hostname, port)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    raw_sock = socket.create_connection((ip, port), timeout=TIMEOUT_SECONDS)
    raw_sock.settimeout(TIMEOUT_SECONDS)
    tls_valid: bool | None = None
    tls_days: int | None = None

    try:
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(raw_sock, server_hostname=hostname)
            tls_valid = True
            tls_days = _certificate_days_remaining(sock)
        else:
            sock = raw_sock

        host_header = hostname if parsed.port is None else f"{hostname}:{port}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.4\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        )
        sock.sendall(request.encode("ascii", errors="ignore"))
        payload = _read_capped(sock)
    finally:
        try:
            sock.close()
        except UnboundLocalError:
            raw_sock.close()

    status_code, headers, body = _parse_http_response(payload)
    body = _decode_body(headers, body)
    return FetchResult(
        url=url,
        status_code=status_code,
        headers=headers,
        body=body[:MAX_BYTES],
        ip_address=ip,
        tls_valid=tls_valid,
        tls_days_remaining=tls_days,
    )


def _resolve_public_ip(hostname: str, port: int) -> str:
    if hostname.lower() in {"localhost", "0.0.0.0"} or hostname.lower().endswith((".local", ".internal", ".lan")):
        raise BlockedTarget("The target resolves to a private or local network address and was not fetched.")

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError("Host could not be resolved.") from exc

    public_ips: List[str] = []
    for info in infos:
        ip_text = info[4][0]
        ip = ipaddress.ip_address(ip_text)
        if _is_blocked_ip(ip):
            raise BlockedTarget("The target resolves to a private or local network address and was not fetched.")
        public_ips.append(ip_text)

    if not public_ips:
        raise BlockedTarget("The target resolves to a private or local network address and was not fetched.")
    return public_ips[0]


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _certificate_days_remaining(sock: ssl.SSLSocket) -> int | None:
    cert = sock.getpeercert()
    not_after = cert.get("notAfter")
    if not not_after:
        return None
    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return max((expires - datetime.now(timezone.utc)).days, 0)


def _read_capped(sock: socket.socket) -> bytes:
    chunks: List[bytes] = []
    total = 0
    while total < MAX_BYTES:
        chunk = sock.recv(min(16_384, MAX_BYTES - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _parse_http_response(payload: bytes) -> tuple[int, Dict[str, str], bytes]:
    header_bytes, _, body = payload.partition(b"\r\n\r\n")
    if not body:
        header_bytes, _, body = payload.partition(b"\n\n")
    header_text = header_bytes.decode("iso-8859-1", errors="replace")
    lines = header_text.splitlines()
    status_code = 0
    if lines:
        match = re.search(r"\s(\d{3})\s", f"{lines[0]} ")
        if match:
            status_code = int(match.group(1))
    headers = {key.lower(): value for key, value in Parser().parsestr("\n".join(lines[1:])).items()}
    return status_code, headers, body


def _decode_body(headers: Dict[str, str], body: bytes) -> bytes:
    encoding = headers.get("content-encoding", "").lower()
    try:
        if "gzip" in encoding:
            return gzip.decompress(body)
        if "deflate" in encoding:
            return zlib.decompress(body)
    except (OSError, zlib.error):
        return body
    return body


def _merge_fetch(result: InspectionResult, fetch: FetchResult) -> None:
    result.final_url = fetch.url
    result.status_code = fetch.status_code
    result.resolved_ip = fetch.ip_address
    result.content_type = fetch.headers.get("content-type", "")
    result.content_length = len(fetch.body)
    result.tls_valid = fetch.tls_valid
    result.tls_days_remaining = fetch.tls_days_remaining
    result.missing_security_headers = _security_headers(fetch.headers)


def _inspect_response(result: InspectionResult, fetch: FetchResult) -> None:
    parsed_final = urlparse(fetch.url)
    if parsed_final.scheme == "https" and fetch.tls_valid:
        result.add_positive("The final page uses HTTPS with a valid certificate.")
        if fetch.tls_days_remaining is not None and fetch.tls_days_remaining < 14:
            result.add_warning("The TLS certificate expires soon.", 0.05, "tls_expiring_soon")
    else:
        result.add_warning("The final page is not served over HTTPS.", 0.18, "no_https")

    if fetch.status_code >= 500:
        result.add_warning("The server returned an error response.", 0.06, "server_error")
    elif fetch.status_code in {401, 403}:
        result.add_warning("The page blocks normal inspection.", 0.04, "inspection_blocked")
    elif 200 <= fetch.status_code < 400:
        result.add_positive("The page responded successfully.")

    if result.missing_security_headers:
        result.add_warning("Some common security headers are missing.", min(0.02 * len(result.missing_security_headers), 0.09), "missing_security_headers")
    else:
        result.add_positive("Common security headers are present.")

    if _is_risky_content_type(result.content_type):
        result.add_warning("The target returns a potentially risky downloadable file type.", 0.20, "risky_download")

    if "html" not in result.content_type.lower() and "text/plain" not in result.content_type.lower():
        result.add_warning("The target did not return a normal HTML page.", 0.04, "non_html_response")
        return

    soup = BeautifulSoup(fetch.body, "html.parser")
    title = soup.find("title")
    result.page_title = title.get_text(" ", strip=True)[:160] if title else ""
    text_blob = " ".join([result.page_title, soup.get_text(" ", strip=True)[:12_000]]).lower()
    host = parsed_final.hostname or ""

    forms = soup.find_all("form")
    result.forms_count = len(forms)
    result.password_fields = len(soup.find_all("input", {"type": "password"}))
    result.hidden_inputs = len(soup.find_all("input", {"type": "hidden"}))
    result.credential_fields = _count_credential_fields(soup)
    result.scripts_count = len(soup.find_all("script"))
    result.iframes_count = len(soup.find_all("iframe"))
    result.meta_refresh = bool(soup.find("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)}))

    for form in forms:
        action = form.get("action") or fetch.url
        action_url = urljoin(fetch.url, action)
        if not _same_registrable_domain(fetch.url, action_url):
            result.external_form_actions += 1
        if urlparse(action_url).scheme != "https":
            result.insecure_form_actions += 1

    for link in soup.find_all("a", href=True):
        href = urljoin(fetch.url, link["href"])
        if not _same_registrable_domain(fetch.url, href):
            result.external_links += 1

    for script in soup.find_all("script", src=True):
        src = urljoin(fetch.url, script["src"])
        if not _same_registrable_domain(fetch.url, src):
            result.external_scripts += 1

    result.brand_mentions = _brand_mentions(text_blob)
    result.brand_mismatch = _brand_mismatch(host, result.brand_mentions)

    if result.password_fields:
        result.add_warning("The page contains password input fields.", 0.10, "password_fields")
    if result.credential_fields >= 2 and not result.password_fields:
        result.add_warning("The page asks for account-like information.", 0.06, "credential_fields")
    if result.external_form_actions:
        result.add_warning("At least one form submits to a different domain.", 0.22, "external_form_action")
    if result.insecure_form_actions:
        result.add_warning("At least one form submits over an insecure connection.", 0.18, "insecure_form_action")
    if result.hidden_inputs >= 8 and result.forms_count:
        result.add_warning("Forms contain many hidden fields.", 0.05, "many_hidden_fields")
    if result.iframes_count:
        result.add_warning("The page embeds iframe content.", 0.04, "iframes")
    if result.meta_refresh:
        result.add_warning("The page uses a meta refresh redirect.", 0.08, "meta_refresh")
    if result.external_scripts >= 12:
        result.add_warning("The page loads many external scripts.", 0.07, "many_external_scripts")
    if result.brand_mismatch:
        result.add_warning("The page mentions a major brand but is not hosted on that brand's normal domain.", 0.20, "brand_mismatch")
    if result.forms_count == 0 and result.password_fields == 0:
        result.add_positive("No login or password form was detected in the fetched page.")


def _security_headers(headers: Dict[str, str]) -> List[str]:
    return [label for key, label in SECURITY_HEADERS.items() if key not in headers]


def _same_registrable_domain(a: str, b: str) -> bool:
    return _registrable_domain(urlparse(a).hostname or "") == _registrable_domain(urlparse(b).hostname or "")


def _registrable_domain(hostname: str) -> str:
    parts = [part for part in hostname.lower().strip(".").split(".") if part]
    if len(parts) < 2:
        return hostname.lower()
    return ".".join(parts[-2:])


def _count_credential_fields(soup: BeautifulSoup) -> int:
    count = 0
    for element in soup.find_all("input"):
        haystack = " ".join(
            str(element.get(attr, "")) for attr in ("name", "id", "placeholder", "autocomplete", "aria-label", "type")
        ).lower()
        if any(word in haystack for word in CREDENTIAL_WORDS):
            count += 1
    return count


def _brand_mentions(text: str) -> List[str]:
    mentions = []
    for brand in BRANDS:
        if brand in text or brand.replace("of", " of ") in text:
            mentions.append(brand)
    return mentions


def _brand_mismatch(hostname: str, mentions: Iterable[str]) -> bool:
    domain = _registrable_domain(hostname)
    for brand in mentions:
        if domain not in BRANDS[brand]:
            return True
    return False


def _is_risky_content_type(content_type: str) -> bool:
    lowered = content_type.lower().split(";", 1)[0].strip()
    return lowered in RISKY_CONTENT_TYPES


def _finalize(result: InspectionResult) -> InspectionResult:
    result.risk_adjustment = max(-0.15, min(0.70, result.risk_adjustment))
    return result
