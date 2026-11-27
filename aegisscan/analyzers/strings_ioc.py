"""Fast bounded string & IOC extractor with mandatory defanging for analyst safety."""

from __future__ import annotations

import ipaddress
import re

from ..config import SafetyLimits
from ..models import ExtractedIOC
from ..safety import defang_ip, defang_url

URL_RE = re.compile(rb"(?:https?|ftp)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,200}", re.IGNORECASE)
IPV4_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
REG_RUN_RE = re.compile(
    rb"(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[A-Za-z0-9_\\ -]{4,140}",
    re.IGNORECASE,
)
BTC_WALLET_RE = re.compile(rb"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_WALLET_RE = re.compile(rb"\b0x[a-fA-F0-9]{40}\b")
WEBHOOK_RE = re.compile(
    rb"https?://(?:discord(?:app)?\.com/api/webhooks/[^\s\"'<>]{10,160}|api\.telegram\.org/bot[^\s\"'<>]{10,160})",
    re.IGNORECASE,
)

# Common benign schema/doc/certificate namespaces excluded from noisy IOC extraction
BENIGN_URL_HOSTS = (
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "www.w3.org",
    "purl.org",
    "ns.adobe.com",
    "xml.org",
    "crl.microsoft.com",
    "ocsp.digicert.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "cacerts.digicert.com",
    "timestamp.digicert.com",
    "www.microsoft.com/pki",
    "www.microsoft.com/windows",
    "www.microsoft.com0",
    "microsoft.com/pkiops",
    "go.microsoft.com/fwlink",
    "winimage.com/zlibdll",
    "example.com",
    "localhost",
)


def _is_public_routable_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
        a, b, c, d = addr.packed
        # Skip version numbers masquerading as IPs (e.g. 0.0.0.1, 3.1.5.0, 5.1.0.0, 6.0.0.0)
        if a == 0 or (c == 0 and d == 0):
            return False
        if d == 0 and a < 32:
            return False
        if ip_str == "255.255.255.255":
            return False
        return addr.is_global and not (addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_reserved)
    except ValueError:
        return False


def _extract_utf16le_ascii_slice(data: bytes, max_out: int = 262144) -> bytes:
    """Fast extraction of printable UTF-16LE ASCII runs (common in Windows PE binaries)."""
    # Match sequences of >=6 UTF-16LE ASCII chars
    matches = re.findall(rb"(?:[\x20-\x7e]\x00){6,200}", data[:2 * 1024 * 1024])
    if not matches:
        return b""
    out = bytearray()
    for m in matches:
        decoded = m[::2]
        out.extend(decoded)
        out.append(10)
        if len(out) >= max_out:
            break
    return bytes(out)


def extract_iocs_from_bytes(
    data: bytes,
    max_iocs: int = SafetyLimits.MAX_IOCS_PER_FILE,
    url_context: str = "embedded_url",
) -> list[ExtractedIOC]:
    """Extract and defang URLs, public IPs, webhooks, registry persistence keys, and wallets."""
    if not data:
        return []

    sample = data[: SafetyLimits.MAX_STRINGS_SCAN_BYTES]
    combined = sample + b"\n" + _extract_utf16le_ascii_slice(sample)

    iocs: list[ExtractedIOC] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, val: str, ctx: str) -> None:
        if len(iocs) >= max_iocs:
            return
        key = (ioc_type, val)
        if key not in seen:
            seen.add(key)
            iocs.append(ExtractedIOC(ioc_type=ioc_type, value_defanged=val, context=ctx))

    # 1. High-signal exfiltration webhooks first
    for m in WEBHOOK_RE.findall(combined):
        raw = m.decode("ascii", errors="ignore").rstrip(".,;'\")}]")
        _add("url", defang_url(raw), "exfiltration_webhook")

    # 2. General URLs (excluding noisy XML/cert namespaces)
    for m in URL_RE.findall(combined):
        raw = m.decode("ascii", errors="ignore").rstrip(".,;'\")}]")
        low = raw.lower()
        # Strip ASN.1 certificate trailing '0' tag artifact on bare root URLs (e.g., http://www.microsoft.com0)
        if re.match(r"^https?://[^/]+0$", low):
            continue
        if any(h in low for h in BENIGN_URL_HOSTS):
            continue
        _add("url", defang_url(raw), url_context)
        if len(iocs) >= max_iocs:
            return iocs

    # 3. Public routable IPv4 addresses
    for m in IPV4_RE.findall(combined):
        ip_str = m.decode("ascii", errors="ignore")
        if _is_public_routable_ip(ip_str):
            _add("ip", defang_ip(ip_str), "embedded_ipv4")
        if len(iocs) >= max_iocs:
            return iocs

    # 4. Windows Registry paths (persistence/security tampering)
    for m in REG_RUN_RE.findall(combined):
        reg = m.decode("ascii", errors="ignore")
        low = reg.lower()
        if any(k in low for k in ("\\run", "windows defender", "policies\\system", "services\\", "image file execution", "winlogon")):
            _add("registry", reg, "registry_reference")
        if len(iocs) >= max_iocs:
            return iocs

    # 5. Cryptocurrency wallets (only when file isn't random binary noise; require strict length)
    if len(sample) <= 2 * 1024 * 1024:
        for m in ETH_WALLET_RE.findall(combined):
            w = m.decode("ascii", errors="ignore")
            if w.lower() != "0x" + "0" * 40:
                _add("wallet", w, "ethereum_address")
        for m in BTC_WALLET_RE.findall(combined):
            w = m.decode("ascii", errors="ignore")
            if len(w) >= 32:
                _add("wallet", w, "bitcoin_address")

    return iocs
