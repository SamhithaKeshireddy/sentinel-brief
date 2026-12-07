"""Defang-aware Indicators of Compromise (IOC) extraction utilities."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from sentinel_brief.models import ExtractedIOCs

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"\bhttps?://[^\s<>\"'\]\)]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
    re.IGNORECASE,
)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

# Common file extensions or benign suffixes that regex can mistake for domains
IGNORED_TLDS_OR_EXTS = {
    "bin",
    "cfg",
    "conf",
    "css",
    "csv",
    "dll",
    "doc",
    "docx",
    "exe",
    "gif",
    "gz",
    "htm",
    "html",
    "ico",
    "ini",
    "iso",
    "jar",
    "jpeg",
    "jpg",
    "js",
    "json",
    "lnk",
    "log",
    "md",
    "msi",
    "pdf",
    "php",
    "png",
    "ps1",
    "py",
    "rar",
    "sh",
    "svg",
    "tar",
    "txt",
    "xml",
    "yaml",
    "yml",
    "zip",
}

IGNORED_IPV4 = {
    "0.0.0.0",
    "127.0.0.1",
    "255.255.255.255",
}


def refang_text(text: str) -> str:
    """Convert common defanged IOC notations back to canonical syntax."""
    normalized = text
    normalized = re.sub(r"hxxps", "https", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"hxxp", "http", normalized, flags=re.IGNORECASE)
    normalized = normalized.replace("[:]", ":")
    normalized = normalized.replace("[.]", ".").replace("(.)", ".")
    normalized = normalized.replace("[dot]", ".").replace("(dot)", ".")
    normalized = normalized.replace("[/]", "/")
    return normalized


def _is_valid_public_or_doc_ip(ip_str: str) -> bool:
    if ip_str in IGNORED_IPV4:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Exclude loopback/unspecified/multicast while keeping RFC5737 doc IPs & public IPs
    return not (ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast)


def extract_iocs(text: str, source_url: str = "") -> ExtractedIOCs:
    """Extract and deduplicate CVEs, IPs, URLs, domains, and file hashes."""
    cleaned = refang_text(text)

    cves = sorted({match.upper() for match in CVE_RE.findall(cleaned)})

    ipv4 = sorted(
        {ip for ip in IPV4_RE.findall(cleaned) if _is_valid_public_or_doc_ip(ip)}
    )

    urls = sorted(
        {
            u.rstrip(".,;:!?)\"'")
            for u in URL_RE.findall(cleaned)
            if not source_url or u.rstrip(".,;:!?)\"'") != source_url
        }
    )

    source_host = urlparse(source_url).netloc.lower() if source_url else ""
    url_hosts = {urlparse(u).netloc.lower().split(":")[0] for u in urls}

    domains_set = set()
    for candidate in DOMAIN_RE.findall(cleaned):
        domain = candidate.lower().rstrip(".")
        tld = domain.rsplit(".", 1)[-1]
        if tld in IGNORED_TLDS_OR_EXTS:
            continue
        if domain == source_host:
            continue
        domains_set.add(domain)
    domains_set.update(h for h in url_hosts if h and h != source_host)

    sha256 = sorted({h.lower() for h in SHA256_RE.findall(cleaned)})
    sha1 = sorted({h.lower() for h in SHA1_RE.findall(cleaned)})
    md5 = sorted({h.lower() for h in MD5_RE.findall(cleaned)})

    return ExtractedIOCs(
        cves=cves,
        ipv4=ipv4,
        domains=sorted(domains_set),
        urls=urls,
        md5=md5,
        sha1=sha1,
        sha256=sha256,
    )
