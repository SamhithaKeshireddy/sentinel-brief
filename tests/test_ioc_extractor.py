"""Unit tests for defang-aware IOC extraction."""

from sentinel_brief.ioc_extractor import extract_iocs, refang_text


def test_refang_text_normalizes_defanged_indicators():
    raw = "Download from hxxps[:]//cdn[.]evil-domain[.]com/payload.bin and 198.51.100.10"
    assert refang_text(raw) == "Download from https://cdn.evil-domain.com/payload.bin and 198.51.100.10"


def test_extract_iocs_extracts_cves_ips_domains_urls_and_hashes():
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    text = (
        f"Active exploitation of cve-2025-24472 observed from 198.51.100.44 and "
        f"hxxps://c2[.]badactor-example[.]org/stage2.bin. "
        f"Ignore loopback 127.0.0.1. SHA256={sha256}, MD5={md5}."
    )
    iocs = extract_iocs(text, source_url="https://news.example.com/article")

    assert iocs.cves == ["CVE-2025-24472"]
    assert iocs.ipv4 == ["198.51.100.44"]
    assert "c2.badactor-example.org" in iocs.domains
    assert "news.example.com" not in iocs.domains
    assert "https://c2.badactor-example.org/stage2.bin" in iocs.urls
    assert iocs.sha256 == [sha256]
    assert iocs.md5 == [md5]
