# SentinelBrief

[![CI](https://github.com/SamhithaKeshireddy/sentinel-brief/actions/workflows/ci.yml/badge.svg)](https://github.com/SamhithaKeshireddy/sentinel-brief/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

SentinelBrief is a local-first cyber threat intelligence (CTI) pipeline that collects security advisories and vulnerability feeds, deduplicates overlapping coverage across outlets, extracts defanged Indicators of Compromise (IOCs), scores alerts against a configurable tech-stack watchlist, and generates structured summaries and starter Sigma detection rules.

It works in two modes:
- **Deterministic mode (default):** Runs fully offline with regex IOC extraction, heuristic MITRE ATT&CK mapping, and template Sigma rules. No API key is required to clone, run demos, or execute the test suite.
- **Gemini API mode:** Uses `google-genai` (`gemini-4-hydrogen` via the Interactions API) with JSON schema enforcement for executive summaries, MITRE ATT&CK attribution, and grounded Q&A.

---

## Architecture

```mermaid
flowchart LR
    A["RSS Feeds & CISA KEV"] --> B["Ingestion & Cross-Source Dedup"]
    B --> C["Defang-Aware IOC Extractor"]
    C --> D["Watchlist Risk Scorer"]
    D --> E{"GEMINI_API_KEY set?"}
    E -- Yes --> F["Gemini Interactions API\n(Structured Brief + MITRE + Sigma)"]
    E -- No --> G["Deterministic Fallback\n(Heuristics + MITRE + Sigma)"]
    F --> H["SQLite Store"]
    G --> H
    H --> I["Markdown Daily Brief"]
    H --> J["CLI / Streamlit / Extension / MCP App"]
```

---

## Features

- **Multi-source ingestion & deduplication:** Fetches security RSS feeds (The Hacker News, BleepingComputer, SANS ISC, Microsoft MSRC, Krebs on Security) and the CISA Known Exploited Vulnerabilities (KEV) catalog. Strips URL tracking parameters (`utm_*`, `fbclid`, `gclid`) and merges cross-outlet duplicates sharing a CVE or high headline token similarity.
- **Defang-aware IOC extraction:** Normalizes `hxxps[:]//`, `[.]`, and `(.)` notation and extracts deduplicated CVEs, IPv4 addresses (filtering loopback/unspecified/multicast ranges), domains, URLs, MD5, SHA1, and SHA256 hashes.
- **Tech-stack watchlist scoring:** Scores each item (`0-100` / `Critical`, `High`, `Medium`, `Low`) using CISA KEV status, priority terms (`zero-day`, `ransomware`, `rce`), IOC presence, and matches against `config/watchlist.yaml`.
- **Detection & reporting outputs:** Generates starter YAML Sigma hunt rules from network/hash IOCs and exports dated Markdown threat briefs to `reports/`.
- **Four interfaces:**
  1. Rich CLI (`sentinel-brief`)
  2. Streamlit dashboard (`app.py`)
  3. Chrome / Edge Manifest V3 extension (`browser-extension/` + Starlette API)
  4. Antigravity MCP App plugin (`plugin/` + `sentinel_brief.mcp_app`)

---

## Quick Start

### 1. Clone and install

```bash
git clone https://github.com/SamhithaKeshireddy/sentinel-brief.git
cd sentinel-brief

python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### 2. Optional: enable Gemini API analysis

Copy `.env.example` to `.env` and set `GEMINI_API_KEY`:

```env
GEMINI_API_KEY=your_actual_key_here
GEMINI_MODEL=gemini-4-hydrogen
```

If `GEMINI_API_KEY` is unset, SentinelBrief runs in deterministic offline mode automatically.

### 3. CLI usage

```bash
# Run offline demo dataset (uses RFC 5737 documentation IPs and sample advisories)
sentinel-brief run --demo

# Fetch live RSS feeds and CISA KEV
sentinel-brief run

# Fetch live feeds and email any newly detected Critical threats
sentinel-brief run --notify

# Search stored briefs by CVE, IP, domain, or keyword
sentinel-brief search CVE-2025-24472

# Ask questions over stored threat intelligence
sentinel-brief ask "Which threats affect Fortinet or Active Directory?"

# Show database summary counts
sentinel-brief stats
```

### 4. Streamlit dashboard

```bash
streamlit run app.py
```

### 5. Chrome / Edge browser extension

1. *(Optional)* Start the local Starlette API so the extension serves full RSS, IOC, and Gemini data (without it, the extension falls back to querying CISA KEV directly):
   ```bash
   sentinel-brief-api
   ```
2. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
3. Click **Load unpacked** and select the `browser-extension/` directory.
4. Pin **SentinelBrief** to the toolbar to browse threats, filter by severity or CVE, and copy IOCs.

### 6. Antigravity MCP App plugin

1. Copy `plugin/` to `~/.gemini/config/plugins/sentinel-brief/`.
2. Copy `plugin/mcp_config.example.json` to `~/.gemini/config/plugins/sentinel-brief/mcp_config.json` and update the paths to your `.venv` Python binary and repo root.
3. Open **SentinelBrief** from the Antigravity sidebar or side-pane `+` menu.

### 7. Critical threat email alerts (Gmail, Outlook, or any SMTP)

SentinelBrief uses standard SMTP (`STARTTLS` / `SSL`), so anyone can plug in **Gmail**, **Outlook / Microsoft 365**, or a corporate mail relay in `.env`:

| Provider | `SMTP_HOST` | `SMTP_PORT` | Auth note |
| --- | --- | --- | --- |
| Gmail | `smtp.gmail.com` | `587` | Use a Google Account **App Password** |
| Outlook / M365 | `smtp.office365.com` | `587` | Use your Microsoft 365 / Outlook SMTP password or App Password |
| Custom SSL | your mail host | `465` | Set `SMTP_USE_SSL=true` |

Add `SMTP_USER`, `SMTP_PASSWORD`, and `ALERT_EMAIL_TO` (comma-separated) in `.env`, then run `sentinel-brief run --notify` (or add them as GitHub Repository Secrets for [daily_alert.yml](.github/workflows/daily_alert.yml)). Alerts are only sent for **newly analyzed** `Critical` threats to avoid repeat notifications.

---

## Design Decisions & Limitations

- **Deterministic parsing before LLM calls:** IOC extraction, risk scoring, and deduplication run deterministically in Python before any LLM request. This prevents LLM hallucinations on CVEs/IPs, keeps API costs low, and ensures core logic is unit-testable offline.
- **Cross-source deduplication tradeoff:** Merging relies on shared CVE identifiers and Jaccard token similarity (`>= 0.55`) on normalized titles. It catches duplicate CVE/incident reporting quickly without embeddings, though two articles covering the same campaign with completely different wording and no CVE in the headline will still appear separately.
- **SQLite storage over external databases:** SQLite keeps setup zero-config for local SOC/research use. For multi-user or high-volume deployment, `ThreatStorage` can be swapped for PostgreSQL + FTS or a vector index.
- **Safe test fixtures:** `data/sample_articles.json` intentionally uses `example.com` and RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) rather than live malicious infrastructure.
- **Generated Sigma rules are starting points:** Auto-generated rules use extracted domains, IPs, and hashes as selection filters and should be tuned against your SIEM/EDR field schema before production deployment.

---

## Testing & Linting

```bash
ruff check src tests app.py
pytest -v
```

---

## Project Structure

```text
sentinel-brief/
├── .github/workflows/ci.yml      # GitHub Actions CI (ruff + pytest)
├── browser-extension/            # Chrome & Edge Manifest V3 popup extension
├── config/
│   ├── feeds.yaml                # RSS feeds & CISA KEV configuration
│   └── watchlist.yaml            # Tech stack & priority keyword watchlist
├── data/
│   └── sample_articles.json      # Offline test/demo fixtures
├── plugin/                       # Antigravity MCP App plugin manifest, icon & skill
├── reports/                      # Generated Markdown CTI briefs
├── src/sentinel_brief/
│   ├── analyst.py                # Gemini 4 Interactions API & deterministic fallback
│   ├── api.py                    # Starlette/Uvicorn REST API for browser extension
│   ├── cli.py                    # Rich CLI entrypoint
│   ├── config.py                 # Settings & YAML config loader
│   ├── dedup.py                  # URL normalization & cross-source deduplication
│   ├── exporter.py               # Markdown CTI report generator
│   ├── ingest.py                 # RSS & CISA KEV ingestion
│   ├── ioc_extractor.py          # Defang-aware IOC parser
│   ├── mcp_app.py                # MCP App server & resource provider
│   ├── models.py                 # Pydantic data models
│   ├── pipeline.py               # End-to-end orchestration pipeline
│   ├── scorer.py                 # Watchlist & severity scorer
│   ├── storage.py                # SQLite persistence & search
│   └── ui/                       # Self-contained MCP App HTML & ext-apps bundle
├── tests/                        # Unit & integration tests
├── app.py                        # Streamlit web dashboard
└── pyproject.toml
```

---

## Planned Improvements

- [ ] VirusTotal, AlienVault OTX, and AbuseIPDB IOC reputation enrichment
- [ ] STIX 2.1 bundle export
- [ ] Slack / Discord / Microsoft Teams webhook alerts for `Critical` matches

---

## License

MIT
