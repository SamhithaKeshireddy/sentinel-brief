# 🛡️ SentinelBrief — Autonomous Cyber Threat Intelligence Agent

[![CI](https://github.com/SamhithaKeshireddy/sentinel-brief/actions/workflows/ci.yml/badge.svg)](https://github.com/SamhithaKeshireddy/sentinel-brief/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**SentinelBrief** is an end-to-end Cyber Threat Intelligence (CTI) pipeline and AI analyst agent that ingests live cybersecurity news and vulnerability advisories, deduplicates stories across outlets, extracts and refangs Indicators of Compromise (IOCs), scores risk against your organization's tech stack, maps behaviors to **MITRE ATT&CK**, drafts starter **Sigma** detection rules, and ships with **4 ready-to-use interfaces**:
1. **Rich CLI** (`sentinel-brief`)
2. **Streamlit Web Dashboard** (`app.py`)
3. **Chrome / Edge Browser Extension** (`browser-extension/` + local Starlette API)
4. **Antigravity MCP App Plugin** (`plugin/` + `sentinel_brief.mcp_app`)

> Built to demonstrate practical **Security Engineering + Threat Intelligence + Agentic AI** skills—works both with the **Gemini 4 API** and in **100% deterministic offline mode** (no API key required to run tests or demos).

---

## Architecture

```mermaid
flowchart LR
    A["RSS Feeds & CISA KEV"] --> B["Ingestion & Deduplication"]
    B --> C["Defang-Aware IOC Extractor"]
    C --> D["Watchlist Risk Scorer"]
    D --> E{"GEMINI_API_KEY set?"}
    E -- Yes --> F["Gemini CTI Analyst\n(Structured Brief + MITRE + Sigma)"]
    E -- No --> G["Deterministic Analyst\n(Heuristics + MITRE + Sigma)"]
    F --> H["SQLite Threat Store"]
    G --> H
    H --> I["Markdown Daily Brief"]
    H --> J["CLI & Streamlit Dashboard + Q&A"]
```

---

## Key Features

- **Multi-Source Threat Ingestion & Cross-Source Deduplication:** Pulls security news RSS (The Hacker News, BleepingComputer, CISA Advisories, Krebs on Security) plus **CISA KEV** (Known Exploited Vulnerabilities JSON feed), normalizes tracking URLs, and merges duplicate stories covering the same CVE or incident across outlets.
- **Defang-Aware IOC Extraction:** Refangs `hxxps[:]//` and `[.]` notation and extracts deduplicated **CVEs, IPv4 addresses, domains, URLs, MD5, SHA1, and SHA256** hashes.
- **Tech-Stack Watchlist Scoring:** Scores threats (`0–100` / `Critical`, `High`, `Medium`, `Low`) based on CISA KEV status, priority keywords (e.g., `zero-day`, `ransomware`, `rce`), and matches against `config/watchlist.yaml`.
- **AI Threat Analyst + Deterministic Fallback:** Uses Google's `google-genai` SDK (`gemini-4-hydrogen` via the Interactions API) with structured JSON schema output for executive CTI briefs, MITRE ATT&CK mapping, remediations, and grounded Q&A—automatically falling back to a rule-based security engine when offline.
- **Starter Sigma Detection Rules:** Automatically generates YAML Sigma hunt rules from extracted network and file-hash IOCs.
- **Interactive Dashboard & CLI:** Browse filtered briefs, explore extracted IOCs in a table, ask natural-language questions over collected intelligence, and export dated Markdown reports.

---

## Quick Start

### 1. Clone & Install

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

### 2. (Optional) Configure Gemini API

Copy `.env.example` to `.env` and add your Gemini API key:

```env
GEMINI_API_KEY=your_actual_key_here
GEMINI_MODEL=gemini-4-hydrogen
```

*(If `GEMINI_API_KEY` is omitted, SentinelBrief runs in deterministic offline mode automatically.)*

### 3. Run the CLI

```bash
# Run offline demo pipeline (safe for testing without network or API key)
sentinel-brief run --demo

# Run live RSS + CISA KEV ingestion
sentinel-brief run

# Search stored briefs by CVE, IP, domain, or keyword
sentinel-brief search CVE-2025-24472

# Ask the analyst a question over collected intelligence
sentinel-brief ask "Which threats affect Fortinet or Active Directory?"

# View database statistics
sentinel-brief stats
```

### 4. Launch the Streamlit Dashboard

```bash
streamlit run app.py
```

### 5. Install as a Chrome / Edge Browser Extension

Anyone cloning this repo can add **SentinelBrief** directly to Chrome or Edge:

1. Start the lightweight local API server (optional — without it, the extension automatically runs in **Standalone Mode** fetching live CISA KEV directly):
   ```bash
   sentinel-brief-api
   ```
2. Open `chrome://extensions` (or `edge://extensions`) and enable **Developer mode**.
3. Click **Load unpacked** and select the `browser-extension/` folder from this repo.
4. Pin **SentinelBrief** to your browser toolbar and click it to view live threats, filter by severity/CVE, and copy IOCs.

### 6. Use as an Antigravity MCP App Plugin

SentinelBrief ships with an Antigravity plugin bundle in [`plugin/`](plugin/) and an MCP App server (`sentinel_brief.mcp_app`) exposing `open_threat_intel` with sidebar (`global`) and side-pane (`aux_pane`) entrypoints:

1. Copy `plugin/` to `~/.gemini/config/plugins/sentinel-brief/`.
2. Copy `plugin/mcp_config.example.json` to `~/.gemini/config/plugins/sentinel-brief/mcp_config.json` and set the absolute path to your `.venv` Python executable and repo root.
3. Click **SentinelBrief** in the Antigravity sidebar or side-pane `+` menu to browse live news, filter IOCs, copy Sigma rules, and query the analyst.

---

## Running Tests

```bash
pytest -v
```

---

## Project Structure

```text
sentinel-brief/
├── .github/workflows/ci.yml      # GitHub Actions CI running ruff & pytest
├── browser-extension/            # Chrome & Edge Manifest V3 popup extension
├── config/
│   ├── feeds.yaml                # RSS feeds & CISA KEV configuration
│   └── watchlist.yaml            # Organization tech stack & high-priority terms
├── data/
│   └── sample_articles.json      # Offline CTI samples for demos & testing
├── reports/                      # Generated Markdown daily CTI briefs
├── src/sentinel_brief/
│   ├── analyst.py                # Gemini 4 Interactions API & deterministic CTI analyst + Q&A
│   ├── api.py                    # Starlette/Uvicorn REST API for browser extension
│   ├── cli.py                    # Rich CLI entrypoint
│   ├── config.py                 # Settings & YAML config loader
│   ├── dedup.py                  # URL normalization & cross-source story deduplication
│   ├── exporter.py               # Markdown CTI brief generator
│   ├── ingest.py                 # RSS + CISA KEV ingestion
│   ├── ioc_extractor.py          # Defang-aware IOC parser
│   ├── mcp_app.py                # MCP App server & interactive plugin UI backend
│   ├── models.py                 # Pydantic schemas
│   ├── pipeline.py               # End-to-end orchestration
│   ├── scorer.py                 # Risk & watchlist scorer
│   ├── storage.py                # SQLite persistence & search
│   └── ui/                       # Self-contained MCP App HTML & ext-apps bundle
├── plugin/                       # Antigravity plugin manifest, icon, skill & MCP config template
├── tests/                        # Unit & integration tests
├── app.py                        # Streamlit web dashboard
└── pyproject.toml
```

---

## Future Roadmap

- [ ] Enrichment integrations (VirusTotal, AlienVault OTX, AbuseIPDB)
- [ ] STIX 2.1 bundle export
- [ ] Scheduled Slack / Discord / Teams webhook alerts for `Critical` matches

---

## License

MIT
