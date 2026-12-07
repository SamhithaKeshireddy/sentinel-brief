# 🛡️ SentinelBrief — Autonomous Cyber Threat Intelligence Agent

**SentinelBrief** is an end-to-end Cyber Threat Intelligence (CTI) pipeline and AI analyst agent that ingests live cybersecurity news and vulnerability advisories, extracts and refangs Indicators of Compromise (IOCs), scores risk against your organization's tech stack, maps behaviors to **MITRE ATT&CK**, drafts starter **Sigma** detection rules, and provides an interactive **Streamlit** dashboard and **CLI**.

> Built to demonstrate practical **Security Engineering + Threat Intelligence + Agentic AI** skills—works both with the **Gemini API** and in **100% deterministic offline mode** (no API key required to run tests or demos).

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

- **Multi-Source Threat Ingestion:** Pulls security news RSS (The Hacker News, BleepingComputer, CISA Advisories, Krebs on Security) plus **CISA KEV** (Known Exploited Vulnerabilities JSON feed), plus a built-in offline demo dataset.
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

### 5. Use as an Antigravity MCP App Plugin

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
├── .github/workflows/ci.yml      # GitHub Actions CI running pytest
├── config/
│   ├── feeds.yaml                # RSS feeds & CISA KEV configuration
│   └── watchlist.yaml            # Organization tech stack & high-priority terms
├── data/
│   └── sample_articles.json      # Offline CTI samples for demos & testing
├── reports/                      # Generated Markdown daily CTI briefs
├── src/sentinel_brief/
│   ├── analyst.py                # Gemini API & deterministic CTI analyst + Q&A
│   ├── cli.py                    # Rich CLI entrypoint
│   ├── config.py                 # Settings & YAML config loader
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
