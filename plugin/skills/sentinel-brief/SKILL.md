---
name: sentinel-brief
description: Open and interact with the SentinelBrief Cyber Threat Intelligence MCP App (live cybersecurity news, CISA KEV advisories, IOCs, MITRE ATT&CK mappings, and Sigma rules).
---

# SentinelBrief Plugin Skill

Use the `open_threat_intel` MCP tool whenever the user asks to view cybersecurity news, threat intelligence briefs, CISA KEV vulnerabilities, IOCs, or to open SentinelBrief.

- Call `open_threat_intel()` with no arguments to open the interactive UI with the latest stored intelligence.
- Pass `refresh=True` when the user explicitly asks to fetch fresh/live feeds.
- Pass `query="<term>"` when the user asks about a specific CVE, vendor, malware family, or indicator.
