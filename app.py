"""Streamlit Threat Intelligence Dashboard for SentinelBrief."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

# Allow running `streamlit run app.py` directly without editable install
SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from sentinel_brief.analyst import answer_threat_question
from sentinel_brief.config import load_settings
from sentinel_brief.exporter import render_markdown_report
from sentinel_brief.pipeline import run_pipeline
from sentinel_brief.storage import ThreatStorage

st.set_page_config(
    page_title="SentinelBrief | Threat Intelligence Agent",
    page_icon="🛡️",
    layout="wide",
)

settings = load_settings()
storage = ThreatStorage(settings.db_path)

st.title("🛡️ SentinelBrief — Cyber Threat Intelligence Agent")
st.caption(
    "Automated RSS & CISA KEV ingestion, defang-aware IOC extraction, MITRE ATT&CK mapping, "
    "Sigma hunt generation, and Gemini-powered CTI analysis."
)

with st.sidebar:
    st.header("Ingestion & Controls")
    ai_status = (
        f"Gemini API (`{settings.gemini_model}`)"
        if settings.gemini_api_key
        else "Deterministic Offline Mode (no GEMINI_API_KEY)"
    )
    st.info(f"**Analysis Engine:** {ai_status}")

    col1, col2 = st.columns(2)
    with col1:
        if st.button("▶ Run Live Feeds", use_container_width=True):
            with st.spinner("Fetching live RSS feeds & CISA KEV..."):
                res = run_pipeline(settings=settings, use_demo=False, per_feed_limit=5)
            st.success(f"Fetched {res.fetched} | New: {res.newly_analyzed}")
            if res.errors:
                st.warning("Some feeds failed: " + "; ".join(res.errors))
    with col2:
        if st.button("🧪 Load Demo CTI", use_container_width=True):
            with st.spinner("Analyzing offline CTI samples..."):
                res = run_pipeline(settings=settings, use_demo=True)
            st.success(f"Loaded {res.fetched} | New: {res.newly_analyzed}")

    st.divider()
    st.subheader("Filters")
    severity_filter = st.multiselect(
        "Severity",
        options=["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"],
    )
    search_query = st.text_input("Search CVE, IOC, or keyword", placeholder="e.g. CVE-2025 or Fortinet")

briefs = storage.search(search_query) if search_query else storage.list_briefs(limit=200)
filtered_briefs = [b for b in briefs if b.severity.value in severity_filter]
stats = storage.stats()

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Total Briefs", stats["total"])
m2.metric("Critical", stats["Critical"])
m3.metric("High", stats["High"])
m4.metric("Unique CVEs", stats["cves"])
m5.metric("Extracted IOCs", stats["iocs"])

tab_feed, tab_iocs, tab_chat, tab_export = st.tabs(
    ["📰 Threat Briefs", "🔎 IOC Explorer", "🤖 Ask the Analyst", "📄 Export Report"]
)

with tab_feed:
    if not filtered_briefs:
        st.info("No briefs match your current filters. Click **Load Demo CTI** or **Run Live Feeds** in the sidebar.")
    else:
        sev_badge = {
            "Critical": "🔴 CRITICAL",
            "High": "🟠 HIGH",
            "Medium": "🟡 MEDIUM",
            "Low": "🟢 LOW",
        }
        for brief in filtered_briefs:
            label = f"{sev_badge.get(brief.severity.value, brief.severity.value)} [{brief.risk_score}/100] — {brief.title}"
            with st.expander(label, expanded=(brief.severity.value == "Critical")):
                meta_l, meta_r = st.columns([2, 1])
                with meta_l:
                    st.markdown(f"**Summary:** {brief.summary}")
                    st.markdown(f"**Threat Actor / Malware:** `{brief.threat_actor_or_malware}`")
                    if brief.matched_watchlist:
                        st.markdown(
                            "**Matched Tech Stack:** "
                            + ", ".join(f"`{t}`" for t in brief.matched_watchlist)
                        )
                    if brief.mitre_techniques:
                        st.markdown(
                            "**MITRE ATT&CK:** "
                            + " | ".join(
                                f"`{t.technique_id}` {t.name} *({t.tactic})*"
                                for t in brief.mitre_techniques
                            )
                        )
                with meta_r:
                    st.markdown(f"**Source:** {brief.source}")
                    st.markdown(f"**Published:** {brief.published_at or 'N/A'}")
                    st.markdown(f"**Engine:** `{brief.analysis_mode}`")
                    st.markdown(f"[Open Source Advisory]({brief.url})")

                if brief.recommendations:
                    st.markdown("**Recommended Mitigations:**")
                    for rec in brief.recommendations:
                        st.markdown(f"- {rec}")

                if brief.iocs.total_count > 0:
                    st.markdown("**Extracted Indicators of Compromise (IOCs):**")
                    st.json(brief.iocs.model_dump())

                if brief.sigma_rule:
                    st.markdown("**Starter Sigma Detection Rule:**")
                    st.code(brief.sigma_rule, language="yaml")

with tab_iocs:
    rows = []
    for b in filtered_briefs:
        for cve in b.iocs.cves:
            rows.append({"Type": "CVE", "Indicator": cve, "Severity": b.severity.value, "Source": b.source})
        for ip in b.iocs.ipv4:
            rows.append({"Type": "IPv4", "Indicator": ip, "Severity": b.severity.value, "Source": b.source})
        for dom in b.iocs.domains:
            rows.append({"Type": "Domain", "Indicator": dom, "Severity": b.severity.value, "Source": b.source})
        for h in b.iocs.sha256:
            rows.append({"Type": "SHA256", "Indicator": h, "Severity": b.severity.value, "Source": b.source})
        for h in b.iocs.md5:
            rows.append({"Type": "MD5", "Indicator": h, "Severity": b.severity.value, "Source": b.source})

    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True)
    else:
        st.info("No IOCs extracted yet.")

with tab_chat:
    st.markdown("Ask questions grounded in your collected threat intelligence database.")
    question = st.text_input(
        "Analyst Question",
        placeholder="Which vulnerabilities affect Fortinet or Active Directory, and what should we patch first?",
    )
    if st.button("Ask SentinelBrief") and question.strip():
        with st.spinner("Querying threat database..."):
            answer = answer_threat_question(question.strip(), briefs, settings)
        st.markdown(answer)

with tab_export:
    md_text = render_markdown_report(filtered_briefs)
    st.download_button(
        label="⬇️ Download Daily CTI Brief (.md)",
        data=md_text,
        file_name="sentinel_daily_brief.md",
        mime="text/markdown",
    )
    st.markdown(md_text)
