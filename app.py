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
from sentinel_brief.events import fetch_live_webinars
from sentinel_brief.exporter import render_markdown_report
from sentinel_brief.models import ThreatBrief, ThreatCategory
from sentinel_brief.notifier import is_smtp_configured, send_critical_alert
from sentinel_brief.pipeline import run_pipeline
from sentinel_brief.storage import ThreatStorage

CATEGORY_SECTIONS: list[tuple[ThreatCategory, str, str]] = [
    (
        ThreatCategory.RANSOMWARE,
        "🔒 Ransomware & Extortion",
        "Active ransomware campaigns, extortion actors, and KEV entries with known ransomware use.",
    ),
    (
        ThreatCategory.BYPASS,
        "🔓 Auth Bypass & Privilege Escalation",
        "Authentication bypasses, authorization flaws, and privilege escalation advisories.",
    ),
    (
        ThreatCategory.DATA_EXPOSURE,
        "📂 Data Exposure & Info-Stealers",
        "Data leaks, credential harvesting, exfiltration, and injection-driven data exposure.",
    ),
    (
        ThreatCategory.PHISHING,
        "🎣 Phishing & Social Engineering",
        "Spearphishing, business email compromise (BEC), credential lures, and social engineering.",
    ),
    (
        ThreatCategory.AI_SECURITY,
        "🤖 AI Security & LLM Threats",
        "Prompt injection, LLM/agent vulnerabilities, deepfakes, and AI security advisories.",
    ),
    (
        ThreatCategory.RCE_EXPLOIT,
        "💥 Remote Code Execution & Zero-Days",
        "RCE vulnerabilities, memory corruption flaws, and actively exploited zero-days.",
    ),
    (
        ThreatCategory.MALWARE_SUPPLY_CHAIN,
        "🕸️ Malware & Supply Chain",
        "Package typosquatting, trojans, backdoors, botnets, and supply chain compromises.",
    ),
    (
        ThreatCategory.GENERAL,
        "📋 General Security Advisories",
        "Other cybersecurity updates and vendor advisories.",
    ),
]

SEV_BADGE = {
    "Critical": "🔴 CRITICAL",
    "High": "🟠 HIGH",
    "Medium": "🟡 MEDIUM",
    "Low": "🟢 LOW",
}


def render_brief_card(brief: ThreatBrief, expand_default: bool = False) -> None:
    """Render a single expandable ThreatBrief card."""
    also = f" (+{len(brief.also_reported_by)} sources)" if brief.also_reported_by else ""
    label = (
        f"{SEV_BADGE.get(brief.severity.value, brief.severity.value)} "
        f"[{brief.risk_score}/100] — {brief.title}{also}"
    )
    with st.expander(label, expanded=expand_default):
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
            st.markdown(f"**Category:** `{brief.threat_category.value if brief.threat_category else 'General Advisory'}`")
            st.markdown(f"**Source:** {brief.source}")
            if brief.also_reported_by:
                st.markdown(f"**Also Reported By:** {', '.join(brief.also_reported_by)}")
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


st.set_page_config(
    page_title="SentinelBrief | Threat Intelligence Agent",
    page_icon="🛡️",
    layout="wide",
)

settings = load_settings()
storage = ThreatStorage(settings.db_path)

st.title("🛡️ SentinelBrief — Cyber Threat Intelligence Agent")
st.caption(
    "Automated RSS & CISA KEV ingestion, cross-source deduplication, defang-aware IOC extraction, "
    "MITRE ATT&CK mapping, and Sigma rule generation."
)

with st.sidebar:
    st.header("Ingestion & Controls")
    ai_status = (
        f"Gemini API (`{settings.gemini_model}`)"
        if settings.gemini_api_key
        else "Deterministic Offline Mode (no GEMINI_API_KEY)"
    )
    st.info(f"**Analysis Engine:** {ai_status}")

    notify_on_run = st.checkbox(
        "Email new Critical alerts on Run",
        value=False,
        disabled=not is_smtp_configured(settings),
        help="Configure SMTP_HOST, SMTP_USER, SMTP_PASSWORD, and ALERT_EMAIL_TO in .env",
    )

    col1, col2 = st.columns(2)
    with col1:
        if st.button("▶ Run Live Feeds", use_container_width=True):
            with st.spinner("Fetching live RSS feeds & CISA KEV..."):
                res = run_pipeline(
                    settings=settings,
                    use_demo=False,
                    per_feed_limit=5,
                    notify=notify_on_run,
                )
            st.success(
                f"Fetched {res.fetched} | New: {res.newly_analyzed} | Merged: {res.merged_duplicates}"
            )
            if res.notify_status:
                st.info(res.notify_status)
            if res.errors:
                st.warning("Some feeds failed: " + "; ".join(res.errors))
    with col2:
        if st.button("🧪 Load Demo CTI", use_container_width=True):
            with st.spinner("Analyzing offline CTI samples..."):
                res = run_pipeline(settings=settings, use_demo=True)
            st.success(f"Loaded {res.fetched} | New: {res.newly_analyzed}")

    if st.button("📧 Email Current Criticals", use_container_width=True):
        sent, msg = send_critical_alert(storage.list_briefs(limit=200), settings)
        if sent > 0:
            st.success(msg)
        else:
            st.warning(msg)

    st.divider()
    st.subheader("Filters")
    severity_filter = st.multiselect(
        "Severity",
        options=["Critical", "High", "Medium", "Low"],
        default=["Critical", "High", "Medium", "Low"],
    )
    all_categories = [c.value for c, _, _ in CATEGORY_SECTIONS]
    category_filter = st.multiselect(
        "Threat Category",
        options=all_categories,
        default=all_categories,
    )
    search_query = st.text_input("Search CVE, IOC, or keyword", placeholder="e.g. CVE-2026 or Fortinet")

briefs = storage.search(search_query) if search_query else storage.list_briefs(limit=200)
filtered_briefs = [
    b
    for b in briefs
    if b.severity.value in severity_filter
    and (b.threat_category.value if b.threat_category else ThreatCategory.GENERAL.value)
    in category_filter
]
stats = storage.stats()

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Total Briefs", stats["total"])
m2.metric("Critical", stats["Critical"])
m3.metric("High", stats["High"])
m4.metric("Unique CVEs", stats["cves"])
m5.metric("Extracted IOCs", stats["iocs"])

tab_feed, tab_ai, tab_iocs, tab_events, tab_chat, tab_export = st.tabs(
    [
        "📰 Threat Briefs (By Category)",
        "🤖 AI Security",
        "🔎 IOC Explorer",
        "📅 Webinars & Events",
        "💬 Ask the Analyst",
        "📄 Export Report",
    ]
)

with tab_feed:
    if not filtered_briefs:
        st.info(
            "No briefs match your current filters. Click **Load Demo CTI** or **Run Live Feeds** in the sidebar."
        )
    else:
        grouped: dict[ThreatCategory, list[ThreatBrief]] = {cat: [] for cat, _, _ in CATEGORY_SECTIONS}
        for b in filtered_briefs:
            cat = b.threat_category or ThreatCategory.GENERAL
            grouped.setdefault(cat, []).append(b)

        view_mode = st.radio(
            "View Layout",
            options=["All Category Sections", "Single Category Focus"],
            horizontal=True,
            label_visibility="collapsed",
        )

        # Category count summary strip
        non_empty_sections = [(c, title, desc) for c, title, desc in CATEGORY_SECTIONS if grouped[c]]
        if view_mode == "All Category Sections":
            for cat, section_title, section_desc in non_empty_sections:
                items = grouped[cat]
                st.subheader(f"{section_title} ({len(items)})")
                st.caption(section_desc)
                for idx, brief in enumerate(items):
                    render_brief_card(brief, expand_default=(idx == 0 and brief.severity.value == "Critical"))
                st.divider()
        else:
            section_labels = {f"{title} ({len(grouped[c])})": c for c, title, _ in non_empty_sections}
            selected_label = st.selectbox("Choose Threat Category", options=list(section_labels.keys()))
            selected_cat = section_labels[selected_label]
            for idx, brief in enumerate(grouped[selected_cat]):
                render_brief_card(brief, expand_default=(idx == 0))

with tab_ai:
    st.subheader("🤖 AI Security & LLM Threats")
    st.caption(
        "Dedicated view for prompt injection, agentic/MCP risks, AI-assisted attacks, "
        "model vulnerabilities, and cloud AI security research (Wiz, Snyk, Unit 42, Hacker News)."
    )
    ai_briefs = [
        b
        for b in briefs
        if b.threat_category == ThreatCategory.AI_SECURITY
        or any(
            kw in f"{b.title} {b.summary}".lower()
            for kw in ("ai ", "llm", "prompt injection", "chatgpt", "openai", "claude", "gemini", "copilot", "deepfake", "agentic")
        )
    ]
    if not ai_briefs:
        st.info(
            "No AI security articles stored yet. Click **▶ Run Live Feeds** in the sidebar to pull "
            "the latest articles from Wiz, Snyk, Palo Alto Unit 42, and security news feeds."
        )
    else:
        for idx, brief in enumerate(ai_briefs):
            render_brief_card(brief, expand_default=(idx == 0))

with tab_iocs:
    rows = []
    for b in filtered_briefs:
        cat_name = b.threat_category.value if b.threat_category else ThreatCategory.GENERAL.value
        for cve in b.iocs.cves:
            rows.append({"Type": "CVE", "Indicator": cve, "Category": cat_name, "Severity": b.severity.value, "Source": b.source})
        for ip in b.iocs.ipv4:
            rows.append({"Type": "IPv4", "Indicator": ip, "Category": cat_name, "Severity": b.severity.value, "Source": b.source})
        for dom in b.iocs.domains:
            rows.append({"Type": "Domain", "Indicator": dom, "Category": cat_name, "Severity": b.severity.value, "Source": b.source})
        for h in b.iocs.sha256:
            rows.append({"Type": "SHA256", "Indicator": h, "Category": cat_name, "Severity": b.severity.value, "Source": b.source})
        for h in b.iocs.md5:
            rows.append({"Type": "MD5", "Indicator": h, "Category": cat_name, "Severity": b.severity.value, "Source": b.source})

    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True)
    else:
        st.info("No IOCs extracted yet.")

with tab_events:
    st.subheader("📅 Upcoming Cybersecurity Webinars & Events")
    st.caption(
        "Live upcoming sessions parsed from vendor event pages plus featured webinars and "
        "official portals from top cybersecurity product companies."
    )
    if st.button("🔄 Fetch Live Upcoming Webinars", key="btn_live_webinars"):
        with st.spinner("Fetching live upcoming webinars..."):
            live_events, err = fetch_live_webinars()
        st.session_state["live_webinars"] = live_events
        if err:
            st.warning(err)
        else:
            st.success(f"Loaded {len(live_events)} live upcoming webinar(s).")

    live_events = st.session_state.get("live_webinars", [])
    if live_events:
        st.markdown("#### Live Upcoming Webinars (Fetched)")
        for ev in live_events:
            with st.container(border=True):
                c_l, c_r = st.columns([3, 1])
                with c_l:
                    st.markdown(f"**{ev.title}**")
                    st.caption(f"{ev.organization} · {ev.date_str} · {ev.event_format} ({ev.region})")
                with c_r:
                    st.link_button("Register ↗", ev.url, use_container_width=True)

    if settings.featured_webinars:
        st.markdown("#### Scheduled Webinars (Wiz & SANS)")
        for fw in settings.featured_webinars:
            with st.container(border=True):
                c_l, c_r = st.columns([3, 1])
                with c_l:
                    st.markdown(f"**{fw.title}**")
                    st.caption(f"{fw.organization} · {fw.date_str} — {fw.focus}")
                with c_r:
                    st.link_button("View Event ↗", fw.url, use_container_width=True)

    if settings.webinar_hubs:
        st.markdown("#### Top Product Company Webinar Portals")
        hub_kind = st.radio(
            "Filter by Organization Type",
            options=["All", "Product Company", "Training & Community"],
            horizontal=True,
        )
        hubs = [
            h
            for h in settings.webinar_hubs
            if hub_kind == "All" or h.kind == hub_kind
        ]
        for hub in hubs:
            with st.container(border=True):
                c_left, c_right = st.columns([3, 1])
                with c_left:
                    st.markdown(f"**{hub.name}** (`{hub.organization}` · {hub.kind})")
                    st.caption(hub.focus)
                with c_right:
                    st.link_button("Open Portal ↗", hub.url, use_container_width=True)

with tab_chat:
    st.markdown("Ask questions grounded in your collected threat intelligence database.")
    question = st.text_input(
        "Analyst Question",
        placeholder="Which ransomware or auth bypass threats require patching first?",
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
