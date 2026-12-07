const LOCAL_API = "http://127.0.0.1:8765";
const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const el = (id) => document.getElementById(id);

let state = {
  mode: "local",
  briefs: [],
  stats: { total: 0, Critical: 0, High: 0, cves: 0 },
};

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showBanner(msg) {
  const b = el("banner");
  if (!msg) {
    b.classList.add("hidden");
    b.textContent = "";
    return;
  }
  b.textContent = msg;
  b.classList.remove("hidden");
}

async function fetchLocalBriefs() {
  const search = encodeURIComponent(el("searchInput").value.trim());
  const sev = encodeURIComponent(el("sevSelect").value);
  const resp = await fetch(`${LOCAL_API}/api/briefs?search=${search}&severity=${sev}`);
  if (!resp.ok) throw new Error(`API ${resp.status}`);
  return await resp.json();
}

async function fetchStandaloneCisaKev() {
  const resp = await fetch(CISA_KEV_URL);
  if (!resp.ok) throw new Error(`CISA KEV ${resp.status}`);
  const data = await resp.json();
  const vulns = (data.vulnerabilities || [])
    .slice()
    .sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || "")))
    .slice(0, 20);

  const briefs = vulns.map((v) => ({
    article_id: v.cveID,
    title: `${v.cveID}: ${v.vendorProject} ${v.product}`,
    url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
    source: "CISA KEV (Direct)",
    also_reported_by: [],
    published_at: v.dateAdded || "",
    severity: v.knownRansomwareCampaignUse === "Known" ? "Critical" : "High",
    risk_score: v.knownRansomwareCampaignUse === "Known" ? 90 : 75,
    summary: v.shortDescription || v.vulnerabilityName || "",
    iocs: { cves: [v.cveID] },
    mitre_techniques: [],
  }));

  return {
    briefs,
    stats: {
      total: briefs.length,
      Critical: briefs.filter((b) => b.severity === "Critical").length,
      High: briefs.filter((b) => b.severity === "High").length,
      cves: briefs.length,
    },
    engine: "Standalone CISA KEV",
  };
}

function render() {
  el("kTotal").textContent = state.stats.total ?? 0;
  el("kCrit").textContent = state.stats.Critical ?? 0;
  el("kHigh").textContent = state.stats.High ?? 0;
  el("kCves").textContent = state.stats.cves ?? 0;

  const q = el("searchInput").value.trim().toLowerCase();
  const sev = el("sevSelect").value;
  const cat = el("catSelect").value;

  const filtered = state.briefs.filter((b) => {
    const bCat = b.threat_category || "General Advisory";
    if (sev !== "All" && b.severity !== sev) return false;
    if (cat !== "All" && bCat !== cat) return false;
    if (!q) return true;
    const blob = `${b.title} ${b.summary} ${b.source} ${bCat} ${(b.iocs?.cves || []).join(" ")}`.toLowerCase();
    return blob.includes(q);
  });

  const list = el("feedList");
  if (!filtered.length) {
    list.innerHTML = '<div class="card">No threat briefs match your filter.</div>';
    return;
  }

  const ORDER = [
    "Ransomware",
    "Auth Bypass & PrivEsc",
    "Data Exposure",
    "Phishing & Social Engineering",
    "AI Security & LLM Threats",
    "RCE & Exploits",
    "Malware & Supply Chain",
    "General Advisory",
  ];
  const groups = new Map();
  for (const c of ORDER) groups.set(c, []);
  for (const b of filtered.slice(0, 40)) {
    const c = b.threat_category || "General Advisory";
    if (!groups.has(c)) groups.set(c, []);
    groups.get(c).push(b);
  }

  const chunks = [];
  for (const [groupName, items] of groups.entries()) {
    if (!items.length) continue;
    chunks.push(`<div class="source" style="font-weight:700;padding:4px 2px 0;text-transform:uppercase;">${esc(groupName)} (${items.length})</div>`);
    for (const b of items) {
      const cves = (b.iocs?.cves || []).slice(0, 3);
      const mitre = (b.mitre_techniques || []).slice(0, 2);
      const also = (b.also_reported_by || []).length
        ? ` · +${b.also_reported_by.length} source`
        : "";
      chunks.push(`
      <article class="card">
        <div class="badges">
          <span class="badge badge-${esc(b.severity)}">${esc(b.severity)} · ${esc(b.risk_score)}</span>
          <span class="source">${esc(b.source)}${esc(also)}</span>
          <span class="source">${esc(b.published_at || "")}</span>
        </div>
        <h2 class="title">${esc(b.title)}</h2>
        <p class="summary">${esc(b.summary)}</p>
        <div class="chips">
          ${cves.map((c) => `<button class="chip" data-copy="${esc(c)}" title="Copy CVE">${esc(c)}</button>`).join("")}
          ${mitre.map((t) => `<span class="chip">${esc(t.technique_id)}</span>`).join("")}
        </div>
        <div class="card-actions">
          <a href="${esc(b.url)}" target="_blank" rel="noreferrer">Open Advisory ↗</a>
        </div>
      </article>`);
    }
  }
  list.innerHTML = chunks.join("");
}

async function loadData(triggerRefresh = false) {
  el("btnRefresh").disabled = true;
  try {
    let data;
    try {
      if (triggerRefresh) {
        const r = await fetch(`${LOCAL_API}/api/refresh?mode=live`, { method: "POST" });
        if (!r.ok) throw new Error("refresh failed");
        data = await r.json();
        showBanner(
          `Refreshed: ${data.fetched} fetched, ${data.newly_analyzed} new, ${data.merged_duplicates || 0} merged.`
        );
      } else {
        data = await fetchLocalBriefs();
      }
      state.mode = "local";
      el("modeLabel").textContent = `Local API · ${data.engine}`;
    } catch {
      data = await fetchStandaloneCisaKev();
      state.mode = "standalone";
      el("modeLabel").textContent = "Standalone Mode (Live CISA KEV)";
      if (triggerRefresh) showBanner("Refreshed live CISA KEV catalog.");
    }
    state.briefs = data.briefs || [];
    state.stats = data.stats || state.stats;
    render();
  } catch (err) {
    showBanner(`Unable to load feeds: ${err.message}`);
  } finally {
    el("btnRefresh").disabled = false;
  }
}

el("btnRefresh").addEventListener("click", () => loadData(true));
el("searchInput").addEventListener("input", render);
el("catSelect").addEventListener("change", render);
el("sevSelect").addEventListener("change", render);

el("feedList").addEventListener("click", async (e) => {
  const chip = e.target.closest("[data-copy]");
  if (!chip) return;
  try {
    await navigator.clipboard.writeText(chip.dataset.copy);
    showBanner(`Copied ${chip.dataset.copy} to clipboard.`);
  } catch {
    showBanner("Copy failed.");
  }
});

loadData(false);
