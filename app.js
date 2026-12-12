/* AU Cyber Incident Tracker: data types, legal-framework rules, rendering.
   Not legal advice. Rules are deliberately simple and every verdict shows its reason. */

const DATA_TYPES = {
  contact:      { label: "Contact details",        hint: "Name, address, email, phone" },
  dob:          { label: "Date of birth",          hint: "" },
  loyalty:      { label: "Loyalty / account IDs",  hint: "Rewards or membership numbers" },
  behavioural:  { label: "Orders / activity",      hint: "Purchase, booking or delivery history" },
  payment_card: { label: "Payment card",           hint: "Card numbers, expiry, CVV" },
  bank:         { label: "Bank / financial",       hint: "Bank accounts, salary, super" },
  credentials:  { label: "Passwords",              hint: "" },
  gov_id:       { label: "Government ID",          hint: "Passport, licence, Medicare, TFN" },
  health:       { label: "Health information",     hint: "" },
  employee:     { label: "Employee data",          hint: "Staff or contractor records" },
};
const PERSONAL = Object.keys(DATA_TYPES);
const SENSITIVE_FOR_HARM = ["health", "gov_id", "bank", "credentials", "payment_card"];

const SECTORS = {
  food_grocery: "Food & grocery", postal_logistics: "Postal & logistics", healthcare: "Healthcare",
  aged_care: "Aged care", retail: "Retail", hospitality: "Hospitality & leisure", data_infra: "Network & data infrastructure",
  consumer_goods: "Consumer goods", banking: "Banking", government: "Government", aviation: "Aviation",
  telecom: "Telecommunications", health_insurance: "Health insurance",
};
// Sectors named in the Security of Critical Infrastructure Act 2018 (assets above thresholds only)
const SOCI_SECTORS = {
  food_grocery: "food and grocery", banking: "financial services and markets", healthcare: "healthcare and medical",
  aged_care: "healthcare and medical", data_infra: "communications / data storage and processing",
  telecom: "communications", aviation: "transport", health_insurance: "financial services and markets",
};
const CAUSES = {
  unauthorised_access: "Unauthorised access", third_party: "Third-party supplier", vulnerability: "Software vulnerability",
  social_engineering: "Social engineering", ddos: "DDoS", ransomware: "Ransomware", extortion: "Extortion",
  web_skimming: "Website card skimming",
};

const STATE_LABEL = { yes: "Touched", maybe: "Possibly", no: "Not touched", unknown: "Unknown" };

/* Each framework: id, name, kind, short, and test(incident) -> [state, reason] */
const has = (a, k) => (a || []).includes(k);
const FRAMEWORKS = [
  {
    id: "privacy", name: "Privacy Act 1988: security duty (APP 11) and the 13 Australian Privacy Principles",
    kind: "Law", short: "Privacy Act",
    link: "https://www.oaic.gov.au/privacy/australian-privacy-principles",
    test(i) {
      const p = i.data_accessed.filter(k => PERSONAL.includes(k));
      if (p.length) return ["yes", "Personal information about individuals was accessed. Assumes the organisation is an APP entity (generally turnover above $3M, or a health provider)."];
      if (i.data_unconfirmed.length) return ["maybe", "Data types not yet confirmed. Likely personal information if customer records were involved."];
      if (i.no_data_reported) return ["no", "No personal information reported accessed (service disruption only)."];
      return ["unknown", "Nothing confirmed yet about what was accessed."];
    },
  },
  {
    id: "ndb", name: "Notifiable Data Breaches scheme (Privacy Act Part IIIC)",
    kind: "Law", short: "NDB scheme",
    link: "https://www.oaic.gov.au/privacy/notifiable-data-breaches",
    test(i) {
      if (i.overrides && i.overrides.ndb) return [i.overrides.ndb.state, i.overrides.ndb.why];
      const p = i.data_accessed.filter(k => PERSONAL.includes(k));
      const sens = i.data_accessed.filter(k => SENSITIVE_FOR_HARM.includes(k));
      if (sens.length) return ["yes", "Sensitive data (" + sens.map(k => DATA_TYPES[k].label.toLowerCase()).join(", ") + ") makes 'likely risk of serious harm' very probable. Must notify the OAIC and affected people after assessment (30-day assessment window)."];
      if (p.length) return ["maybe", "The organisation must assess whether serious harm is likely. Bulk contact details and dates of birth often enable phishing and identity fraud, so many entities notify anyway."];
      if (i.data_unconfirmed.length) return ["maybe", "Depends on what the investigation confirms was taken."];
      return ["no", "No personal information reported accessed, so there is nothing to notify."];
    },
  },
  {
    id: "sensitive", name: "Privacy Act: 'sensitive information' rules (health data, APP 3.3 and tighter APP 11 expectations)",
    kind: "Law", short: "Sensitive info",
    link: "https://www.oaic.gov.au/privacy/australian-privacy-principles/australian-privacy-principles-guidelines/chapter-b-key-concepts",
    test(i) {
      if (has(i.data_accessed, "health")) return ["yes", "Health information is 'sensitive information' with stricter handling rules."];
      if (has(i.data_unconfirmed, "health")) return ["maybe", "Health data may be involved. Not confirmed yet."];
      if (has(i.data_not_accessed, "health")) return ["no", "Health information reported as not accessed."];
      return ["no", "No health or other sensitive information reported."];
    },
  },
  {
    id: "pci", name: "PCI DSS (payment card industry standard)",
    kind: "Industry standard (contractual, not legislation)", short: "PCI DSS",
    link: "https://www.pcisecuritystandards.org/",
    test(i) {
      if (has(i.data_accessed, "payment_card")) return ["yes", "Card data is in PCI DSS scope. Expect card-scheme and acquirer processes, often a forensic investigation. Card data is also personal information, so the Privacy Act applies too."];
      if (has(i.data_unconfirmed, "payment_card")) return ["maybe", "Not confirmed whether card data was involved."];
      if (has(i.data_not_accessed, "payment_card")) return ["no", "Card data reported as not accessed, so PCI DSS is not engaged by this breach. PCI DSS only covers card data; it does not protect names, addresses or loyalty IDs."];
      return ["no", "No card data reported."];
    },
  },
  {
    id: "health_records", name: "State health records laws (Vic, NSW, ACT) and My Health Records Act 2012",
    kind: "Law", short: "Health records laws",
    link: "https://www.oaic.gov.au/privacy/your-privacy-rights/your-health-information",
    test(i) {
      if (has(i.data_accessed, "health")) return ["yes", "Health service providers in Vic (Health Records Act 2001), NSW (HRIP Act 2002) and the ACT have extra duties. The My Health Records Act applies only if data came from the My Health Record system (no evidence of that)."];
      if (has(i.data_unconfirmed, "health")) return ["maybe", "Applies if health records are confirmed. Depends on the state."];
      return ["no", "No health records reported accessed."];
    },
  },
  {
    id: "gov_id", name: "Government identifiers: Medicare, TFN, passports, licences (Privacy Act APP 9, TFN Rule, Healthcare Identifiers Act 2010)",
    kind: "Law", short: "Government IDs",
    link: "https://www.oaic.gov.au/privacy/australian-privacy-principles",
    test(i) {
      if (has(i.data_accessed, "gov_id")) return ["yes", "Government identifiers were involved. Affected people may need replacement documents and identity-fraud monitoring."];
      if (has(i.data_unconfirmed, "gov_id")) return ["maybe", "Not confirmed whether ID documents were involved."];
      if (has(i.data_not_accessed, "gov_id")) return ["no", "ID documents and government identifiers reported as not accessed."];
      return ["no", "No government identifiers reported."];
    },
  },
  {
    id: "employee", name: "Employee-records exemption (Privacy Act s 7B(3)) and workplace record laws",
    kind: "Law (limits coverage)", short: "Employee records",
    link: "https://www.oaic.gov.au/privacy/your-privacy-rights/employee-records",
    test(i) {
      if (has(i.data_accessed, "employee")) return ["maybe", "Private-sector employee records can fall outside the Privacy Act (the 'employee records exemption'), which means weaker notification rights for staff. Job applicants, contractors and public-sector staff are treated differently."];
      return ["no", "No employee data reported."];
    },
  },
  {
    id: "soci", name: "Security of Critical Infrastructure Act 2018 (cyber incident reporting: 12 hours / 72 hours to ASD)",
    kind: "Law", short: "SOCI Act",
    link: "https://www.cisc.gov.au/",
    test(i) {
      const s = SOCI_SECTORS[i.sector];
      if (s) return ["maybe", "Operates in a SOCI sector (" + s + "). Reporting applies only if the entity runs a covered critical infrastructure asset above the thresholds and the incident has a significant or relevant impact on it."];
      return ["no", "Sector not named in the SOCI Act, or unlikely to meet the asset thresholds."];
    },
  },
  {
    id: "ransom", name: "Cyber Security Act 2024: ransomware payment reporting (72 hours to ASD)",
    kind: "Law", short: "Ransom reporting",
    link: "https://www.cyber.gov.au/",
    test(i) {
      if (has(i.cause, "ransomware") || has(i.cause, "extortion")) return ["maybe", "Applies only if a ransom or extortion payment is actually made (entities with turnover above $3M, plus critical infrastructure). No payment is reported."];
      return ["no", "No ransomware or extortion reported, and no payment."];
    },
  },
  {
    id: "apra", name: "APRA prudential standards: CPS 234 (information security) and CPS 230 (operational risk)",
    kind: "Regulator rule", short: "APRA CPS 234/230",
    link: "https://www.apra.gov.au/",
    test(i) {
      if (i.flags && i.flags.apra) return ["yes", "APRA-regulated. Material security incidents must be notified to APRA within 72 hours, and outages are an operational-risk matter under CPS 230."];
      return ["no", "Not an APRA-regulated entity (bank, insurer or super fund)."];
    },
  },
  {
    id: "asx", name: "ASX continuous disclosure (Listing Rule 3.1) and directors' duties",
    kind: "Law / market rule", short: "ASX disclosure",
    link: "https://www.asx.com.au/",
    test(i) {
      const l = i.flags && i.flags.listed;
      if (l === true) return ["yes", "ASX-listed (directly or via a listed parent). Price-sensitive incidents must be disclosed promptly. Directors' duties also cover cyber risk."];
      if (l === false) return ["no", "Not ASX-listed, so continuous disclosure does not apply."];
      return ["unknown", "Listing status not recorded."];
    },
  },
  {
    id: "aml", name: "AML/CTF Act 2006: customer identification records",
    kind: "Law", short: "AML/CTF",
    link: "https://www.austrac.gov.au/",
    test(i) {
      if (i.flags && i.flags.aml && has(i.data_accessed, "gov_id")) return ["yes", "Reporting entity whose ID-verification records were accessed."];
      if (i.flags && i.flags.aml && has(i.data_unconfirmed, "gov_id")) return ["maybe", "Reporting entity (e.g. casino or bank). Matters if ID-verification records were involved."];
      return ["no", "Not a reporting entity, or no customer ID-verification records involved."];
    },
  },
  {
    id: "cdr", name: "Consumer Data Right (Competition and Consumer Act Part IVD)",
    kind: "Law", short: "CDR",
    link: "https://www.cdr.gov.au/",
    test(i) {
      if (i.flags && i.flags.cdr) return ["yes", "CDR data involved."];
      return ["no", "No Consumer Data Right data reported."];
    },
  },
  {
    id: "overseas", name: "Overseas privacy laws (e.g. NZ Privacy Act 2020, EU/UK GDPR)",
    kind: "Foreign law", short: "Overseas laws",
    link: "https://www.oaic.gov.au/privacy/privacy-guidance-for-organisations-and-government-agencies",
    test(i) {
      if (i.flags && i.flags.overseas) return ["maybe", "Global operator, so non-Australian customers' data may bring foreign breach-notification rules into play."];
      return ["no", "No reported data of overseas residents."];
    },
  },
];
const FW = Object.fromEntries(FRAMEWORKS.map(f => [f.id, f]));

function normalise(i) {
  i.data_accessed = i.data_accessed || [];
  i.data_not_accessed = i.data_not_accessed || [];
  i.data_unconfirmed = i.data_unconfirmed || [];
  i.cause = i.cause || [];
  i.flags = i.flags || {};
  return i;
}
function evaluate(i) {
  return FRAMEWORKS.map(f => { const [state, why] = f.test(i); return { f, state, why }; });
}

/* ---------- helpers ---------- */
const $ = (s, r = document) => r.querySelector(s);
const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtDate = d => {
  if (!d) return "Date not stated";
  if (/^\d{4}-\d{2}$/.test(d)) return new Date(d + "-01T00:00:00Z").toLocaleDateString("en-AU", { month: "short", year: "numeric", timeZone: "UTC" }) + " (day not stated)";
  const dt = new Date(d.length === 10 ? d + "T00:00:00Z" : d);
  return dt.toLocaleDateString("en-AU", { day: "numeric", month: "short", year: "numeric", timeZone: d.length === 10 ? "UTC" : "Australia/Sydney" });
};
const ago = iso => {
  const h = (Date.now() - new Date(iso)) / 36e5;
  if (h < 1) return "just now";
  if (h < 24) return Math.round(h) + "h ago";
  return Math.round(h / 24) + "d ago";
};
const safeUrl = u => (/^https?:\/\//i.test(u) ? u : "#");

const state = { incidents: [], news: [], q: "", sector: "", dtype: "", fw: "", scope: "recent" };

/* ---------- rendering ---------- */
function chips(list, cls) {
  return list.map(k => `<span class="chip ${cls}" title="${esc(DATA_TYPES[k].hint)}">${esc(DATA_TYPES[k].label)}</span>`).join("");
}

function renderIncident(i) {
  const ev = evaluate(i);
  const groups = { yes: [], maybe: [], no: [], unknown: [] };
  ev.forEach(e => groups[e.state].push(e));
  const card = el("article", "card");
  const causes = i.cause.map(c => CAUSES[c] || c).join(" · ");
  const srcs = (i.sources || []).map(s => `<a href="${esc(safeUrl(s.url))}" target="_blank" rel="noopener noreferrer">${esc(s.label)}</a>`).join(" · ");
  const row = (e) => `<li class="fw ${e.state}"><details><summary><span class="pill ${e.state}">${STATE_LABEL[e.state]}</span> ${esc(e.f.short)}</summary><p><strong>${esc(e.f.name)}</strong><br><span class="kind">${esc(e.f.kind)}</span></p><p>${esc(e.why)}</p><p><a href="${esc(e.f.link)}" target="_blank" rel="noopener noreferrer">Read more</a></p></details></li>`;
  const col = (title, arr, cls) => arr.length ? `<div class="col ${cls}"><h4>${title} <span class="count">${arr.length}</span></h4><ul>${arr.map(row).join("")}</ul></div>` : "";

  card.innerHTML = `
    <header>
      <div>
        <h3>${esc(i.org)}</h3>
        <div class="meta">${esc(fmtDate(i.date))} · ${esc(SECTORS[i.sector] || i.sector)}${causes ? " · " + esc(causes) : ""}</div>
      </div>
      ${i.archive ? '<span class="tag">Reference case</span>' : ""}
    </header>
    <p class="affected"><strong>Scale:</strong> ${esc(i.affected)}</p>
    <p>${esc(i.summary)}</p>
    <p class="status">${esc(i.status)}</p>
    ${i.notes ? `<p class="status">${esc(i.notes)}</p>` : ""}
    <div class="data">
      ${i.data_accessed.length ? `<div><span class="lbl">Reported taken</span>${chips(i.data_accessed, "bad")}</div>` : ""}
      ${i.data_unconfirmed.length ? `<div><span class="lbl">Not yet confirmed</span>${chips(i.data_unconfirmed, "unk")}</div>` : ""}
      ${i.data_not_accessed.length ? `<div><span class="lbl">Reported NOT taken</span>${chips(i.data_not_accessed, "ok")}</div>` : ""}
      ${(!i.data_accessed.length && !i.data_unconfirmed.length && !i.data_not_accessed.length) ? '<div><span class="lbl">Data</span><span class="muted">No data theft reported</span></div>' : ""}
    </div>
    <div class="matrix">
      ${col("Legal frameworks this touches", groups.yes, "yes")}
      ${col("Possibly engaged", groups.maybe, "maybe")}
      ${col("Does not touch", groups.no, "no")}
      ${col("Unknown", groups.unknown, "unknown")}
    </div>
    <footer>${srcs ? "Sources: " + srcs : "Widely reported; no link recorded."}</footer>`;
  return card;
}

function heuristicTags(n) {
  const fake = normalise({ data_accessed: n.data_inferred, data_not_accessed: n.data_not_inferred, data_unconfirmed: [], cause: [], sector: "", flags: {} });
  const out = [];
  if (fake.data_accessed.some(k => PERSONAL.includes(k))) out.push(["Privacy Act / NDB", "maybe"]);
  if (fake.data_accessed.includes("payment_card")) out.push(["PCI DSS", "maybe"]);
  if (fake.data_accessed.includes("health")) out.push(["Health privacy", "maybe"]);
  if (fake.data_accessed.includes("gov_id")) out.push(["Govt ID", "maybe"]);
  return out;
}

function renderNews() {
  const box = $("#news");
  box.innerHTML = "";
  if (!state.news.length) { box.innerHTML = '<p class="muted">No headlines yet. The next scheduled refresh will fill this in.</p>'; return; }
  state.news.slice(0, 40).forEach(n => {
    const tags = heuristicTags(n);
    const link = n.incident_id ? `<a class="jump" href="#${esc(n.incident_id)}">card ↓</a>` : '<span class="newtag">no card yet</span>';
    const li = el("li", "", `
      <a class="headline" href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener noreferrer">${esc(n.title)}</a>
      <div class="meta">${esc(n.source)} · ${ago(n.published)} · ${link}
        ${n.data_inferred.length ? '<span class="guess">guessed from headline: ' + n.data_inferred.map(k => esc(DATA_TYPES[k].label)).join(", ") + "</span>" : ""}
        ${tags.map(([t, s]) => `<span class="pill ${s}">${esc(t)}?</span>`).join("")}
      </div>`);
    box.appendChild(li);
  });
}

function matches(i) {
  const q = state.q.trim().toLowerCase();
  if (q && !(i.org + " " + i.summary + " " + (i.aliases || []).join(" ")).toLowerCase().includes(q)) return false;
  if (state.sector && i.sector !== state.sector) return false;
  if (state.dtype && !(i.data_accessed.includes(state.dtype) || i.data_unconfirmed.includes(state.dtype))) return false;
  if (state.fw) {
    const e = evaluate(i).find(x => x.f.id === state.fw);
    if (!e || (e.state !== "yes" && e.state !== "maybe")) return false;
  }
  if (state.scope === "recent" && i.archive) return false;
  return true;
}

function renderIncidents() {
  const box = $("#incidents");
  box.innerHTML = "";
  const list = state.incidents.filter(matches).sort((a, b) => (b.date || "").localeCompare(a.date || ""));
  $("#count").textContent = list.length + " of " + state.incidents.filter(i => state.scope === "all" || !i.archive).length + " records";
  if (!list.length) { box.innerHTML = '<p class="muted pad">Nothing matches those filters.</p>'; return; }
  const wrap = el("div", "gridwrap");
  const tbl = el("table", "grid");
  tbl.innerHTML = "<thead><tr><th>Organisation</th><th>Date</th><th>Sector</th><th>Scale</th><th>Data reported taken</th><th>Frameworks touched</th></tr></thead>";
  const tb = el("tbody");
  list.forEach(i => {
    const ev = evaluate(i);
    const yes = ev.filter(e => e.state === "yes"), maybe = ev.filter(e => e.state === "maybe");
    const tr = el("tr", "rec");
    tr.id = i.id; tr.tabIndex = 0; tr.setAttribute("aria-expanded", "false");
    const taken = i.data_accessed.length ? chips(i.data_accessed, "bad") : (i.data_unconfirmed.length ? '<span class="muted">Not confirmed</span>' : '<span class="muted">None reported</span>');
    tr.innerHTML = `
      <td class="org"><span class="caret">▸</span>${esc(i.org)}${i.archive ? ' <span class="tag">reference</span>' : ""}</td>
      <td class="nowrap">${esc(fmtDate(i.date))}</td>
      <td>${esc(SECTORS[i.sector] || i.sector)}</td>
      <td><div class="scale" title="${esc(i.affected)}">${esc(i.affected)}</div></td>
      <td>${taken}</td>
      <td>${yes.map(e => `<span class="pill yes">${esc(e.f.short)}</span>`).join("")}${maybe.length ? `<span class="pill maybe">+${maybe.length} possible</span>` : ""}</td>`;
    const dr = el("tr", "detail"); dr.hidden = true;
    const td = el("td"); td.colSpan = 6; td.appendChild(renderIncident(i)); dr.appendChild(td);
    const toggle = () => { dr.hidden = !dr.hidden; tr.setAttribute("aria-expanded", String(!dr.hidden)); };
    tr.addEventListener("click", e => { if (!e.target.closest("a")) toggle(); });
    tr.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    tb.append(tr, dr);
  });
  tbl.appendChild(tb); wrap.appendChild(tbl); box.appendChild(wrap);
  openHash();
}
function openHash() {
  if (!location.hash) return;
  const tr = document.getElementById(location.hash.slice(1));
  if (tr && tr.classList.contains("rec") && tr.getAttribute("aria-expanded") === "false") tr.click();
  if (tr) tr.scrollIntoView();
}
window.addEventListener("hashchange", openHash);

function renderFrameworks() {
  const box = $("#frameworks");
  box.innerHTML = FRAMEWORKS.map(f => `<li><strong>${esc(f.short)}</strong>: ${esc(f.name)}<br><span class="kind">${esc(f.kind)}</span> · <a href="${esc(f.link)}" target="_blank" rel="noopener noreferrer">official source</a></li>`).join("");
}

function renderSummary() {
  const recent = state.incidents.filter(i => !i.archive);
  const touched = id => recent.filter(i => { const e = evaluate(i).find(x => x.f.id === id); return e.state === "yes"; }).length;
  const cells = [
    [recent.length, "tracked incidents (Dec 2026 wave)"],
    [touched("privacy"), "involve personal information"],
    [touched("pci"), "involve payment-card data (PCI DSS)"],
    [touched("sensitive"), "involve health data"],
    [touched("gov_id"), "involve government IDs"],
  ];
  $("#summary").innerHTML = cells.map(([n, t]) => `<div class="stat"><div class="n">${n}</div><div class="t">${esc(t)}</div></div>`).join("");
}

function fillFilters() {
  const sectors = [...new Set(state.incidents.map(i => i.sector))].sort((a, b) => (SECTORS[a] || a).localeCompare(SECTORS[b] || b));
  $("#f-sector").innerHTML = '<option value="">All sectors</option>' + sectors.map(s => `<option value="${esc(s)}">${esc(SECTORS[s] || s)}</option>`).join("");
  $("#f-dtype").innerHTML = '<option value="">Any data type</option>' + Object.entries(DATA_TYPES).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join("");
  $("#f-fw").innerHTML = '<option value="">Any framework</option>' + FRAMEWORKS.map(f => `<option value="${f.id}">${esc(f.short)}</option>`).join("");
}

async function load() {
  const get = async (p, fallback) => { try { const r = await fetch(p + "?t=" + Date.now(), { cache: "no-store" }); if (!r.ok) throw 0; return await r.json(); } catch { return fallback; } };
  const [inc, news, meta] = await Promise.all([get("data/incidents.json", { incidents: [] }), get("data/news.json", { items: [] }), get("data/meta.json", null)]);
  state.incidents = inc.incidents.map(normalise);
  state.news = news.items || [];
  if (meta) {
    const bad = (meta.sources_failed || []).length;
    $("#refreshed").textContent = "Headlines refreshed " + ago(meta.last_refreshed) + " (" + new Date(meta.last_refreshed).toLocaleString("en-AU", { timeZone: "Australia/Sydney", dateStyle: "medium", timeStyle: "short" }) + " Sydney) · " + meta.headline_count + " headlines" + (bad ? " · " + bad + " source(s) unavailable" : "");
  } else $("#refreshed").textContent = "Refresh status unavailable";
  fillFilters(); renderSummary(); renderIncidents(); renderNews(); renderFrameworks();
}

document.addEventListener("DOMContentLoaded", () => {
  $("#q").addEventListener("input", e => { state.q = e.target.value; renderIncidents(); });
  $("#f-sector").addEventListener("change", e => { state.sector = e.target.value; renderIncidents(); });
  $("#f-dtype").addEventListener("change", e => { state.dtype = e.target.value; renderIncidents(); });
  $("#f-fw").addEventListener("change", e => { state.fw = e.target.value; renderIncidents(); });
  $("#f-scope").addEventListener("change", e => { state.scope = e.target.value; renderIncidents(); });
  load();
  setInterval(load, 15 * 60 * 1000); // re-pull data while the tab stays open
});
