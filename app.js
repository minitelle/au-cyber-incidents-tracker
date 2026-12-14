/* Cyber incident tracker, Q4 2026. Two tabs: Australia and World.
   Data types, legal-framework rules, timeline chart, globe. Plain JS, no libraries.
   Not legal advice. Every verdict shows its reason. */

const SCOPE = { start: "2026-10-01", end: "2026-12-31" };

const DATA_TYPES = {
  contact:      { label: "Contact details",        hint: "Name, address, email, phone" },
  dob:          { label: "Date of birth",          hint: "" },
  loyalty:      { label: "Loyalty / account IDs",  hint: "Rewards or membership numbers" },
  behavioural:  { label: "Orders / activity",      hint: "Purchase, booking or delivery history" },
  payment_card: { label: "Payment card",           hint: "Card numbers, expiry, CVV" },
  bank:         { label: "Bank / financial",       hint: "Bank accounts, salary, super, account numbers" },
  credentials:  { label: "Passwords",              hint: "" },
  gov_id:       { label: "Government ID",          hint: "Passport, licence, Medicare, TFN, SSN" },
  health:       { label: "Health information",     hint: "" },
  employee:     { label: "Employee data",          hint: "Staff or contractor records" },
  legal:        { label: "Court / legal documents", hint: "" },
};
const PERSONAL = Object.keys(DATA_TYPES);
const SENSITIVE_FOR_HARM = ["health", "gov_id", "bank", "credentials", "payment_card"];

const SECTORS = {
  food_grocery: "Food & grocery", postal_logistics: "Postal & logistics", healthcare: "Healthcare",
  aged_care: "Aged care", retail: "Retail", hospitality: "Hospitality & leisure", data_infra: "Network & data infrastructure",
  consumer_goods: "Consumer goods", banking: "Banking", government: "Government", aviation: "Aviation",
  telecom: "Telecommunications", health_insurance: "Health insurance", financial_services: "Financial services",
  mining: "Mining & resources", travel: "Travel", education: "Education", manufacturing: "Manufacturing", financial: "Financial services",
};
const SOCI_SECTORS = {
  food_grocery: "food and grocery", banking: "financial services and markets", financial_services: "financial services and markets",
  healthcare: "healthcare and medical", aged_care: "healthcare and medical", data_infra: "communications / data storage and processing",
  telecom: "communications", aviation: "transport", health_insurance: "financial services and markets", education: "higher education and research",
};
const CAUSES = {
  unauthorised_access: "Unauthorised access", third_party: "Third-party supplier", vulnerability: "Software vulnerability",
  social_engineering: "Social engineering", ddos: "DDoS", ransomware: "Ransomware", extortion: "Extortion",
  web_skimming: "Website card skimming",
};
const STATE_LABEL = { yes: "Touched", maybe: "Possibly", no: "Not touched", unknown: "Unknown" };
const CONF_LABEL = { confirmed: "Confirmed by organisation", claimed: "Attacker claim", disputed: "Claims disputed", partial: "Partly confirmed" };

const has = (a, k) => (a || []).includes(k);
const personalTaken = i => i.data_accessed.some(k => PERSONAL.includes(k));
const sensitiveTaken = i => i.data_accessed.filter(k => SENSITIVE_FOR_HARM.includes(k));

/* ---------- Australian frameworks ---------- */
const AU_FRAMEWORKS = [
  { id: "privacy", short: "Privacy Act", kind: "Law",
    name: "Privacy Act 1988: security duty (APP 11) and the 13 Australian Privacy Principles",
    link: "https://www.oaic.gov.au/privacy/australian-privacy-principles",
    test(i) {
      if (i.flags.state_gov) return ["maybe", "State and territory government agencies are generally covered by their own state privacy laws, not the federal Privacy Act."];
      if (personalTaken(i)) return ["yes", "Personal information about individuals was accessed. Assumes the organisation is an APP entity (generally turnover above $3M, or a health provider)."];
      if (i.data_unconfirmed.length) return ["maybe", "Data types not yet confirmed. Likely personal information if customer records were involved."];
      if (i.no_data_reported) return ["no", "No personal information reported accessed."];
      return ["unknown", "Nothing confirmed yet about what was accessed."];
    } },
  { id: "ndb", short: "NDB scheme", kind: "Law",
    name: "Notifiable Data Breaches scheme (Privacy Act Part IIIC)",
    link: "https://www.oaic.gov.au/privacy/notifiable-data-breaches",
    test(i) {
      if (i.overrides && i.overrides.ndb) return [i.overrides.ndb.state, i.overrides.ndb.why];
      if (i.flags.state_gov) return ["maybe", "Not the federal scheme. NSW and Queensland agencies have their own mandatory breach-notification schemes; other states vary."];
      const sens = sensitiveTaken(i);
      if (sens.length) return ["yes", "Sensitive data (" + sens.map(k => DATA_TYPES[k].label.toLowerCase()).join(", ") + ") makes 'likely risk of serious harm' very probable. Must notify the OAIC and affected people after assessment (30-day assessment window)."];
      if (personalTaken(i)) return ["maybe", "The organisation must assess whether serious harm is likely. Bulk contact details and dates of birth often enable phishing and identity fraud, so many entities notify anyway."];
      if (i.data_unconfirmed.length) return ["maybe", "Depends on what the investigation confirms was taken."];
      return ["no", "No personal information reported accessed, so there is nothing to notify."];
    } },
  { id: "state_public", short: "State public-sector law", kind: "Law",
    name: "State and territory public-sector privacy laws (e.g. Qld Information Privacy Act 2009, NSW PPIP Act 1998)",
    link: "https://www.oaic.gov.au/privacy/privacy-in-your-state",
    test(i) { return i.flags.state_gov ? ["yes", "A state or territory government body, so its own state privacy rules apply."] : ["no", "Not a state or territory agency."]; } },
  { id: "sensitive", short: "Sensitive info", kind: "Law",
    name: "Privacy Act: 'sensitive information' rules (health data, APP 3.3 and tighter APP 11 expectations)",
    link: "https://www.oaic.gov.au/privacy/australian-privacy-principles/australian-privacy-principles-guidelines/chapter-b-key-concepts",
    test(i) {
      if (has(i.data_accessed, "health")) return ["yes", "Health information is 'sensitive information' with stricter handling rules."];
      if (has(i.data_unconfirmed, "health")) return ["maybe", "Health data may be involved. Not confirmed yet."];
      if (has(i.data_not_accessed, "health")) return ["no", "Health information reported as not accessed."];
      return ["no", "No health or other sensitive information reported."];
    } },
  { id: "pci", short: "PCI DSS", kind: "Industry standard (contractual, not legislation)",
    name: "PCI DSS (payment card industry standard)",
    link: "https://www.pcisecuritystandards.org/",
    test(i) {
      if (has(i.data_accessed, "payment_card")) return ["yes", "Card data is in PCI DSS scope. Expect card-scheme and acquirer processes, often a forensic investigation. Card data is also personal information, so the Privacy Act applies too."];
      if (has(i.data_unconfirmed, "payment_card")) return ["maybe", "Not confirmed whether card data was involved."];
      if (has(i.data_not_accessed, "payment_card")) return ["no", "Card data reported as not accessed, so PCI DSS is not engaged by this breach. PCI DSS only covers card data; it does not protect names, addresses or loyalty IDs."];
      return ["no", "No card data reported."];
    } },
  { id: "health_records", short: "Health records laws", kind: "Law",
    name: "State health records laws (Vic, NSW, ACT) and My Health Records Act 2012",
    link: "https://www.oaic.gov.au/privacy/your-privacy-rights/your-health-information",
    test(i) {
      if (has(i.data_accessed, "health")) return ["yes", "Health service providers in Vic (Health Records Act 2001), NSW (HRIP Act 2002) and the ACT have extra duties. The My Health Records Act applies only if data came from the My Health Record system (no evidence of that)."];
      if (has(i.data_unconfirmed, "health")) return ["maybe", "Applies if health records are confirmed. Depends on the state."];
      return ["no", "No health records reported accessed."];
    } },
  { id: "gov_id", short: "Government IDs", kind: "Law",
    name: "Government identifiers: Medicare, TFN, passports, licences (Privacy Act APP 9, TFN Rule, Healthcare Identifiers Act 2010)",
    link: "https://www.oaic.gov.au/privacy/australian-privacy-principles",
    test(i) {
      if (has(i.data_accessed, "gov_id")) return ["yes", "Government identifiers were involved. Affected people may need replacement documents and identity-fraud monitoring."];
      if (has(i.data_unconfirmed, "gov_id")) return ["maybe", "Not confirmed whether ID documents were involved."];
      if (has(i.data_not_accessed, "gov_id")) return ["no", "ID documents and government identifiers reported as not accessed."];
      return ["no", "No government identifiers reported."];
    } },
  { id: "employee", short: "Employee records", kind: "Law (limits coverage)",
    name: "Employee-records exemption (Privacy Act s 7B(3)) and workplace record laws",
    link: "https://www.oaic.gov.au/privacy/your-privacy-rights/employee-records",
    test(i) {
      if (has(i.data_accessed, "employee") || has(i.data_unconfirmed, "employee")) return ["maybe", "Private-sector employee records can fall outside the Privacy Act (the 'employee records exemption'), which means weaker notification rights for staff. Job applicants, contractors and public-sector staff are treated differently."];
      return ["no", "No employee data reported."];
    } },
  { id: "soci", short: "SOCI Act", kind: "Law",
    name: "Security of Critical Infrastructure Act 2018 (cyber incident reporting: 12 hours / 72 hours to ASD)",
    link: "https://www.cisc.gov.au/",
    test(i) {
      const s = SOCI_SECTORS[i.sector];
      if (s) return ["maybe", "Operates in a SOCI sector (" + s + "). Reporting applies only if the entity runs a covered critical infrastructure asset above the thresholds and the incident has a significant or relevant impact on it."];
      return ["no", "Sector not named in the SOCI Act, or unlikely to meet the asset thresholds."];
    } },
  { id: "ransom", short: "Ransom reporting", kind: "Law",
    name: "Cyber Security Act 2024: ransomware payment reporting (72 hours to ASD)",
    link: "https://www.cyber.gov.au/",
    test(i) {
      if (has(i.cause, "ransomware") || has(i.cause, "extortion")) return ["maybe", "Applies only if a ransom or extortion payment is actually made (entities with turnover above $3M, plus critical infrastructure). No payment is reported."];
      return ["no", "No ransomware or extortion reported, and no payment."];
    } },
  { id: "apra", short: "APRA CPS 234/230", kind: "Regulator rule",
    name: "APRA prudential standards: CPS 234 (information security) and CPS 230 (operational risk)",
    link: "https://www.apra.gov.au/",
    test(i) {
      if (i.flags.apra) return ["yes", "APRA-regulated. Material security incidents must be notified to APRA within 72 hours, and outages are an operational-risk matter under CPS 230."];
      return ["no", "Not an APRA-regulated entity (bank, insurer or super fund)."];
    } },
  { id: "asx", short: "ASX disclosure", kind: "Law / market rule",
    name: "ASX continuous disclosure (Listing Rule 3.1) and directors' duties",
    link: "https://www.asx.com.au/",
    test(i) {
      const l = i.flags.listed;
      if (l === true) return ["yes", "ASX-listed (directly or via a listed parent). Price-sensitive incidents must be disclosed promptly. Directors' duties also cover cyber risk."];
      if (l === false) return ["no", "Not ASX-listed, so continuous disclosure does not apply."];
      return ["unknown", "Listing status not recorded."];
    } },
  { id: "aml", short: "AML/CTF", kind: "Law",
    name: "AML/CTF Act 2006: customer identification records",
    link: "https://www.austrac.gov.au/",
    test(i) {
      if (i.flags.aml && has(i.data_accessed, "gov_id")) return ["yes", "Reporting entity whose ID-verification records were accessed."];
      if (i.flags.aml && (has(i.data_unconfirmed, "gov_id") || has(i.data_unconfirmed, "bank"))) return ["maybe", "Reporting entity (e.g. casino, bank or broker). Matters if ID-verification records were involved."];
      return ["no", "Not a reporting entity, or no customer ID-verification records involved."];
    } },
  { id: "cdr", short: "CDR", kind: "Law",
    name: "Consumer Data Right (Competition and Consumer Act Part IVD)",
    link: "https://www.cdr.gov.au/",
    test(i) { return i.flags.cdr ? ["yes", "CDR data involved."] : ["no", "No Consumer Data Right data reported."]; } },
  { id: "overseas", short: "Overseas laws", kind: "Foreign law",
    name: "Overseas privacy laws (e.g. Singapore PDPA, NZ Privacy Act 2020, EU/UK GDPR)",
    link: "https://www.oaic.gov.au/privacy/privacy-guidance-for-organisations-and-government-agencies",
    test(i) {
      if (i.flags.overseas) return ["maybe", "Operates outside Australia, so other countries' breach-notification rules may also apply."];
      return ["no", "No reported data of overseas residents."];
    } },
];

/* ---------- Global frameworks: each applies to some jurisdictions ---------- */
const J = (i, ...c) => c.some(x => i.jurisdictions.includes(x));
const GLOBAL_FRAMEWORKS = [
  { id: "us_state", j: "US", short: "US state breach laws", kind: "State law",
    name: "US state breach-notification laws (all 50 states and DC; each has its own deadline)",
    link: "https://www.ncsl.org/technology-and-communication/security-breach-notification-laws",
    test(i) {
      if (sensitiveTaken(i).length) return ["yes", "Identifiers such as Social Security or account numbers trigger notification duties in every state."];
      if (personalTaken(i)) return ["maybe", "Names and contact details alone trigger fewer state laws. It depends on the state."];
      if (i.data_unconfirmed.length) return ["maybe", "Applies once personal data is confirmed taken. For Maryland government bodies the relevant statute is State Government Article, Title 10, Subtitle 13; for businesses, the Maryland Personal Information Protection Act."];
      return ["no", "No personal data reported taken."];
    } },
  { id: "us_hipaa", j: "US", short: "HIPAA", kind: "Federal law",
    name: "HIPAA Breach Notification Rule (health providers and insurers)",
    link: "https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html",
    test(i) {
      if (has(i.data_accessed, "health")) return ["yes", "Health data involved. Applies if the organisation is a covered entity or its business associate."];
      if (has(i.data_unconfirmed, "health")) return ["maybe", "Depends on whether health records are confirmed."];
      return ["no", "No health data reported."];
    } },
  { id: "us_glba", j: "US", short: "GLBA / SEC Reg S-P", kind: "Federal law",
    name: "Gramm-Leach-Bliley Safeguards Rule and SEC Regulation S-P (financial firms)",
    link: "https://www.ftc.gov/business-guidance/resources/ftc-safeguards-rule-what-your-business-needs-know",
    test(i) {
      if (i.flags.financial) return personalTaken(i) ? ["yes", "A broker-dealer or financial firm. Customer notice and safeguards duties apply, including SEC Regulation S-P for broker-dealers."] : ["maybe", "Financial firm; depends on what was taken."];
      return ["no", "Not a financial institution."];
    } },
  { id: "us_sec", j: "US", short: "SEC cyber disclosure", kind: "Federal rule",
    name: "SEC Form 8-K Item 1.05: public companies disclose a material cyber incident within four business days of deciding it is material",
    link: "https://www.sec.gov/newsroom/press-releases/2023-139",
    test(i) { return i.flags.listed ? ["maybe", "US-listed. Disclosure is required only if the company determines the incident is material."] : ["no", "Not recorded as a US-listed company."]; } },
  { id: "us_ccpa", j: "US", short: "California CCPA/CPRA", kind: "State law",
    name: "California Consumer Privacy Act (private right of action for certain data breaches)",
    link: "https://oag.ca.gov/privacy/ccpa",
    test(i) { return i.flags.consumers_ca ? ["maybe", "Serves California residents. The private right of action covers breaches of certain unencrypted personal data such as account credentials and government IDs."] : ["no", "No California consumer link recorded."]; } },
  { id: "us_uc", j: "US", short: "Unemployment-data rules", kind: "Federal rule",
    name: "Confidentiality of unemployment-compensation information (20 CFR Part 603)",
    link: "https://www.ecfr.gov/current/title-20/chapter-V/part-603",
    only: i => i.flags.unemployment,
    test() { return ["maybe", "State unemployment agencies must protect claimant information. Applies if claimant data was accessed or disclosed. Not confirmed."]; } },
  { id: "us_emergency", j: "US", short: "State emergency powers", kind: "State law",
    name: "Governor's emergency powers (Maryland executive order, 11 Dec 2026)",
    link: "https://governor.maryland.gov/news/press-releases/governor-moore-declares-state-emergency-protect-marylanders-against-recent-ai-driven-cyber-inc",
    only: i => i.flags.state_emergency,
    test() { return ["yes", "The declaration lets the state adapt rules quickly, mobilise resources and bring in the National Guard cyber unit."]; } },

  { id: "eu_gdpr", applies: i => J(i, "EU") || !!i.flags.eu, short: "GDPR", kind: "EU law",
    name: "GDPR (72 hours to the regulator; tell individuals if high risk). Applies outside the EU to firms serving people in the EU (Art. 3(2)).",
    link: "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
    test(i) {
      if (i.flags.eu === "audience") return ["maybe", "A global service that offers goods or services to people in the EU. Applies if EU residents' data was affected. Not stated."];
      if (personalTaken(i)) return ["yes", "Personal data of employees and consumers was accessed, and the company has EU operations."];
      if (i.data_unconfirmed.length) return ["maybe", "Applies once personal data is confirmed."];
      return ["no", "No personal data reported taken."];
    } },
  { id: "eu_nis2", applies: i => !!i.flags.nis2, short: "NIS2", kind: "EU law",
    name: "NIS2 Directive (early warning within 24 hours, incident notification within 72 hours)",
    link: "https://eur-lex.europa.eu/eli/dir/2022/2555/oj",
    test() { return ["maybe", "Food production and processing is an NIS2 sector. It applies to the EU entities of the group above the size thresholds."]; } },
  { id: "ch_fadp", j: "CH", short: "Swiss FADP", kind: "Swiss law",
    name: "Swiss Federal Act on Data Protection (revised 2023): report to the FDPIC as soon as possible if high risk",
    link: "https://www.edoeb.admin.ch/",
    test(i) { return personalTaken(i) ? ["yes", "Employee and consumer personal data was accessed."] : ["maybe", "Applies once personal data is confirmed."]; } },

  { id: "uk_gdpr", j: "UK", short: "UK GDPR / DPA 2018", kind: "UK law",
    name: "UK GDPR and Data Protection Act 2018 (report to the ICO within 72 hours)",
    link: "https://ico.org.uk/for-organisations/report-a-breach/",
    test(i) { return personalTaken(i) ? ["yes", "Personal data accessed."] : (i.no_data_reported ? ["maybe", "The department says it has found no evidence of customer data loss so far. The ICO duty applies only if personal data was breached."] : ["maybe", "Applies if personal data is confirmed taken."]); } },
  { id: "uk_nis", j: "UK", short: "NIS Regulations 2018", kind: "UK law",
    name: "Network and Information Systems Regulations 2018 (essential services: energy, transport, water, health, digital infrastructure)",
    link: "https://www.legislation.gov.uk/uksi/2018/506/contents",
    test() { return ["no", "These cover operators of essential services in listed sectors. Central government departments generally follow separate government cyber standards."]; } },

  { id: "kr_pipa", j: "KR", short: "Korea PIPA", kind: "Korean law",
    name: "Personal Information Protection Act (notify affected people and the PIPC)",
    link: "https://www.pipc.go.kr/eng/",
    test(i) { return personalTaken(i) ? ["yes", "Personal data accessed."] : ["no", "No personal data reported taken so far. Production systems were shut down."]; } },
  { id: "kr_disc", j: "KR", short: "Korea exchange disclosure", kind: "Market rule",
    name: "Korea Exchange disclosure rules (the company filed a DART notice)",
    link: "https://dart.fss.or.kr/",
    test(i) { return i.flags.listed ? ["yes", "Listed. The company disclosed the production halt in a regulatory filing."] : ["no", "Not listed."]; } },

  { id: "tw_pdpa", j: "TW", short: "Taiwan PDPA", kind: "Taiwanese law",
    name: "Personal Data Protection Act (notify affected people after a breach)",
    link: "https://law.moj.gov.tw/ENG/",
    test(i) { return personalTaken(i) ? ["yes", "Personal data accessed."] : (i.data_unconfirmed.length ? ["maybe", "Recruitment files and contact data are claimed by the attackers, not confirmed."] : ["no", "No personal data reported."]); } },
  { id: "tw_twse", j: "TW", short: "Taiwan Stock Exchange", kind: "Market rule",
    name: "Taiwan Stock Exchange material-information rules",
    link: "https://mops.twse.com.tw/",
    test(i) { return i.flags.listed ? ["yes", "Listed. Foxconn published a regulatory statement on 2 Dec."] : ["no", "Not listed."]; } },

  { id: "th_pdpa", j: "TH", short: "Thailand PDPA", kind: "Thai law",
    name: "Personal Data Protection Act 2019 (notify the PDPC within 72 hours if rights are at risk)",
    link: "https://www.pdpc.or.th/",
    test(i) { return personalTaken(i) ? ["yes", "Personal data accessed."] : ["maybe", "Applies if personal data was taken. Government agencies are covered, with some exemptions."]; } },

  { id: "ca_privacy", j: "CA", short: "Canada Privacy Act", kind: "Canadian law",
    name: "Privacy Act (federal institutions must report material privacy breaches to the Privacy Commissioner and Treasury Board)",
    link: "https://www.priv.gc.ca/en/privacy-topics/privacy-breaches/",
    test(i) { return personalTaken(i) ? ["yes", "Personal information accessed."] : ["maybe", "Applies if the files contain personal information about individuals, which is likely for permit records. Not confirmed."]; } },
  { id: "ca_pipeda", j: "CA", short: "PIPEDA", kind: "Canadian law",
    name: "PIPEDA (private-sector privacy law)",
    link: "https://www.priv.gc.ca/en/privacy-topics/privacy-laws-in-canada/the-personal-information-protection-and-electronic-documents-act-pipeda/",
    test() { return ["no", "Covers private-sector organisations. Federal government departments fall under the Privacy Act instead."]; } },
];

function normalise(i) {
  i.data_accessed = i.data_accessed || [];
  i.data_not_accessed = i.data_not_accessed || [];
  i.data_unconfirmed = i.data_unconfirmed || [];
  i.cause = i.cause || [];
  i.flags = i.flags || {};
  i.jurisdictions = i.jurisdictions || [];
  i.confidence = i.confidence || "confirmed";
  return i;
}
function evaluateAU(i) {
  return AU_FRAMEWORKS.map(f => { const [state, why] = f.test(i); return { f, state, why }; });
}
function evaluateWorld(i) {
  return GLOBAL_FRAMEWORKS
    .filter(f => (f.applies ? f.applies(i) : i.jurisdictions.includes(f.j)) && (!f.only || f.only(i)))
    .map(f => { const [state, why] = f.test(i); return { f, state, why }; });
}

/* ---------- helpers ---------- */
const $ = (s, r = document) => r.querySelector(s);
const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const exact = d => /^\d{4}-\d{2}-\d{2}$/.test(d || "");
const fmtDate = d => {
  if (!d) return "Date not stated";
  if (/^\d{4}-\d{2}$/.test(d)) return new Date(d + "-01T00:00:00Z").toLocaleDateString("en-AU", { month: "short", year: "numeric", timeZone: "UTC" }) + " (day n/s)";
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
const inScope = d => !!d && d.slice(0, 7) >= SCOPE.start.slice(0, 7) && d <= SCOPE.end + "~";
const chips = (list, cls) => list.map(k => `<span class="chip ${cls}" title="${esc(DATA_TYPES[k].hint)}">${esc(DATA_TYPES[k].label)}</span>`).join("");

const S = {
  au: [], world: [], newsAU: [], newsWorld: [],
  q: "", sector: "", dtype: "", fw: "", scope: "q4",
  wq: "", wcountry: "", wfw: "",
  tab: "au", globe: null,
};

/* ---------- expanded record (shared) ---------- */
function renderRecord(i, ev, opts = {}) {
  const groups = { yes: [], maybe: [], no: [], unknown: [] };
  ev.forEach(e => groups[e.state].push(e));
  const card = el("article", "card");
  const causes = i.cause.map(c => CAUSES[c] || c).join(" · ");
  const srcs = (i.sources || []).map(s => `<a href="${esc(safeUrl(s.url))}" target="_blank" rel="noopener noreferrer">${esc(s.label)}</a>`).join(" · ");
  const row = (e, pill = true) => `<li class="fw ${e.state}"><details><summary>${pill ? `<span class="pill ${e.state}">${STATE_LABEL[e.state]}</span> ` : ""}${esc(e.f.short)}</summary><p><strong>${esc(e.f.name)}</strong><br><span class="kind">${esc(e.f.kind)}</span></p><p>${esc(e.why)}</p><p><a href="${esc(e.f.link)}" target="_blank" rel="noopener noreferrer">Official source</a></p></details></li>`;
  const col = (title, arr, cls) => arr.length ? `<div class="col ${cls}"><h4>${title} <span class="count">${arr.length}</span></h4><ul>${arr.map(e => row(e)).join("")}</ul></div>` : "";
  const nothit = groups.no.length ? `<details class="nothit"><summary><strong>Does not touch (${groups.no.length}):</strong> ${groups.no.map(e => esc(e.f.short)).join(", ")}</summary><ul>${groups.no.map(e => row(e, false)).join("")}</ul></details>` : "";
  const conf = i.confidence && i.confidence !== "confirmed" ? `<span class="tag warn">${esc(CONF_LABEL[i.confidence] || i.confidence)}</span>` : "";
  card.innerHTML = `
    <header>
      <div>
        <h3>${esc(i.org)}</h3>
        <div class="meta">${esc(fmtDate(i.date))} · ${esc(i.country ? i.country + " · " : "")}${esc(SECTORS[i.sector] || i.sector)}${causes ? " · " + esc(causes) : ""}</div>
      </div>
      <div>${conf}${i.archive ? '<span class="tag">Reference case</span>' : ""}</div>
    </header>
    <p class="affected"><strong>Scale:</strong> ${esc(i.affected)}</p>
    <p>${esc(i.summary)}</p>
    <p class="status">${esc(i.status)}</p>
    ${i.notes ? `<p class="status">${esc(i.notes)}</p>` : ""}
    ${i.see_also ? `<p class="status">${i.see_also}</p>` : ""}
    <div class="data">
      ${i.data_accessed.length ? `<div><span class="lbl">Reported taken</span>${chips(i.data_accessed, "bad")}</div>` : ""}
      ${i.data_unconfirmed.length ? `<div><span class="lbl">Not yet confirmed</span>${chips(i.data_unconfirmed, "unk")}</div>` : ""}
      ${i.data_not_accessed.length ? `<div><span class="lbl">Reported NOT taken</span>${chips(i.data_not_accessed, "ok")}</div>` : ""}
      ${(!i.data_accessed.length && !i.data_unconfirmed.length && !i.data_not_accessed.length) ? '<div><span class="lbl">Data</span><span class="muted">No data theft reported</span></div>' : ""}
    </div>
    <div class="matrix">
      ${col("Legal frameworks this touches", groups.yes, "yes")}
      ${col("Possibly engaged", groups.maybe, "maybe")}
      ${col("Unknown", groups.unknown, "unknown")}
    </div>
    ${nothit}
    <footer>${srcs ? "Sources: " + srcs : "Widely reported; no link recorded."}</footer>`;
  return card;
}

/* ---------- generic expandable grid ---------- */
function buildGrid(box, list, headers, cells, evalFn) {
  box.innerHTML = "";
  if (!list.length) { box.innerHTML = '<p class="muted pad">Nothing matches those filters.</p>'; return; }
  const wrap = el("div", "gridwrap");
  const tbl = el("table", "grid");
  tbl.innerHTML = "<thead><tr>" + headers.map(h => `<th>${esc(h)}</th>`).join("") + "</tr></thead>";
  const tb = el("tbody");
  list.forEach(i => {
    const ev = evalFn(i);
    const tr = el("tr", "rec");
    tr.id = i.id; tr.tabIndex = 0; tr.setAttribute("aria-expanded", "false");
    tr.innerHTML = cells(i, ev);
    const dr = el("tr", "detail"); dr.hidden = true;
    const td = el("td"); td.colSpan = headers.length; td.appendChild(renderRecord(i, ev)); dr.appendChild(td);
    const toggle = () => { dr.hidden = !dr.hidden; tr.setAttribute("aria-expanded", String(!dr.hidden)); };
    tr.addEventListener("click", e => { if (!e.target.closest("a")) { toggle(); if (S.tab === "world" && !dr.hidden && S.globe) S.globe.focus(i.id); } });
    tr.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    tb.append(tr, dr);
  });
  tbl.appendChild(tb); wrap.appendChild(tbl); box.appendChild(wrap);
}
const touchedPills = ev => {
  const yes = ev.filter(e => e.state === "yes"), maybe = ev.filter(e => e.state === "maybe");
  return yes.map(e => `<span class="pill yes">${esc(e.f.short)}</span>`).join("") + (maybe.length ? `<span class="pill maybe">+${maybe.length} possible</span>` : "");
};
const takenCell = i => i.data_accessed.length ? chips(i.data_accessed, "bad") : (i.data_unconfirmed.length ? '<span class="muted">Not confirmed</span>' : '<span class="muted">None reported</span>');

/* ---------- Australia tab ---------- */
function auMatches(i) {
  const q = S.q.trim().toLowerCase();
  if (q && !(i.org + " " + i.summary + " " + (i.aliases || []).join(" ")).toLowerCase().includes(q)) return false;
  if (S.sector && i.sector !== S.sector) return false;
  if (S.dtype && !(i.data_accessed.includes(S.dtype) || i.data_unconfirmed.includes(S.dtype))) return false;
  if (S.fw) { const e = evaluateAU(i).find(x => x.f.id === S.fw); if (!e || (e.state !== "yes" && e.state !== "maybe")) return false; }
  if (S.scope === "q4" && i.archive) return false;
  return true;
}
function renderAU() {
  const list = S.au.filter(auMatches).sort((a, b) => (b.date || "").localeCompare(a.date || ""));
  const base = S.au.filter(i => S.scope === "all" || !i.archive).length;
  $("#count").textContent = list.length + " of " + base + " records";
  buildGrid($("#incidents"), list,
    ["Organisation", "Date", "Sector", "Scale", "Data reported taken", "Frameworks touched"],
    (i, ev) => `
      <td class="org"><span class="caret">▸</span>${esc(i.org)}${i.archive ? ' <span class="tag">reference</span>' : ""}${i.confidence !== "confirmed" ? ' <span class="tag warn">' + esc(CONF_LABEL[i.confidence] || i.confidence) + "</span>" : ""}</td>
      <td class="nowrap">${esc(fmtDate(i.date))}</td>
      <td>${esc(SECTORS[i.sector] || i.sector)}</td>
      <td><div class="scale" title="${esc(i.affected)}">${esc(i.affected)}</div></td>
      <td>${takenCell(i)}</td>
      <td>${touchedPills(ev)}</td>`, evaluateAU);
}

/* Weekly timeline (SVG). Weeks start Monday; first bar is the week containing 1 Oct. */
function renderTimeline() {
  const box = $("#timeline");
  const start = Date.UTC(2026, 8, 28), WEEK = 7 * 864e5, N = 14;
  const buckets = Array.from({ length: N }, () => ({ ok: [], weak: [] }));
  let undated = 0, total = 0;
  S.au.filter(i => !i.archive).forEach(i => {
    if (!inScope(i.date)) return;
    total++;
    if (!exact(i.date)) { undated++; return; }
    const idx = Math.floor((Date.parse(i.date + "T00:00:00Z") - start) / WEEK);
    if (idx < 0 || idx >= N) return;
    (i.confidence === "confirmed" ? buckets[idx].ok : buckets[idx].weak).push(i.org);
  });
  const totals = buckets.map(b => b.ok.length + b.weak.length);
  const peakIdx = totals.indexOf(Math.max(...totals));
  const max = Math.max(4, ...totals);
  const W = 920, H = 270, L = 34, R = 10, T = 30, B = 46, pw = (W - L - R) / N, ph = H - T - B;
  const y = v => T + ph - (v / max) * ph;
  const now = Date.now();
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Tracked Australian incidents per week, Q4 2026" class="tl">`;
  for (let g = 0; g <= max; g += max > 10 ? 5 : 2) svg += `<line x1="${L}" x2="${W - R}" y1="${y(g)}" y2="${y(g)}" class="grid-l"/><text x="${L - 6}" y="${y(g) + 4}" class="ax" text-anchor="end">${g}</text>`;
  buckets.forEach((b, k) => {
    const x = L + k * pw, wkStart = start + k * WEEK, future = wkStart > now;
    const d = new Date(wkStart);
    const lbl = d.getUTCDate() + " " + d.toLocaleDateString("en-AU", { month: "short", timeZone: "UTC" });
    const hOk = (b.ok.length / max) * ph, hWeak = (b.weak.length / max) * ph;
    const tip = `Week of ${lbl}: ${b.ok.length + b.weak.length} tracked` + ((b.ok.length + b.weak.length) ? "\n" + [...b.ok, ...b.weak.map(o => o + " (claimed/disputed)")].join("\n") : "");
    if (future) svg += `<rect x="${x + 2}" y="${T}" width="${pw - 4}" height="${ph}" class="future"/>`;
    svg += `<g><title>${esc(tip)}</title><rect x="${x + 3}" y="${T + ph - hOk}" width="${pw - 6}" height="${hOk}" class="bar${k === peakIdx ? " peak" : ""}"/><rect x="${x + 3}" y="${T + ph - hOk - hWeak}" width="${pw - 6}" height="${hWeak}" class="bar weak"/>`;
    const tot = b.ok.length + b.weak.length;
    if (tot) svg += `<text x="${x + pw / 2}" y="${T + ph - hOk - hWeak - 5}" class="val" text-anchor="middle">${tot}</text>`;
    svg += `<rect x="${x}" y="${T}" width="${pw}" height="${ph + 20}" fill="transparent"/></g>`;
    svg += `<text x="${x + pw / 2}" y="${H - B + 14}" class="ax" text-anchor="middle">${lbl}</text>`;
  });
  [["Nov", Date.UTC(2026, 10, 1)], ["Dec", Date.UTC(2026, 11, 1)]].forEach(([n, t]) => {
    const x = L + ((t - start) / WEEK) * pw;
    svg += `<line x1="${x}" x2="${x}" y1="${T - 6}" y2="${T + ph}" class="month"/>`;
  });
  [["October", Date.UTC(2026, 9, 1)], ["November", Date.UTC(2026, 10, 1)], ["December", Date.UTC(2026, 11, 1)]].forEach(([n, t]) => {
    const x = L + ((t - start) / WEEK) * pw;
    svg += `<text x="${x + 6}" y="${T - 12}" class="mname">${n}</text>`;
  });
  svg += `<text x="${L}" y="${H - 6}" class="ax">Week beginning (Monday). Shaded weeks have not happened yet.</text></svg>`;
  const pk = new Date(start + peakIdx * WEEK), pkN = totals[peakIdx];
  const before = totals.slice(0, Math.max(0, peakIdx - 1)).sort((x, y) => x - y);
  const med = before.length ? before[Math.floor(before.length / 2)] : null;
  const dstr = pk.getUTCDate() + " " + pk.toLocaleDateString("en-AU", { month: "short", timeZone: "UTC" });
  const q4 = S.au.filter(i => !i.archive);
  const n = id => q4.filter(i => evaluateAU(i).find(x => x.f.id === id).state === "yes").length;
  $("#lead-au").innerHTML = `<h2 class="headline">${pkN} incidents were reported in the week of ${dstr}.${med !== null ? ` The typical week before that had ${med}.` : ""}</h2>
    <p class="dek">${q4.length} Australian incidents tracked since 1 October. ${n("privacy")} involve personal information, ${n("pci")} payment-card data, ${n("sensitive")} health data and ${n("gov_id")} government IDs.</p>`;
  const monthN = m => q4.filter(i => i.date && i.date.startsWith(m)).length;
  box.innerHTML = svg + `
    <p class="caption">Tracked incidents per week, weeks starting Monday. Red marks the peak week. Brown means the attacker claims it or the organisation disputes it. Grey weeks haven't happened yet.</p>
    <p class="small">By month: October ${monthN("2026-10")}, November ${monthN("2026-11")}, December so far ${monthN("2026-12")}.${undated ? ` ${undated} more have only a month, not a day, so they are not in the bars.` : ""}</p>
    <p class="small muted">Treat this as a sample, not a count. December is covered more thoroughly than October, and other trackers count more: one had 54 incidents since 1 October as of 12 December, and <a href="https://www.world-today-news.com/australia-records-25-cyber-attacks-in-november-highest-monthly-total-in-ten-years/" target="_blank" rel="noopener noreferrer">another counted 25 in November alone</a>. Methods differ.</p>`;
}

/* ---------- World tab ---------- */
function worldMatches(i) {
  const q = S.wq.trim().toLowerCase();
  if (q && !(i.org + " " + i.summary + " " + i.country).toLowerCase().includes(q)) return false;
  if (S.wcountry && i.country !== S.wcountry) return false;
  if (S.wfw) { const e = evaluateWorld(i).find(x => x.f.id === S.wfw); if (!e || (e.state !== "yes" && e.state !== "maybe")) return false; }
  return true;
}
function renderWorld() {
  const list = S.world.filter(worldMatches).sort((a, b) => (b.date || "").localeCompare(a.date || ""));
  $("#wcount").textContent = list.length + " of " + S.world.length + " records";
  buildGrid($("#wincidents"), list,
    ["Incident", "Date", "Country", "Sector", "What was reported", "Laws engaged"],
    (i, ev) => `
      <td class="org"><span class="caret">▸</span>${esc(i.org)}${i.confidence !== "confirmed" ? ' <span class="tag warn">' + esc(CONF_LABEL[i.confidence] || i.confidence) + "</span>" : ""}</td>
      <td class="nowrap">${esc(fmtDate(i.date))}</td>
      <td>${esc(i.country)}</td>
      <td>${esc(SECTORS[i.sector] || i.sector)}</td>
      <td><div class="scale" title="${esc(i.summary)}">${esc(i.summary)}</div></td>
      <td>${touchedPills(ev)}</td>`, evaluateWorld);
}
function renderWorldTimeline() {
  const box = $("#wtimeline");
  const t0 = Date.UTC(2026, 9, 1), t1 = Date.UTC(2026, 11, 31), W = 920, H = 120, L = 14, R = 14, span = t1 - t0;
  const xs = t => L + ((t - t0) / span) * (W - L - R);
  let svg = `<svg viewBox="0 0 ${W} ${H}" class="tl" role="img" aria-label="Notable global incidents by date, Q4 2026"><line x1="${L}" x2="${W - R}" y1="70" y2="70" class="axis-l"/>`;
  [["1 Oct", Date.UTC(2026, 9, 1)], ["1 Nov", Date.UTC(2026, 10, 1)], ["1 Dec", Date.UTC(2026, 11, 1)], ["31 Dec", t1]].forEach(([n, t]) => svg += `<line x1="${xs(t)}" x2="${xs(t)}" y1="64" y2="76" class="month"/><text x="${xs(t)}" y="96" class="ax" text-anchor="middle">${n}</text>`);
  const dated = S.world.filter(i => exact(i.date)).sort((a, b) => a.date.localeCompare(b.date));
  let lastX = -99, row = 0;
  dated.forEach(i => {
    const x = xs(Date.parse(i.date + "T00:00:00Z"));
    row = (x - lastX < 22) ? (row + 1) % 3 : 0; lastX = x;
    const cy = 56 - row * 16;
    svg += `<g><title>${esc(fmtDate(i.date) + ": " + i.org)}</title><circle cx="${x}" cy="${cy}" r="6" class="dot${i.confidence === "confirmed" ? "" : " weak"}"/><line x1="${x}" x2="${x}" y1="${cy + 6}" y2="70" class="stem"/></g>`;
  });
  svg += "</svg>";
  box.innerHTML = svg + `<p class="caption">Each dot is one incident from the table below, placed by the date it was first reported. The list is hand-picked, so it shows timing, not volume.</p>`;
}
function renderLeadWorld() {
  const gov = S.world.filter(i => i.sector === "government" && exact(i.date)).sort((a, b) => a.date.localeCompare(b.date));
  const box = $("#lead-world");
  if (!gov.length) { box.innerHTML = ""; return; }
  const countries = [...new Set(gov.map(i => i.country))];
  const list = countries.length > 1 ? countries.slice(0, -1).join(", ") + " and " + countries[countries.length - 1] : countries[0];
  const f = d => new Date(d + "T00:00:00Z").toLocaleDateString("en-AU", { day: "numeric", month: "short", timeZone: "UTC" });
  box.innerHTML = `<h2 class="headline">${gov.length} of the ${S.world.length} notable incidents outside Australia hit government systems, all first reported between ${f(gov[0].date)} and ${f(gov[gov.length - 1].date)}.</h2>
    <p class="dek">${esc(list)} each reported attacks on public services in that window. The rest are companies: ${S.world.filter(i => i.sector !== "government").map(i => esc(i.short || i.org)).join(", ")}.</p>`;
}

/* ---------- Globe: dotted orthographic globe on <canvas> ---------- */
function createGlobe(canvas, landPolys) {
  const ctx = canvas.getContext("2d");
  const rad = Math.PI / 180;
  let size = 480, dpr = Math.min(window.devicePixelRatio || 1, 2);
  let lam = 120, phi = 10, target = null, selected = null, lastTouch = 0, drag = null, moved = false;
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let markers = [];
  const colors = {};
  const readColors = () => { const cs = getComputedStyle(document.documentElement); ["--surface", "--line", "--muted", "--yes", "--maybe", "--accent", "--ink", "--bg"].forEach(k => colors[k] = cs.getPropertyValue(k).trim()); };
  readColors();
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { readColors(); });

  // land dots: sample a grid, keep points that fall on land
  const bbox = landPolys.map(p => { let a = 1e9, b = -1e9, c = 1e9, d = -1e9; p[0].forEach(([x, y]) => { a = Math.min(a, x); b = Math.max(b, x); c = Math.min(c, y); d = Math.max(d, y); }); return [a, b, c, d]; });
  const inRing = (x, y, r) => { let c = false; for (let i = 0, j = r.length - 1; i < r.length; j = i++) { const [xi, yi] = r[i], [xj, yj] = r[j]; if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) c = !c; } return c; };
  const onLand = (x, y) => { for (let k = 0; k < landPolys.length; k++) { const b = bbox[k]; if (x < b[0] || x > b[1] || y < b[2] || y > b[3]) continue; const p = landPolys[k]; if (inRing(x, y, p[0])) { let hole = false; for (let h = 1; h < p.length; h++) if (inRing(x, y, p[h])) { hole = true; break; } if (!hole) return true; } } return false; };
  const dots = [];
  for (let la = -86; la <= 86; la += 1.6) { const step = 1.6 / Math.max(Math.cos(la * rad), 0.12); for (let lo = -180; lo < 180; lo += step) if (onLand(lo, la)) dots.push([lo, la]); }

  function proj(lon, lat) {
    const p = lat * rad, l = (lon - lam) * rad, p0 = phi * rad;
    const cosc = Math.sin(p0) * Math.sin(p) + Math.cos(p0) * Math.cos(p) * Math.cos(l);
    const x = Math.cos(p) * Math.sin(l), y = Math.cos(p0) * Math.sin(p) - Math.sin(p0) * Math.cos(p) * Math.cos(l);
    return { x: size / 2 + (size / 2 - 6) * x, y: size / 2 - (size / 2 - 6) * y, v: cosc > 0.02, c: cosc };
  }
  function resize() { size = Math.max(280, Math.min(canvas.parentElement.clientWidth, 560)); canvas.width = size * dpr; canvas.height = size * dpr; canvas.style.width = size + "px"; canvas.style.height = size + "px"; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); }
  function draw() {
    ctx.clearRect(0, 0, size, size);
    const R = size / 2 - 6;
    ctx.beginPath(); ctx.arc(size / 2, size / 2, R, 0, 7); ctx.fillStyle = colors["--bg"]; ctx.fill(); ctx.strokeStyle = colors["--line"]; ctx.lineWidth = 1; ctx.stroke();
    ctx.strokeStyle = colors["--line"]; ctx.lineWidth = 0.6;
    for (let la = -60; la <= 60; la += 30) { ctx.beginPath(); let pen = false; for (let lo = -180; lo <= 180; lo += 4) { const q = proj(lo, la); if (q.v) { pen ? ctx.lineTo(q.x, q.y) : ctx.moveTo(q.x, q.y); pen = true; } else pen = false; } ctx.stroke(); }
    for (let lo = -180; lo < 180; lo += 30) { ctx.beginPath(); let pen = false; for (let la = -80; la <= 80; la += 4) { const q = proj(lo, la); if (q.v) { pen ? ctx.lineTo(q.x, q.y) : ctx.moveTo(q.x, q.y); pen = true; } else pen = false; } ctx.stroke(); }
    ctx.fillStyle = colors["--ink"];
    for (const [lo, la] of dots) { const q = proj(lo, la); if (!q.v) continue; ctx.globalAlpha = 0.18 + 0.5 * q.c; ctx.fillRect(q.x - 1, q.y - 1, 2, 2); }
    ctx.globalAlpha = 1;
    // markers: solid dot = confirmed, ring = partly confirmed or claimed
    const vis = [];
    markers.forEach(m => {
      const q = proj(m.lon, m.lat); m._q = q; if (!q.v) return;
      const r = m.au ? 6 + Math.sqrt(m.count) * 1.5 : 5;
      const col = m.weak ? colors["--maybe"] : (m.au ? colors["--accent"] : colors["--yes"]);
      ctx.beginPath(); ctx.arc(q.x, q.y, r, 0, 7);
      ctx.fillStyle = m.weak ? colors["--bg"] : col; ctx.fill(); ctx.lineWidth = 2; ctx.strokeStyle = col; ctx.stroke();
      if (selected === m.id) { ctx.beginPath(); ctx.arc(q.x, q.y, r + 5, 0, 7); ctx.strokeStyle = colors["--ink"]; ctx.lineWidth = 1.5; ctx.stroke(); }
      vis.push({ m, q, r });
    });
    // labels: always on, nudged to a free spot so they do not overlap
    ctx.textBaseline = "middle";
    const placed = [];
    vis.sort((a, b) => (selected === b.m.id) - (selected === a.m.id));
    vis.forEach(({ m, q, r }) => {
      const text = m.au ? "Australia · " + m.count : m.label, sel = selected === m.id;
      ctx.font = (sel ? "700 " : "600 ") + "12px system-ui,sans-serif";
      const w = ctx.measureText(text).width, h = 14, g = r + 5;
      const spots = [[q.x + g, q.y - h / 2, "left"], [q.x - g - w, q.y - h / 2, "left"], [q.x - w / 2, q.y + g, "left"], [q.x - w / 2, q.y - g - h, "left"]];
      for (const [x, y] of spots) {
        if (x < 2 || x + w > size - 2 || y < 2 || y + h > size - 2) continue;
        if (!sel && placed.some(p => x < p[0] + p[2] && x + w > p[0] && y < p[1] + p[3] && y + h > p[1])) continue;
        placed.push([x, y, w, h]);
        ctx.textAlign = "left"; ctx.lineWidth = 3; ctx.strokeStyle = colors["--bg"]; ctx.strokeText(text, x, y + h / 2);
        ctx.fillStyle = colors["--ink"]; ctx.fillText(text, x, y + h / 2);
        break;
      }
    });
  }
  let prev = performance.now();
  function frame(t) {
    const dt = Math.min(50, t - prev); prev = t;
    if (target) { const k = Math.min(1, dt / 220); let dl = ((target.lon - lam + 540) % 360) - 180; lam += dl * k; phi += (target.lat - phi) * k; if (Math.abs(dl) < 0.3 && Math.abs(target.lat - phi) < 0.3) target = null; }
    else if (!reduce && !drag && Date.now() - lastTouch > 5000 && !selected) lam += dt * 0.006;
    draw(); requestAnimationFrame(frame);
  }
  canvas.addEventListener("pointerdown", e => { drag = { x: e.clientX, y: e.clientY }; moved = false; canvas.setPointerCapture(e.pointerId); target = null; });
  canvas.addEventListener("pointermove", e => { if (!drag) return; const dx = e.clientX - drag.x, dy = e.clientY - drag.y; if (Math.abs(dx) + Math.abs(dy) > 3) moved = true; lam -= dx * 0.4; phi = Math.max(-80, Math.min(80, phi + dy * 0.4)); drag = { x: e.clientX, y: e.clientY }; lastTouch = Date.now(); });
  canvas.addEventListener("pointerup", e => {
    drag = null; lastTouch = Date.now();
    if (moved) return;
    const r = canvas.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    let hit = null, best = 1e9;
    markers.forEach(m => { if (!m._q || !m._q.v) return; const d = Math.hypot(m._q.x - x, m._q.y - y); const rr = (m.au ? 6 + Math.sqrt(m.count) * 1.5 : 5) + 7; if (d < rr && d < best) { best = d; hit = m; } });
    if (hit) { if (hit.au) switchTab("au"); else { api.focus(hit.id); openRow(hit.id); } }
  });
  window.addEventListener("resize", resize);
  resize(); requestAnimationFrame(frame);
  const api = {
    setMarkers(m) { markers = m; },
    focus(id) { const m = markers.find(x => x.id === id); if (!m) return; selected = id; target = { lon: m.lon, lat: Math.max(-60, Math.min(60, m.lat)) }; lastTouch = Date.now(); },
    clear() { selected = null; },
  };
  return api;
}
function openRow(id) {
  const tr = document.getElementById(id);
  if (tr && tr.classList.contains("rec")) { if (tr.getAttribute("aria-expanded") === "false") tr.click(); tr.scrollIntoView({ behavior: "smooth", block: "center" }); }
}

/* ---------- headlines ---------- */
function renderNews(box, items, withCards) {
  box.innerHTML = "";
  if (!items.length) { box.innerHTML = '<li class="muted">No headlines yet. The next scheduled refresh will fill this in.</li>'; return; }
  items.slice(0, 40).forEach(n => {
    const link = withCards ? (n.incident_id ? `<a class="jump" href="#${esc(n.incident_id)}">record ↓</a>` : '<span class="newtag">no record yet</span>') : (n.country ? `<span class="newtag">${esc(n.country)}</span>` : "");
    const guess = n.data_inferred && n.data_inferred.length ? '<span class="guess">guessed from headline: ' + n.data_inferred.map(k => esc(DATA_TYPES[k].label)).join(", ") + "</span>" : "";
    box.appendChild(el("li", "", `<a class="headline" href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener noreferrer">${esc(n.title)}</a><div class="meta">${esc(n.source)} · ${ago(n.published)} · ${link} ${guess}</div>`));
  });
}

/* ---------- tabs ---------- */
function switchTab(tab, push = true) {
  S.tab = tab;
  document.querySelectorAll(".tabbtn").forEach(b => { const on = b.dataset.tab === tab; b.setAttribute("aria-selected", String(on)); b.tabIndex = on ? 0 : -1; });
  $("#panel-au").hidden = tab !== "au"; $("#panel-world").hidden = tab !== "world";
  if (tab === "world") window.dispatchEvent(new Event("resize"));
  if (push) history.replaceState(null, "", "#" + tab);
}
function routeHash() {
  const h = location.hash.slice(1);
  if (h === "au" || h === "world") { switchTab(h, false); return; }
  if (!h) return;
  const tr = document.getElementById(h);
  if (tr) { switchTab(tr.closest("#panel-world") ? "world" : "au", false); openRow(h); }
}

function fillFilters() {
  const sectors = [...new Set(S.au.map(i => i.sector))].sort((a, b) => (SECTORS[a] || a).localeCompare(SECTORS[b] || b));
  $("#f-sector").innerHTML = '<option value="">All sectors</option>' + sectors.map(s => `<option value="${esc(s)}">${esc(SECTORS[s] || s)}</option>`).join("");
  $("#f-dtype").innerHTML = '<option value="">Any data type</option>' + Object.entries(DATA_TYPES).map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join("");
  $("#f-fw").innerHTML = '<option value="">Any framework</option>' + AU_FRAMEWORKS.map(f => `<option value="${f.id}">${esc(f.short)}</option>`).join("");
  const countries = [...new Set(S.world.map(i => i.country))].sort();
  $("#w-country").innerHTML = '<option value="">All countries</option>' + countries.map(c => `<option>${esc(c)}</option>`).join("");
  $("#w-fw").innerHTML = '<option value="">Any framework</option>' + GLOBAL_FRAMEWORKS.map(f => `<option value="${f.id}">${esc(f.short)}</option>`).join("");
}
function renderFrameworkLists() {
  $("#frameworks-au").innerHTML = AU_FRAMEWORKS.map(f => `<li><strong>${esc(f.short)}</strong>: ${esc(f.name)}<br><span class="kind">${esc(f.kind)}</span> · <a href="${esc(f.link)}" target="_blank" rel="noopener noreferrer">official source</a></li>`).join("");
  $("#frameworks-world").innerHTML = GLOBAL_FRAMEWORKS.map(f => `<li><strong>${esc(f.short)}</strong>: ${esc(f.name)}<br><span class="kind">${esc(f.kind)}</span> · <a href="${esc(f.link)}" target="_blank" rel="noopener noreferrer">official source</a></li>`).join("");
}
function globeMarkers() {
  const m = S.world.map(i => ({ id: i.id, lat: i.geo[0], lon: i.geo[1], label: i.short || i.org, weak: i.confidence !== "confirmed" }));
  const q4 = S.au.filter(i => !i.archive);
  m.push({ id: "au-cluster", lat: -25.3, lon: 134, label: "Australia", au: true, count: q4.length });
  return m;
}

async function load() {
  const get = async (p, fb) => { try { const r = await fetch(p + "?t=" + Date.now(), { cache: "no-store" }); if (!r.ok) throw 0; return await r.json(); } catch { return fb; } };
  const [inc, glob, news, newsW, meta] = await Promise.all([
    get("data/incidents.json", { incidents: [] }), get("data/global.json", { incidents: [] }),
    get("data/news.json", { items: [] }), get("data/news_world.json", { items: [] }), get("data/meta.json", null)]);
  S.au = inc.incidents.map(normalise);
  S.world = glob.incidents.map(normalise);
  S.newsAU = news.items || []; S.newsWorld = newsW.items || [];
  if (meta) {
    const bad = (meta.sources_failed || []).length;
    $("#refreshed").textContent = "Headlines refreshed " + ago(meta.last_refreshed) + " (" + new Date(meta.last_refreshed).toLocaleString("en-AU", { timeZone: "Australia/Sydney", dateStyle: "medium", timeStyle: "short" }) + " Sydney)" + (bad ? " · " + bad + " feed(s) unavailable" : "");
  } else $("#refreshed").textContent = "Refresh status unavailable";
  fillFilters(); renderTimeline(); renderAU(); renderNews($("#news"), S.newsAU, true);
  renderLeadWorld(); renderWorldTimeline(); renderWorld(); renderNews($("#wnews"), S.newsWorld, false); renderFrameworkLists();
  if (S.globe) S.globe.setMarkers(globeMarkers());
  routeHash();
}

document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll(".tabbtn").forEach(b => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  $("#q").addEventListener("input", e => { S.q = e.target.value; renderAU(); });
  $("#f-sector").addEventListener("change", e => { S.sector = e.target.value; renderAU(); });
  $("#f-dtype").addEventListener("change", e => { S.dtype = e.target.value; renderAU(); });
  $("#f-fw").addEventListener("change", e => { S.fw = e.target.value; renderAU(); });
  $("#f-scope").addEventListener("change", e => { S.scope = e.target.value; renderAU(); });
  $("#wq").addEventListener("input", e => { S.wq = e.target.value; renderWorld(); });
  $("#w-country").addEventListener("change", e => { S.wcountry = e.target.value; renderWorld(); });
  $("#w-fw").addEventListener("change", e => { S.wfw = e.target.value; renderWorld(); });
  window.addEventListener("hashchange", routeHash);
  switchTab(location.hash === "#world" ? "world" : "au", false);
  await load();
  try {
    const land = await (await fetch("data/land.json")).json();
    S.globe = createGlobe($("#globe"), land);
    S.globe.setMarkers(globeMarkers());
  } catch (e) { $("#globe-wrap").innerHTML = '<p class="muted pad">The globe could not load. The table below has the same information.</p>'; }
  setInterval(load, 15 * 60 * 1000);
});
