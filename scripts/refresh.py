#!/usr/bin/env python3
"""Pull fresh Australian cyber-incident headlines and write data/news.json + data/meta.json.

No API keys, no third-party packages. Runs in GitHub Actions every few hours.
The data-type tags it infers are keyword guesses from headlines only; the page labels them as such.
Curated incident cards live in data/incidents.json and are never touched by this script.
"""
import json
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
WINDOW_DAYS = 21
WORLD_WINDOW_DAYS = 14
MAX_ITEMS = 80
UA = "Mozilla/5.0 (compatible; au-cyber-tracker/1.0)"

GOOGLE_QUERIES = [
    "Australia data breach",
    "Australia cyber attack",
    "Australian company cyber incident customer data stolen",
    "OAIC notifiable data breach",
    "ransomware Australia",
    "ACSC cyber security incident Australia",
]
GOOGLE = "https://news.google.com/rss/search?q={q}+when:{d}d&hl=en-AU&gl=AU&ceid=AU:en"
WORLD_QUERIES = [
    "cyberattack state of emergency government systems offline",
    "ransomware attack company confirms data stolen",
    "data breach confirms customers notified regulator",
    "cyberattack government ministry confirms hackers",
    "extortion group claims data leak company",
]
COUNTRIES = [
    ("United States", r"\bU\.?S\.?\b|United States|American|Maryland|Texas|California|New York|Pennsylvania|Missouri|New Jersey|Kansas|Wisconsin|Washington"),
    ("United Kingdom", r"\bUK\b|Britain|British|England|Scotland|Wales|London|NHS"),
    ("Canada", r"Canad|Ottawa|Ontario|Quebec"),
    ("Germany", r"German|Berlin"), ("France", r"France|French|Paris"), ("Switzerland", r"Switzerland|Swiss|Nestl"),
    ("Italy", r"Ital"), ("Spain", r"Spain|Spanish"), ("Netherlands", r"Netherlands|Dutch"),
    ("Japan", r"Japan|Tokyo"), ("South Korea", r"South Korea|Korea|Seoul|\bLG\b|Samsung"),
    ("Taiwan", r"Taiwan|Foxconn"), ("China", r"China|Chinese|Beijing"), ("India", r"India|Indian|Mumbai|Delhi"),
    ("Singapore", r"Singapore"), ("Thailand", r"Thai"), ("Indonesia", r"Indonesia"), ("New Zealand", r"New Zealand|\bNZ\b"),
    ("Brazil", r"Brazil"), ("Mexico", r"Mexic"),
]
DIRECT_FEEDS = [
    ("iTnews", "https://www.itnews.com.au/RSS/rss.ashx", False),
    ("The Register", "https://www.theregister.com/security/headlines.atom", True),
]

INCIDENT_RE = re.compile(
    r"breach|cyber ?attack|cyber ?incident|cyber ?security incident|hack|ransomware|data leak|leaked|"
    r"stolen|data theft|compromis|unauthori[sz]ed access|extortion|ddos|scam warning|phishing", re.I)
AU_RE = re.compile(
    r"austral|\bAU\b|OAIC|ACSC|\bASD\b|sydney|melbourne|brisbane|perth|adelaide|canberra|\bNSW\b|\bQLD\b|"
    r"woolworths|coles|bunnings|wesfarmers|qantas|optus|telstra|medibank|nab\b|commonwealth bank|\bANZ\b|"
    r"westpac|australia post|jb hi-?fi|officeworks|crown|medicare", re.I)
AU_OUTLETS = re.compile(
    r"SBS|ABC|SmartCompany|iTnews|Cyber Daily|Mediaweek|news\.com\.au|9News|Nine|Guardian|Financial Review|"
    r"Sydney Morning Herald|The Age|Herald Sun|Courier Mail|7NEWS|Sky News|The Australian|"
    r"InnovationAus|ZDNet|CSO Australia|Information Age|Retail Insight|Kalkine|Mirage|The West|"
    r"Brisbane Times|WAtoday|Canberra Times|Channel 10|10 News|ACS|Lawyers Weekly|Insurance News|"
    r"Gadgets 360|Proactive|RNZ|Stuff|NZ Herald", re.I)

# Headline keyword guesses. (type, regex)
DATA_HINTS = [
    ("payment_card", r"credit card|payment card|card (details|data|number)|payment (details|data|information)|checkout"),
    ("bank", r"bank (account|details)|financial (data|information|details)|banking details|superannuation"),
    ("credentials", r"password|credential|login details"),
    ("gov_id", r"passport|driver'?s? licen[cs]e|medicare|tax file|\bTFN\b|identity document|ID document"),
    ("health", r"health|medical|patient|hospital|clinic|prescription|fertility|aged care|ivf"),
    ("employee", r"employee|staff|worker|payroll"),
    ("dob", r"date of birth|birthdate|birthday|\bDOB\b"),
    ("contact", r"customer data|personal (data|information|details)|names?\b|email|phone|address|contact details|records"),
    ("loyalty", r"loyalty|rewards|membership"),
]
NEG_RE = re.compile(r"\b(no|not|without|didn'?t|did not|wasn'?t|were not|weren'?t)\b(?:\W+\w+){0,4}?\W+", re.I)

# Organisations on curated cards, used to link headlines to a card.
def load_curated():
    try:
        return json.loads((DATA / "incidents.json").read_text())["incidents"]
    except Exception:
        return []


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read()


def strip(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or "")).strip()


def parse_date(s):
    if not s:
        return None
    try:
        d = parsedate_to_datetime(s)
    except Exception:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def parse_feed(raw, default_source):
    root = ET.fromstring(raw)
    items = []
    # RSS
    for it in root.iter("item"):
        title = strip(it.findtext("title"))
        link = (it.findtext("link") or "").strip()
        src_el = it.find("source")
        source = strip(src_el.text) if src_el is not None and src_el.text else default_source
        desc = strip(it.findtext("description"))
        items.append((title, link, parse_date(it.findtext("pubDate")), source, desc))
    # Atom
    ns = "{http://www.w3.org/2005/Atom}"
    for it in root.iter(ns + "entry"):
        title = strip(it.findtext(ns + "title"))
        link_el = it.find(ns + "link")
        link = link_el.get("href") if link_el is not None else ""
        desc = strip(it.findtext(ns + "summary") or it.findtext(ns + "content"))
        items.append((title, link, parse_date(it.findtext(ns + "updated") or it.findtext(ns + "published")),
                      default_source, desc))
    return items


def split_google_title(title, source):
    # Google News titles look like "Headline - Outlet"
    if source and title.endswith(" - " + source):
        return title[: -len(source) - 3]
    m = re.match(r"^(.*) - ([^-]{2,40})$", title)
    return m.group(1) if m else title


def infer(text):
    found, not_found = [], []
    low = text
    for key, pat in DATA_HINTS:
        m = re.search(pat, low, re.I)
        if not m:
            continue
        start = max(0, m.start() - 40)
        window = low[start : m.start()]
        if NEG_RE.search(window) and not re.search(r"\bbut\b|\bhowever\b", window, re.I):
            not_found.append(key)
        else:
            found.append(key)
    # "contact" is a weak guess when a stronger type already matched alone
    return found, not_found


def norm(t):
    return set(re.findall(r"[a-z0-9]{3,}", t.lower()))


def collect(queries, window_days, direct, need_au):
    """Return (kept_items, ok_sources, failed_sources)."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=window_days)
    ok, failed, raw = [], [], []
    for q in queries:
        url = GOOGLE.format(q=urllib.parse.quote_plus(q), d=window_days)
        try:
            for title, link, dt, source, desc in parse_feed(fetch(url), "Google News"):
                raw.append((split_google_title(title, source), link, dt, source, desc, "google"))
            ok.append("Google News: " + q)
        except Exception as e:  # one dead feed must not stop the refresh
            failed.append(f"Google News: {q} ({type(e).__name__})")
    for name, url, needs_au in direct:
        try:
            for title, link, dt, source, desc in parse_feed(fetch(url), name):
                raw.append((title, link, dt, name, desc, "direct-au" if needs_au else "direct"))
            ok.append(name)
        except Exception as e:
            failed.append(f"{name} ({type(e).__name__})")
    kept = []
    for title, link, dt, source, desc, kind in raw:
        if not title or not link or not dt or dt < cutoff or not INCIDENT_RE.search(title):
            continue
        text = f"{title}. {desc}"
        if need_au:
            if kind == "direct-au" and not AU_RE.search(text):
                continue
            if kind in ("google", "direct") and not (AU_RE.search(text) or AU_OUTLETS.search(source or "")):
                continue
        kept.append({"title": title, "url": link, "source": source, "published": dt.isoformat()})
    return kept, ok, failed


def dedupe(items, cap):
    items.sort(key=lambda x: x["published"], reverse=True)
    out, seen = [], []
    for it in items:
        words = norm(it["title"])
        if any(words and s and len(words & s) / len(words | s) > 0.6 for s in seen):
            continue
        seen.append(words)
        out.append(it)
        if len(out) >= cap:
            break
    return out


def main():
    now = datetime.now(timezone.utc)
    DATA.mkdir(exist_ok=True)

    # ---- Australia ----
    au, ok1, bad1 = collect(GOOGLE_QUERIES, WINDOW_DAYS, DIRECT_FEEDS, need_au=True)
    curated = load_curated()
    alias_map = []
    for inc in curated:
        if inc.get("archive"):
            continue
        for a in inc.get("aliases", []):
            alias_map.append((re.compile(r"\b" + re.escape(a) + r"\b", re.I), inc["id"]))
    for it in au:
        found, not_found = infer(it["title"])  # headline only: aggregator descriptions are noisy
        it["data_inferred"], it["data_not_inferred"] = found, not_found
        it["incident_id"] = next((iid for rx, iid in alias_map if rx.search(it["title"])), None)
    au = dedupe(au, MAX_ITEMS)
    (DATA / "news.json").write_text(json.dumps({"generated_at": now.isoformat(), "items": au}, indent=1))

    # ---- World (non-Australian focus) ----
    wd, ok2, bad2 = collect(WORLD_QUERIES, WORLD_WINDOW_DAYS, [], need_au=False)
    world = []
    for it in wd:
        if re.search(r"austral|\bNAB\b|woolworths|bunnings|qantas|optus", it["title"], re.I):
            continue  # those belong on the Australia tab
        country = next((c for c, rx in COUNTRIES if re.search(rx, it["title"])), None)
        it["country"] = country
        it["data_inferred"], it["data_not_inferred"] = infer(it["title"])
        world.append(it)
    world = dedupe(world, MAX_ITEMS)
    (DATA / "news_world.json").write_text(json.dumps({"generated_at": now.isoformat(), "items": world}, indent=1))

    ok, failed = ok1 + ok2, bad1 + bad2
    (DATA / "meta.json").write_text(json.dumps({
        "last_refreshed": now.isoformat(),
        "headline_count": len(au), "world_headline_count": len(world),
        "sources_ok": ok, "sources_failed": failed,
        "window_days": WINDOW_DAYS, "world_window_days": WORLD_WINDOW_DAYS,
        "scope": "Q4 2026 (1 Oct to 31 Dec 2026)",
    }, indent=1))
    print(f"wrote {len(au)} AU + {len(world)} world headlines; ok={len(ok)} failed={len(failed)}")
    for f in failed:
        print("  failed:", f, file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
