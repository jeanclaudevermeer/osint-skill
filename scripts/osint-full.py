#!/usr/bin/env python3
"""
OSINT Unified Pipeline — Phase 8 (Full Dossier)
Master script that runs ALL other OSINT phases in sequence and combines
their reports into a single comprehensive dossier.

Phases run:
  0. osint-recon.py           — pre-research intelligence (if --recon)
  1. osint-username.py        — username scan + alias detection
  2. osint-username-extended.py — extended platform scan (200 platforms)
  3. osint-maigret.py         — Maigret database: 1400+ platforms
  4. osint-dorking.py         — Brave Search dorking
  4. osint-profile.py         — deep profile scrape
  5. osint-pivot.py           — cross-pivot, discover new leads
  6. osint-wayback.py         — Wayback Machine historical snapshots
  7. osint-email.py           — email intelligence   (if --email provided)
  8. osint-breach.py          — breach check         (if --email provided)
  9. osint-domain.py          — domain intelligence  (if --domain provided)

Usage:
    python3 osint-full.py USERNAME
    python3 osint-full.py USERNAME --email user@example.com --domain example.com
    python3 osint-full.py USERNAME --skip dorking,wayback
    python3 osint-full.py USERNAME --quick
    python3 osint-full.py --recon --name "John Doe" --location "Belgium" --quick
    python3 osint-full.py --target output/target-johndoe.json --quick

Output: knowledge/osint/YYYY-MM-DD-FULL-DOSSIER-<username>.md
"""

import sys
import re
import os
import json
import time
import argparse
import subprocess
from datetime import datetime
from pathlib import Path

# Mode constants
MODE_PERSON = "person"
MODE_COMPANY = "company"

# ── IP/PII sanitization ──────────────────────────────────────────────────────
_RE_IP_PARAM = re.compile(r'[&?]ip=[\d.]+')
_RE_IP_BARE  = re.compile(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
_RE_GOOGLEVIDEO = re.compile(r'https?://[^\s"]*googlevideo\.com[^\s"]*')
_RE_YTIMG = re.compile(r'https?://i\.ytimg\.com[^\s"]*')

def sanitize_dossier(text: str) -> str:
    """Strip IP addresses and CDN garbage from dossier output."""
    # Remove full googlevideo URLs (contain our IP)
    text = _RE_GOOGLEVIDEO.sub('[CDN URL removed]', text)
    # Remove ytimg thumbnail URLs (noise)
    text = _RE_YTIMG.sub('[thumbnail removed]', text)
    # Strip ip= parameters from remaining URLs
    text = _RE_IP_PARAM.sub('', text)
    return text

WORKSPACE = Path(__file__).parent.parent.parent.parent
SCRIPTS   = Path(__file__).parent

# Confidence level constants
CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_MEDIUM = "MEDIUM"

# ─── Target JSON loader ───────────────────────────────────────────────────────

def load_target(path):
    """Load target.json from osint-recon.py and return as dict. Returns None on error."""
    try:
        p = Path(path)
        if not p.exists():
            print(f"  ⚠️  target.json not found: {path}")
            return None
        data = json.loads(p.read_text())
        return data
    except Exception as exc:
        print(f"  ⚠️  Failed to load target.json: {exc}")
        return None


def enrich_from_target(target_data, username=None, email=None, domain=None):
    """
    Build enriched lists of usernames, emails, domains from target.json.
    Returns (usernames_list, emails_list, domains_list, companies_list).
    """
    usernames = []
    if username:
        usernames.append(username)

    emails = []
    if email:
        emails.append(email)

    domains = []
    if domain:
        domains.append(domain)

    companies = []

    if not target_data:
        return usernames, emails, domains, companies

    identity = target_data.get("identity", {})

    # Enrich usernames (cap at 5)
    for u in identity.get("usernames", []):
        if u.lower() not in [x.lower() for x in usernames]:
            usernames.append(u)
    usernames = usernames[:5]

    # Enrich emails (cap at 5)
    for e in identity.get("emails", []):
        if e.lower() not in [x.lower() for x in emails]:
            emails.append(e)
    emails = emails[:5]

    # Enrich domains
    for d in target_data.get("domains", []):
        if d not in domains:
            domains.append(d)

    # Enrich companies from organizations (cap at 3)
    for org in target_data.get("organizations", []):
        name = org.get("name", "")
        if name and name not in companies:
            companies.append(name)
    companies = companies[:3]

    return usernames, emails, domains, companies


# ─── Phase definitions ────────────────────────────────────────────────────────

# Each phase: (id, script, [extra_args_factory], label)
# extra_args_factory receives (username, email, domain) and returns list of str args.
# A None factory means no extra args beyond the positional username.

def _phase_username(u, e, d):      return [u, "--aliases"]
def _phase_username_ext(u, e, d):  return [u, "--max-platforms", "200"]
def _phase_dorking(u, e, d):       return [u]
def _phase_profile(u, e, d):       return [u]
def _phase_pivot(u, e, d):         return [u]
def _phase_wayback(u, e, d):       return [u]
def _phase_email(u, e, d):         return [e] if e else None
def _phase_breach(u, e, d):        return [e] if e else None
def _phase_domain(u, e, d):        return [d] if d else None
def _phase_social(u, e, d):        return [u, "--max-followers", "30"]
def _phase_image(u, e, d):         return [u, "--download"]
def _phase_maigret(u, e, d):       return [u, "--limit", "300", "--top-en", "--save"]
def _phase_geo(u, e, d):
    args = [u]
    if d:
        args += ["--domain", d]
    return args

ALL_PHASES = [
    ("username",  "osint-username.py",          _phase_username,     "Username Scan + Aliases"),
    ("extended",  "osint-username-extended.py",  _phase_username_ext, "Extended Platform Scan"),
    ("maigret",   "osint-maigret.py",            _phase_maigret,      "Maigret 1400+ Platform Scan"),
    ("dorking",   "osint-dorking.py",            _phase_dorking,      "Google Dorking (Brave)"),
    ("profile",   "osint-profile.py",            _phase_profile,      "Deep Profile Scrape"),
    ("pivot",     "osint-pivot.py",              _phase_pivot,        "Cross-Pivot Engine"),
    ("wayback",   "osint-wayback.py",            _phase_wayback,      "Wayback Machine"),
    ("social",    "osint-social-graph.py",       _phase_social,       "Social Graph Analysis"),
    ("image",     "osint-image.py",              _phase_image,        "Image Intelligence"),
    ("geo",       "osint-geo.py",                _phase_geo,          "Geolocation Intelligence"),
    ("email",     "osint-email.py",              _phase_email,        "Email Intelligence"),
    ("breach",    "osint-breach.py",             _phase_breach,       "Breach Check"),
    ("domain",    "osint-domain.py",             _phase_domain,       "Domain Intelligence"),
]

# Quick mode: only these phases
QUICK_PHASES = {"username", "dorking", "profile"}

# Phases that benefit from multi-username execution
MULTI_USERNAME_PHASES = {"username", "extended", "maigret", "dorking", "profile", "pivot", "social"}

# Phases that benefit from multi-email execution
MULTI_EMAIL_PHASES = {"email", "breach"}


# ─── Runner ───────────────────────────────────────────────────────────────────

def run_phase(phase_id, script_name, args_list, label):
    """
    Run a single OSINT sub-script via subprocess.
    Returns (success, duration_s, stdout, stderr).
    """
    script_path = SCRIPTS / script_name
    if not script_path.exists():
        return False, 0.0, "", f"Script not found: {script_path}"

    cmd = [sys.executable, str(script_path)] + args_list
    t0  = time.time()

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(WORKSPACE),
            timeout=300,           # 5-minute hard limit per phase
        )
        duration = time.time() - t0
        success  = result.returncode == 0
        return success, duration, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return False, time.time() - t0, "", "timed out after 300s"
    except Exception as exc:
        return False, time.time() - t0, "", str(exc)[:200]


# ─── Report combiner ─────────────────────────────────────────────────────────

def find_today_reports(username, today_str):
    """
    Locate all today's OSINT reports matching the target username.
    Returns list of Path objects sorted by name.
    """
    out_dir = WORKSPACE / "knowledge" / "osint"
    if not out_dir.exists():
        return []

    slug = re.sub(r"[^a-z0-9]", "-", username.lower())[:30]

    # Collect candidates: any file starting with today's date that contains the slug
    candidates = []
    for f in sorted(out_dir.iterdir()):
        name = f.name
        if name.startswith(today_str) and not name.startswith(f"{today_str}-FULL"):
            if slug in name.lower() or username.lower() in name.lower():
                candidates.append(f)

    return candidates


def extract_section(text, heading):
    """Extract content under a markdown heading (## ...) from report text."""
    pattern = rf"^##\s+{re.escape(heading)}\s*\n(.*?)(?=\n## |\Z)"
    m = re.search(pattern, text, re.MULTILINE | re.DOTALL)
    return m.group(1).strip() if m else ""


def extract_value(text, key):
    """Extract a bullet value: '- Key: value' or '- **Key:** value' → 'value'.
    Handles singular/plural and optional (s) suffixes, e.g. Names:, Location(s):
    """
    escaped = re.escape(key)
    # Pattern: optional leading star(s), key, optional plural/variant, optional star(s), colon, value
    pattern = rf"[-*]\s+\**{escaped}(?:s|\(s\))?\**:?\*?\*?\s+(.+)"
    m = re.search(pattern, text, re.IGNORECASE)
    return m.group(1).strip() if m else ""


def extract_platform_counts(report_texts):
    """Try to pull platform presence info from combined reports.
    Priority: extended scan total > maigret > pivot X/Y format.
    """
    # Priority 1: extended scan — "Found: 81 total" + "Platforms checked: 200"
    for key in ("extended", "maigret"):
        text = report_texts.get(key, "")
        m_found   = re.search(r"\*?\*?Found:\*?\*?\s*(\d+)\s+total", text, re.IGNORECASE)
        m_checked = re.search(r"\*?\*?Platforms checked:\*?\*?\s*(\d+)", text, re.IGNORECASE)
        if m_found and m_checked:
            return int(m_found.group(1)), int(m_checked.group(1))

    # Fallback: generic X/Y platforms format
    totals = []
    for text in report_texts.values():
        m = re.search(r"(\d+)\s*/\s*(\d+)\s+platform", text, re.IGNORECASE)
        if m:
            totals.append((int(m.group(1)), int(m.group(2))))
    if not totals:
        return None, None
    confirmed = max(t[0] for t in totals)
    total_platforms = max(t[1] for t in totals)
    return confirmed, total_platforms


def extract_leads_section(text):
    """Extract the leads / new leads section from a pivot or username report."""
    # Try '## Discovered Leads', '## New Leads', '## All Leads'
    for heading in ["Discovered Leads", "New Leads", "All Leads", "Leads"]:
        section = extract_section(text, heading)
        if section:
            return section
    return ""


def _infer_sector_from_sources(target_data):
    """Infer professional sector and role from recon source titles/URLs."""
    if not target_data:
        return "", ""

    # Collect all source titles + snippets
    texts = []
    for src in target_data.get("sources", []):
        texts.append(src.get("title", "").lower())
        texts.append(src.get("snippet", "").lower())
    blob = " ".join(texts)

    # Sector detection patterns (keyword → sector, suggested role)
    sector_signals = [
        (["film", "documentary", "cinema", "director", "festival", "imdb", "movie", "screenwriter"],
         "Film & Media", "Filmmaker / Documentary Director"),
        (["developer", "engineer", "github", "programming", "software", "code", "startup", "saas"],
         "Technology", "Software Developer / Engineer"),
        (["research", "professor", "university", "academic", "phd", "scholar", "publication"],
         "Academia & Research", "Researcher / Academic"),
        (["journalist", "reporter", "news", "press", "editor", "correspondent"],
         "Media & Journalism", "Journalist"),
        (["artist", "gallery", "exhibition", "museum", "painting", "sculpture"],
         "Visual Arts", "Artist"),
        (["musician", "music", "album", "band", "concert", "spotify", "soundcloud"],
         "Music", "Musician"),
        (["lawyer", "attorney", "legal", "law firm", "barrister"],
         "Legal", "Legal Professional"),
        (["doctor", "medical", "hospital", "clinical", "patient", "physician"],
         "Healthcare", "Medical Professional"),
    ]

    best_sector = ""
    best_role = ""
    best_score = 0
    for keywords, sector, role in sector_signals:
        score = sum(1 for kw in keywords if kw in blob)
        if score > best_score:
            best_score = score
            best_sector = sector
            best_role = role

    return (best_sector, best_role) if best_score >= 2 else ("", "")


def _get_key_sources(target_data, max_sources=8):
    """Get the most relevant recon sources for the dossier.
    Filters noise sites and sources about OTHER people (name mismatch)."""
    if not target_data:
        return []
    sources = target_data.get("sources", [])
    target_names = target_data.get("identity", {}).get("names", [])
    target_name = target_names[0].lower() if target_names else ""
    name_parts = target_name.split() if target_name else []

    noise_words = {"wiktionary", "dictionary", "translate", "surname", "etymology",
                   "conjugation", "declension", "pronunciation"}
    good = []
    for s in sources:
        title = s.get("title", "").lower()
        url = s.get("url", "").lower()
        # Skip noise sites
        if any(nw in title for nw in noise_words):
            continue
        # Skip LinkedIn/profiles of OTHER people (name in title doesn't match target)
        if "linkedin.com/in/" in url and target_name:
            # Check if title contains a different person's full name
            if len(name_parts) > 1:
                # Multi-word: title must contain at least the last name
                if not any(p in title for p in name_parts if len(p) > 2):
                    continue
            elif len(name_parts) == 1:
                # Single-word: title must start with the name or name is prominent
                # "Sabine Kitze" → "kitze" is there but "sabine" is the primary person
                title_words = re.split(r'[\s\-–|]+', title)
                if title_words and target_name not in title_words[0]:
                    continue
        if s.get("read") or s.get("relevance", 0) >= 0.5:
            good.append(s)
    good.sort(key=lambda x: -x.get("relevance", 0))
    return good[:max_sources]


def build_recon_intelligence_section(target_data):
    """Build the 'Recon Intelligence' section from target.json data."""
    if not target_data:
        return ""

    lines = []
    lines.append("## Recon Intelligence")
    lines.append("*(pre-research via Brave Search — discovered before technical scan)*")
    lines.append("")

    identity = target_data.get("identity", {})
    prof = target_data.get("professional", {})

    # Identity block
    id_parts = []
    if identity.get("names"):
        id_parts.append(f"**Names:** {', '.join(identity['names'])}")
    if identity.get("usernames"):
        id_parts.append(f"**Usernames:** {', '.join(identity['usernames'])}")
    if identity.get("emails"):
        id_parts.append(f"**Emails:** {', '.join(identity['emails'])}")
    if identity.get("locations"):
        id_parts.append(f"**Locations:** {', '.join(identity['locations'])}")
    for part in id_parts:
        lines.append(f"- {part}")
    lines.append("")

    # Professional block (from recon extraction + inferred sector)
    inferred_sector, inferred_role = _infer_sector_from_sources(target_data)
    role = prof.get("current_role") or inferred_role
    sector = prof.get("sector") or inferred_sector
    if role or sector:
        if role:
            lines.append(f"- **Role:** {role}")
        if sector:
            lines.append(f"- **Sector:** {sector}")
        if prof.get("companies"):
            lines.append(f"- **Companies:** {', '.join(prof['companies'])}")
        if prof.get("skills"):
            lines.append(f"- **Skills:** {', '.join(prof['skills'])}")
        lines.append("")

    # Confirmed platforms
    platforms = target_data.get("platforms", {})
    confirmed = platforms.get("confirmed", [])
    if confirmed:
        lines.append("**Confirmed platforms:**")
        for p in confirmed:
            lines.append(f"- 🟢 **{p.get('platform', '?')}** — {p.get('url', '')}")
        lines.append("")

    # Key sources — the most valuable part of recon
    key_sources = _get_key_sources(target_data)
    if key_sources:
        lines.append("**Key public mentions:**")
        for s in key_sources:
            title = s.get("title", "")[:70]
            url = s.get("url", "")
            read_mark = "📖" if s.get("read") else "🔗"
            lines.append(f"- {read_mark} [{title}]({url})")
        lines.append("")

    # Gaps
    gaps = target_data.get("gaps", [])
    if gaps:
        lines.append(f"**Gaps:** {', '.join(gaps)}")
        lines.append("")

    # Meta (compact)
    meta = target_data.get("meta", {})
    lines.append(f"*Recon: {meta.get('rounds_completed', '?')} rounds, {meta.get('urls_searched', '?')} URLs scanned, {meta.get('urls_read', '?')} pages read, {meta.get('total_time_s', '?')}s*")
    lines.append("")

    return "\n".join(lines)


def build_dossier(username, email, domain, phase_results, report_texts, today_str, total_time, target_data=None):
    """Build the master dossier markdown."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = []

    tools_used = [label for _, label, ok, _, _ in phase_results if ok]
    tools_display = list(dict.fromkeys(t.replace(" (cached)", "") for t in tools_used))

    # Pre-collect data used by multiple sections
    pivot_text = report_texts.get("pivot", "")
    breach_text = report_texts.get("breach", "")
    wayback_text = report_texts.get("wayback", "")

    # Active since
    active_since = ""
    for pat in [r"\*?\*?First seen:\*?\*?\s*(\d{4}-\d{2}-\d{2})", r"(\d{4}-\d{2}-\d{2})\s*\(first snapshot"]:
        m = re.search(pat, wayback_text, re.IGNORECASE)
        if m:
            active_since = m.group(1)
            break

    # Platform counts
    confirmed_platforms = extract_platform_counts(report_texts)
    confirmed, total_platforms = confirmed_platforms

    # Real name
    real_name = ""
    for key in ("pivot", "profile", "username"):
        text = report_texts.get(key, "")
        real_name = extract_value(text, "Name") or extract_value(text, "Real Name")
        if real_name:
            break
    if not real_name and target_data:
        names = target_data.get("identity", {}).get("names", [])
        if names:
            real_name = ", ".join(names)

    # Emails
    emails_found = []
    for m_email in re.finditer(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", pivot_text):
        if m_email.group(0) not in emails_found:
            emails_found.append(m_email.group(0))
    if email and email not in emails_found:
        emails_found.insert(0, email)
    if target_data:
        for e in target_data.get("identity", {}).get("emails", []):
            if e not in emails_found:
                emails_found.append(e)

    # Location
    location = ""
    for key in ("pivot", "profile"):
        text = report_texts.get(key, "")
        loc = extract_value(text, "Location")
        if loc:
            location = loc
            break
    if not location and target_data:
        locs = target_data.get("identity", {}).get("locations", [])
        if locs:
            location = ", ".join(locs)

    # Role/sector
    role = ""
    sector = ""
    if target_data:
        prof = target_data.get("professional", {})
        role = prof.get("current_role", "")
        sector = prof.get("sector", "")
        if not role or not sector:
            s, r = _infer_sector_from_sources(target_data)
            role = role or r
            sector = sector or s

    # ── Header ────────────────────────────────────────────────────────────────
    # Prefer clean recon input name over messy scraped names
    recon_name = ""
    if target_data:
        recon_names = target_data.get("identity", {}).get("names", [])
        if recon_names:
            recon_name = recon_names[0]
    # Clean up scraped names: remove platform suffixes like "(github)" "| Kitze (devto)"
    clean_real_name = real_name
    if real_name and ("|" in real_name or "(" in real_name):
        clean_real_name = re.sub(r'\s*\([^)]*\)', '', real_name)  # strip (github) etc
        clean_real_name = clean_real_name.split("|")[0].strip()    # take first part before |
    display_name = recon_name or clean_real_name or username
    # Clean location too
    if location and "(" in location:
        location = re.sub(r'\s*\([^)]*\)', '', location).strip()
    lines.append(f"# \U0001f575\ufe0f OSINT Dossier: {display_name}")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Target:** {display_name}" + (f" (`{username}`)" if username and username != display_name else ""))
    lines.append(f"**Phases:** {len(tools_display)} | **Runtime:** {total_time:.1f}s  ")
    lines.append("")

    # ── Narrative Summary ─────────────────────────────────────────────────────
    lines.append("## Summary")
    lines.append("")

    # Build narrative
    parts = []
    if role and location:
        parts.append(f"**{display_name}** is a {location}-based {role.lower()}.")
    elif role:
        parts.append(f"**{display_name}** is a {role.lower()}.")
    elif location:
        parts.append(f"**{display_name}** is based in {location}.")
    else:
        parts.append(f"**{display_name}** is the subject of this investigation.")

    if target_data:
        key_sources = _get_key_sources(target_data, max_sources=5)
        if key_sources:
            titles = [s.get("title", "") for s in key_sources if s.get("title")]
            film_sources = [t for t in titles if any(w in t.lower() for w in ["film", "documentary", "cinema", "imdb", "prime video", "festival"])]
            news_sources = [t for t in titles if any(w in t.lower() for w in ["news", "jazeera", "bbc", "reuters", "interview", "periodi"])]
            if film_sources:
                parts.append(f"Publicly known for film work, with mentions on {len(film_sources)} film/media platform(s).")
            if news_sources:
                parts.append(f"Featured in {len(news_sources)} news/media source(s).")

    if confirmed is not None:
        parts.append(f"Digital footprint spans {confirmed} of {total_platforms} platforms scanned.")
    if target_data:
        unames = target_data.get("identity", {}).get("usernames", [])
        if unames:
            uname_str = ", ".join(f"`{u}`" for u in unames[:3])
            parts.append(f"Primary username(s): {uname_str}.")
    if emails_found:
        parts.append(f"Known email(s): {', '.join(emails_found[:3])}.")
    if active_since:
        parts.append(f"Online presence dates back to at least {active_since}.")
    if breach_text:
        if "high risk" in breach_text.lower() or "definite" in breach_text.lower():
            parts.append("\u26a0\ufe0f Found in known data breaches.")
        elif "no breach" in breach_text.lower():
            parts.append("No known data breaches.")

    lines.append(" ".join(parts))
    lines.append("")

    # ── Recon Intelligence ────────────────────────────────────────────────────
    if target_data:
        recon_section = build_recon_intelligence_section(target_data)
        if recon_section:
            lines.append(recon_section)

    # ── Key Facts table ───────────────────────────────────────────────────────
    lines.append("## Key Facts")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|-------|-------|")
    lines.append(f"| **Names** | {real_name or 'unknown'} |")
    lines.append(f"| **Location** | {location or 'unknown'} |")
    lines.append(f"| **Email(s)** | {', '.join(emails_found) if emails_found else 'none found'} |")
    if target_data:
        unames = target_data.get("identity", {}).get("usernames", [])
        if unames:
            uname_str = ", ".join(f"`{u}`" for u in unames)
            lines.append(f"| **Username(s)** | {uname_str} |")
    if role:
        lines.append(f"| **Profession** | {role} |")
    if sector:
        lines.append(f"| **Sector** | {sector} |")
    if confirmed is not None:
        lines.append(f"| **Platforms** | {confirmed}/{total_platforms} confirmed |")
    if breach_text:
        if "high risk" in breach_text.lower() or "definite" in breach_text.lower():
            lines.append("| **Breaches** | \u26a0\ufe0f Found in breaches |")
        elif "no breach" in breach_text.lower():
            lines.append("| **Breaches** | \u2705 Clean |")
    else:
        lines.append("| **Breaches** | Not checked |")
    if active_since:
        lines.append(f"| **Active since** | {active_since} |")
    lines.append("")

    # ── Platform Presence ─────────────────────────────────────────────────────
    lines.append("## Platform Presence")
    lines.append("*(combined from username scan + extended scan)*")
    lines.append("")

    username_text  = report_texts.get("username", "")
    extended_text  = report_texts.get("extended", "")

    # Parse results from base scan - only count HIGH/MEDIUM as confirmed
    base_high = []
    base_medium = []
    base_uncertain = []
    for line in username_text.splitlines():
        if "🟢" in line or "HIGH" in line:
            base_high.append(line.strip())
        elif "🟡" in line or "MEDIUM" in line:
            base_medium.append(line.strip())
        elif "🔴" in line or "UNCERTAIN" in line:
            base_uncertain.append(line.strip())

    # Parse results from extended scan
    ext_high = []
    ext_medium = []
    ext_uncertain = []
    for line in extended_text.splitlines():
        if "🟢" in line or "HIGH" in line:
            ext_high.append(line.strip())
        elif "🟡" in line or "MEDIUM" in line:
            ext_medium.append(line.strip())
        elif "🔴" in line or "UNCERTAIN" in line:
            ext_uncertain.append(line.strip())

    # Calculate stats
    total_high = len(base_high) + len(ext_high)
    total_medium = len(base_medium) + len(ext_medium)
    total_uncertain = len(base_uncertain) + len(ext_uncertain)
    total_fp_filtered = total_uncertain  # These are likely false positives

    if total_high > 0 or total_medium > 0 or total_uncertain > 0:
        lines.append(f"**Summary:** 🟢 {total_high} HIGH | 🟡 {total_medium} MEDIUM | 🔴 {total_uncertain} UNCERTAIN")
        if total_fp_filtered > 0:
            lines.append(f"**Likely false positives filtered:** {total_fp_filtered}")
        lines.append("")

    # Show HIGH first, then MEDIUM (sorted by confidence)
    all_confirmed = [(l, CONFIDENCE_HIGH) for l in base_high + ext_high] + \
                    [(l, CONFIDENCE_MEDIUM) for l in base_medium + ext_medium]
    all_confirmed_sorted = sorted(all_confirmed, key=lambda x: 0 if x[1] == CONFIDENCE_HIGH else 1)

    if all_confirmed_sorted:
        lines.append("**Confirmed profiles (HIGH/MEDIUM only):**")
        for l, conf in all_confirmed_sorted[:30]:
            lines.append(l)
        if len(all_confirmed_sorted) > 30:
            lines.append(f"*...and {len(all_confirmed_sorted) - 30} more (see raw reports)*")
        lines.append("")

    # Show uncertain results separately
    all_uncertain = base_uncertain + ext_uncertain
    if all_uncertain:
        lines.append("**⚠️ Uncertain results (likely false positives, verify manually):**")
        for l in all_uncertain[:15]:
            lines.append(l)
        if len(all_uncertain) > 15:
            lines.append(f"*...and {len(all_uncertain) - 15} more*")
        lines.append("")

    if not all_confirmed_sorted and not all_uncertain:
        lines.append("*No platform data available*")
        lines.append("")

    # Helper: only add a section if there's actual content
    def _add_section_if_content(title, subtitle, report_key, headings_to_try, max_chars=2500, max_lines=40):
        """Add a dossier section only if the report has real content."""
        text = report_texts.get(report_key, "")
        if not text:
            return
        section = ""
        for heading in headings_to_try:
            section = extract_section(text, heading)
            if section:
                break
        if not section:
            body_lines = [l for l in text.splitlines() if not l.startswith("# ") and l.strip()]
            section = "\n".join(body_lines[:max_lines])
        if section.strip():
            lines.append(f"## {title}")
            lines.append(f"*({subtitle})*")
            lines.append("")
            lines.append(section[:max_chars])
            lines.append("")

    # ── Digital Footprint ─────────────────────────────────────────────────────
    dorking_text = report_texts.get("dorking", "")
    if dorking_text:
        dork_section = ""
        for heading in ["Dork Results", "Results", "Findings"]:
            dork_section = extract_section(dorking_text, heading)
            if dork_section:
                break
        if not dork_section:
            result_lines = [l for l in dorking_text.splitlines()
                            if "http" in l or l.strip().startswith("-") or l.strip().startswith("*")]
            dork_section = "\n".join(result_lines[:40])
        if dork_section.strip():
            lines.append("## Digital Footprint")
            lines.append("*(web mentions, posts, articles)*")
            lines.append("")
            lines.append(dork_section[:3000])
            lines.append("")

    # ── Profile Intelligence (only if real data found) ────────────────────────
    profile_text = report_texts.get("profile", "")
    if profile_text and "found on 0/" not in profile_text.lower() and "no identity data" not in profile_text.lower():
        _add_section_if_content(
            "Profile Intelligence", "tech stack, interests, influence",
            "profile", ["Profile Data", "Profile Summary", "Summary", "Intelligence"])

    # ── Network & Connections (only if content) ───────────────────────────────
    if pivot_text.strip():
        # Check if pivot actually found something (not just errors)
        has_real_data = "✅" in pivot_text or "found: True" in pivot_text.lower()
        if has_real_data:
            lines.append("## Network & Connections")
            lines.append("*(discovered leads, connected accounts)*")
            lines.append("")
            # Only include successful platform sections and leads, skip ❌ errors
            in_found_section = False
            in_leads_section = False
            for line in pivot_text.splitlines():
                # Skip header lines
                if line.startswith("# ") or line.startswith("**Generated"):
                    continue
                # Include ✅ sections
                if "### ✅" in line:
                    in_found_section = True
                    in_leads_section = False
                    lines.append(line)
                    continue
                # Include Discovered Leads
                if "Discovered Leads" in line or "Suggested Next" in line:
                    in_found_section = False
                    in_leads_section = True
                    lines.append(line)
                    continue
                # Skip ❌ sections
                if "### ❌" in line:
                    in_found_section = False
                    in_leads_section = False
                    continue
                # Skip meta lines
                if line.startswith("**Phase:") or line.startswith("**Platforms pivoted:") or line.startswith("**Found:"):
                    continue
                if in_found_section or in_leads_section:
                    lines.append(line)
            lines.append("")

    # ── Historical Presence (only if snapshots found) ─────────────────────────
    if (wayback_text.strip()
        and "profiles with snapshots: 0" not in wayback_text.lower()
        and "no snapshots found" not in wayback_text.lower()):
        _add_section_if_content(
            "Historical Presence", "Wayback Machine archived snapshots",
            "wayback", ["Snapshot Summary", "Summary", "Wayback"])

    # ── Breach Exposure (only if checked and has data) ────────────────────────
    if breach_text.strip():
        lines.append("## Breach Exposure")
        lines.append(f"*(breach check for {email})*")
        lines.append("")
        for heading in ["Breach Results", "Breaches", "Results"]:
            section = extract_section(breach_text, heading)
            if section:
                lines.append(section[:2000])
                break
        else:
            body_lines = [l for l in breach_text.splitlines() if not l.startswith("# ") and l.strip()]
            lines.append("\n".join(body_lines[:30]))
        lines.append("")

    # ── Domain Intelligence (only if checked and has data) ────────────────────
    domain_text = report_texts.get("domain", "")
    if domain_text.strip():
        lines.append("## Domain Intelligence")
        lines.append(f"*(domain scan for {domain})*")
        lines.append("")
        for heading in ["Domain Data", "DNS", "WHOIS", "Results"]:
            section = extract_section(domain_text, heading)
            if section:
                lines.append(section[:2000])
                break
        else:
            body_lines = [l for l in domain_text.splitlines() if not l.startswith("# ") and l.strip()]
            lines.append("\n".join(body_lines[:40]))
        lines.append("")

    # ── All Discovered Leads ──────────────────────────────────────────────────
    lines.append("## All Discovered Leads")
    lines.append("*(master list of all usernames, emails, domains discovered across all tools)*")
    lines.append("")

    # Collect from pivot leads section + any email patterns across all reports
    all_emails  = set()
    all_domains = set()
    all_names   = set()
    all_unames  = set()

    for text in report_texts.values():
        for m in re.finditer(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", text):
            all_emails.add(m.group(0))
        # Extract domain patterns from pivot/profile
        for m in re.finditer(r"https?://([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", text):
            host = m.group(1)
            # Skip major known platforms
            if not any(p in host for p in ["twitter", "github", "reddit", "youtube",
                                            "instagram", "wayback", "archive.org",
                                            "google", "brave", "bing"]):
                all_domains.add(host)

    # Add recon emails/domains to leads
    if target_data:
        for e in target_data.get("identity", {}).get("emails", []):
            all_emails.add(e)
        for d in target_data.get("domains", []):
            all_domains.add(d)

    # Pull leads from pivot report specifically
    leads_raw = extract_leads_section(pivot_text)
    if leads_raw:
        lines.append("**From Pivot Engine:**")
        lines.append(leads_raw[:1500])
        lines.append("")

    if all_emails:
        lines.append("**Emails found:**")
        for e_addr in sorted(all_emails)[:20]:
            lines.append(f"- {e_addr}")
        lines.append("")

    if all_domains:
        lines.append("**Domains/URLs encountered:**")
        for d_host in sorted(all_domains)[:20]:
            lines.append(f"- {d_host}")
        lines.append("")

    if not leads_raw and not all_emails and not all_domains:
        lines.append("*No additional leads discovered*")
        lines.append("")

    # ── Raw Reports ───────────────────────────────────────────────────────────
    lines.append("## Raw Reports")
    lines.append("")
    for phase_id, label, ok, duration, report_path in phase_results:
        status = "✅" if ok else "❌"
        if report_path:
            rel_path = report_path.relative_to(WORKSPACE) if isinstance(report_path, Path) else report_path
            lines.append(f"- {status} **{label}** ({duration:.1f}s) → `{rel_path}`")
        else:
            lines.append(f"- {status} **{label}** ({duration:.1f}s) → *no file saved*")
    lines.append("")

    lines.append("---")
    lines.append(f"*Generated by osint-full.py — James Neural OSINT Toolkit | {now}*")

    return "\n".join(lines)


# ─── Report file finder (per phase) ───────────────────────────────────────────

PHASE_REPORT_PATTERNS = {
    "username":  r"^{date}-(?:username|aliases)-{slug}",
    "extended":  r"^{date}-username-extended-{slug}",
    "dorking":   r"^{date}-dorking-{slug}",
    "profile":   r"^{date}-profile-{slug}",
    "pivot":     r"^{date}-pivot-{slug}",
    "wayback":   r"^{date}-wayback-{slug}",
    "email":     r"^{date}-email-",
    "breach":    r"^{date}-breach-",
    "domain":    r"^{date}-domain-",
}


def find_phase_report(phase_id, username, email, domain, today_str):
    """Find the output file written by a phase script, if any."""
    out_dir = WORKSPACE / "knowledge" / "osint"
    if not out_dir.exists():
        return None

    if not username:
        return None
    slug = re.sub(r"[^a-z0-9]", "-", username.lower())[:30]
    pat  = PHASE_REPORT_PATTERNS.get(phase_id, "")
    pat  = pat.replace("{date}", re.escape(today_str)).replace("{slug}", slug)

    if not pat:
        return None

    for f in sorted(out_dir.iterdir()):
        if re.match(pat, f.name, re.IGNORECASE):
            return f

    return None


# ─── Company mode helper ──────────────────────────────────────────────────────

def run_company_mode(company, domain, output=None, no_save=False):
    """Run osint-company.py for company mode and return result."""
    script_path = SCRIPTS / "osint-company.py"
    if not script_path.exists():
        print(f"❌ Company script not found: {script_path}")
        return False, None
    
    cmd = [sys.executable, str(script_path), "--company", company, "--domain", domain]
    
    if output:
        cmd.extend(["--output", str(output)])
    
    print(f"\n🏢 Running Company OSINT Mode")
    print(f"   Company: {company}")
    print(f"   Domain:  {domain}")
    print("=" * 60)
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(WORKSPACE),
            timeout=300,
        )
        
        if result.returncode == 0:
            print(f"  ✅ Company OSINT completed successfully")
            if result.stdout:
                # Print last few lines of output
                lines = [l for l in result.stdout.splitlines() if l.strip()][-5:]
                for line in lines:
                    print(f"     {line}")
            return True, output
        else:
            print(f"  ❌ Company OSINT failed")
            if result.stderr:
                err_lines = result.stderr.strip().splitlines()[-3:]
                for line in err_lines:
                    print(f"     stderr: {line}")
            return False, None
    except subprocess.TimeoutExpired:
        print(f"  ❌ Company OSINT timed out after 300s")
        return False, None
    except Exception as exc:
        print(f"  ❌ Company OSINT error: {exc}")
        return False, None


# ─── Multi-target phase execution ────────────────────────────────────────────

def execute_phase_for_targets(phase_id, script_name, args_factory, label,
                               primary_username, primary_email, primary_domain,
                               all_usernames, all_emails,
                               skip, today_str):
    """
    Execute a phase potentially multiple times for multiple targets.
    Returns list of (phase_id, label, ok, duration, report_path) tuples
    and a merged report_text string.
    """
    results = []
    merged_text = ""

    # Determine which targets to run for based on phase type
    if phase_id in MULTI_USERNAME_PHASES:
        # Run for each username (primary first), cap at 3 for profile/pivot/social
        if phase_id in {"profile", "pivot", "social"}:
            targets = all_usernames[:3]
        else:
            targets = all_usernames  # already capped at 5

        for i, uname in enumerate(targets):
            run_label = label if i == 0 else f"{label} [{uname}]"
            phase_args = args_factory(uname, primary_email, primary_domain)
            if phase_args is None:
                continue

            print(f"\n  🔄 [{run_label}]")
            print(f"     Running: python3 {script_name} {' '.join(phase_args)}")

            ok, duration, stdout, stderr = run_phase(phase_id, script_name, phase_args, run_label)

            if stdout:
                tail_lines = [l for l in stdout.splitlines() if l.strip()][-6:]
                for tl in tail_lines:
                    print(f"     {tl}")

            if ok:
                print(f"  ✅ [{run_label}] completed in {duration:.1f}s")
            else:
                print(f"  ❌ [{run_label}] failed after {duration:.1f}s")
                if stderr:
                    err_tail = stderr.strip().splitlines()[-3:]
                    for el in err_tail:
                        print(f"     stderr: {el}")

            report_path = find_phase_report(phase_id, uname, primary_email, primary_domain, today_str)
            if report_path and report_path.exists():
                try:
                    text = report_path.read_text()
                    if i == 0:
                        merged_text = text
                    else:
                        # Append additional username reports
                        merged_text += f"\n\n---\n### Additional scan: {uname}\n\n{text}"
                except Exception:
                    pass

            # Use phase_id for primary, phase_id+username for extras
            result_phase_id = phase_id if i == 0 else f"{phase_id}_{uname}"
            results.append((result_phase_id, run_label, ok, duration, report_path))

        # Handle dorking: also run for discovered names/emails from recon
        # This is handled in main() for the dorking phase specifically

    elif phase_id in MULTI_EMAIL_PHASES:
        # Run for each email
        for i, em in enumerate(all_emails):
            if not em:
                continue
            run_label = label if i == 0 else f"{label} [{em}]"
            phase_args = args_factory(primary_username, em, primary_domain)
            if phase_args is None:
                continue

            print(f"\n  🔄 [{run_label}]")
            print(f"     Running: python3 {script_name} {' '.join(phase_args)}")

            ok, duration, stdout, stderr = run_phase(phase_id, script_name, phase_args, run_label)

            if stdout:
                tail_lines = [l for l in stdout.splitlines() if l.strip()][-4:]
                for tl in tail_lines:
                    print(f"     {tl}")

            if ok:
                print(f"  ✅ [{run_label}] completed in {duration:.1f}s")
            else:
                print(f"  ❌ [{run_label}] failed after {duration:.1f}s")
                if stderr:
                    err_tail = stderr.strip().splitlines()[-2:]
                    for el in err_tail:
                        print(f"     stderr: {el}")

            report_path = find_phase_report(phase_id, primary_username, em, primary_domain, today_str)
            if report_path and report_path.exists():
                try:
                    text = report_path.read_text()
                    if i == 0:
                        merged_text = text
                    else:
                        merged_text += f"\n\n---\n### Additional scan: {em}\n\n{text}"
                except Exception:
                    pass

            result_phase_id = phase_id if i == 0 else f"{phase_id}_{i}"
            results.append((result_phase_id, run_label, ok, duration, report_path))

    else:
        # Single-run phase (wayback, image, geo, domain)
        phase_args = args_factory(primary_username, primary_email, primary_domain)
        if phase_args is None:
            return [], ""

        print(f"\n  🔄 [{label}]")
        print(f"     Running: python3 {script_name} {' '.join(phase_args)}")

        ok, duration, stdout, stderr = run_phase(phase_id, script_name, phase_args, label)

        if stdout:
            tail_lines = [l for l in stdout.splitlines() if l.strip()][-6:]
            for tl in tail_lines:
                print(f"     {tl}")

        if ok:
            print(f"  ✅ [{label}] completed in {duration:.1f}s")
        else:
            print(f"  ❌ [{label}] failed after {duration:.1f}s")
            if stderr:
                err_tail = stderr.strip().splitlines()[-3:]
                for el in err_tail:
                    print(f"     stderr: {el}")

        report_path = find_phase_report(phase_id, primary_username, primary_email, primary_domain, today_str)
        if report_path and report_path.exists():
            try:
                merged_text = report_path.read_text()
            except Exception:
                pass

        results.append((phase_id, label, ok, duration, report_path))

    return results, merged_text


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Unified Pipeline (Phase 8) — run all phases and combine into a dossier"
    )
    parser.add_argument("username", nargs="?", help="Target username (for person mode)")
    parser.add_argument("--mode", default=MODE_PERSON, choices=[MODE_PERSON, MODE_COMPANY],
                        help=f"OSINT mode: person (default) or company")
    parser.add_argument("--company", help="Company name (required for company mode, or auto-triggered from recon)")
    parser.add_argument("--domain", help="Target domain (required for company mode, optional for person)")
    parser.add_argument("--email",  help="Target email address (enables email + breach phases)")
    parser.add_argument("--skip",   default="",
                        help="Comma-separated list of phase IDs to skip "
                             "(e.g. --skip dorking,wayback)")
    parser.add_argument("--quick",  action="store_true",
                        help="Quick mode: username + dorking + profile only")
    parser.add_argument("--no-save", action="store_true",
                        help="Print dossier to stdout only, don't save")
    parser.add_argument("--output",  help="Custom output file path for the dossier")
    # Recon integration flags
    parser.add_argument("--target", help="Path to target.json from osint-recon.py (enriches all phases)")
    parser.add_argument("--recon",  action="store_true",
                        help="Run osint-recon.py first, then use its output (requires --name or username)")
    parser.add_argument("--name",   help="Target's real name (used with --recon)")
    parser.add_argument("--location", help="Location hint (used with --recon)")
    args = parser.parse_args()

    # ── Mode: Company ─────────────────────────────────────────────────────────
    if args.mode == MODE_COMPANY:
        if not args.company or not args.domain:
            print("❌ Company mode requires --company and --domain flags")
            print("   Example: python3 osint-full.py --mode company --company 'Guardsquare' --domain 'guardsquare.com'")
            sys.exit(1)
        
        today_str = datetime.now().strftime("%Y-%m-%d")
        slug = re.sub(r"[^a-z0-9]", "-", args.company.lower())[:30]
        
        if args.output:
            out_path = Path(args.output)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / f"{today_str}-company-DOSSIER-{slug}.md"
        
        success, _ = run_company_mode(
            company=args.company,
            domain=args.domain,
            output=str(out_path) if not args.no_save else None,
            no_save=args.no_save
        )
        
        if success and not args.no_save:
            print(f"\n✅ Company dossier saved: {out_path}")
        sys.exit(0 if success else 1)

    # ── Validate person mode args ─────────────────────────────────────────────
    # Need at least a username or --recon with --name
    if not args.username and not args.recon and not args.target:
        print("❌ Person mode requires a username argument, or --recon with --name, or --target")
        print("   Examples:")
        print("     python3 osint-full.py username123")
        print("     python3 osint-full.py --recon --name 'John Doe' --location 'Belgium'")
        print("     python3 osint-full.py --target output/target-johndoe.json")
        sys.exit(1)

    if args.recon and not args.name and not args.username:
        print("❌ --recon requires --name or a username argument")
        sys.exit(1)

    username  = args.username
    email     = args.email
    domain    = args.domain
    today_str = datetime.now().strftime("%Y-%m-%d")

    # Build skip set
    skip = {s.strip().lower() for s in args.skip.split(",") if s.strip()}
    if args.quick:
        skip = {pid for pid, _, _, _ in ALL_PHASES if pid not in QUICK_PHASES}

    print(f"\n🕵️  OSINT Unified Pipeline — Phase 8")
    if username:
        print(f"   Target:  {username}")
    if args.name:
        print(f"   Name:    {args.name}")
    if email:
        print(f"   Email:   {email}")
    if domain:
        print(f"   Domain:  {domain}")
    if args.recon:
        print(f"   Mode:    RECON-FIRST (Phase 0 intelligence gathering)")
    if args.quick:
        print(f"   Mode:    QUICK (username + dorking + profile)")
    if skip:
        print(f"   Skipped: {', '.join(sorted(skip))}")
    print("=" * 60)

    overall_start = time.time()
    phase_results = []  # (phase_id, label, ok, duration, report_path)
    report_texts  = {}
    target_data   = None

    # Merge protection placeholder — loaded after username is resolved from target.json
    _needs_merge = bool(skip)

    # ── Phase 0: Recon (if --recon flag) ─────────────────────────────────────
    if args.recon:
        recon_args = []
        if args.name:
            recon_args += ["--name", args.name]
        if args.location:
            recon_args += ["--location", args.location]
        if args.company:
            recon_args += ["--company", args.company]
        if username:
            recon_args += ["--username", username]

        print(f"\n  🔍 [Phase 0: Recon Pre-Research]")
        print(f"     Running: python3 osint-recon.py {' '.join(recon_args)}")

        ok, dur, stdout, stderr = run_phase("recon", "osint-recon.py", recon_args, "Recon Pre-Research")

        if stdout:
            tail_lines = [l for l in stdout.splitlines() if l.strip()][-8:]
            for tl in tail_lines:
                print(f"     {tl}")

        if ok:
            print(f"  ✅ [Recon Pre-Research] completed in {dur:.1f}s")
        else:
            print(f"  ⚠️  [Recon Pre-Research] failed after {dur:.1f}s — continuing without recon")
            if stderr:
                err_tail = stderr.strip().splitlines()[-3:]
                for el in err_tail:
                    print(f"     stderr: {el}")

        # Find the target.json output
        slug_key = (args.name or username or "").lower()
        slug_key = re.sub(r'[^a-z0-9]+', '-', slug_key).strip('-')
        # osint-recon.py saves to skills/osint/output/
        recon_output_dir = SCRIPTS.parent / "output"
        target_path = recon_output_dir / f"target-{slug_key}.json"

        if target_path.exists():
            args.target = str(target_path)
            print(f"  📋 Recon output: {target_path}")
        else:
            # Try searching for any recently created target-*.json
            if recon_output_dir.exists():
                candidates = sorted(
                    recon_output_dir.glob("target-*.json"),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True
                )
                if candidates:
                    args.target = str(candidates[0])
                    print(f"  📋 Recon output (found): {candidates[0]}")

        phase_results.append(("recon", "Recon Pre-Research", ok, dur, None))

    # ── Load target.json ─────────────────────────────────────────────────────
    if args.target:
        target_data = load_target(args.target)
        if target_data:
            print(f"\n  📋 Loaded target.json: {args.target}")
            identity = target_data.get("identity", {})
            discovered_usernames = identity.get("usernames", [])
            discovered_emails    = identity.get("emails", [])
            if discovered_usernames:
                print(f"     Usernames discovered: {', '.join(discovered_usernames)}")
            if discovered_emails:
                print(f"     Emails discovered:    {', '.join(discovered_emails)}")

    # ── Set primary username from recon if not provided ───────────────────────
    if not username and target_data:
        discovered = target_data.get("identity", {}).get("usernames", [])
        if discovered:
            username = discovered[0]
            print(f"  🎯 Primary username set from recon: {username}")
        elif args.name:
            # Fallback: use name as slug
            username = re.sub(r'[^a-z0-9]+', '-', args.name.lower()).strip('-')
            print(f"  🎯 Primary username derived from name: {username}")

    if not username:
        print("❌ Could not determine a target username. Provide username or use --recon --name.")
        sys.exit(1)

    # ── Build enriched target lists ───────────────────────────────────────────
    all_usernames, all_emails, all_domains, all_companies = enrich_from_target(
        target_data, username, email, domain
    )

    # Update domain if enriched
    if all_domains and not domain:
        domain = all_domains[0]

    if len(all_usernames) > 1:
        print(f"\n  👥 Multi-username mode: {', '.join(all_usernames)}")
    if len(all_emails) > 1:
        print(f"  📧 Multi-email mode: {', '.join(all_emails)}")

    # ── Merge protection: pre-load cached reports for skipped phases ─────────
    # Only load reports that belong to THIS target (not other targets from same day)
    if _needs_merge and username:
        # Phases that require specific parameters to be meaningful
        email_phases = {"email", "breach"}
        domain_phases = {"domain"}
        for phase_id, script_name, _, label in ALL_PHASES:
            if phase_id in skip:
                # Don't load email/breach reports if we have no email for this target
                if phase_id in email_phases and not email:
                    continue
                if phase_id in domain_phases and not domain:
                    continue
                existing_report = find_phase_report(phase_id, username, email, domain, today_str)
                if existing_report and existing_report.exists():
                    try:
                        report_texts[phase_id] = existing_report.read_text()
                        phase_results.append((phase_id, f"{label} (cached)", True, 0, existing_report))
                    except Exception:
                        pass

    # ── Main pipeline ─────────────────────────────────────────────────────────
    for phase_id, script_name, args_factory, label in ALL_PHASES:
        # Skip?
        if phase_id in skip:
            print(f"\n  ⏭️  [{label}] — skipped")
            continue

        # Check if phase requires email/domain that we don't have
        # Do a quick check with primary values
        test_args = args_factory(username, all_emails[0] if all_emails else None, domain)
        if test_args is None:
            print(f"\n  ⏭️  [{label}] — skipped (no target provided)")
            continue

        # Execute phase (potentially multi-target)
        results, merged_text = execute_phase_for_targets(
            phase_id, script_name, args_factory, label,
            username, all_emails[0] if all_emails else None, domain,
            all_usernames, all_emails,
            skip, today_str
        )

        # Store results
        for r in results:
            phase_results.append(r)

        # Store merged text for primary phase_id
        if merged_text:
            report_texts[phase_id] = merged_text

    # ── Auto-run company OSINT for discovered organizations ───────────────────
    if all_companies and "domain" not in skip:
        for i, company_name in enumerate(all_companies):
            # Try to find domain for this company from target_data
            company_domain = domain
            if target_data:
                for org in target_data.get("organizations", []):
                    if org.get("name") == company_name and org.get("domain"):
                        company_domain = org["domain"]
                        break

            if not company_domain:
                print(f"\n  ⏭️  [Company OSINT: {company_name}] — skipped (no domain available)")
                continue

            print(f"\n  🏢 [Company OSINT: {company_name}]")
            today_str_now = datetime.now().strftime("%Y-%m-%d")
            slug_co = re.sub(r"[^a-z0-9]", "-", company_name.lower())[:30]
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            co_out_path = out_dir / f"{today_str_now}-company-{slug_co}.md"

            ok, _ = run_company_mode(
                company=company_name,
                domain=company_domain,
                output=str(co_out_path),
                no_save=False
            )
            phase_results.append((f"company_{i}", f"Company OSINT: {company_name}", ok, 0.0, co_out_path if ok else None))

    total_time = time.time() - overall_start
    ok_count   = sum(1 for _, _, ok, _, _ in phase_results if ok)
    total_run  = len(phase_results)

    print("\n" + "=" * 60)
    print(f"\n📊 Pipeline complete for `{username}`")
    print(f"   Phases run:      {total_run}")
    print(f"   Phases OK:       {ok_count}")
    print(f"   Phases failed:   {total_run - ok_count}")
    print(f"   Total runtime:   {total_time:.1f}s")
    if target_data:
        print(f"   Recon data:      loaded ({args.target})")
    print("\n📄 Assembling master dossier...")

    dossier = build_dossier(
        username, email, domain,
        phase_results, report_texts,
        today_str, total_time,
        target_data=target_data,
    )

    if args.no_save:
        print("\n" + dossier)
    else:
        if args.output:
            out_path = Path(args.output)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            slug     = re.sub(r"[^a-z0-9]", "-", username.lower())[:30]
            out_path = out_dir / f"{today_str}-FULL-DOSSIER-{slug}.md"

        out_path.parent.mkdir(parents=True, exist_ok=True)
        dossier = sanitize_dossier(dossier)
        out_path.write_text(dossier)
        print(f"\n✅ Master dossier saved: {out_path}")


if __name__ == "__main__":
    main()
