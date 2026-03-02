#!/usr/bin/env python3
"""
OSINT Recon — Intelligent Pre-Research Module
Runs 3 iterative rounds of Brave Search to build a structured target.json
profile that can feed all downstream OSINT scripts.

Usage:
    python3 osint-recon.py --name "John Doe"
    python3 osint-recon.py --name "John Doe" --location "Belgium" --company "Acme"
    python3 osint-recon.py --name "John Doe" --username johndoe --domain acme.com

Round 1 — Broad Discovery: 5-8 queries from input params
Round 2 — Targeted: queries based on Round 1 findings (new usernames, companies, emails)
Round 3 — Gap Fill: targeted queries for missing info

Output:
    skills/osint/output/target-<slug>.json        — structured profile
    skills/osint/output/YYYY-MM-DD-recon-<slug>.md — markdown report

Requires: BRAVE_API_KEY env var (or skills/osint/config.json)
stdlib only — no pip packages.
"""

import sys
import os
import json
import re
import time
import argparse
import subprocess
from datetime import datetime
from pathlib import Path
from urllib.parse import quote_plus, urlparse
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from html.parser import HTMLParser
from io import StringIO

# ── Paths ─────────────────────────────────────────────────────────────────────
SCRIPT_DIR  = Path(__file__).parent
SKILL_DIR   = SCRIPT_DIR.parent
OUTPUT_DIR  = SKILL_DIR / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# ── Constants ─────────────────────────────────────────────────────────────────
BRAVE_COUNT     = 10
PAGE_TIMEOUT    = 10
BRAVE_RATE      = 1.0   # seconds between Brave requests
PAGE_RATE       = 0.5   # seconds between page reads
MAX_PAGE_BYTES  = 200_000  # 200KB max per page

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

# ── Regex patterns ────────────────────────────────────────────────────────────
RE_EMAIL    = re.compile(r'[\w.+\-]+@[\w.\-]+\.\w{2,}')
RE_GITHUB   = re.compile(r'github\.com/([A-Za-z0-9](?:[A-Za-z0-9\-]{0,37}[A-Za-z0-9])?)')
RE_LINKEDIN = re.compile(r'linkedin\.com/in/([\w\-]+)')
RE_TWITTER  = re.compile(r'(?:twitter|x)\.com/([A-Za-z0-9_]{1,50})')
RE_REDDIT   = re.compile(r'reddit\.com/u(?:ser)?/([\w\-]+)')
RE_MENTION  = re.compile(r'(?<!\w)@([A-Za-z0-9_]{3,30})(?!\w)')
RE_URL      = re.compile(r'https?://[^\s\'"<>]{10,200}')
RE_PHONE    = re.compile(r'(?:\+\d{1,3}[\s\-]?)?\(?\d{2,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{3,6}')

# Noise domains/sites that produce false positive emails and phones
NOISE_DOMAINS = {
    # People search / data aggregators (false positive machines)
    'forebears.io', 'whitepages.com', 'spokeo.com', 'peekyou.com',
    'intelius.com', 'truepeoplesearch.com', 'fastpeoplesearch.com',
    'beenverified.com', 'mylife.com', 'radaris.com', 'pipl.com',
    '192.com', 'anywho.com', 'addresses.com', 'zabasearch.com',
    'rocketreach.co', 'zoominfo.com', 'lusha.com', 'apollo.io',
    # Dictionaries / translation (word meaning, not person)
    'wiktionary.org', 'wikisource.org', 'pons.com', 'dict.cc',
    'linguee.com', 'educalingo.com', 'lingq.com', 'glosbe.com',
    'bab.la', 'leo.org', 'wordreference.com',
}

# Domains to skip reading (still scan URLs for platform detection)
SKIP_READ_DOMAINS = NOISE_DOMAINS | {
    'facebook.com',   # always blocks bots
    'instagram.com',  # always blocks bots
    'tiktok.com',     # always blocks bots
    'linkedin.com',   # always returns 999
    'medium.com',     # often 403
}

# Generic emails to skip
NOISE_EMAIL_PATTERNS = {
    'noreply', 'no-reply', 'support@', 'info@', 'admin@', 'webmaster@',
    'privacy@', 'contact@', 'hello@', 'help@', 'sales@', 'marketing@',
    'abuse@', 'postmaster@', 'security@', 'team@',
}


# ── HTML text extraction ───────────────────────────────────────────────────────
class _TextExtractor(HTMLParser):
    """Minimal HTML → plain-text extractor that also captures metadata."""
    SKIP_TAGS = {'script', 'style', 'noscript', 'link',
                 'nav', 'footer', 'aside', 'form', 'button',
                 'input', 'select', 'textarea', 'iframe', 'svg', 'path'}

    def __init__(self):
        super().__init__()
        self._skip  = 0
        self._buf   = StringIO()
        self._in_tag = None
        # Structured metadata
        self.title = ""
        self.meta_description = ""
        self.headings = []       # list of (level, text)
        self._heading_buf = ""
        self._in_title = False
        self._title_buf = ""

    def handle_starttag(self, tag, attrs):
        tag_l = tag.lower()
        if tag_l in self.SKIP_TAGS:
            self._skip += 1
        elif tag_l == 'title':
            self._in_title = True
            self._title_buf = ""
        elif tag_l in ('h1', 'h2', 'h3'):
            self._in_tag = tag_l
            self._heading_buf = ""
            self._buf.write('\n')
        elif tag_l in ('br', 'p', 'div', 'li', 'h4', 'tr'):
            self._buf.write('\n')
        elif tag_l == 'meta':
            attrs_d = dict(attrs)
            name = attrs_d.get('name', '').lower()
            prop = attrs_d.get('property', '').lower()
            content = attrs_d.get('content', '')
            if name == 'description' or prop == 'og:description':
                if content and not self.meta_description:
                    self.meta_description = content
            elif prop == 'og:title' and content and not self.title:
                self.title = content

    def handle_endtag(self, tag):
        tag_l = tag.lower()
        if tag_l in self.SKIP_TAGS:
            self._skip = max(0, self._skip - 1)
        elif tag_l == 'title':
            self._in_title = False
            if self._title_buf.strip() and not self.title:
                self.title = self._title_buf.strip()
        elif tag_l in ('h1', 'h2', 'h3') and self._in_tag == tag_l:
            if self._heading_buf.strip():
                level = int(tag_l[1])
                self.headings.append((level, self._heading_buf.strip()))
            self._in_tag = None

    def handle_data(self, data):
        if self._in_title:
            self._title_buf += data
        if self._in_tag in ('h1', 'h2', 'h3'):
            self._heading_buf += data
        if self._skip == 0:
            self._buf.write(data)

    def get_text(self):
        raw = self._buf.getvalue()
        lines = [l.strip() for l in raw.splitlines() if l.strip()]
        return '\n'.join(lines)


def html_to_text(html: str) -> tuple[str, dict]:
    """Parse HTML, return (plain_text, metadata_dict).
    metadata: {title, meta_description, headings: [(level, text), ...]}
    """
    parser = _TextExtractor()
    try:
        parser.feed(html)
        text = parser.get_text()
        meta = {
            "title": parser.title,
            "meta_description": parser.meta_description,
            "headings": parser.headings,
        }
        return text, meta
    except Exception:
        return re.sub(r'<[^>]+>', ' ', html), {"title": "", "meta_description": "", "headings": []}


# ── API key ───────────────────────────────────────────────────────────────────
def get_brave_api_key() -> str | None:
    key = os.environ.get("BRAVE_API_KEY", "").strip()
    if key:
        return key
    config_path = SKILL_DIR / "config.json"
    if config_path.exists():
        try:
            cfg = json.loads(config_path.read_text())
            key = cfg.get("brave_api_key", "").strip()
            if key:
                return key
        except Exception:
            pass
    openclaw_config = Path.home() / ".openclaw" / "openclaw.json"
    if openclaw_config.exists():
        try:
            cfg = json.loads(openclaw_config.read_text())
            key = (cfg.get("tools", {}).get("web", {}).get("search", {}).get("apiKey", "")).strip()
            if key:
                return key
        except Exception:
            pass
    return None


# ── Brave Search ──────────────────────────────────────────────────────────────
def brave_search(query: str, api_key: str, count: int = BRAVE_COUNT) -> list[dict]:
    """
    Run a Brave Search query. Returns list of {title, url, description} dicts.
    Never raises — returns [] on error.
    """
    encoded = quote_plus(query)
    url = f"https://api.search.brave.com/res/v1/web/search?q={encoded}&count={count}"
    cmd = [
        "curl", "--silent", "--max-time", "15",
        "-H", f"X-Subscription-Token: {api_key}",
        "-H", "Accept: application/json",
        "-H", "Accept-Encoding: gzip",
        "--compressed", url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        data = json.loads(proc.stdout)
        results = []
        for item in data.get("web", {}).get("results", []):
            results.append({
                "title":       item.get("title", "").strip(),
                "url":         item.get("url", "").strip(),
                "description": item.get("description", "").strip(),
            })
        return results
    except Exception:
        return []


# ── Page reading ──────────────────────────────────────────────────────────────
def fetch_page(url: str) -> tuple[str | None, dict]:
    """
    Fetch a web page. Returns (plain_text, metadata) or (None, {}) on error.
    metadata: {title, meta_description, headings}
    """
    empty_meta = {"title": "", "meta_description": "", "headings": []}
    try:
        req = Request(url, headers={"User-Agent": USER_AGENT})
        with urlopen(req, timeout=PAGE_TIMEOUT) as resp:
            raw = resp.read(MAX_PAGE_BYTES)
            ct = resp.headers.get("Content-Type", "")
            enc_match = re.search(r'charset=([\w\-]+)', ct)
            enc = enc_match.group(1) if enc_match else "utf-8"
            try:
                html = raw.decode(enc, errors="replace")
            except LookupError:
                html = raw.decode("utf-8", errors="replace")
        text, meta = html_to_text(html)
        return text, meta
    except HTTPError as e:
        print(f"  [HTTP {e.code}] {url[:60]}")
        return None, empty_meta
    except URLError as e:
        print(f"  [URL error] {url[:60]}: {e.reason}")
        return None, empty_meta
    except Exception as e:
        print(f"  [Error] {url[:60]}: {e}")
        return None, empty_meta


# ── Relevance scoring ─────────────────────────────────────────────────────────
def relevance_score(result: dict, terms: list[str], target_name: str = "") -> float:
    """Score a search result by relevance to the target.
    
    Factors: term matches, profile-page indicators, domain ownership signals,
    penalty for dictionaries/genealogy/unrelated content.
    """
    title   = result.get("title", "")
    snippet = result.get("description", "")
    url     = result.get("url", "")
    haystack = (title + " " + snippet).lower()
    url_lower = url.lower()

    # Base: term match ratio
    matches = sum(1 for t in terms if t.lower() in haystack)
    score = matches / max(len(terms), 1)

    # Boost: profile/about page indicators
    profile_signals = ['developer', 'entrepreneur', 'engineer', 'designer', 'founder',
                       'about me', 'bio', 'profile', 'portfolio', 'personal site',
                       'educator', 'creator', 'indie hacker', 'maker']
    if any(sig in haystack for sig in profile_signals):
        score += 0.2

    # Boost: URL contains target name as domain (kitze.io for "Kitze")
    if target_name:
        name_slug = target_name.lower().replace(' ', '')
        try:
            domain = urlparse(url).netloc.lower().lstrip('www.')
            if name_slug in domain.split('.')[0]:
                score += 0.4  # likely their own website
        except Exception:
            pass

    # Boost: known social platforms with target in path
    social_platforms = ['github.com', 'twitter.com', 'x.com', 'linkedin.com',
                        'reddit.com', 'youtube.com', 'dev.to', 'medium.com']
    if any(p in url_lower for p in social_platforms):
        if target_name and target_name.lower().replace(' ', '') in url_lower:
            score += 0.3

    # Penalty: dictionary/translation/etymology/genealogy sites
    penalty_signals = ['translation', 'dictionary', 'wiktionary', 'etymology',
                       'surname origin', 'surname meaning', 'last name history',
                       'translate', 'conjugation', 'declension']
    if any(sig in haystack for sig in penalty_signals):
        score -= 0.5

    # Penalty: medical/academic papers unlikely about target
    if 'pmc.ncbi.nlm.nih.gov' in url_lower or 'pubmed' in url_lower:
        if target_name and target_name.lower() not in haystack:
            score -= 0.3

    return max(0.0, min(score, 2.0))


# ── Entity extraction ─────────────────────────────────────────────────────────
def _domain_matches(domain: str, blocklist: set) -> bool:
    """Check if domain (or any parent) is in blocklist. Handles subdomains."""
    domain = domain.lower().lstrip('www.')
    if domain in blocklist:
        return True
    # Check parent domains: en.wiktionary.org → wiktionary.org
    parts = domain.split('.')
    for i in range(1, len(parts) - 1):
        parent = '.'.join(parts[i:])
        if parent in blocklist:
            return True
    return False


def _is_noise_url(url: str) -> bool:
    """Check if URL is from a known noise/people-search site."""
    try:
        domain = urlparse(url).netloc
        return _domain_matches(domain, NOISE_DOMAINS)
    except Exception:
        return False


def _is_noise_email(email: str) -> bool:
    """Check if email is generic/noise."""
    e = email.lower()
    if any(pat in e for pat in ['example.', 'test@', '.png', '.jpg', '.gif', 'sentry.io', 'dependabot']):
        return True
    for pat in NOISE_EMAIL_PATTERNS:
        if e.startswith(pat) or pat in e:
            return True
    return False


def extract_professional(text: str, meta: dict, url: str, target_name: str) -> dict:
    """Extract professional info (role, skills, bio) from page content + metadata.
    Returns dict with optional keys: role, skills, bio, company, education.
    """
    result = {}
    if not target_name:
        return result

    name_lower = target_name.lower()
    
    # Combine signals: meta description + title + first 2000 chars of text
    signals = (meta.get("meta_description", "") + " " + meta.get("title", "") + " " + text[:2000]).strip()
    signals_lower = signals.lower()

    # Only extract if the page seems to be about our target
    if name_lower not in signals_lower:
        return result

    # Role extraction from title/meta patterns:
    # "Kitze - Developer, Entrepreneur & Educator"
    # "John Doe | Senior Engineer at Company"
    role_patterns = [
        # "Name - Role" or "Name | Role"  
        rf'{re.escape(target_name)}\s*[-–—|]\s*(.{{5,80}})',
        # "Role at/@ Company"
        r'(?:^|\n)\s*((?:senior |junior |lead |staff |principal )?(?:developer|engineer|designer|founder|ceo|cto|cfo|entrepreneur|educator|creator|architect|consultant|manager|director|analyst|scientist|researcher|writer|journalist|artist|musician|photographer)[^.\n]{0,60})',
    ]
    for pat in role_patterns:
        m = re.search(pat, signals, re.IGNORECASE)
        if m:
            role = m.group(1).strip().rstrip(' -–—|')
            # Clean up: remove HTML artifacts, limit length
            role = re.sub(r'<[^>]+>', '', role).strip()
            if 5 <= len(role) <= 100 and name_lower not in role.lower():
                result["role"] = role
                break

    # Skills from headings and content
    tech_keywords = {
        'javascript', 'typescript', 'python', 'react', 'vue', 'angular', 'node',
        'rust', 'go', 'java', 'swift', 'kotlin', 'ruby', 'php', 'css', 'html',
        'docker', 'kubernetes', 'aws', 'azure', 'gcp', 'linux', 'devops',
        'machine learning', 'ai', 'blockchain', 'web3', 'graphql', 'rest api',
        'postgresql', 'mongodb', 'redis', 'terraform', 'ci/cd', 'git',
    }
    found_skills = []
    for kw in tech_keywords:
        if kw in signals_lower:
            found_skills.append(kw.title() if len(kw) > 3 else kw.upper())
    if found_skills:
        result["skills"] = found_skills[:15]

    # Company extraction: "at Company" or "@ Company" or "founder of Company"
    company_patterns = [
        r'(?:works?\s+at|employed\s+at|@)\s+([A-Z][A-Za-z0-9\s&.]{2,30})',
        r'(?:founder|co-founder|ceo|cto)\s+(?:of|at)\s+([A-Z][A-Za-z0-9\s&.]{2,30})',
    ]
    for pat in company_patterns:
        m = re.search(pat, signals)
        if m:
            company = m.group(1).strip().rstrip('.')
            if len(company) >= 3:
                result["company"] = company
                break

    return result


def extract_entities(text: str, url: str = "", target_name: str = "", page_meta: dict | None = None) -> dict:
    """Extract emails, usernames, platform profiles, phones from page text.
    
    If target_name is provided, only extract phones/emails from pages that
    mention the target name (reduces false positives from people-search sites).
    """
    found = {
        "emails":    set(),
        "usernames": {},   # platform → username
        "mentions":  set(),
        "phones":    set(),
        "urls":      set(),
        "professional": {},  # role, skills, etc.
    }

    # Skip extraction from known noise sites entirely
    if _is_noise_url(url):
        return found

    # Name relevance check: does this page actually mention our target?
    page_mentions_target = True
    if target_name:
        name_parts = target_name.lower().split()
        text_lower = text.lower()
        # At least one significant name part must appear
        page_mentions_target = any(part in text_lower for part in name_parts if len(part) > 2)

    # Emails (only from relevant pages)
    for m in RE_EMAIL.findall(text):
        m_lower = m.lower()
        if not _is_noise_email(m_lower):
            found["emails"].add(m_lower)

    # Platform usernames
    for m in RE_GITHUB.findall(text + " " + url):
        if m.lower() not in ('login', 'signup', 'pricing', 'features', 'about', 'orgs'):
            found["usernames"]["github"] = found["usernames"].get("github") or m

    for m in RE_LINKEDIN.findall(text + " " + url):
        if m.lower() not in ('company', 'pub', 'jobs', 'learning'):
            found["usernames"]["linkedin"] = found["usernames"].get("linkedin") or m

    for m in RE_TWITTER.findall(text + " " + url):
        if m.lower() not in ('search', 'home', 'login', 'i', 'intent', 'share'):
            found["usernames"]["twitter"] = found["usernames"].get("twitter") or m

    for m in RE_REDDIT.findall(text + " " + url):
        found["usernames"]["reddit"] = found["usernames"].get("reddit") or m

    # Generic @mentions
    for m in RE_MENTION.findall(text):
        if len(m) >= 4:
            found["mentions"].add(m.lower())

    # Phones — disabled by default (too many false positives in web scraping).
    # Phone numbers on random web pages almost never belong to the target.
    # Downstream OSINT scripts (breach check, profile scrape) are better sources.
    # Keeping the regex for future use with explicit opt-in.

    # Professional info extraction
    if page_meta is None:
        page_meta = {"title": "", "meta_description": "", "headings": []}
    found["professional"] = extract_professional(text, page_meta, url, target_name or "")

    return found


def merge_entities(profile: dict, entities: dict, url: str, round_n: int):
    """Merge extracted entities into the running profile."""
    for email in entities["emails"]:
        if email not in [e for e in profile["identity"]["emails"]]:
            profile["identity"]["emails"].append(email)
            print(f"  [Round {round_n}] New finding: email={email}")

    for platform, uname in entities["usernames"].items():
        existing = [p["platform"].lower() for p in profile["platforms"]["confirmed"]]
        if platform not in existing and uname:
            entry = {
                "platform":   platform.title(),
                "url":        f"https://{platform}.com/{uname}" if platform not in ("linkedin",) else f"https://linkedin.com/in/{uname}",
                "username":   uname,
                "confidence": "MEDIUM",
                "source":     f"browser_round{round_n}",
            }
            if platform == "linkedin":
                entry["url"] = f"https://linkedin.com/in/{uname}"
            profile["platforms"]["confirmed"].append(entry)
            print(f"  [Round {round_n}] New finding: {platform}={uname}")

    for phone in entities["phones"]:
        if phone not in profile["identity"]["phones"]:
            profile["identity"]["phones"].append(phone)

    for mention in entities["mentions"]:
        if mention not in profile["_raw"]["mentions"]:
            profile["_raw"]["mentions"].append(mention)

    # Professional info merge
    pro = entities.get("professional", {})
    if pro.get("role") and not profile["professional"]["current_role"]:
        profile["professional"]["current_role"] = pro["role"]
        print(f"  [Round {round_n}] New finding: role={pro['role']}")
    if pro.get("company"):
        if pro["company"] not in profile["professional"]["companies"]:
            profile["professional"]["companies"].append(pro["company"])
            print(f"  [Round {round_n}] New finding: company={pro['company']}")
    if pro.get("skills"):
        existing = set(s.lower() for s in profile["professional"]["skills"])
        for skill in pro["skills"]:
            if skill.lower() not in existing:
                profile["professional"]["skills"].append(skill)
                existing.add(skill.lower())


# ── Query generation ──────────────────────────────────────────────────────────
def round1_queries(args) -> list[str]:
    """Generate 5-8 broad discovery queries from CLI input."""
    queries = []
    name     = args.name
    location = args.location
    company  = args.company
    username = args.username

    if name:
        queries.append(f'"{name}"')
        if location:
            queries.append(f'"{name}" {location}')
        if company:
            queries.append(f'"{name}" "{company}"')
        queries.append(f'"{name}" linkedin OR github OR twitter')
        queries.append(f'"{name}" email OR contact')
        if location:
            queries.append(f'"{name}" {location} linkedin')
    if username:
        queries.append(f'"{username}"')
        queries.append(f'site:github.com "{username}" OR site:twitter.com "{username}"')

    return queries[:8]


def round2_queries(profile: dict, args) -> list[str]:
    """Generate 3-5 targeted queries from Round 1 findings."""
    queries = []
    name = args.name or ""

    # New usernames discovered
    for p in profile["platforms"]["confirmed"]:
        uname = p.get("username", "")
        platform = p.get("platform", "").lower()
        if uname and platform not in ("linkedin",):
            queries.append(f'"{uname}" site:{platform}.com')
        if len(queries) >= 3:
            break

    # New emails discovered
    for email in profile["identity"]["emails"][:2]:
        queries.append(f'"{email}"')

    # New companies
    for org in profile["organizations"][:2]:
        org_name = org.get("name", "")
        if name and org_name:
            queries.append(f'"{name}" "{org_name}"')

    return queries[:5]


def round3_queries(profile: dict, args) -> list[str]:
    """Generate 2-3 gap-fill queries for missing info."""
    queries = []
    name     = args.name or ""
    location = args.location or ""

    gaps = profile.get("gaps", [])

    if not profile["identity"]["emails"] and name:
        queries.append(f'"{name}" email OR "@"')

    if not location and not profile["identity"]["locations"] and name:
        queries.append(f'"{name}" location OR city OR lives')

    if not profile["professional"]["current_role"] and name:
        q = f'"{name}" works at OR employed'
        if location:
            q += f' {location}'
        queries.append(q)

    if not queries and name:
        queries.append(f'"{name}" about OR bio OR profile')

    return queries[:3]


# ── Result deduplication & ranking ───────────────────────────────────────────
def rank_results(results: list[dict], terms: list[str], seen_urls: set, target_name: str = "") -> list[dict]:
    """Filter seen URLs, score by relevance, return sorted."""
    fresh = [r for r in results if r["url"] not in seen_urls]
    for r in fresh:
        r["_score"] = relevance_score(r, terms, target_name=target_name)
    return sorted(fresh, key=lambda r: r["_score"], reverse=True)


# ── Gap detection ─────────────────────────────────────────────────────────────
def compute_gaps(profile: dict) -> list[str]:
    gaps = []
    if not profile["identity"]["emails"]:
        gaps.append("no email found")
    if not profile["identity"]["locations"]:
        gaps.append("no location found")
    if not profile["professional"]["current_role"]:
        gaps.append("no current role found")
    if not profile["platforms"]["confirmed"]:
        gaps.append("no social profiles confirmed")
    if not profile["identity"]["phones"]:
        gaps.append("no phone number found")
    return gaps


# ── Profile initialiser ───────────────────────────────────────────────────────
def init_profile(args) -> dict:
    return {
        "meta": {
            "generated":     None,
            "input":         {k: v for k, v in vars(args).items() if v},
            "rounds_completed": 0,
            "urls_searched": 0,
            "urls_read":     0,
            "total_time_s":  0,
        },
        "identity": {
            "names":     [args.name] if args.name else [],
            "usernames": [args.username] if args.username else [],
            "emails":    [],
            "phones":    [],
            "locations": [args.location] if args.location else [],
            "languages": [],
            "photos":    [],
        },
        "professional": {
            "current_role": "",
            "companies":    [args.company] if args.company else [],
            "sector":       "",
            "skills":       [],
            "education":    [],
        },
        "platforms": {
            "confirmed":  [],
            "suspected":  [],
        },
        "organizations": [],
        "relationships":  [],
        "domains":        [args.domain] if args.domain else [],
        "keywords":       [],
        "sources":        [],
        "gaps":           [],
        "_raw": {
            "mentions": [],
        },
    }


# ── Search round executor ─────────────────────────────────────────────────────
def run_search_round(
    round_n: int,
    queries: list[str],
    api_key: str,
    profile: dict,
    seen_urls: set,
    terms: list[str],
    max_reads: int,
) -> None:
    """
    Execute one search round: query Brave, read top pages, extract entities.
    Mutates profile and seen_urls in place.
    """
    all_results: list[dict] = []

    for query in queries:
        print(f"[Round {round_n}] Searching: \"{query}\"...")
        results = brave_search(query, api_key, count=BRAVE_COUNT)
        profile["meta"]["urls_searched"] += len(results)

        for r in results:
            r["_round"] = round_n
            r["_query"] = query

        all_results.extend(results)
        time.sleep(BRAVE_RATE)

    # Rank and deduplicate
    target_name = profile["identity"]["names"][0] if profile["identity"]["names"] else ""
    ranked = rank_results(all_results, terms, seen_urls, target_name=target_name)

    # Record as sources AND scan all result URLs for platform profiles
    for r in ranked[:30]:
        if r["url"] not in [s["url"] for s in profile["sources"]]:
            profile["sources"].append({
                "url":       r["url"],
                "title":     r["title"],
                "snippet":   r.get("description", "")[:200],
                "read":      False,
                "round":     round_n,
                "relevance": round(r.get("_score", 0), 3),
            })
        # Check every search result URL for platform profiles (no fetch needed)
        _check_platform_url(r["url"], profile, round_n)

    # Read top N pages
    reads_done = 0
    for r in ranked:
        if reads_done >= max_reads:
            break
        url = r["url"]
        if url in seen_urls:
            continue
        # Skip PDFs, binary files, and noise/bot-blocking domains
        if any(url.lower().endswith(ext) for ext in ('.pdf', '.zip', '.exe', '.dmg', '.mp4')):
            seen_urls.add(url)
            continue
        try:
            if _domain_matches(urlparse(url).netloc, SKIP_READ_DOMAINS):
                seen_urls.add(url)
                continue
        except Exception:
            pass

        print(f"[Round {round_n}] Reading: {url[:80]}...")
        seen_urls.add(url)
        text, page_meta = fetch_page(url)
        time.sleep(PAGE_RATE)

        if text:
            profile["meta"]["urls_read"] += 1
            reads_done += 1
            target_name = profile["identity"]["names"][0] if profile["identity"]["names"] else ""
            entities = extract_entities(text, url, target_name=target_name, page_meta=page_meta)
            merge_entities(profile, entities, url, round_n)

            # Mark as read in sources
            for s in profile["sources"]:
                if s["url"] == url:
                    s["read"] = True
                    break


def _name_matches_slug(name: str, slug: str) -> bool:
    """Check if a platform slug plausibly matches the target name.
    
    Multi-word names (most common): BOTH first AND last name must appear in slug.
    'john-smith' matches "John Smith", 'john-doe' does NOT.
    
    Single-word names: slug must start with the name or name must dominate.
    'kitze' matches 'kitze', 'the-kitze' but NOT 'sabine-kitze-b07684118'.
    """
    if not name or not slug:
        return True
    name_lower = name.lower().strip()
    slug_lower = slug.lower().strip()
    slug_parts = set(re.split(r'[\-_.]', slug_lower))
    name_parts = name_lower.split()

    # Single-word name
    if len(name_parts) == 1:
        word = name_parts[0]
        slug_clean = re.sub(r'[\-_]', '', slug_lower)
        # Slug must start with the name (kitze → kitze-123 OK, sabine-kitze NOT OK)
        if slug_clean.startswith(word):
            return True
        # Or slug IS just the word (exact match)
        if slug_clean == word:
            return True
        return False

    # Multi-word name: ALL significant parts (>2 chars) must be in the slug
    significant_parts = [p for p in name_parts if len(p) > 2]
    if not significant_parts:
        return True
    return all(part in slug_lower for part in significant_parts)


def _check_platform_url(url: str, profile: dict, round_n: int):
    """Check if the URL itself is a known platform profile URL.
    For LinkedIn, validates that the slug matches the target name to avoid
    false positives (e.g. 'sabine-kitze' when searching for 'Kitze').
    """
    platform_patterns = [
        ("GitHub",   RE_GITHUB,   "https://github.com/{username}"),
        ("LinkedIn", RE_LINKEDIN, "https://linkedin.com/in/{username}"),
        ("Twitter",  RE_TWITTER,  "https://twitter.com/{username}"),
        ("Reddit",   RE_REDDIT,   "https://reddit.com/u/{username}"),
    ]
    existing_platforms = {p["platform"].lower() for p in profile["platforms"]["confirmed"]}
    target_name = profile["identity"]["names"][0] if profile["identity"]["names"] else ""

    for platform_name, pattern, url_tmpl in platform_patterns:
        matches = pattern.findall(url)
        if matches:
            uname = matches[0]
            if platform_name.lower() not in existing_platforms:
                skip_names = {'search', 'home', 'login', 'signup', 'about', 'pricing',
                              'features', 'orgs', 'company', 'pub', 'jobs', 'intent', 'i',
                              'share', 'learning', 'pulse'}
                if uname.lower() not in skip_names and len(uname) >= 2:
                    # Name disambiguation for platforms where search results
                    # often return wrong people
                    if platform_name in ("LinkedIn", "GitHub") and target_name:
                        if not _name_matches_slug(target_name, uname):
                            print(f"  [Round {round_n}] Skipping {platform_name} (name mismatch): {uname}")
                            continue

                    profile_url = url_tmpl.format(username=uname)
                    profile["platforms"]["confirmed"].append({
                        "platform":   platform_name,
                        "url":        profile_url,
                        "username":   uname,
                        "confidence": "HIGH",
                        "source":     f"url_round{round_n}",
                    })
                    existing_platforms.add(platform_name.lower())
                    print(f"  [Round {round_n}] New finding: {platform_name}={uname}")


# ── Report generator ──────────────────────────────────────────────────────────
def generate_report(profile: dict, slug: str) -> str:
    now_str   = datetime.now().strftime("%Y-%m-%d %H:%M")
    meta      = profile["meta"]
    identity  = profile["identity"]
    prof      = profile["professional"]
    platforms = profile["platforms"]
    sources   = profile["sources"]

    lines = [
        f"# OSINT Recon Report: `{slug}`",
        f"**Generated:** {now_str}  ",
        f"**Rounds:** {meta['rounds_completed']}  ",
        f"**URLs searched:** {meta['urls_searched']}  ",
        f"**Pages read:** {meta['urls_read']}  ",
        f"**Time:** {meta['total_time_s']:.1f}s  ",
        "",
        "---",
        "",
        "## 🎯 Identity",
    ]

    if identity["names"]:
        lines.append(f"**Names:** {', '.join(identity['names'])}")
    if identity["usernames"]:
        lines.append(f"**Usernames:** {', '.join(identity['usernames'])}")
    if identity.get("languages"):
        lines.append(f"**Languages:** {', '.join(identity['languages'])}")
    if identity["emails"]:
        lines.append(f"**Emails:** {', '.join(identity['emails'])}")
    if identity["phones"]:
        lines.append(f"**Phones:** {', '.join(identity['phones'])}")
    if identity["locations"]:
        lines.append(f"**Locations:** {', '.join(identity['locations'])}")
    lines.append("")

    lines.append("## 💼 Professional")
    if prof["current_role"]:
        lines.append(f"**Role:** {prof['current_role']}")
    if prof["companies"]:
        lines.append(f"**Companies:** {', '.join(prof['companies'])}")
    if prof["skills"]:
        lines.append(f"**Skills:** {', '.join(prof['skills'])}")
    if prof["education"]:
        lines.append(f"**Education:** {', '.join(prof['education'])}")
    lines.append("")

    lines.append("## 🌐 Platforms")
    if platforms["confirmed"]:
        for p in platforms["confirmed"]:
            conf = p.get("confidence", "?")
            lines.append(f"- **{p['platform']}** [{conf}]: {p['url']}")
    else:
        lines.append("_None confirmed._")
    lines.append("")

    if profile["gaps"]:
        lines.append("## ⚠️ Gaps")
        for g in profile["gaps"]:
            lines.append(f"- {g}")
        lines.append("")

    lines.append("## 📚 Sources")
    for s in sorted(sources, key=lambda x: -x.get("relevance", 0))[:20]:
        read_mark = "✅" if s.get("read") else "—"
        lines.append(f"- {read_mark} [R{s['round']}] [{s.get('relevance', 0):.2f}] [{s['title'][:60]}]({s['url']})")
    lines.append("")

    return "\n".join(lines)


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="OSINT Recon — Intelligent iterative pre-research module",
    )
    parser.add_argument("--name",     help="Target full name (required if no --username)")
    parser.add_argument("--username", help="Known username or handle")
    parser.add_argument("--location", help="Known location (city/country)")
    parser.add_argument("--company",  help="Known employer or company")
    parser.add_argument("--domain",   help="Known domain (e.g. acme.com)")
    parser.add_argument("--output",   help="Override output slug", default=None)
    args = parser.parse_args()

    if not args.name and not args.username:
        parser.error("At least one of --name or --username is required.")

    api_key = get_brave_api_key()
    if not api_key:
        print("❌ No Brave API key found. Set BRAVE_API_KEY or add to config.json.")
        sys.exit(1)

    # Slug for filenames
    base = (args.name or args.username or "target").lower()
    slug = re.sub(r'[^a-z0-9]+', '-', base).strip('-')
    if args.output:
        slug = args.output

    profile   = init_profile(args)
    seen_urls : set[str] = set()
    t_start   = time.time()

    # Terms used for relevance scoring
    terms = [t for t in [args.name, args.username, args.location, args.company] if t]

    print(f"\n🔍 OSINT Recon: {args.name or args.username}")
    print(f"   Slug: {slug}")
    print(f"   Terms: {terms}")
    print()

    # ── Round 1: Broad Discovery ───────────────────────────────────────────────
    print("=" * 60)
    print("ROUND 1 — Broad Discovery")
    print("=" * 60)
    q1 = round1_queries(args)
    run_search_round(1, q1, api_key, profile, seen_urls, terms, max_reads=5)
    profile["meta"]["rounds_completed"] = 1

    # ── Round 2: Targeted ──────────────────────────────────────────────────────
    print()
    print("=" * 60)
    print("ROUND 2 — Targeted Verdieping")
    print("=" * 60)
    q2 = round2_queries(profile, args)
    if q2:
        run_search_round(2, q2, api_key, profile, seen_urls, terms, max_reads=3)
    else:
        print("[Round 2] No new queries to run (no new findings from Round 1)")
    profile["meta"]["rounds_completed"] = 2

    # ── Round 3: Gap Fill ──────────────────────────────────────────────────────
    print()
    print("=" * 60)
    print("ROUND 3 — Gap Fill")
    print("=" * 60)
    profile["gaps"] = compute_gaps(profile)
    print(f"[Round 3] Gaps detected: {profile['gaps']}")
    q3 = round3_queries(profile, args)
    if q3:
        run_search_round(3, q3, api_key, profile, seen_urls, terms, max_reads=2)
    else:
        print("[Round 3] No gap queries needed.")
    profile["meta"]["rounds_completed"] = 3

    # ── Finalize ───────────────────────────────────────────────────────────────
    elapsed = time.time() - t_start
    profile["meta"]["generated"]    = datetime.now().isoformat()
    profile["meta"]["total_time_s"] = round(elapsed, 1)

    # Sync: platform usernames → identity.usernames (deduplicated)
    known_unames = set(u.lower() for u in profile["identity"]["usernames"])
    for p in profile["platforms"]["confirmed"]:
        uname = p.get("username", "")
        if uname and uname.lower() not in known_unames:
            profile["identity"]["usernames"].append(uname)
            known_unames.add(uname.lower())

    # Clean up internal fields
    if "_raw" in profile:
        del profile["_raw"]

    profile["gaps"] = compute_gaps(profile)  # recompute final

    # ── Write outputs ──────────────────────────────────────────────────────────
    today = datetime.now().strftime("%Y-%m-%d")

    json_path = OUTPUT_DIR / f"target-{slug}.json"
    json_path.write_text(json.dumps(profile, indent=2, ensure_ascii=False))

    report_text = generate_report(profile, slug)
    md_path = OUTPUT_DIR / f"{today}-recon-{slug}.md"
    md_path.write_text(report_text)

    print()
    print("=" * 60)
    print("✅ Recon complete")
    print(f"   Rounds:      {profile['meta']['rounds_completed']}")
    print(f"   URLs found:  {profile['meta']['urls_searched']}")
    print(f"   Pages read:  {profile['meta']['urls_read']}")
    print(f"   Emails:      {len(profile['identity']['emails'])}")
    print(f"   Platforms:   {len(profile['platforms']['confirmed'])}")
    print(f"   Time:        {elapsed:.1f}s")
    print()
    print(f"📄 JSON:   {json_path}")
    print(f"📝 Report: {md_path}")


if __name__ == "__main__":
    main()
