#!/usr/bin/env python3
"""
OSINT Person Search — Research individuals by real name (not username)
Combines Belgian public records, international sources, social media, and academic
searching to build a comprehensive dossier on a person.

Usage:
    python3 osint-person.py "John Smith"
    python3 osint-person.py "Federico Lubbert" --location "Belgium"
    python3 osint-person.py "Jane Doe" --location "USA" --email "jane@example.com"
    python3 osint-person.py "Person Name" --usernames "handle1,handle2,handle3"
    python3 osint-person.py "Name" --location "Belgium" --usernames "user1,user2" --email "test@test.com"

Output: skills/osint/output/YYYY-MM-DD-person-<slug>.md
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
from urllib.parse import quote_plus, urlencode

WORKSPACE = Path(__file__).parent.parent.parent.parent
OUTPUT_DIR = Path(__file__).parent.parent / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# ── Person Dork Patterns ─────────────────────────────────────────────────────
# These dorks search for a person by real name across various sources

PERSON_DORK_PATTERNS = [
    # Professional & Identity
    ("linkedin",     'intitle:"{name}" site:linkedin.com/in'),
    ("linkedin_profile", '"{name}" site:linkedin.com/in'),
    ("professional", '"{name}" "profile" OR "about" OR "resume" OR "CV"'),
    ("company_bio",  '"{name}" "works at" OR "employed at" OR "former"'),
    
    # Social Media
    ("facebook",     '"{name}" site:facebook.com'),
    ("instagram",    '"{name}" site:instagram.com'),
    ("twitter_x",    '"{name}" site:twitter.com OR site:x.com'),
    ("tiktok",       '"{name}" site:tiktok.com'),
    
    # News & Publications
    ("news",         '"{name}" site:news.google.com OR site:bbc.com OR site:reuters.com OR site:apnews.com'),
    ("local_news",   '"{name}" "interview" OR "quoted" OR "said"'),
    ("scholar",      'author:"{name}" site:scholar.google.com'),
    ("academic",     '"{name}" site:researchgate.net OR site:academia.edu OR site:arxiv.org'),
    ("publications", '"{name}" "published" OR "paper" OR "research" OR "study"'),
    
    # Public Records & Directories
    ("phone_lookup", '"{name}" "phone" OR "contact" OR "tel"'),
    ("address",      '"{name}" "address" OR "lives in" OR "located"'),
    ("whitepages",   '"{name}" site:whitepages.com OR site:192.com OR site:peekyou.com'),
    ("people_search", '"{name}" site:spokeo.com OR site:pipl.com OR site:intelius.com'),
    
    # Legal & Business (varies by country)
    ("court_records", '"{name}" "court" OR "lawsuit" OR "litigation" OR "defendant" OR "plaintiff"'),
    ("business_reg", '"{name}" "registered" OR "incorporated" OR "director" OR "officer"'),
    ("property",     '"{name}" "property" OR "real estate" OR "owns" OR "mortgage"'),
    
    # Misc
    ("images",       '"{name}" site:imgur.com OR site:flickr.com OR site:unsplash.com'),
    ("videos",       '"{name}" site:youtube.com OR site:vimeo.com'),
    ("blog",         '"{name}" site:medium.com OR site:substack.com OR site:wordpress.com'),
    ("forum",        '"{name}" site:reddit.com OR site:quora.com'),
]

# Belgian-specific sources
BELGIAN_DORK_PATTERNS = [
    ("kbo_bce",      '"{name}" site:economie.fgov.be OR "KBO" OR "BCE"'),
    ("staatsblad",   '"{name}" site:staatsbladmonitor.be OR "Staatsblad" OR "Moniteur"'),
    ("belgian_news", '"{name}" site:standaard.be OR site:demorgen.be OR site:hbvl.be OR site:nieuwsblad.be'),
    (" Belgian_biz", '"{name}" site:kbo.be OR "ondernemingsnummer" OR "numéro d\'entreprise"'),
    (" Belgian_dir", '"{name}" site:goldenpages.be OR site:pagesdor.be'),
]

# Cross-reference patterns (when usernames are provided)
CROSS_REF_PATTERNS = [
    ("username_linkedin", '"{name}" "{username}" site:linkedin.com'),
    ("username_github",   '"{name}" "{username}" site:github.com'),
    ("username_twitter",  '"{name}" "{username}" site:twitter.com OR site:x.com'),
    ("username_general",  '"{name}" "{username}"'),
]


def get_brave_api_key():
    """
    Resolve the Brave Search API key.
    Priority: BRAVE_API_KEY env var → openclaw.json → skills/osint/config.json
    """
    key = os.environ.get("BRAVE_API_KEY", "").strip()
    if key:
        return key

    # Try OpenClaw config
    openclaw_config = Path.home() / ".openclaw" / "openclaw.json"
    if openclaw_config.exists():
        try:
            cfg = json.loads(openclaw_config.read_text())
            key = cfg.get("tools", {}).get("web", {}).get("search", {}).get("apiKey", "").strip()
            if key:
                return key
        except (json.JSONDecodeError, OSError):
            pass

    config_path = Path(__file__).parent.parent / "config.json"
    if config_path.exists():
        try:
            cfg = json.loads(config_path.read_text())
            key = cfg.get("brave_api_key", "").strip()
            if key:
                return key
        except (json.JSONDecodeError, OSError):
            pass

    return None


def brave_search(query, api_key, count=5):
    """
    Execute a Brave Search API query via subprocess curl.
    Returns: (list_of_results, error_string_or_None)
    """
    encoded = quote_plus(query)
    url = f"https://api.search.brave.com/res/v1/web/search?q={encoded}&count={count}"

    cmd = [
        "curl",
        "--silent",
        "--max-time", "15",
        "-H", f"X-Subscription-Token: {api_key}",
        "-H", "Accept: application/json",
        "-H", "Accept-Encoding: gzip",
        "--compressed",
        url,
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=20,
        )

        if proc.returncode != 0:
            stderr = proc.stderr.strip()[:200]
            return [], f"curl error (exit {proc.returncode}): {stderr}"

        if not proc.stdout.strip():
            return [], "empty response from API"

        data = json.loads(proc.stdout)

        if "error" in data:
            return [], f"API error: {data['error']}"

        web = data.get("web", {})
        raw_results = web.get("results", [])

        results = []
        for item in raw_results:
            results.append({
                "title": item.get("title", "").strip(),
                "url": item.get("url", "").strip(),
                "description": item.get("description", "").strip(),
            })

        return results, None

    except subprocess.TimeoutExpired:
        return [], "timeout (>20s)"
    except json.JSONDecodeError as e:
        snippet = proc.stdout[:200] if proc.stdout else "(no output)"
        return [], f"JSON parse error: {e} — response: {snippet}"
    except Exception as e:
        return [], str(e)[:150]


def search_kbo_bce(name):
    """
    Search Belgian KBO/BCE (Crossroads Bank for Enterprises) public data.
    Returns: (results_list, error)
    Note: Uses web search dorking as there's no direct API without registration.
    """
    results = []
    
    # KBO public search URL for manual lookup
    kbo_search_url = f"https://kbopub.economie.fgov.be/kbopub/zoeknaamfonetischform.html?naam={quote_plus(name)}&vestigingsplaats=&nacecode=&rechtstoekomst="
    
    results.append({
        "title": f"KBO Public Search: {name}",
        "url": kbo_search_url,
        "description": "Search Crossroads Bank for Enterprises (Belgian business registry) for companies associated with this name. Manual lookup required."
    })
    
    return results, None


def search_staatsblad(name):
    """
    Search Belgian Official Gazette (Staatsblad/Moniteur) for legal notices.
    Returns: (results_list, error)
    """
    results = []
    
    # Staatsblad search URL
    sb_search_url = f"https://www.ejustice.just.fgov.be/tsv/tsvf.htm?search={quote_plus(name)}"
    
    results.append({
        "title": f"Belgian Official Gazette Search: {name}",
        "url": sb_search_url,
        "description": "Search Belgian Staatsblad/Moniteur Belge for legal notices, appointments, company registrations."
    })
    
    # Also add Staatsbladmonitor (commercial service with some free info)
    results.append({
        "title": f"Staatsbladmonitor: {name}",
        "url": f"https://staatsbladmonitor.be/zoeken?query={quote_plus(name)}",
        "description": "Monitor Belgian Official Gazette publications for company changes related to this name."
    })
    
    return results, None


def run_person_dorks(name, api_key, count=5, is_belgian=False, usernames=None, verbose=True):
    """
    Run all person dork patterns for a target name.
    Returns: list of (label, query, results, error) tuples
    """
    dork_results = []
    
    # Base patterns
    patterns = PERSON_DORK_PATTERNS.copy()
    
    # Add Belgian patterns if location suggests Belgium
    if is_belgian:
        patterns.extend(BELGIAN_DORK_PATTERNS)
    
    # Add cross-reference patterns if usernames provided
    if usernames:
        for username in usernames:
            for label, pattern in CROSS_REF_PATTERNS:
                query = pattern.replace("{name}", name).replace("{username}", username)
                label_display = f"{label}_{username}"
                
                if verbose:
                    print(f"  🔎 {label_display:<25}", end=" ", flush=True)
                
                results, error = brave_search(query, api_key, count)
                dork_results.append((label_display, query, results, error))
                
                if verbose:
                    if error:
                        print(f"⚠️  {error[:60]}")
                    elif results:
                        print(f"✅ {len(results)} hit{'s' if len(results) != 1 else ''}")
                    else:
                        print("➖ no results")
                
                time.sleep(0.4)
    
    # Run standard dorks
    for label, pattern in patterns:
        query = pattern.replace("{name}", name)
        label_display = label.replace("_", "/").title()
        
        if verbose:
            print(f"  🔎 {label_display:<25}", end=" ", flush=True)
        
        results, error = brave_search(query, api_key, count)
        dork_results.append((label, query, results, error))
        
        if verbose:
            if error:
                print(f"⚠️  {error[:60]}")
            elif results:
                print(f"✅ {len(results)} hit{'s' if len(results) != 1 else ''}")
            else:
                print("➖ no results")
        
        # Polite rate limiting
        time.sleep(0.4)
    
    # Add Belgian public record sources if applicable
    if is_belgian:
        if verbose:
            print(f"  🔎 {'KBO/BCE (Belgian)':<25}", end=" ", flush=True)
        kbo_results, kbo_error = search_kbo_bce(name)
        dork_results.append(("kbo_bce_direct", f"KBO search: {name}", kbo_results, kbo_error))
        if verbose:
            print(f"✅ {len(kbo_results)} reference link{'s' if len(kbo_results) != 1 else ''}")
        
        time.sleep(0.1)
        
        if verbose:
            print(f"  🔎 {'Staatsblad (Belgian)':<25}", end=" ", flush=True)
        sb_results, sb_error = search_staatsblad(name)
        dork_results.append(("staatsblad_direct", f"Staatsblad search: {name}", sb_results, sb_error))
        if verbose:
            print(f"✅ {len(sb_results)} reference link{'s' if len(sb_results) != 1 else ''}")
    
    return dork_results


def build_dossier(name, location, email, usernames, dork_results, quiet=False):
    """
    Build a structured markdown dossier from dork results.
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    slug = re.sub(r"[^a-z0-9]", "-", name.lower())[:30]
    
    # Derive Belgian flag from location context
    is_belgian = bool(location and any(b in location.lower() for b in ["belgium", "belgie", "belgique", "brussel", "brussels", "ghent", "antwerp", "leuven", "liege"]))

    # Deduplicate URLs across all dorks
    seen_urls = set()
    all_unique_results = []
    
    lines = []
    lines.append(f"# 🕵️ OSINT Person Dossier: {name}")
    lines.append(f"**Generated:** {now}")
    lines.append(f"**Method:** Brave Search API + Person-specific dorking")
    if location:
        lines.append(f"**Location context:** {location}")
    if email:
        lines.append(f"**Email:** {email}")
    if usernames:
        lines.append(f"**Known usernames:** {', '.join(usernames)}")
    lines.append("")
    
    # ── Executive Summary ─────────────────────────────────────────────────────
    lines.append("## Executive Summary")
    lines.append("")
    
    total_hits = sum(len(r) for _, _, r, _ in dork_results)
    unique_urls = set()
    for _, _, results, _ in dork_results:
        for r in results:
            unique_urls.add(r.get("url", ""))
    unique_urls.discard("")  # Remove empty strings
    
    # Categorize findings
    professional_hits = []
    social_hits = []
    news_hits = []
    academic_hits = []
    belgian_hits = []
    other_hits = []
    
    for label, query, results, error in dork_results:
        for r in results:
            url = r.get("url", "")
            if not url:
                continue
            item = (label, r)
            if "linkedin" in label or "professional" in label or "company" in label:
                professional_hits.append(item)
            elif any(s in label for s in ["facebook", "instagram", "twitter", "tiktok", "social"]):
                social_hits.append(item)
            elif "news" in label:
                news_hits.append(item)
            elif "scholar" in label or "academic" in label or "publication" in label:
                academic_hits.append(item)
            elif any(b in label for b in ["kbo", "staatsblad", "belgian", "belgium"]):
                belgian_hits.append(item)
            else:
                other_hits.append(item)
    
    lines.append(f"- **Total search hits:** {total_hits}")
    lines.append(f"- **Unique URLs found:** {len(unique_urls)}")
    lines.append(f"- **Professional presence:** {len(professional_hits)} hit{'s' if len(professional_hits) != 1 else ''}")
    lines.append(f"- **Social media presence:** {len(social_hits)} hit{'s' if len(social_hits) != 1 else ''}")
    lines.append(f"- **News mentions:** {len(news_hits)} hit{'s' if len(news_hits) != 1 else ''}")
    lines.append(f"- **Academic/Publications:** {len(academic_hits)} hit{'s' if len(academic_hits) != 1 else ''}")
    if belgian_hits:
        lines.append(f"- **Belgian sources:** {len(belgian_hits)} hit{'s' if len(belgian_hits) != 1 else ''}")
    lines.append("")
    
    # ── Key Findings ──────────────────────────────────────────────────────────
    lines.append("## 🔑 Key Findings")
    lines.append("")
    
    # LinkedIn findings (usually most valuable)
    linkedin_results = [(l, r) for l, r in professional_hits if "linkedin" in l]
    if linkedin_results:
        lines.append("### LinkedIn Profiles")
        for label, result in linkedin_results[:5]:
            lines.append(f"- **[{result.get('title', 'Profile')}]({result.get('url')})**")
            if result.get('description') and not quiet:
                desc = result['description'][:200] + ("…" if len(result['description']) > 200 else "")
                lines.append(f"  > {desc}")
        lines.append("")
    
    # News mentions
    if news_hits:
        lines.append("### News & Media Mentions")
        for label, result in news_hits[:5]:
            lines.append(f"- **[{result.get('title', 'Article')}]({result.get('url')})**")
            if result.get('description') and not quiet:
                desc = result['description'][:200] + ("…" if len(result['description']) > 200 else "")
                lines.append(f"  > {desc}")
        lines.append("")
    
    # Academic
    if academic_hits:
        lines.append("### Academic & Publications")
        for label, result in academic_hits[:5]:
            lines.append(f"- **[{result.get('title', 'Publication')}]({result.get('url')})**")
        lines.append("")
    
    # Social media
    if social_hits:
        lines.append("### Social Media Presence")
        for label, result in social_hits[:5]:
            lines.append(f"- **[{result.get('title', 'Profile')}]({result.get('url')})** ({label.replace('_', '/').title()})")
        lines.append("")
    
    # ── Belgian Sources ───────────────────────────────────────────────────────
    if belgian_hits:
        lines.append("## 🇧🇪 Belgian Public Records")
        lines.append("")
        for label, result in belgian_hits:
            lines.append(f"- **[{result.get('title', 'Record')}]({result.get('url')})**")
            if result.get('description'):
                lines.append(f"  > {result['description']}")
        lines.append("")
    
    # ── Username Cross-Reference ──────────────────────────────────────────────
    if usernames:
        lines.append("## 🔗 Username Cross-Reference")
        lines.append("")
        lines.append(f"Cross-referencing name with known usernames: {', '.join(usernames)}")
        lines.append("")
        
        for username in usernames:
            username_hits = [(l, r) for l, r in 
                           [(l, r) for l, _, results, _ in dork_results for r in results]
                           if username.lower() in l.lower()]
            if username_hits:
                lines.append(f"**{username}:** {len(username_hits)} connection{'s' if len(username_hits) != 1 else ''} found")
                for label, result in username_hits[:3]:
                    lines.append(f"- [{result.get('title', 'Link')[:60]}]({result.get('url')})")
            else:
                lines.append(f"**{username}:** No direct connections found")
        lines.append("")
    
    # ── Detailed Results by Category ──────────────────────────────────────────
    lines.append("## 📋 Detailed Results by Category")
    lines.append("")
    
    # Group results by original category
    categories = {
        "Professional": professional_hits,
        "Social Media": social_hits,
        "News & Media": news_hits,
        "Academic": academic_hits,
        "Belgian Records": belgian_hits,
        "Other": other_hits,
    }
    
    for cat_name, cat_hits in categories.items():
        if not cat_hits:
            continue
        
        lines.append(f"### {cat_name}")
        lines.append("")
        
        # Deduplicate within category
        seen_cat_urls = set()
        for label, result in cat_hits:
            url = result.get("url", "")
            if url in seen_cat_urls:
                continue
            seen_cat_urls.add(url)
            
            lines.append(f"- **[{result.get('title', 'Untitled')[:80]}]({url})**")
            lines.append(f"  - Source: {label.replace('_', '/').title()}")
            if result.get('description') and not quiet:
                desc = result['description'][:250] + ("…" if len(result['description']) > 250 else "")
                lines.append(f"  > {desc}")
        lines.append("")
    
    # ── All Unique URLs ───────────────────────────────────────────────────────
    lines.append("---")
    lines.append("")
    lines.append("## 📎 All Unique URLs")
    lines.append(f"*{len(unique_urls)} unique URLs found across all searches.*")
    lines.append("")
    
    # Group by domain
    by_domain = {}
    for label, query, results, _ in dork_results:
        for r in results:
            url = r.get("url", "")
            if not url:
                continue
            try:
                domain = url.split('/')[2].replace('www.', '')
            except:
                domain = "unknown"
            by_domain.setdefault(domain, []).append((r.get('title', 'Untitled'), url))
    
    for domain in sorted(by_domain.keys()):
        lines.append(f"**{domain}:**")
        for title, url in by_domain[domain][:5]:  # Limit to 5 per domain
            lines.append(f"- [{title[:70]}]({url})")
        if len(by_domain[domain]) > 5:
            lines.append(f"- *...and {len(by_domain[domain]) - 5} more*")
        lines.append("")
    
    # ── Summary & Next Steps ──────────────────────────────────────────────────
    lines.append("---")
    lines.append("")
    lines.append("## 🎯 Summary & Recommended Next Steps")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|--------|-------|")
    lines.append(f"| Target name | {name} |")
    lines.append(f"| Location context | {location or 'None'} |")
    lines.append(f"| Email provided | {email or 'None'} |")
    lines.append(f"| Usernames checked | {len(usernames) if usernames else 0} |")
    lines.append(f"| Total dork patterns | {len(dork_results)} |")
    lines.append(f"| Unique URLs found | {len(unique_urls)} |")
    lines.append("")
    
    if linkedin_results:
        lines.append("### Recommended Actions")
        lines.append("1. **LinkedIn:** Visit profile(s) for employment history, education, connections")
        lines.append("2. **Cross-reference:** Compare findings with provided usernames for confirmation")
        if news_hits:
            lines.append("3. **News:** Review media mentions for context and timeline")
        if academic_hits:
            lines.append("4. **Publications:** Check academic works for affiliations and co-authors")
        if is_belgian:
            lines.append("5. **Belgian records:** Manual KBO lookup for business associations")
            lines.append("6. **Staatsblad:** Check for legal notices, appointments, company changes")
        if email:
            lines.append(f"7. **Email:** Run `osint-email.py {email}` for platform verification")
        if usernames:
            lines.append(f"8. **Usernames:** Run `osint-username.py` for each handle for full platform scan")
    else:
        lines.append("### Findings")
        lines.append("- Limited public web presence found")
        lines.append("- Consider: alternate name spellings, maiden names, or pseudonyms")
        lines.append("- Try searching with location-specific terms")
        if usernames:
            lines.append("- Focus on username-based search if real name yields limited results")
    
    lines.append("")
    lines.append("---")
    lines.append("*Generated by osint-person.py — James Neural OSINT Toolkit*")
    lines.append("*Uses Brave Search API — results reflect public web index only.*")
    lines.append("*Always verify findings manually before acting on them.*")
    
    return "\n".join(lines)


# ─── Auto-Pivot: Company Detection ───────────────────────────────────────────

FOUNDER_ROLE_KEYWORDS = [
    "ceo", "chief executive", "founder", "co-founder", "cofounder",
    "owner", "cto", "chief technology", "coo", "chief operating",
    "managing director", "md", "president", "director",
    "gedelegeerd bestuurder", "zaakvoerder", "oprichter",  # Belgian NL
    "directeur général", "fondateur", "gérant",             # Belgian FR
]

def detect_company_pivot(dork_results):
    """
    Scan dork results for executive/founder role signals.
    Returns (should_pivot: bool, detected_company: str|None, detected_domain: str|None, role: str|None)
    """
    # Pattern: look for role keywords near company names in snippets and titles
    company_re = re.compile(
        r'(?:at|@|of|for|van|bij|chez|de)\s+([A-Z][A-Za-z0-9\s&\-\.]{2,40}?)(?:\s*[,\.\|]|$)',
        re.MULTILINE
    )
    role_re = re.compile(
        r'\b(' + '|'.join(re.escape(k) for k in FOUNDER_ROLE_KEYWORDS) + r')\b',
        re.IGNORECASE
    )
    domain_re = re.compile(r'https?://(?:www\.)?([a-z0-9\-]+\.[a-z]{2,})')

    role_detected = None
    company_detected = None
    domain_detected = None
    score = 0

    for label, query, results, _ in dork_results:
        for r in results:
            text = f"{r.get('title', '')} {r.get('description', '')}"
            url = r.get('url', '')

            role_match = role_re.search(text)
            if not role_match:
                continue

            role_detected = role_match.group(1).lower()
            score += 1

            # Try to extract company name from snippet
            company_match = company_re.search(text)
            if company_match:
                candidate = company_match.group(1).strip().rstrip(".,|")
                # Filter out noise words
                noise = {"the", "a", "an", "my", "our", "your", "this", "that"}
                if candidate.lower() not in noise and len(candidate) > 2:
                    company_detected = candidate

            # Try to extract domain from URL
            domain_match = domain_re.search(url)
            if domain_match:
                d = domain_match.group(1)
                # Skip generic sites
                generic = {"linkedin.com", "twitter.com", "x.com", "facebook.com",
                           "instagram.com", "google.com", "github.com", "wikipedia.org"}
                if d not in generic:
                    domain_detected = d

            if score >= 2:
                break  # Enough signal
        if score >= 2:
            break

    should_pivot = score >= 1 and (company_detected or domain_detected)
    return should_pivot, company_detected, domain_detected, role_detected


def run_company_pivot(company_name, domain, out_path):
    """
    Run osint-company.py as a subprocess and capture its output.
    Returns (success: bool, output_file: Path|None, summary: str)
    """
    scripts_dir = Path(__file__).parent
    company_script = scripts_dir / "osint-company.py"

    if not company_script.exists():
        return False, None, f"osint-company.py not found at {company_script}"

    cmd = [sys.executable, str(company_script)]
    if company_name:
        cmd += ["--company", company_name]
    if domain:
        cmd += ["--domain", domain]

    # Custom output path next to the person dossier
    company_slug = re.sub(r"[^a-z0-9]", "-", (company_name or domain or "company").lower())[:30]
    date_str = datetime.now().strftime("%Y-%m-%d")
    company_out = out_path.parent / f"{date_str}-company-pivot-{company_slug}.md"
    cmd += ["--output", str(company_out)]

    try:
        print(f"\n🏢 Auto-pivot: running company OSINT on '{company_name or domain}'...")
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode == 0 and company_out.exists():
            # Extract brief summary from the file (first 30 lines)
            content = company_out.read_text()
            summary_lines = [l for l in content.split('\n') if l.strip()][:25]
            return True, company_out, "\n".join(summary_lines)
        else:
            err = result.stderr[:500] if result.stderr else "Unknown error"
            return False, None, f"Company OSINT failed: {err}"
    except subprocess.TimeoutExpired:
        return False, None, "Company OSINT timed out (120s)"
    except Exception as e:
        return False, None, f"Company OSINT error: {e}"


def append_company_pivot(dossier_path, company_name, domain, role, pivot_output_path):
    """Append Company Intelligence section to the person dossier."""
    if not dossier_path.exists():
        return

    company_section = f"""

---

## 🏢 Company Intelligence (Auto-Pivot)

> **Auto-pivot triggered** — detected role: **{role}**
> Company: **{company_name or 'Unknown'}** | Domain: **{domain or 'Unknown'}**

Full company dossier: `{pivot_output_path.name if pivot_output_path else 'N/A'}`

*Run `osint-company.py --company "{company_name or ''}" --domain "{domain or ''}"` for full details.*

"""
    if pivot_output_path and pivot_output_path.exists():
        # Extract key highlights from company dossier
        content = pivot_output_path.read_text()
        # Grab the executive summary section if present
        exec_summary_match = re.search(
            r'## (?:Executive Summary|Overview)(.*?)(?=\n## |\Z)',
            content, re.DOTALL
        )
        if exec_summary_match:
            snippet = exec_summary_match.group(1).strip()[:1500]
            company_section += f"### Key Findings\n\n{snippet}\n\n"

    with open(dossier_path, 'a') as f:
        f.write(company_section)


def main():
    parser = argparse.ArgumentParser(
        description="OSINT Person Search — Research individuals by real name",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 osint-person.py "John Smith"
  python3 osint-person.py "Federico Lubbert" --location "Belgium"
  python3 osint-person.py "Jane Doe" --location "USA" --email "jane@example.com"
  python3 osint-person.py "Person Name" --usernames "handle1,handle2"
  python3 osint-person.py "Name" --location "Belgium" --usernames "user1,user2" --email "test@test.com"

Belgian Sources (auto-enabled for Belgium/België):
  - KBO/BCE (Crossroads Bank for Enterprises)
  - Staatsblad/Moniteur Belge (Official Gazette)
  - Belgian news sources

Environment:
  BRAVE_API_KEY   Brave Search API key (required)
                  Or set in ~/.openclaw/openclaw.json at tools.web.search.apiKey
                  Get a free key at: https://brave.com/search/api/
""",
    )
    parser.add_argument("name", help="Full name of the person to research (quote if multi-word)")
    parser.add_argument("--location", help="Location hint (city, country, or region)")
    parser.add_argument("--email", help="Known email address")
    parser.add_argument("--usernames", help="Known usernames, comma-separated (e.g., 'user1,user2')")
    parser.add_argument("--quiet", action="store_true",
                        help="Minimal output (no descriptions)")
    parser.add_argument("--count", type=int, default=5,
                        help="Results per query (default: 5, max: 20)")
    parser.add_argument("--no-save", action="store_true",
                        help="Print report to stdout only, don't save file")
    parser.add_argument("--output", help="Custom output file path")
    parser.add_argument("--skip-belgian", action="store_true",
                        help="Skip Belgian-specific sources even if location is Belgium")
    parser.add_argument("--no-pivot", action="store_true",
                        help="Disable automatic company pivot when executive role detected")
    args = parser.parse_args()

    # ── API key check ─────────────────────────────────────────────────────────
    api_key = get_brave_api_key()
    if not api_key:
        print("\n❌ Error: BRAVE_API_KEY not found.")
        print("   Set it with:  export BRAVE_API_KEY='your_key'")
        print("   Or configure in: ~/.openclaw/openclaw.json")
        print("      {\"tools\": {\"web\": {\"search\": {\"apiKey\": \"BSA...\"}}}}")
        print("")
        print("   Get a free key at: https://brave.com/search/api/")
        sys.exit(1)

    name = args.name.strip()
    location = args.location.strip() if args.location else None
    email = args.email.strip() if args.email else None
    usernames = [u.strip() for u in args.usernames.split(",") if u.strip()] if args.usernames else None
    count = max(1, min(args.count, 20))
    
    # Detect Belgian context
    is_belgian = False
    if location and not args.skip_belgian:
        location_lower = location.lower()
        if any(term in location_lower for term in ["belgium", "belgië", "belgique", "belgien", "be"]):
            is_belgian = True
    
    print(f"\n🕵️  OSINT Person Search: '{name}'")
    print(f"   Location context: {location or 'None'}")
    if is_belgian:
        print(f"   🇧🇪 Belgian sources: ENABLED")
    if email:
        print(f"   Email: {email}")
    if usernames:
        print(f"   Usernames to cross-ref: {', '.join(usernames)}")
    print(f"   Results per query: {count}{' (quiet mode)' if args.quiet else ''}")
    print("=" * 70)

    # ── Run all dorks ─────────────────────────────────────────────────────────
    dork_results = run_person_dorks(
        name, api_key, 
        count=count, 
        is_belgian=is_belgian,
        usernames=usernames,
        verbose=True
    )

    # ── Print summary ─────────────────────────────────────────────────────────
    total_hits = sum(len(r) for _, _, r, _ in dork_results)
    unique_urls = len({r["url"] for _, _, results, _ in dork_results for r in results if r.get("url")})
    
    print("=" * 70)
    print(f"\n📊 Results: {total_hits} hits / {unique_urls} unique URLs across {len(dork_results)} searches")

    # ── Build dossier ─────────────────────────────────────────────────────────
    dossier = build_dossier(name, location, email, usernames, dork_results, quiet=args.quiet)

    if args.no_save:
        print("\n" + dossier)
        return

    # ── Save dossier ──────────────────────────────────────────────────────────
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        date_str = datetime.now().strftime("%Y-%m-%d")
        slug = re.sub(r"[^a-z0-9]", "-", name.lower())[:30]
        out_path = OUTPUT_DIR / f"{date_str}-person-{slug}.md"

    out_path.write_text(dossier)
    print(f"\n✅ Dossier saved: {out_path}")

    # ── Auto-Pivot: Company Intelligence ──────────────────────────────────────
    if not args.no_pivot:
        should_pivot, company_name, domain, role = detect_company_pivot(dork_results)
        if should_pivot:
            print(f"\n🔍 Auto-pivot detected: role='{role}', company='{company_name}', domain='{domain}'")
            pivot_ok, pivot_path, pivot_summary = run_company_pivot(company_name, domain, out_path)
            if pivot_ok:
                print(f"✅ Company pivot complete: {pivot_path}")
                append_company_pivot(out_path, company_name, domain, role, pivot_path)
                print(f"✅ Company intelligence appended to person dossier")
            else:
                print(f"⚠️  Company pivot skipped: {pivot_summary}")
        else:
            print(f"\nℹ️  No executive role detected — company pivot skipped")
    
    # Also print path for piping
    print(out_path)


if __name__ == "__main__":
    main()
