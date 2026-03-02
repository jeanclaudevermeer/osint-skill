#!/usr/bin/env python3
"""
OSINT Cross-Pivot Engine — Phase 5
Takes a username or a previous OSINT report and follows connections to discover new leads.

Pivot sources:
  GitHub    — profile + repos (name, bio, company, location, blog, twitter, email, languages)
  Reddit    — profile (karma, created, description)
  Dev.to    — profile (name, bio, location, github_username, twitter_username, website_url)
  Linktree  — link extraction from embedded JSON
  YouTube   — channel page (subscriber count, description, links)
  HackerNews — profile (about, karma, created)

Usage:
    python3 osint-pivot.py USERNAME
    python3 osint-pivot.py --from-report knowledge/osint/2026-02-25-username-orcdev.md
    python3 osint-pivot.py USERNAME --platforms github,devto,reddit
    python3 osint-pivot.py USERNAME --timeout 10
    python3 osint-pivot.py USERNAME --no-save
"""

import sys
import os
import re
import json
import argparse
import html
import subprocess
from datetime import datetime
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from urllib.parse import urlparse, quote
from concurrent.futures import ThreadPoolExecutor, as_completed

WORKSPACE = Path(__file__).parent.parent.parent.parent

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

# ─────────────────────────────────────────────────────────────────────────────
# GitHub Token Helper
# ─────────────────────────────────────────────────────────────────────────────

def get_github_token():
    """
    Get GitHub API token for authenticated requests.
    Raises rate limit from 60/hr to 5000/hr.
    Checks: 1) GITHUB_TOKEN env var, 2) gh CLI auth token
    Returns token string or None.
    """
    # 1. Check environment variable
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        return token.strip()
    
    # 2. Try gh CLI
    try:
        result = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.CalledProcessError):
        pass
    
    return None


_GITHUB_TOKEN_CACHE = None

def get_github_headers():
    """Get headers for GitHub API requests, with auth if available."""
    global _GITHUB_TOKEN_CACHE
    if _GITHUB_TOKEN_CACHE is None:
        _GITHUB_TOKEN_CACHE = get_github_token()
    
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github.v3+json",
    }
    if _GITHUB_TOKEN_CACHE:
        headers["Authorization"] = f"Bearer {_GITHUB_TOKEN_CACHE}"
    return headers

# ─── HTTP helper ─────────────────────────────────────────────────────────────

def http_get(url, timeout=8, extra_headers=None, json_response=True):
    """
    Fetch a URL with proper headers.
    Returns (data, error_str) — data is parsed JSON dict or raw str; error is None on success.
    """
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/html, */*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if extra_headers:
        headers.update(extra_headers)

    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            if json_response:
                try:
                    return json.loads(raw), None
                except json.JSONDecodeError:
                    return raw, None
            return raw, None
    except HTTPError as e:
        return None, f"HTTP {e.code}"
    except URLError as e:
        reason = str(e.reason) if hasattr(e, "reason") else str(e)
        if "timed out" in reason.lower():
            return None, "timeout"
        return None, f"connection error: {reason[:60]}"
    except Exception as e:
        return None, str(e)[:80]


# ─── Platform pivot functions ─────────────────────────────────────────────────

def pivot_github(username, timeout=8):
    """
    Fetch GitHub profile + top repos.
    Returns structured dict with all extracted fields and new leads.
    """
    result = {
        "platform": "GitHub",
        "username": username,
        "url": f"https://github.com/{username}",
        "found": False,
        "data": {},
        "leads": {},
        "error": None,
    }

    # Profile
    data, err = http_get(
        f"https://api.github.com/users/{quote(username)}",
        timeout=timeout,
        extra_headers=get_github_headers(),
    )
    if err:
        result["error"] = err
        return result
    if not isinstance(data, dict) or data.get("message") == "Not Found":
        result["error"] = "not found"
        return result

    result["found"] = True
    profile = {
        "name":           data.get("name"),
        "bio":            data.get("bio"),
        "company":        data.get("company"),
        "location":       data.get("location"),
        "blog":           data.get("blog"),
        "email":          data.get("email"),
        "twitter":        data.get("twitter_username"),
        "created_at":     (data.get("created_at") or "")[:10],
        "public_repos":   data.get("public_repos"),
        "followers":      data.get("followers"),
        "following":      data.get("following"),
        "hireable":       data.get("hireable"),
    }
    result["data"] = {k: v for k, v in profile.items() if v is not None and v != ""}

    # Collect leads
    leads = {}
    if profile.get("email"):
        leads.setdefault("emails", []).append(profile["email"])
    if profile.get("twitter"):
        leads.setdefault("usernames", []).append(profile["twitter"])
        leads.setdefault("twitter_accounts", []).append(profile["twitter"])
    if profile.get("blog") and profile["blog"].strip():
        blog = profile["blog"].strip()
        if not blog.startswith("http"):
            blog = "https://" + blog
        leads.setdefault("websites", []).append(blog)
        domain = urlparse(blog).netloc
        if domain:
            leads.setdefault("domains", []).append(domain)
    if profile.get("name"):
        leads.setdefault("real_names", []).append(profile["name"])
    if profile.get("location"):
        leads.setdefault("locations", []).append(profile["location"])
    if profile.get("company"):
        leads.setdefault("organizations", []).append(profile["company"])

    # Top repos
    repos_data, repos_err = http_get(
        f"https://api.github.com/users/{quote(username)}/repos?sort=updated&per_page=10",
        timeout=timeout,
        extra_headers=get_github_headers(),
    )
    if repos_err is None and isinstance(repos_data, list):
        languages = set()
        topics_all = []
        for repo in repos_data:
            if isinstance(repo, dict):
                if repo.get("language"):
                    languages.add(repo["language"])
                topics_all.extend(repo.get("topics", []))
        result["data"]["top_languages"] = sorted(languages)
        result["data"]["topics"] = sorted(set(topics_all))[:20]

    result["leads"] = leads
    return result


def pivot_reddit(username, timeout=8):
    """
    Fetch Reddit user profile via about.json endpoint.
    """
    result = {
        "platform": "Reddit",
        "username": username,
        "url": f"https://www.reddit.com/user/{username}/",
        "found": False,
        "data": {},
        "leads": {},
        "error": None,
    }

    data, err = http_get(
        f"https://www.reddit.com/user/{quote(username)}/about.json",
        timeout=timeout,
        extra_headers={"Accept": "application/json"},
        json_response=True,
    )
    if err:
        result["error"] = err
        return result

    if not isinstance(data, dict):
        result["error"] = "unexpected response"
        return result

    # Reddit wraps data in {"kind": "t2", "data": {...}}
    rdata = data.get("data", data)
    if not rdata or data.get("error"):
        result["error"] = f"not found (error: {data.get('error', 'unknown')})"
        return result

    result["found"] = True

    # created_utc → ISO date
    created_utc = rdata.get("created_utc")
    created_str = None
    if created_utc:
        try:
            from datetime import timezone as _tz
            created_str = datetime.fromtimestamp(created_utc, tz=_tz.utc).strftime("%Y-%m-%d")
        except Exception:
            created_str = str(created_utc)

    subreddit = rdata.get("subreddit", {}) or {}
    description = subreddit.get("public_description") or subreddit.get("description", "")

    result["data"] = {
        "name":           rdata.get("name"),
        "comment_karma":  rdata.get("comment_karma"),
        "link_karma":     rdata.get("link_karma"),
        "total_karma":    rdata.get("total_karma"),
        "created":        created_str,
        "is_gold":        rdata.get("is_gold"),
        "verified":       rdata.get("verified"),
        "profile_desc":   description[:300] if description else None,
    }
    result["data"] = {k: v for k, v in result["data"].items() if v is not None and v != ""}

    # Extract URLs from description
    if description:
        urls = re.findall(r'https?://[^\s\)\]"\']+', description)
        for url in urls:
            result["leads"].setdefault("websites", []).append(url)
            domain = urlparse(url).netloc
            if domain:
                result["leads"].setdefault("domains", []).append(domain)

    return result


def pivot_devto(username, timeout=8):
    """
    Fetch Dev.to profile via public API.
    """
    result = {
        "platform": "Dev.to",
        "username": username,
        "url": f"https://dev.to/{username}",
        "found": False,
        "data": {},
        "leads": {},
        "error": None,
    }

    data, err = http_get(
        f"https://dev.to/api/users/by_username?url={quote(username)}",
        timeout=timeout,
        json_response=True,
    )
    if err:
        result["error"] = err
        return result
    if not isinstance(data, dict) or data.get("error"):
        result["error"] = data.get("error", "not found") if isinstance(data, dict) else "not found"
        return result

    result["found"] = True

    joined = data.get("joined_at") or ""
    if joined:
        joined = joined[:10]

    result["data"] = {
        "name":             data.get("name"),
        "bio":              data.get("summary"),
        "location":         data.get("location"),
        "joined":           joined,
        "github_username":  data.get("github_username"),
        "twitter_username": data.get("twitter_username"),
        "website_url":      data.get("website_url"),
        "profile_image":    data.get("profile_image"),
        "tags_followed":    data.get("tags_followed"),
    }
    result["data"] = {k: v for k, v in result["data"].items() if v is not None and v != ""}

    # Collect leads
    leads = {}
    if data.get("github_username"):
        leads.setdefault("usernames", []).append(data["github_username"])
        leads.setdefault("github_accounts", []).append(data["github_username"])
    if data.get("twitter_username"):
        leads.setdefault("usernames", []).append(data["twitter_username"])
        leads.setdefault("twitter_accounts", []).append(data["twitter_username"])
    if data.get("website_url") and data["website_url"].strip():
        leads.setdefault("websites", []).append(data["website_url"])
        domain = urlparse(data["website_url"]).netloc
        if domain:
            leads.setdefault("domains", []).append(domain)
    if data.get("name"):
        leads.setdefault("real_names", []).append(data["name"])
    if data.get("location"):
        leads.setdefault("locations", []).append(data["location"])

    result["leads"] = leads
    return result


def pivot_linktree(username, timeout=8):
    """
    Scrape Linktree page and extract links from embedded JSON.
    """
    result = {
        "platform": "Linktree",
        "username": username,
        "url": f"https://linktr.ee/{username}",
        "found": False,
        "data": {},
        "leads": {},
        "error": None,
    }

    raw, err = http_get(
        f"https://linktr.ee/{quote(username)}",
        timeout=timeout,
        json_response=False,
    )
    if err:
        result["error"] = err
        return result
    if not raw:
        result["error"] = "empty response"
        return result

    # Check for not-found signals
    not_found_signals = ["Page Not Found", "Sorry, this page isn't available", "404"]
    for sig in not_found_signals:
        if sig.lower() in raw.lower()[:500]:
            result["error"] = "not found"
            return result

    result["found"] = True

    # Strategy 1: Look for __NEXT_DATA__ JSON blob (most reliable)
    links = []
    profile_title = None
    profile_bio = None

    next_data_match = re.search(r'<script id="__NEXT_DATA__" type="application/json">(.*?)</script>', raw, re.DOTALL)
    if next_data_match:
        try:
            ndata = json.loads(next_data_match.group(1))
            # Navigate: pageProps -> account or links
            page_props = (
                ndata.get("props", {})
                     .get("pageProps", {})
            )
            account = page_props.get("account", {}) or {}
            profile_title = account.get("username") or account.get("profileTitle")
            profile_bio   = account.get("description") or account.get("bio")

            # links is typically under pageProps.links or account.links
            raw_links = (
                page_props.get("links")
                or account.get("links")
                or []
            )
            for link in raw_links:
                if isinstance(link, dict):
                    url  = link.get("url") or link.get("href") or ""
                    title = link.get("title") or link.get("anchor") or ""
                    if url:
                        links.append({"url": url, "title": title})
        except (json.JSONDecodeError, AttributeError):
            pass

    # Strategy 2: Regex scan for URLs in the page if __NEXT_DATA__ didn't yield links
    if not links:
        # Look for "url":"https://..." patterns
        raw_urls = re.findall(r'"url"\s*:\s*"(https?://[^"]{5,})"', raw)
        for url in raw_urls:
            url = html.unescape(url)
            if "linktr.ee" not in url and "linkpop.com" not in url:
                links.append({"url": url, "title": ""})

    # Deduplicate links
    seen_urls = set()
    deduped = []
    for link in links:
        if link["url"] not in seen_urls:
            seen_urls.add(link["url"])
            deduped.append(link)
    links = deduped

    result["data"] = {
        "profile_title": profile_title,
        "profile_bio":   profile_bio,
        "link_count":    len(links),
        "links":         links[:20],
    }
    result["data"] = {k: v for k, v in result["data"].items() if v is not None and v != ""}

    # Collect leads from links
    leads = {}
    for link in links:
        url = link.get("url", "")
        if not url:
            continue
        leads.setdefault("websites", []).append(url)
        domain = urlparse(url).netloc
        if domain:
            leads.setdefault("domains", []).append(domain)
        # Identify known platforms in URLs
        platform_patterns = {
            "github.com/":    "github_accounts",
            "twitter.com/":   "twitter_accounts",
            "x.com/":         "twitter_accounts",
            "instagram.com/": "instagram_accounts",
            "youtube.com/":   "youtube_accounts",
            "tiktok.com/@":   "tiktok_accounts",
        }
        for pattern, lead_key in platform_patterns.items():
            if pattern in url.lower():
                path = urlparse(url).path.strip("/").split("/")[0]
                if path and "@" not in path:
                    leads.setdefault(lead_key, []).append(path)
                    leads.setdefault("usernames", []).append(path)
    result["leads"] = leads
    return result


def pivot_youtube(username, timeout=8):
    """
    Scrape YouTube channel page for subscriber count, description, links.
    """
    result = {
        "platform": "YouTube",
        "username": username,
        "url": f"https://www.youtube.com/@{username}",
        "found": False,
        "data": {},
        "leads": {},
        "error": None,
    }

    raw, err = http_get(
        f"https://www.youtube.com/@{quote(username)}",
        timeout=timeout,
        json_response=False,
    )
    if err:
        result["error"] = err
        return result
    if not raw:
        result["error"] = "empty response"
        return result

    not_found_signals = ["This page isn't available", "404 Not Found"]
    for sig in not_found_signals:
        if sig.lower() in raw.lower()[:2000]:
            result["error"] = "not found"
            return result

    result["found"] = True

    # Extract channel metadata from embedded JSON (ytInitialData)
    channel_name = None
    subscriber_count = None
    description = None
    links = []

    # Channel name from og:title
    og_title = re.search(r'<meta property="og:title" content="([^"]+)"', raw)
    if og_title:
        channel_name = html.unescape(og_title.group(1))

    # Subscriber count
    sub_match = re.search(r'"subscriberCountText"\s*:\s*\{[^}]*"simpleText"\s*:\s*"([^"]+)"', raw)
    if not sub_match:
        sub_match = re.search(r'"subscriberCountText"\s*:\s*"([^"]+)"', raw)
    if sub_match:
        subscriber_count = sub_match.group(1)

    # Description
    desc_match = re.search(r'"description"\s*:\s*\{"simpleText"\s*:\s*"([^"]{10,})"', raw)
    if desc_match:
        description = html.unescape(desc_match.group(1))[:500]

    # Links from about page data
    # Filter out YouTube CDN, Google infra, and tracking URLs
    SKIP_DOMAINS = {
        'i.ytimg.com', 'yt3.ggpht.com', 'yt3.googleusercontent.com',
        'accounts.google.com', 'play.google.com', 'policies.google.com',
        'support.google.com', 'myaccount.google.com',
        'www.google.com', 'fonts.googleapis.com', 'fonts.gstatic.com',
    }
    link_matches = re.findall(r'"url"\s*:\s*"(https?://(?!www\.youtube\.com)[^"]{5,})"', raw)
    for url in link_matches:
        url = html.unescape(url)
        # YouTube wraps external links in a redirect URL
        redirect_match = re.search(r'q=(https?://[^&"]+)', url)
        if redirect_match:
            url = redirect_match.group(1)
        # Skip CDN, infra, and tracking URLs
        try:
            from urllib.parse import urlparse as _urlparse
            domain = _urlparse(url).netloc.lower().lstrip('www.')
            # Skip googlevideo CDN (dynamic subdomains like rr2---sn-xxx.googlevideo.com)
            if domain in SKIP_DOMAINS or 'googlevideo.com' in domain:
                continue
            # Skip thumbnail/image URLs
            if any(url.lower().endswith(ext) for ext in ('.jpg', '.png', '.gif', '.webp')):
                continue
        except Exception:
            pass
        if url not in [l.get("url") for l in links]:
            links.append({"url": url})

    result["data"] = {
        "channel_name":     channel_name,
        "subscriber_count": subscriber_count,
        "description":      description,
        "external_links":   links[:10],
    }
    result["data"] = {k: v for k, v in result["data"].items() if v is not None and v != ""}

    # Collect leads
    leads = {}
    if channel_name and channel_name.lower() != username.lower():
        leads.setdefault("real_names", []).append(channel_name)
    for link in links:
        url = link.get("url", "")
        if not url:
            continue
        leads.setdefault("websites", []).append(url)
        domain = urlparse(url).netloc
        if domain:
            leads.setdefault("domains", []).append(domain)

    result["leads"] = leads
    return result


def pivot_hackernews(username, timeout=8):
    """
    Fetch HackerNews user profile via Firebase API.
    """
    result = {
        "platform": "HackerNews",
        "username": username,
        "url": f"https://news.ycombinator.com/user?id={username}",
        "found": False,
        "data": {},
        "leads": {},
        "error": None,
    }

    data, err = http_get(
        f"https://hacker-news.firebaseio.com/v0/user/{quote(username)}.json",
        timeout=timeout,
        json_response=True,
    )
    if err:
        result["error"] = err
        return result
    if data is None:
        result["error"] = "not found"
        return result
    if not isinstance(data, dict):
        result["error"] = "not found"
        return result

    result["found"] = True

    # created is a Unix timestamp
    created_str = None
    if data.get("created"):
        try:
            from datetime import timezone as _tz
            created_str = datetime.fromtimestamp(data["created"], tz=_tz.utc).strftime("%Y-%m-%d")
        except Exception:
            created_str = str(data["created"])

    about = data.get("about", "") or ""
    # HN about is HTML-escaped
    about_clean = html.unescape(re.sub(r"<[^>]+>", " ", about)).strip()

    result["data"] = {
        "karma":   data.get("karma"),
        "created": created_str,
        "about":   about_clean[:500] if about_clean else None,
    }
    result["data"] = {k: v for k, v in result["data"].items() if v is not None and v != ""}

    # Extract URLs and emails from about
    leads = {}
    if about:
        urls = re.findall(r'https?://[^\s<>"\')]+', about)
        for url in urls:
            leads.setdefault("websites", []).append(url)
            domain = urlparse(url).netloc
            if domain:
                leads.setdefault("domains", []).append(domain)
        emails = re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', about)
        for email in emails:
            leads.setdefault("emails", []).append(email)

    result["leads"] = leads
    return result


# ─── Pivot dispatcher ─────────────────────────────────────────────────────────

PIVOT_FUNCTIONS = {
    "github":     pivot_github,
    "reddit":     pivot_reddit,
    "devto":      pivot_devto,
    "linktree":   pivot_linktree,
    "youtube":    pivot_youtube,
    "hackernews": pivot_hackernews,
}

ALL_PLATFORMS = list(PIVOT_FUNCTIONS.keys())


# ─── Report parsing (seed extraction from prior OSINT reports) ────────────────

def extract_seeds_from_report(report_path):
    """
    Parse an existing OSINT report markdown file and extract seed data.
    Returns dict with: usernames, urls, emails, domains
    """
    path = Path(report_path)
    if not path.exists():
        print(f"  ❌ Report not found: {report_path}")
        return {}

    text = path.read_text()
    seeds = {
        "usernames": [],
        "urls":      [],
        "emails":    [],
        "domains":   [],
    }

    # Extract target username from report header
    username_match = re.search(r"#\s+OSINT.*?:\s+`([^`]+)`", text)
    if username_match:
        seeds["usernames"].append(username_match.group(1))

    # Extract all URLs in markdown links  →(https://...)
    md_urls = re.findall(r'\(https?://([^)]+)\)', text)
    for url in md_urls:
        seeds["urls"].append("https://" + url)
        domain = urlparse("https://" + url).netloc
        if domain:
            seeds["domains"].append(domain)

    # Extract emails
    emails = re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', text)
    seeds["emails"].extend(emails)

    # Extract usernames from platform URLs
    gh_users   = re.findall(r'github\.com/([A-Za-z0-9_\-]+)', text)
    reddit_u   = re.findall(r'reddit\.com/user/([A-Za-z0-9_\-]+)', text)
    twitter_u  = re.findall(r'(?:twitter|x)\.com/([A-Za-z0-9_]+)', text)
    devto_u    = re.findall(r'dev\.to/([A-Za-z0-9_\-]+)', text)
    seeds["usernames"].extend(gh_users + reddit_u + twitter_u + devto_u)

    # Deduplicate
    for key in seeds:
        seen = set()
        deduped = []
        for val in seeds[key]:
            if val.lower() not in seen:
                seen.add(val.lower())
                deduped.append(val)
        seeds[key] = deduped

    return seeds


# ─── Lead aggregation ─────────────────────────────────────────────────────────

def aggregate_leads(platform_results):
    """
    Merge all leads from all platform results into a deduplicated master dict.
    Returns: {
        "emails": [...],
        "usernames": [...],
        "twitter_accounts": [...],
        "github_accounts": [...],
        "websites": [...],
        "domains": [...],
        "real_names": [...],
        "locations": [...],
        "organizations": [...],
    }
    """
    master = {}
    for pr in platform_results:
        for key, vals in pr.get("leads", {}).items():
            for val in vals:
                if val and str(val).strip():
                    master.setdefault(key, []).append(str(val).strip())

    # Deduplicate each category (case-insensitive)
    for key in master:
        seen = set()
        deduped = []
        for val in master[key]:
            norm = val.lower()
            if norm not in seen:
                seen.add(norm)
                deduped.append(val)
        master[key] = deduped

    return master


# ─── Report builder ───────────────────────────────────────────────────────────

def build_report(username, platform_results, leads, seed_info=None, platforms_run=None):
    """Build a structured markdown pivot report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    found_count = sum(1 for p in platform_results if p.get("found"))
    error_count = sum(1 for p in platform_results if p.get("error") and not p.get("found"))

    lines = []
    lines.append(f"# OSINT Pivot Report: `{username}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Phase:** 5 — Cross-Pivot Engine  ")
    if platforms_run:
        lines.append(f"**Platforms pivoted:** {', '.join(platforms_run)}  ")
    lines.append(f"**Found:** {found_count} / {len(platform_results)} platforms  ")
    lines.append("")

    # ── Seed info (if from report) ────────────────────────────────────────────
    if seed_info:
        lines.append("## 🌱 Seeds (from prior report)")
        if seed_info.get("usernames"):
            lines.append(f"- **Usernames:** {', '.join(f'`{u}`' for u in seed_info['usernames'])}")
        if seed_info.get("emails"):
            lines.append(f"- **Emails:** {', '.join(seed_info['emails'])}")
        if seed_info.get("domains"):
            lines.append(f"- **Domains:** {', '.join(seed_info['domains'][:10])}")
        lines.append("")

    # ── Per-platform data ─────────────────────────────────────────────────────
    lines.append("## 🔍 Platform Data")
    lines.append("")

    for pr in platform_results:
        platform = pr["platform"]
        url      = pr["url"]
        found    = pr.get("found", False)
        error    = pr.get("error")
        data     = pr.get("data", {})

        icon = "✅" if found else "❌"
        lines.append(f"### {icon} {platform}")
        lines.append(f"**URL:** [{url}]({url})  ")

        if error and not found:
            lines.append(f"**Status:** Error — `{error}`")
            lines.append("")
            continue

        if not found:
            lines.append("**Status:** Not found")
            lines.append("")
            continue

        lines.append("**Status:** Found  ")

        for key, val in data.items():
            label = key.replace("_", " ").title()
            if isinstance(val, list):
                if val:
                    lines.append(f"- **{label}:** {', '.join(str(v) for v in val[:10])}")
            elif isinstance(val, bool):
                lines.append(f"- **{label}:** {'Yes' if val else 'No'}")
            elif val is not None and str(val).strip():
                lines.append(f"- **{label}:** {val}")

        # Show extracted links for Linktree / YouTube
        if platform == "Linktree" and data.get("links"):
            lines.append("- **Links found:**")
            for link in data["links"]:
                title = link.get("title", "")
                url_  = link.get("url", "")
                if title:
                    lines.append(f"  - [{title}]({url_})")
                else:
                    lines.append(f"  - {url_}")

        lines.append("")

    # ── Discovered leads ──────────────────────────────────────────────────────
    lines.append("## 🎯 Discovered Leads")
    lines.append("")

    has_leads = any(leads.values())

    if leads.get("real_names"):
        lines.append(f"### 👤 Real Names")
        for name in leads["real_names"]:
            lines.append(f"- `{name}`")
        lines.append("")

    if leads.get("emails"):
        lines.append("### 📧 Email Addresses")
        for email in leads["emails"]:
            lines.append(f"- `{email}`")
        lines.append("")

    if leads.get("twitter_accounts") or leads.get("github_accounts"):
        lines.append("### 🔗 Connected Accounts")
        for acc in leads.get("twitter_accounts", []):
            lines.append(f"- 🐦 Twitter/X: `{acc}` → [https://x.com/{acc}](https://x.com/{acc})")
        for acc in leads.get("github_accounts", []):
            lines.append(f"- 🐙 GitHub: `{acc}` → [https://github.com/{acc}](https://github.com/{acc})")
        for acc in leads.get("instagram_accounts", []):
            lines.append(f"- 📸 Instagram: `{acc}` → [https://instagram.com/{acc}](https://instagram.com/{acc})")
        for acc in leads.get("youtube_accounts", []):
            lines.append(f"- 📺 YouTube: `{acc}` → [https://youtube.com/@{acc}](https://youtube.com/@{acc})")
        lines.append("")

    if leads.get("usernames"):
        lines.append("### 🪪 Additional Usernames")
        # Don't repeat ones already listed as connected accounts
        shown = set(
            leads.get("twitter_accounts", []) +
            leads.get("github_accounts", []) +
            leads.get("instagram_accounts", []) +
            leads.get("youtube_accounts", [])
        )
        extra = [u for u in leads["usernames"] if u not in shown]
        for u in extra:
            lines.append(f"- `{u}`")
        if extra:
            lines.append("")

    if leads.get("websites"):
        lines.append("### 🌐 Websites / URLs")
        for site in leads["websites"][:15]:
            lines.append(f"- {site}")
        lines.append("")

    if leads.get("domains"):
        lines.append("### 🏠 Domains")
        for domain in leads["domains"][:15]:
            lines.append(f"- `{domain}`")
        lines.append("")

    if leads.get("locations"):
        lines.append("### 📍 Locations")
        for loc in leads["locations"]:
            lines.append(f"- {loc}")
        lines.append("")

    if leads.get("organizations"):
        lines.append("### 🏢 Organizations / Companies")
        for org in leads["organizations"]:
            lines.append(f"- {org}")
        lines.append("")

    if not has_leads:
        lines.append("*No new leads discovered.*")
        lines.append("")

    # ── Suggested next steps ──────────────────────────────────────────────────
    lines.append("## 🚀 Suggested Next Steps")
    lines.append("")

    suggestions = []

    for email in leads.get("emails", []):
        suggestions.append(
            f"- **Email probe:** `python3 skills/osint/scripts/osint-email.py {email}`"
        )

    for acc in leads.get("github_accounts", []):
        if acc.lower() != username.lower():
            suggestions.append(
                f"- **Username pivot on GitHub account:** `python3 skills/osint/scripts/osint-pivot.py {acc} --platforms github,devto,reddit`"
            )

    for acc in leads.get("twitter_accounts", []):
        suggestions.append(
            f"- **Username search on Twitter/X handle:** `python3 skills/osint/scripts/osint-username.py {acc}`"
        )

    for domain in leads.get("domains", [])[:5]:
        # Skip well-known platforms
        known = {"github.com", "twitter.com", "x.com", "instagram.com", "youtube.com",
                 "linkedin.com", "facebook.com", "t.co", "linktr.ee", "bit.ly"}
        if domain.lower() not in known:
            suggestions.append(
                f"- **Domain investigation:** `python3 skills/osint/scripts/osint-domain.py {domain}`"
            )

    for name in leads.get("real_names", []):
        suggestions.append(
            f"- **Dorking for real name:** `python3 skills/osint/scripts/osint-dorking.py \"{name}\"`"
        )

    if suggestions:
        lines.extend(suggestions)
    else:
        lines.append("- Run `osint-username.py` with `--aliases` flag for variation scanning")
        lines.append("- Try `osint-dorking.py` with the username for web footprint")

    lines.append("")
    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 5: Cross-Pivot Engine)*")
    lines.append("*Always verify leads manually before acting. Cross-check multiple sources.*")

    return "\n".join(lines)


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Cross-Pivot Engine (Phase 5) — follow connections from a username or prior report"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("username", nargs="?", default=None, help="Target username to pivot from")
    group.add_argument("--from-report", metavar="REPORT_PATH",
                       help="Path to a prior OSINT report markdown file to extract seeds from")

    parser.add_argument("--platforms", default=",".join(ALL_PLATFORMS),
                        help=f"Comma-separated list of platforms to pivot (default: all). "
                             f"Available: {', '.join(ALL_PLATFORMS)}")
    parser.add_argument("--timeout",  type=int, default=8, help="HTTP timeout per request (seconds)")
    parser.add_argument("--threads",  type=int, default=6, help="Parallel threads for platform checks")
    parser.add_argument("--no-save",  action="store_true", help="Print report to stdout only, don't save")
    parser.add_argument("--output",   help="Output file path (default: auto in knowledge/osint/)")
    args = parser.parse_args()

    # Resolve username and optional seed data
    seed_info = None
    username  = args.username

    if args.from_report:
        print(f"\n🗂️  Extracting seeds from report: {args.from_report}")
        seed_info = extract_seeds_from_report(args.from_report)
        if not seed_info.get("usernames"):
            print("  ❌ No usernames found in report — aborting")
            sys.exit(1)
        # Use the primary username from the report
        username = seed_info["usernames"][0]
        print(f"  🌱 Primary username: {username}")
        if len(seed_info["usernames"]) > 1:
            print(f"  🌱 Additional: {', '.join(seed_info['usernames'][1:])}")
        if seed_info.get("emails"):
            print(f"  📧 Emails found: {', '.join(seed_info['emails'])}")
        if seed_info.get("domains"):
            print(f"  🌐 Domains found: {', '.join(seed_info['domains'][:5])}")

    # Parse platform list
    requested_platforms = [p.strip().lower() for p in args.platforms.split(",")]
    invalid = [p for p in requested_platforms if p not in PIVOT_FUNCTIONS]
    if invalid:
        print(f"❌ Unknown platforms: {', '.join(invalid)}")
        print(f"   Available: {', '.join(ALL_PLATFORMS)}")
        sys.exit(1)

    print(f"\n🕵️  OSINT Pivot Engine — Phase 5")
    print(f"   Target:    {username}")
    print(f"   Platforms: {', '.join(requested_platforms)}")
    print(f"   Timeout:   {args.timeout}s per request")
    print("=" * 60)

    # Run platform pivots in parallel
    platform_results = []

    def run_pivot(platform_name):
        fn = PIVOT_FUNCTIONS[platform_name]
        return fn(username, timeout=args.timeout)

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(run_pivot, p): p for p in requested_platforms}
        for future in as_completed(futures):
            pr = future.result()
            platform_results.append(pr)

            platform = pr["platform"]
            found    = pr.get("found", False)
            error    = pr.get("error")
            data     = pr.get("data", {})

            if found:
                print(f"\n  ✅ {platform}")
                # Show key fields
                key_fields = ["name", "email", "twitter", "twitter_username",
                              "github_username", "location", "website_url", "blog",
                              "channel_name", "subscriber_count", "karma"]
                for field in key_fields:
                    if data.get(field):
                        print(f"     {field}: {data[field]}")
                # Link count for linktree
                if "link_count" in data:
                    print(f"     links: {data['link_count']}")
                # New leads summary
                leads_count = sum(len(v) for v in pr.get("leads", {}).values())
                if leads_count:
                    print(f"     🎯 {leads_count} new lead(s) discovered")
            elif error:
                print(f"  ⚠️  {platform}: {error}")
            else:
                print(f"  ❌ {platform}: not found")

    # Sort results by platform name for consistent output
    platform_results.sort(key=lambda p: p["platform"])

    # Aggregate leads
    leads = aggregate_leads(platform_results)

    print("\n" + "=" * 60)
    print(f"\n📊 Pivot complete for `{username}`")
    found_count = sum(1 for p in platform_results if p.get("found"))
    print(f"   Platforms found: {found_count} / {len(platform_results)}")

    if leads:
        print("   Leads discovered:")
        lead_summary = {
            "📧 Emails":       leads.get("emails", []),
            "👤 Real names":   leads.get("real_names", []),
            "🐦 Twitter":      leads.get("twitter_accounts", []),
            "🐙 GitHub":       leads.get("github_accounts", []),
            "🌐 Domains":      leads.get("domains", []),
            "📍 Locations":    leads.get("locations", []),
        }
        for label, items in lead_summary.items():
            if items:
                print(f"     {label}: {', '.join(str(i) for i in items[:5])}")

    # Build report
    report = build_report(
        username,
        platform_results,
        leads,
        seed_info=seed_info,
        platforms_run=requested_platforms,
    )

    # Output
    if args.no_save:
        print("\n" + report)
    else:
        if args.output:
            out_path = Path(args.output)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now().strftime("%Y-%m-%d")
            slug = re.sub(r"[^a-z0-9]", "-", username.lower())[:30]
            out_path = out_dir / f"{date_str}-pivot-{slug}.md"

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report)
        print(f"\n✅ Pivot report saved: {out_path}")


if __name__ == "__main__":
    main()
