#!/usr/bin/env python3
"""
OSINT Geolocation Intelligence — Phase 13
Extract geolocation hints from public data: GitHub timezone analysis,
profile locations, geocoding, IP/domain geolocation, and language signals.

No API keys required. stdlib + urllib only.

Usage:
    python3 osint-geo.py USERNAME
    python3 osint-geo.py USERNAME --domain example.com
    python3 osint-geo.py USERNAME --timeout 10
    python3 osint-geo.py USERNAME --no-save
"""

import sys
import re
import json
import socket
import argparse
import time
import urllib.request
import urllib.error
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path(__file__).parent.parent.parent.parent

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; OSINT-Geo/1.0; +https://github.com/yourusername)",
    "Accept": "application/json",
}

HTML_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,*/*",
    "Accept-Language": "en-US,en;q=0.9",
}

GEO_HEADERS = {
    "User-Agent": "OSINT-Geo/1.0 (research tool)",
    "Accept": "application/json",
}

# ─────────────────────────────────────────────────────────────────────────────
# Language → region weak-signal map
# ─────────────────────────────────────────────────────────────────────────────

LANG_REGION_SIGNALS = {
    # Languages with strong regional associations (weak signals only)
    "Erlang":   "Scandinavia/EU",
    "Elixir":   "Brazil/USA",
    "Haskell":  "UK/USA/EU",
    "Clojure":  "USA/EU",
    "OCaml":    "France/EU",
    "Kotlin":   "EU (JetBrains)",
    "Nim":      "EU",
    "Zig":      "USA/EU",
    "D":        "USA/EU",
    "COBOL":    "USA/enterprise",
    "Fortran":  "Academia/EU/USA",
    "Pascal":   "EU/academic",
    "Lua":      "Brazil/games",
    "R":        "Academia/EU/USA",
    "Julia":    "USA/academia",
    "Dart":     "EU/Google",
    "Swift":    "USA/Apple ecosystem",
    "Objective-C": "USA/Apple",
}

# ─────────────────────────────────────────────────────────────────────────────
# HTTP helpers
# ─────────────────────────────────────────────────────────────────────────────

def fetch_json(url, timeout=10, extra_headers=None):
    """Fetch a URL and return parsed JSON. Returns (data, error_str)."""
    req = urllib.request.Request(url, headers=HEADERS)
    if extra_headers:
        for k, v in extra_headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except urllib.error.URLError as e:
        reason = str(e.reason)
        if "timed out" in reason.lower():
            return None, "timeout"
        return None, f"URL error: {reason}"
    except json.JSONDecodeError as e:
        return None, f"JSON parse error: {e}"
    except Exception as e:
        return None, str(e)[:80]


def fetch_html(url, timeout=10):
    """Fetch a URL and return HTML string. Returns (html, error_str)."""
    req = urllib.request.Request(url, headers=HTML_HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return raw.decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except urllib.error.URLError as e:
        reason = str(e.reason)
        if "timed out" in reason.lower():
            return None, "timeout"
        return None, f"URL error: {reason}"
    except Exception as e:
        return None, str(e)[:80]


# ─────────────────────────────────────────────────────────────────────────────
# 1. GitHub commit timezone analysis
# ─────────────────────────────────────────────────────────────────────────────

def fetch_github_events(username, timeout=10):
    """
    Fetch GitHub public events, filter for PushEvents, extract commit
    timestamps. Falls back to HTML scraping if API is rate-limited (403).
    Returns (events_data, source, error).
    """
    url = f"https://api.github.com/users/{username}/events/public?per_page=100"
    data, err = fetch_json(url, timeout=timeout)

    if data is not None and not err:
        return data, "api", None

    # API failed — common cause is rate-limiting (HTTP 403 or 429)
    if err:
        print(f"     ⚠️  GitHub Events API: {err} — trying HTML fallback...", flush=True)

    # HTML fallback: parse activity tab timestamps from the contribution graph
    # or recent activity feed on the profile page
    html, html_err = fetch_html(f"https://github.com/{username}", timeout=timeout)
    if html_err:
        return None, "none", f"API: {err} | HTML: {html_err}"

    if not html:
        return None, "none", "empty HTML response"

    # Extract ISO timestamps from data-date attributes (contribution graph)
    # Example: data-date="2024-01-15"
    dates = re.findall(r'data-date="(\d{4}-\d{2}-\d{2})"', html)
    if not dates:
        return None, "none", "no timestamp data in HTML"

    # Convert dates to synthetic event-like dicts
    synthetic = []
    for date_str in dates:
        try:
            dt = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            synthetic.append({
                "type": "PushEvent_synthetic",
                "created_at": dt.strftime("%Y-%m-%dT12:00:00Z"),  # noon UTC placeholder
                "_source": "html_date_only",
            })
        except Exception:
            pass

    return synthetic, "html", None


def build_activity_histogram(events):
    """
    Parse event timestamps and build a 24h UTC activity histogram.
    Returns (hour_counter, push_count, total_count).
    """
    hour_counter = Counter()
    push_count = 0
    total_count = 0

    for event in (events or []):
        event_type = event.get("type", "")
        created_at = event.get("created_at", "")
        if not created_at:
            continue

        total_count += 1
        try:
            dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        except Exception:
            continue

        if "Push" in event_type:
            push_count += 1
            hour_counter[dt.hour] += 1
            # Also extract individual commit timestamps if present
            payload = event.get("payload", {})
            for commit in payload.get("commits", []):
                # Commits in PushEvents don't have timestamps in public API
                pass
        else:
            # Include all event types for broader signal
            hour_counter[dt.hour] += 1

    return hour_counter, push_count, total_count


def estimate_timezone_from_histogram(hour_counter):
    """
    Estimate timezone from activity histogram.
    Heuristic: developers peak between 10:00–14:00 local time.
    Returns (estimated_tz_str, peak_hour, confidence).
    """
    if not hour_counter:
        return None, None, "none"

    # Find peak hour (UTC)
    peak_hour = hour_counter.most_common(1)[0][0]
    total_events = sum(hour_counter.values())

    # Estimate local offset: assume peak is around noon (12:00) local
    raw_offset = peak_hour - 12
    # Normalize to [-12, +14]
    if raw_offset > 14:
        raw_offset -= 24
    if raw_offset < -12:
        raw_offset += 24

    # Build candidate TZ string
    tz_str = f"UTC{raw_offset:+d}"

    # Confidence: based on how peaked the distribution is
    top3 = sum(v for _, v in hour_counter.most_common(3))
    peak_ratio = top3 / max(total_events, 1)
    if peak_ratio > 0.5:
        confidence = "LIKELY"
    elif peak_ratio > 0.3:
        confidence = "POSSIBLE"
    else:
        confidence = "WEAK"

    return tz_str, peak_hour, confidence


def render_histogram(hour_counter, width=40):
    """Render a text-based bar chart of hourly activity."""
    if not hour_counter:
        return ["*No activity data*"]

    max_val = max(hour_counter.values()) if hour_counter else 1
    lines = []
    for h in range(24):
        count = hour_counter.get(h, 0)
        bar_len = int((count / max_val) * width)
        bar = "█" * bar_len
        lines.append(f"  {h:02d}:00 | {bar:<{width}} {count}")
    return lines


# ─────────────────────────────────────────────────────────────────────────────
# 2. Profile location scraping
# ─────────────────────────────────────────────────────────────────────────────

def fetch_github_location(username, timeout=10):
    """
    Fetch location from GitHub API, with HTML fallback.
    Returns {"location": str, "source": str, "error": str|None}.
    """
    # Try API
    data, err = fetch_json(
        f"https://api.github.com/users/{username}", timeout=timeout
    )
    if data and not err:
        loc = data.get("location", "")
        name = data.get("name", "")
        company = data.get("company", "")
        blog = data.get("blog", "")
        twitter = data.get("twitter_username", "")
        return {
            "location": loc or "",
            "name": name or "",
            "company": company or "",
            "blog": blog or "",
            "twitter": twitter or "",
            "source": "github_api",
            "error": None,
        }

    # API failed — HTML scraping fallback
    print(f"     ⚠️  GitHub Profile API: {err} — trying HTML...", flush=True)
    html, html_err = fetch_html(f"https://github.com/{username}", timeout=timeout)
    if html_err:
        return {"location": "", "source": "none", "error": f"API: {err} | HTML: {html_err}"}

    # Parse location from HTML (several possible patterns)
    loc = ""

    # Pattern 1: itemprop="homeLocation"
    m = re.search(r'itemprop="homeLocation"[^>]*>\s*<span[^>]*>([^<]+)</span>', html or "")
    if m:
        loc = m.group(1).strip()

    # Pattern 2: aria-label containing city
    if not loc:
        m = re.search(r'aria-label="([^"]+)"\s+class="[^"]*p-label[^"]*"', html or "")
        if m:
            loc = m.group(1).strip()

    # Pattern 3: Look for location icon + adjacent text
    if not loc:
        m = re.search(
            r'octicon-location[^"]*"[^>]*/>\s*</svg>\s*<span[^>]*>([^<]+)</span>',
            html or "",
        )
        if m:
            loc = m.group(1).strip()

    # Pattern 4: data-analytics-location or similar
    if not loc:
        m = re.search(r'"location"\s*:\s*"([^"]+)"', html or "")
        if m:
            loc = m.group(1).strip()

    return {"location": loc or "", "source": "github_html", "error": None if html else html_err}


def fetch_devto_location(username, timeout=10):
    """Fetch location from Dev.to API."""
    data, err = fetch_json(
        f"https://dev.to/api/users/by_username?url={username}", timeout=timeout
    )
    if err:
        return {"location": "", "source": "devto", "error": err}
    if not data:
        return {"location": "", "source": "devto", "error": "empty response"}

    loc = data.get("location", "") or ""
    return {"location": loc.strip(), "source": "devto", "error": None}


# ─────────────────────────────────────────────────────────────────────────────
# 3. Geocoding via Nominatim
# ─────────────────────────────────────────────────────────────────────────────

def geocode_location(location_text, timeout=10):
    """
    Geocode a location string via Nominatim.
    Returns {"text": str, "lat": str, "lon": str, "country": str, "display": str} or None.
    """
    if not location_text or len(location_text.strip()) < 2:
        return None

    encoded = urllib.parse.quote(location_text.strip())
    url = f"https://nominatim.openstreetmap.org/search?q={encoded}&format=json&limit=1"

    req = urllib.request.Request(url, headers=GEO_HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            results = json.loads(raw)
    except urllib.error.HTTPError as e:
        return None
    except Exception:
        return None

    if not results:
        return None

    r = results[0]
    # Extract country from display_name (last component)
    display = r.get("display_name", "")
    parts = [p.strip() for p in display.split(",")]
    country = parts[-1] if parts else ""

    return {
        "text": location_text.strip(),
        "lat": r.get("lat", ""),
        "lon": r.get("lon", ""),
        "country": country,
        "display": display[:100],
        "type": r.get("type", ""),
        "class": r.get("class", ""),
    }


# ─────────────────────────────────────────────────────────────────────────────
# 4. IP geolocation for domains
# ─────────────────────────────────────────────────────────────────────────────

def resolve_domain_ip(domain, timeout=10):
    """Resolve domain to IP address. Returns (ip, error)."""
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_INET)
        if results:
            ip = results[0][4][0]
            return ip, None
        return None, "no IPv4 results"
    except socket.timeout:
        return None, "DNS timeout"
    except socket.gaierror as e:
        return None, f"DNS error: {e}"
    except Exception as e:
        return None, str(e)[:60]


def geolocate_ip(ip, timeout=10):
    """
    Geolocate an IP using ipinfo.io (free tier, no auth).
    Returns dict with ip, city, region, country, org, loc, etc.
    """
    data, err = fetch_json(f"https://ipinfo.io/{ip}/json", timeout=timeout)
    if err:
        return None, err
    if not data:
        return None, "empty response"
    return data, None


def fetch_domain_geo(domain, timeout=10):
    """Full domain → IP → geolocation pipeline."""
    print(f"  🌐 Domain {domain} — resolving IP...", flush=True)
    ip, err = resolve_domain_ip(domain, timeout=timeout)
    if err:
        print(f"     ⚠️  DNS: {err}")
        return {"domain": domain, "ip": None, "geo": None, "error": err}

    print(f"     📍 IP: {ip} — fetching geolocation...", flush=True)
    geo, geo_err = geolocate_ip(ip, timeout=timeout)
    if geo_err:
        print(f"     ⚠️  ipinfo.io: {geo_err}")
        return {"domain": domain, "ip": ip, "geo": None, "error": geo_err}

    city = geo.get("city", "")
    country = geo.get("country", "")
    region = geo.get("region", "")
    org = geo.get("org", "")
    loc = geo.get("loc", "")
    tz = geo.get("timezone", "")

    print(f"     ✅ {city}, {region}, {country} | {org} | TZ: {tz}")
    return {
        "domain": domain,
        "ip": ip,
        "geo": geo,
        "city": city,
        "region": region,
        "country": country,
        "org": org,
        "loc": loc,
        "timezone": tz,
        "error": None,
    }


# ─────────────────────────────────────────────────────────────────────────────
# 5. Language signals
# ─────────────────────────────────────────────────────────────────────────────

def fetch_github_langs(username, timeout=10):
    """
    Fetch primary languages from GitHub repos.
    Returns Counter of language frequencies.
    """
    data, err = fetch_json(
        f"https://api.github.com/users/{username}/repos?per_page=30&sort=updated",
        timeout=timeout,
    )
    if err:
        print(f"     ⚠️  GitHub Repos: {err}")
        return Counter(), []

    lang_counter = Counter()
    repo_list = []
    for repo in (data or []):
        if repo.get("fork"):
            continue
        lang = repo.get("language")
        if lang:
            lang_counter[lang] += 1
        repo_list.append({
            "name": repo.get("name", ""),
            "language": lang,
            "stars": repo.get("stargazers_count", 0),
        })

    return lang_counter, repo_list


def infer_region_from_langs(lang_counter):
    """
    Map language preferences to weak regional signals.
    Returns list of (region, reason) tuples.
    """
    signals = []
    for lang, count in lang_counter.most_common(5):
        region = LANG_REGION_SIGNALS.get(lang)
        if region:
            signals.append((region, f"{lang} (×{count})"))
    return signals


# ─────────────────────────────────────────────────────────────────────────────
# Analysis and cross-referencing
# ─────────────────────────────────────────────────────────────────────────────

def assess_confidence(signals):
    """
    Assess overall confidence based on collected signals.
    Signals: list of (source, location, weight) tuples.
    weight: 2=strong, 1=moderate, 0.5=weak
    Returns (confidence_label, most_likely_location, evidence).
    """
    if not signals:
        return "UNKNOWN", None, []

    # Count location occurrences by normalized location string
    location_weights = {}
    location_evidence = {}

    for source, location, weight in signals:
        if not location:
            continue
        # Normalize: lowercase for comparison
        key = location.lower().strip()
        location_weights[key] = location_weights.get(key, 0) + weight
        location_evidence.setdefault(key, []).append(f"{source}: {location}")

    if not location_weights:
        return "UNKNOWN", None, []

    # Find best candidate
    best_key = max(location_weights, key=lambda k: location_weights[k])
    best_score = location_weights[best_key]
    best_evidence = location_evidence[best_key]

    # Determine confidence
    if best_score >= 4:
        confidence = "CONFIRMED"
    elif best_score >= 2:
        confidence = "LIKELY"
    elif best_score >= 1:
        confidence = "POSSIBLE"
    else:
        confidence = "WEAK SIGNAL"

    # Check for conflicting strong signals
    strong_locations = [k for k, v in location_weights.items() if v >= 2 and k != best_key]
    if strong_locations:
        confidence = "CONFLICTING"

    return confidence, best_key, best_evidence


# ─────────────────────────────────────────────────────────────────────────────
# Report builder
# ─────────────────────────────────────────────────────────────────────────────

def build_report(username, results):
    """Build the full markdown geolocation intelligence report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    github_profile = results.get("github_profile", {})
    devto_profile = results.get("devto_profile", {})
    events_data = results.get("events", {})
    hour_counter = results.get("hour_counter", Counter())
    tz_estimate = results.get("tz_estimate")
    tz_confidence = results.get("tz_confidence", "UNKNOWN")
    peak_hour = results.get("peak_hour")
    geocoded = results.get("geocoded", [])
    domain_geo = results.get("domain_geo")
    lang_counter = results.get("lang_counter", Counter())
    lang_signals = results.get("lang_signals", [])
    assessment = results.get("assessment", {})

    lines = []

    # ── Header ────────────────────────────────────────────────────────────────
    lines.append(f"# Geolocation Intelligence: {username}")
    lines.append(f"")
    lines.append(f"> Generated: {now}")
    lines.append(f"> Target: `{username}`")
    lines.append(f"")

    # ── Location Signals table ─────────────────────────────────────────────────
    lines.append(f"## Location Signals")
    lines.append(f"")
    lines.append(f"| Source | Signal | Location | Confidence |")
    lines.append(f"|--------|--------|----------|------------|")

    signal_rows = []

    # GitHub profile location
    gh_loc = github_profile.get("location", "")
    if gh_loc:
        signal_rows.append(("GitHub Profile", "location field", gh_loc, "STRONG"))
    elif github_profile.get("error"):
        signal_rows.append(("GitHub Profile", "API/HTML error", github_profile.get("error", ""), "N/A"))
    else:
        signal_rows.append(("GitHub Profile", "location field", "*(not set)*", "N/A"))

    # GitHub profile company/blog
    gh_company = github_profile.get("company", "")
    if gh_company:
        signal_rows.append(("GitHub Company", "company field", gh_company, "WEAK"))

    # Dev.to location
    dt_loc = devto_profile.get("location", "")
    if dt_loc:
        signal_rows.append(("Dev.to Profile", "location field", dt_loc, "STRONG"))
    elif devto_profile.get("error"):
        signal_rows.append(("Dev.to Profile", "error", devto_profile.get("error", ""), "N/A"))
    else:
        signal_rows.append(("Dev.to Profile", "location field", "*(not set)*", "N/A"))

    # Timezone estimate from activity
    if tz_estimate:
        signal_rows.append(("GitHub Activity", "commit timezone heuristic", tz_estimate, tz_confidence))

    # Domain geo
    if domain_geo and domain_geo.get("city"):
        loc_str = ", ".join(filter(None, [domain_geo.get("city"), domain_geo.get("region"), domain_geo.get("country")]))
        signal_rows.append(("Domain/IP", f"ipinfo.io → {domain_geo.get('ip', '?')}", loc_str, "MODERATE"))
        if domain_geo.get("timezone"):
            signal_rows.append(("Domain/IP", "server timezone", domain_geo["timezone"], "WEAK"))

    # Language signals
    for region, reason in lang_signals:
        signal_rows.append(("Language Signal", reason, region, "WEAK"))

    for row in signal_rows:
        lines.append(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} |")

    lines.append(f"")

    # ── Timezone Analysis ──────────────────────────────────────────────────────
    lines.append(f"## Timezone Analysis")
    lines.append(f"")

    events_source = events_data.get("source", "none")
    events_count = events_data.get("total_count", 0)
    push_count = events_data.get("push_count", 0)

    lines.append(f"**Data source:** {events_source} ({events_count} events, {push_count} push events)")
    lines.append(f"")

    if hour_counter:
        lines.append(f"**24h Activity Histogram (UTC):**")
        lines.append(f"```")
        for hist_line in render_histogram(hour_counter):
            lines.append(hist_line)
        lines.append(f"```")
        lines.append(f"")

        lines.append(f"**Peak activity:** {peak_hour:02d}:00 UTC" if peak_hour is not None else "")
        if tz_estimate:
            lines.append(f"**Estimated timezone:** {tz_estimate} (confidence: {tz_confidence})")
            lines.append(f"")
            lines.append(f"> *Heuristic: Assumes peak coding activity between 10:00–14:00 local time.*")
            lines.append(f"> *This is a rough estimate — actual timezone may differ by ±2h.*")
        lines.append(f"")
    else:
        lines.append(f"*No activity data available for timezone analysis.*")
        lines.append(f"")

    # ── Geocoded Locations ─────────────────────────────────────────────────────
    lines.append(f"## Geocoded Locations")
    lines.append(f"")

    if geocoded:
        lines.append(f"| Text | Lat/Lon | Country | Type |")
        lines.append(f"|------|---------|---------|------|")
        for g in geocoded:
            if g:
                lat_lon = f"{g['lat']}, {g['lon']}" if g.get("lat") else "—"
                lines.append(
                    f"| {g['text']} | {lat_lon} | {g.get('country', '—')} | {g.get('type', '—')} |"
                )
    else:
        lines.append(f"*No location strings available for geocoding.*")
    lines.append(f"")

    # ── Domain/IP Geolocation ──────────────────────────────────────────────────
    if domain_geo:
        lines.append(f"## Domain/IP Geolocation")
        lines.append(f"")
        lines.append(f"**Domain:** `{domain_geo.get('domain', '?')}`")

        if domain_geo.get("error") and not domain_geo.get("ip"):
            lines.append(f"**Error:** {domain_geo['error']}")
        else:
            lines.append(f"**IP Address:** `{domain_geo.get('ip', '?')}`")
            geo = domain_geo.get("geo") or {}
            fields = [
                ("City", domain_geo.get("city", geo.get("city", ""))),
                ("Region", domain_geo.get("region", geo.get("region", ""))),
                ("Country", domain_geo.get("country", geo.get("country", ""))),
                ("Organization / ASN", domain_geo.get("org", geo.get("org", ""))),
                ("Coordinates", domain_geo.get("loc", geo.get("loc", ""))),
                ("Timezone", domain_geo.get("timezone", geo.get("timezone", ""))),
                ("Hostname", geo.get("hostname", "")),
                ("Postal", geo.get("postal", "")),
            ]
            for label, val in fields:
                if val:
                    lines.append(f"- **{label}:** {val}")

        lines.append(f"")
        if domain_geo.get("ip"):
            lines.append(
                f"> ⚠️ *IP geolocation reflects the server's physical location, "
                f"not necessarily the user's location. CDNs, VPNs, and shared hosting "
                f"can produce misleading results.*"
            )
        lines.append(f"")

    # ── Language Signals ───────────────────────────────────────────────────────
    if lang_counter:
        lines.append(f"## Language Signals")
        lines.append(f"")
        top_langs = lang_counter.most_common(10)
        lang_str = " | ".join(f"`{l}` ×{c}" for l, c in top_langs)
        lines.append(f"**Top languages:** {lang_str}")
        lines.append(f"")
        if lang_signals:
            lines.append(f"**Regional weak signals:**")
            for region, reason in lang_signals:
                lines.append(f"- {reason} → {region}")
        else:
            lines.append(f"*No notable regional language signals detected.*")
        lines.append(f"")

    # ── Assessment ─────────────────────────────────────────────────────────────
    lines.append(f"## Assessment")
    lines.append(f"")

    conf = assessment.get("confidence", "UNKNOWN")
    most_likely = assessment.get("most_likely_location")
    evidence = assessment.get("evidence", [])

    conf_icons = {
        "CONFIRMED": "✅",
        "LIKELY": "🟢",
        "POSSIBLE": "🟡",
        "CONFLICTING": "⚠️",
        "WEAK SIGNAL": "🔸",
        "UNKNOWN": "❓",
    }
    icon = conf_icons.get(conf, "❓")

    lines.append(f"**Confidence:** {icon} {conf}")
    if most_likely:
        lines.append(f"**Most likely location:** {most_likely.title()}")
    else:
        lines.append(f"**Most likely location:** *Insufficient data*")
    lines.append(f"")

    if evidence:
        lines.append(f"**Supporting evidence:**")
        for ev in evidence:
            lines.append(f"- {ev}")
        lines.append(f"")

    # All signals summary
    all_locs = list(filter(None, [
        gh_loc,
        dt_loc,
        tz_estimate,
        (", ".join(filter(None, [domain_geo.get("city"), domain_geo.get("country")]))) if domain_geo and domain_geo.get("city") else None,
    ]))

    if len(all_locs) > 1:
        # Check for agreement vs conflict
        unique_countries = set()
        for loc in all_locs:
            # Very rough: just check if they share common keywords
            if loc:
                unique_countries.add(loc.lower().split(",")[0].strip())
        if len(unique_countries) == 1:
            lines.append(f"> ✅ *All signals agree — high confidence result.*")
        else:
            lines.append(f"> ⚠️ *Multiple locations detected — signals may conflict or represent different layers.*")
        lines.append(f"")

    lines.append(f"---")
    lines.append(f"*Generated by skills/osint — James Neural (Phase 13: Geolocation Intelligence)*")
    lines.append(f"*All data from public APIs. No invasive techniques used. Verify before acting.*")

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Main orchestration
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Geolocation Intelligence — Phase 13"
    )
    parser.add_argument("username", help="Username to geolocate")
    parser.add_argument(
        "--domain",
        default=None,
        help="Domain to resolve IP and geolocate (optional)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Print report to stdout only, do not save",
    )
    parser.add_argument(
        "--output",
        help="Custom output file path",
    )
    args = parser.parse_args()

    username = args.username.strip()

    print(f"\n🕵️  OSINT Geolocation Intelligence — Phase 13")
    print(f"   Target:  {username}")
    if args.domain:
        print(f"   Domain:  {args.domain}")
    print(f"   Timeout: {args.timeout}s")
    print("=" * 60)

    results = {}

    # ── Parallel fetch: GitHub profile + events + repos, Dev.to ──────────────
    print(f"\n[COLLECTING LOCATION SIGNALS]")

    def task_github_profile():
        print(f"  🐙 GitHub — fetching profile...", flush=True)
        res = fetch_github_location(username, timeout=args.timeout)
        if res.get("location"):
            print(f"     ✅ Location: {res['location']}")
        elif res.get("error"):
            print(f"     ⚠️  {res['error']}")
        else:
            print(f"     — No location set")
        return "github_profile", res

    def task_github_events():
        print(f"  🐙 GitHub — fetching activity events...", flush=True)
        events, source, err = fetch_github_events(username, timeout=args.timeout)
        if err:
            print(f"     ⚠️  {err}")
        elif events:
            print(f"     ✅ Got {len(events)} events (source: {source})")
        return "github_events", (events, source, err)

    def task_github_langs():
        print(f"  🐙 GitHub — fetching repo languages...", flush=True)
        counter, repos = fetch_github_langs(username, timeout=args.timeout)
        if counter:
            top = counter.most_common(3)
            top_str = ", ".join(f"{l} ×{c}" for l, c in top)
            print(f"     ✅ Top languages: {top_str}")
        else:
            print(f"     — No language data")
        return "github_langs", (counter, repos)

    def task_devto():
        print(f"  📝 Dev.to — fetching profile...", flush=True)
        res = fetch_devto_location(username, timeout=args.timeout)
        if res.get("location"):
            print(f"     ✅ Location: {res['location']}")
        elif res.get("error"):
            print(f"     ⚠️  {res['error']}")
        else:
            print(f"     — No location set")
        return "devto_profile", res

    # Run parallel tasks
    task_fns = [task_github_profile, task_github_events, task_github_langs, task_devto]

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {executor.submit(fn): fn.__name__ for fn in task_fns}
        task_results = {}
        for future in as_completed(futures):
            try:
                key, val = future.result()
                task_results[key] = val
            except Exception as e:
                print(f"  ⚠️  Task error: {e}")

    # Unpack results
    github_profile = task_results.get("github_profile", {})
    events_raw, events_source, events_err = task_results.get(
        "github_events", (None, "none", "not fetched")
    )
    lang_counter, repo_list = task_results.get("github_langs", (Counter(), []))
    devto_profile = task_results.get("devto_profile", {})

    # ── Build activity histogram ───────────────────────────────────────────────
    print(f"\n[ANALYZING ACTIVITY PATTERNS]")
    hour_counter, push_count, total_count = build_activity_histogram(events_raw)
    tz_estimate, peak_hour, tz_confidence = estimate_timezone_from_histogram(hour_counter)

    if tz_estimate:
        print(f"  ⏰ Estimated timezone: {tz_estimate} (peak: {peak_hour:02d}:00 UTC, confidence: {tz_confidence})")
    else:
        print(f"  ⚠️  No activity data for timezone estimation")

    results["events"] = {
        "source": events_source,
        "total_count": total_count,
        "push_count": push_count,
        "error": events_err,
    }
    results["hour_counter"] = hour_counter
    results["tz_estimate"] = tz_estimate
    results["tz_confidence"] = tz_confidence
    results["peak_hour"] = peak_hour

    # ── Geocode known locations ────────────────────────────────────────────────
    print(f"\n[GEOCODING]")
    locations_to_geocode = list(filter(None, [
        github_profile.get("location"),
        devto_profile.get("location"),
    ]))
    # Deduplicate
    seen = set()
    unique_locs = []
    for loc in locations_to_geocode:
        if loc.lower() not in seen:
            seen.add(loc.lower())
            unique_locs.append(loc)

    geocoded = []
    for loc_text in unique_locs:
        print(f"  📍 Geocoding: {loc_text!r}...", flush=True)
        time.sleep(1)  # Nominatim rate limit: 1 req/sec
        geo = geocode_location(loc_text, timeout=args.timeout)
        if geo:
            print(f"     ✅ {geo['lat']}, {geo['lon']} — {geo['country']}")
            geocoded.append(geo)
        else:
            print(f"     — Could not geocode")

    results["github_profile"] = github_profile
    results["devto_profile"] = devto_profile
    results["geocoded"] = geocoded

    # ── Language signals ───────────────────────────────────────────────────────
    lang_signals = infer_region_from_langs(lang_counter)
    results["lang_counter"] = lang_counter
    results["lang_signals"] = lang_signals

    # ── Domain geolocation ────────────────────────────────────────────────────
    domain_geo = None
    if args.domain:
        print(f"\n[DOMAIN/IP GEOLOCATION]")
        domain_geo = fetch_domain_geo(args.domain, timeout=args.timeout)
        results["domain_geo"] = domain_geo
    else:
        results["domain_geo"] = None

    # ── Cross-reference and assess ─────────────────────────────────────────────
    print(f"\n[CROSS-REFERENCING SIGNALS]")

    # Build signal list: (source, location, weight)
    signals = []

    gh_loc = github_profile.get("location", "")
    if gh_loc:
        signals.append(("GitHub Profile", gh_loc, 2.0))

    dt_loc = devto_profile.get("location", "")
    if dt_loc:
        signals.append(("Dev.to Profile", dt_loc, 2.0))

    # Geocoded locations add country-level confirmation
    for g in geocoded:
        if g and g.get("country"):
            signals.append(("Geocoded", g["country"], 1.5))

    # Domain geo
    if domain_geo and domain_geo.get("country"):
        signals.append(("Domain/IP", domain_geo["country"], 1.0))
        if domain_geo.get("city"):
            signals.append(("Domain/IP City", domain_geo["city"], 0.5))

    # TZ-based rough location (weaker signal)
    if tz_estimate and tz_confidence in ("LIKELY", "POSSIBLE"):
        signals.append(("Activity TZ", tz_estimate, 0.5 if tz_confidence == "POSSIBLE" else 1.0))

    # Language signals (very weak)
    for region, reason in lang_signals:
        signals.append(("Language", region, 0.3))

    confidence, most_likely, evidence = assess_confidence(signals)
    results["assessment"] = {
        "confidence": confidence,
        "most_likely_location": most_likely,
        "evidence": evidence,
    }

    # ── Terminal summary ───────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    print(f"📊 Geolocation Summary: {username}")
    if gh_loc:
        print(f"   📍 GitHub location:  {gh_loc}")
    if dt_loc:
        print(f"   📍 Dev.to location:  {dt_loc}")
    if tz_estimate:
        print(f"   ⏰ Timezone estimate: {tz_estimate} ({tz_confidence})")
    if domain_geo and domain_geo.get("city"):
        print(f"   🌐 Domain IP geo:    {domain_geo['city']}, {domain_geo.get('country', '')} ({domain_geo.get('ip', '')})")
    if geocoded:
        for g in geocoded:
            if g:
                print(f"   🗺️  Geocoded:         {g['text']} → {g['lat']}, {g['lon']} [{g['country']}]")
    print(f"   🔍 Assessment:       {confidence} — {most_likely.title() if most_likely else 'unknown'}")

    # ── Build & save report ───────────────────────────────────────────────────
    report = build_report(username, results)

    if args.no_save:
        print("\n" + "=" * 60)
        print(report)
    else:
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now().strftime("%Y-%m-%d")
            slug = re.sub(r"[^a-z0-9]", "-", username.lower())[:30]
            out_path = out_dir / f"{date_str}-geo-{slug}.md"

        out_path.write_text(report, encoding="utf-8")
        print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
