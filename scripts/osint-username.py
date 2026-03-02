#!/usr/bin/env python3
"""
OSINT Username Search Script — Phase 1+3 (Content Validation + Alias Detection)
Checks a username across 30+ platforms using HTTP requests.
No API keys required.

Confidence Levels:
  HIGH       — HTTP 200 + profile markers validated in content
  MEDIUM     — HTTP 200 + username/og:title found in page
  LOW        — HTTP 200 only (status method, no content check)
  UNCERTAIN  — HTTP 200 but no profile markers found (likely false positive)

Usage:
    python3 osint-username.py johndoe
    python3 osint-username.py johndoe --timeout 5 --quiet
    python3 osint-username.py johndoe --verified-only     # HIGH/MEDIUM only
    python3 osint-username.py johndoe --no-save
    python3 osint-username.py johndoe --aliases           # Phase 3: scan variations
    python3 osint-username.py johndoe --aliases --timeout 8
"""

import sys
import re
import argparse
import time
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
except ImportError:
    print("Error: 'requests' not installed. Run: pip3 install requests")
    sys.exit(1)

WORKSPACE = Path(__file__).parent.parent.parent.parent

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}

# Confidence thresholds
CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_LOW = "LOW"
CONFIDENCE_UNCERTAIN = "UNCERTAIN"

# Platform definitions: name -> config dict
#
# check_method:
#   "status"  — HTTP 404 = not found; 200 = possibly found (LOW confidence by default)
#   "content" — 200 + NOT containing not_found_str = possibly found
#
# profile_markers (optional):
#   List of strings; if ANY is present in page body after initial positive → HIGH confidence
#
# title_markers (optional):
#   List of strings; if ANY is in page title/og:title → MEDIUM confidence (fallback if no profile_markers)
#   Default auto-marker: the username itself appearing in page content

PLATFORMS = {
    # ── Developer platforms ────────────────────────────────────────────────────
    "GitHub": {
        "url": "https://github.com/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            'property="og:type" content="profile"',
            'class="p-name"',
            'itemprop="name"',
            '"@type":"Person"',
        ],
        "title_markers": ["{username}"],
    },
    "GitLab": {
        "url": "https://gitlab.com/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            'content="profile"',
            'class="profile-user-img"',
            '"@type":"Person"',
        ],
        "title_markers": ["{username}"],
    },
    "HackerNews": {
        "url": "https://news.ycombinator.com/user?id={username}",
        "method": "content",
        "not_found_str": "No such user",
        "profile_markers": [
            "karma:",
            f"id={'{username}'}",
        ],
        "title_markers": ["{username}"],
    },
    "Dev.to": {
        "url": "https://dev.to/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="profile-header"',
        ],
        "title_markers": ["{username}"],
    },
    "npm": {
        "url": "https://www.npmjs.com/~{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            'data-testid="user-profile"',
            '"author"',
        ],
        "title_markers": ["~{username}"],
    },
    "PyPI": {
        "url": "https://pypi.org/user/{username}/",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            'class="author-packages"',
            '"@type":"Person"',
        ],
        "title_markers": ["{username}"],
    },
    "DockerHub": {
        "url": "https://hub.docker.com/u/{username}/",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"namespace"',
            '"type":"user"',
        ],
        "title_markers": ["{username}"],
    },
    "Keybase": {
        "url": "https://keybase.io/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"username"',
            'class="username"',
        ],
        "title_markers": ["{username}"],
    },
    # ── Social media ───────────────────────────────────────────────────────────
    "Reddit": {
        "url": "https://www.reddit.com/user/{username}/",
        "method": "content",
        "not_found_str": "page not found",
        "profile_markers": [
            '"karma"',
            '"totalKarma"',
            '"profileImg"',
        ],
        "title_markers": ["u/{username}"],
    },
    "Twitter/X": {
        "url": "https://x.com/{username}",
        "method": "content",
        "not_found_str": "This account doesn't exist",
        "profile_markers": [
            '"description"',
            '"followers_count"',
        ],
        "title_markers": ["@{username}", "{username} on X"],
    },
    "TikTok": {
        "url": "https://www.tiktok.com/@{username}",
        "method": "content",
        "not_found_str": "Couldn't find this account",
        "profile_markers": [
            '"followerCount"',
            '"uniqueId"',
        ],
        "title_markers": ["@{username}"],
    },
    "Pinterest": {
        "url": "https://www.pinterest.com/{username}/",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"pinterestapp:profile"',
            '"@type":"Person"',
        ],
        "title_markers": ["{username}"],
    },
    "Tumblr": {
        "url": "https://{username}.tumblr.com/",
        "method": "content",
        "not_found_str": "There's nothing here",
        "profile_markers": [
            'property="og:type" content="profile"',
            'class="tumblr_blog"',
        ],
        "title_markers": ["{username}"],
    },
    "Medium": {
        "url": "https://medium.com/@{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="profilePage"',
        ],
        "title_markers": ["@{username}"],
    },
    "Mastodon": {
        "url": "https://mastodon.social/@{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="public-account-header"',
        ],
        "title_markers": ["@{username}"],
    },
    # ── Creative platforms ─────────────────────────────────────────────────────
    "YouTube": {
        "url": "https://www.youtube.com/@{username}",
        "method": "content",
        "not_found_str": "This page isn't available",
        "profile_markers": [
            '"channelId"',
            '"subscriberCountText"',
        ],
        "title_markers": ["{username}", "YouTube"],
    },
    "Twitch": {
        "url": "https://www.twitch.tv/{username}",
        "method": "content",
        "not_found_str": "Sorry. Unless you",
        "profile_markers": [
            '"@type":"Person"',
            '"channel"',
        ],
        "title_markers": ["{username}"],
    },
    "Vimeo": {
        "url": "https://vimeo.com/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="profile_header"',
        ],
        "title_markers": ["{username}"],
    },
    "SoundCloud": {
        "url": "https://soundcloud.com/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"MusicGroup"',
            '"soundcloud:sound_count"',
        ],
        "title_markers": ["{username}"],
    },
    "Spotify": {
        "url": "https://open.spotify.com/user/{username}",
        "method": "content",
        "not_found_str": "Page not found",
        "profile_markers": [
            '"@type":"MusicPlaylist"',
            '"followers"',
        ],
        "title_markers": ["{username}"],
    },
    "Flickr": {
        "url": "https://www.flickr.com/people/{username}/",
        "method": "content",
        "not_found_str": "Page Not Found",
        "profile_markers": [
            '"nsid"',
            'class="profile-photo"',
        ],
        "title_markers": ["{username}"],
    },
    "Behance": {
        "url": "https://www.behance.net/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="UserInfo"',
        ],
        "title_markers": ["{username}"],
    },
    "Dribbble": {
        "url": "https://dribbble.com/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="profile-header"',
        ],
        "title_markers": ["{username}"],
    },
    # ── Gaming ─────────────────────────────────────────────────────────────────
    "Steam": {
        "url": "https://steamcommunity.com/id/{username}/",
        "method": "content",
        "not_found_str": "The specified profile could not be found",
        "profile_markers": [
            '"steamid"',
            'class="profile_header"',
        ],
        "title_markers": ["{username}", "Steam"],
    },
    # ── Professional ───────────────────────────────────────────────────────────
    "Pastebin": {
        "url": "https://pastebin.com/u/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            'class="user-page-content"',
        ],
        "title_markers": ["{username}"],
    },
    # ── Messaging ──────────────────────────────────────────────────────────────
    "Telegram": {
        "url": "https://t.me/{username}",
        "method": "content",
        "not_found_str": "If you have Telegram",
        "profile_markers": [
            'class="tgme_page_title"',
            'class="tgme_avatar"',
        ],
        "title_markers": ["{username}"],
    },
    # ── Tech communities ───────────────────────────────────────────────────────
    "StackOverflow": {
        "url": "https://stackoverflow.com/users/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="profile-user--card"',
        ],
        "title_markers": ["{username}"],
    },
    "ProductHunt": {
        "url": "https://www.producthunt.com/@{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
        ],
        "title_markers": ["{username}"],
    },
    "Bluesky": {
        "url": "https://bsky.app/profile/{username}.bsky.social",
        "method": "content",
        "not_found_str": "Profile not found",
        "profile_markers": [
            '"did"',
            '"followersCount"',
        ],
        "title_markers": ["{username}"],
    },
    "Linktree": {
        "url": "https://linktr.ee/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            '"@type":"Person"',
            'class="ProfileHeader"',
        ],
        "title_markers": ["{username}"],
    },
    "RubyGems": {
        "url": "https://rubygems.org/profiles/{username}",
        "method": "status",
        "not_found": 404,
        "profile_markers": [
            'class="gems--header"',
        ],
        "title_markers": ["{username}"],
    },
}


def resolve_markers(markers, username):
    """Replace {username} placeholders in marker strings."""
    return [m.replace("{username}", username) for m in markers]


def compute_confidence(platform_name, config, username, response_text, initial_found):
    """
    Compute confidence level for a positive initial detection.

    Returns: (confidence, reason)
    """
    if not initial_found:
        return None, None

    profile_markers = resolve_markers(config.get("profile_markers", []), username)
    title_markers = resolve_markers(config.get("title_markers", [username]), username)

    body_lower = response_text.lower()

    # Check profile markers first (HIGH)
    for marker in profile_markers:
        if marker.lower() in body_lower:
            return CONFIDENCE_HIGH, f"profile marker: {marker[:40]}"

    # Check title/username markers (MEDIUM)
    for marker in title_markers:
        if marker.lower() in body_lower:
            return CONFIDENCE_MEDIUM, f"page marker: {marker[:40]}"

    # Check if username appears anywhere in content (MEDIUM fallback)
    if username.lower() in body_lower:
        return CONFIDENCE_MEDIUM, "username found in page"

    # Positive HTTP response but no markers found
    # Could be soft-404 or behind JS render
    return CONFIDENCE_UNCERTAIN, "no profile markers found (possible false positive)"


def check_platform(platform_name, config, username, timeout=5):
    """Check a single platform for username existence with confidence scoring."""
    url = config["url"].replace("{username}", username)
    method = config.get("method", "status")

    try:
        r = requests.get(url, headers=HEADERS, timeout=timeout, allow_redirects=True)
        response_text = r.text
        final_url = r.url
        status = r.status_code

        # ── Redirect detection ────────────────────────────────────────────────
        # If final URL doesn't contain username, we may have been redirected
        username_in_final_url = username.lower() in final_url.lower()

        if method == "status":
            not_found_code = config.get("not_found", 404)
            initial_found = status != not_found_code and status < 400
        elif method == "content":
            not_found_str = config.get("not_found_str", "").lower()
            initial_found = status == 200 and not_found_str not in response_text.lower()
        else:
            initial_found = False

        # If we were redirected away from username URL, downgrade confidence later
        was_redirected = status == 200 and not username_in_final_url

        if initial_found:
            confidence, reason = compute_confidence(
                platform_name, config, username, response_text, True
            )
            # Downgrade to UNCERTAIN if redirected away
            if was_redirected and confidence == CONFIDENCE_MEDIUM:
                confidence = CONFIDENCE_UNCERTAIN
                reason = f"redirected to non-username URL: {final_url[:60]}..."
        else:
            confidence, reason = None, None

        return {
            "platform": platform_name,
            "url": url,
            "found": initial_found,
            "confidence": confidence,
            "confidence_reason": reason,
            "status": status,
            "final_url": final_url,
            "error": None,
        }

    except requests.Timeout:
        return {"platform": platform_name, "url": url, "found": False, "confidence": None,
                "confidence_reason": None, "status": None, "final_url": None, "error": "timeout"}
    except requests.ConnectionError:
        return {"platform": platform_name, "url": url, "found": False, "confidence": None,
                "confidence_reason": None, "status": None, "final_url": None, "error": "connection error"}
    except Exception as e:
        return {"platform": platform_name, "url": url, "found": False, "confidence": None,
                "confidence_reason": None, "status": None, "final_url": None, "error": str(e)[:60]}


CONFIDENCE_EMOJI = {
    CONFIDENCE_HIGH: "🟢",
    CONFIDENCE_MEDIUM: "🟡",
    CONFIDENCE_LOW: "🔵",
    CONFIDENCE_UNCERTAIN: "🔴",
}

CONFIDENCE_ORDER = {
    CONFIDENCE_HIGH: 0,
    CONFIDENCE_MEDIUM: 1,
    CONFIDENCE_LOW: 2,
    CONFIDENCE_UNCERTAIN: 3,
    None: 4,
}


ALIAS_PREFIXES = ["the", "real", "official", "its", "im", "x"]
ALIAS_SUFFIXES = ["_", "dev", "official", "_real"]


def generate_aliases(username, max_aliases=20):
    """
    Generate common username variations and aliases (Phase 3).

    Produces:
      - Case variants (lower, upper, capitalize)
      - CamelCase → separator splits (orc_dev, orc-dev, orc.dev)
      - Smart prefix handling:
          * Only adds prefix if username doesn't already start with it
            (fixes bug: OrcDev → theorcdev ✓, TheOrcDev → NOT thetheorcdev ✓)
          * If username starts with a known prefix, extracts the STEM as an alias
            (TheOrcDev → also scans OrcDev; RealJohnDoe → also scans JohnDoe)
      - Common suffixes: _, dev, official, _real, 0-9
      - Stem extraction: strips trailing digits or _ from username (OrcDev1 → OrcDev)
      - Leet speak: o→0, e→3, a→4, i→1, s→5

    Returns up to max_aliases variations, sorted by similarity to original.
    """
    aliases = set()
    u = username
    u_lower = u.lower()

    # ── Case variants ──────────────────────────────────────────────────────────
    aliases.add(u_lower)
    aliases.add(u.upper())
    aliases.add(u.capitalize())

    # ── CamelCase → separator splits (e.g. OrcDev → orc_dev, orc-dev, orc.dev) ─
    split_underscore = re.sub(r'([a-z])([A-Z])', r'\1_\2', u).lower()
    if "_" in split_underscore and split_underscore != u_lower:
        aliases.add(split_underscore)
        aliases.add(split_underscore.replace("_", "-"))
        aliases.add(split_underscore.replace("_", "."))

    # ── Smart prefix handling (bug fix + stem extraction) ──────────────────────
    for prefix in ALIAS_PREFIXES:
        if u_lower.startswith(prefix):
            # Stem extraction: username already has this prefix → try without it
            stem = u_lower[len(prefix):]
            # Skip if stem is too short or starts with separator (e.g. the_netrunner)
            if len(stem) > 2 and not stem.startswith(("_", "-", ".")):
                aliases.add(stem)
        else:
            # Safe to add prefix (no duplication)
            aliases.add(prefix + u_lower)

    # ── Common suffixes ────────────────────────────────────────────────────────
    for suffix in ALIAS_SUFFIXES:
        aliases.add(u_lower + suffix)
    for n in range(10):  # 0–9
        aliases.add(u_lower + str(n))

    # ── Stem extraction: strip trailing digits or _ ────────────────────────────
    # e.g. OrcDev1 → orcdev, OrcDev_ → orcdev
    stem_stripped = u_lower.rstrip("0123456789_")
    if stem_stripped and stem_stripped != u_lower and len(stem_stripped) > 2:
        aliases.add(stem_stripped)

    # ── Leet speak ─────────────────────────────────────────────────────────────
    leet_map = {"o": "0", "e": "3", "a": "4", "i": "1", "s": "5"}
    leet = u_lower
    for char, replacement in leet_map.items():
        leet = leet.replace(char, replacement)
    if leet != u_lower:
        aliases.add(leet)

    # ── Remove the original username (all case forms) ─────────────────────────
    aliases.discard(u)
    aliases.discard(u_lower)
    aliases.discard(u.upper())
    aliases.discard(u.capitalize())
    aliases.discard("")
    # Discard trivially short or structurally invalid aliases
    # (e.g. trailing separators like "orc-dev-" or "orc.dev.")
    aliases = {a for a in aliases
               if len(a) >= 2 and not a.endswith(("-", "."))}

    # Sort by closeness to original (length diff first, then alpha), limit
    sorted_aliases = sorted(aliases, key=lambda a: (abs(len(a) - len(u)), a))
    return sorted_aliases[:max_aliases]


def scan_username(username, timeout=5, threads=10, quiet=False,
                  verified_only=False, high_only=False, show_progress=True):
    """
    Scan all platforms for a given username.

    Returns list of result dicts (same format as check_platform).
    Progress output is suppressed when show_progress=False (useful for alias batch runs).
    """
    results = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(check_platform, name, config, username, timeout): name
            for name, config in PLATFORMS.items()
        }
        for future in as_completed(futures):
            result = future.result()
            results.append(result)

            if not show_progress:
                continue

            if result["found"]:
                conf = result.get("confidence", "?")
                emoji = CONFIDENCE_EMOJI.get(conf, "❓")
                reason = result.get("confidence_reason", "")

                # Filter based on confidence level
                if high_only and conf != CONFIDENCE_HIGH:
                    continue
                if verified_only and conf not in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM):
                    continue

                if not quiet or result["found"]:
                    print(f"  {emoji} {result['platform']:<22} [{conf}] {result['url']}")
                    if reason and not quiet:
                        print(f"     └─ {reason}")

            elif not quiet and show_progress:
                if result.get("error"):
                    print(f"  ⚠️  {result['platform']:<22} {result['error']}")
                else:
                    print(f"  ❌ {result['platform']:<22} not found")

    return results


def build_report(username, results, verified_only=False, high_only=False):
    """Build a structured markdown report from results."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    found_all = [r for r in results if r["found"]]
    found_high = [r for r in found_all if r["confidence"] == CONFIDENCE_HIGH]
    found_verified = [r for r in found_all if r["confidence"] in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM)]
    found_uncertain = [r for r in found_all if r["confidence"] == CONFIDENCE_UNCERTAIN]
    not_found = [r for r in results if not r["found"] and not r.get("error")]
    errors = [r for r in results if r.get("error")]

    if high_only:
        display_found = found_high
    elif verified_only:
        display_found = found_verified
    else:
        display_found = found_all
    display_found_sorted = sorted(display_found, key=lambda r: CONFIDENCE_ORDER.get(r["confidence"], 4))

    lines = []
    lines.append(f"# OSINT Username Report: `{username}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Platforms checked:** {len(results)}  ")
    lines.append(f"**Found (all):** {len(found_all)} | **Verified (HIGH/MED):** {len(found_verified)} | **Uncertain:** {len(found_uncertain)}")
    if high_only:
        lines.append(f"**Mode:** `--high-only` — showing HIGH confidence only")
    elif verified_only:
        lines.append(f"**Mode:** `--verified-only` — showing HIGH/MEDIUM confidence only")
    lines.append("")
    lines.append("## Confidence Legend")
    lines.append("| Icon | Level | Meaning |")
    lines.append("|------|-------|---------|")
    lines.append("| 🟢 | HIGH | HTTP 200 + profile markers validated |")
    lines.append("| 🟡 | MEDIUM | HTTP 200 + username found in page content |")
    lines.append("| 🔵 | LOW | HTTP 200 only (no content check possible) |")
    lines.append("| 🔴 | UNCERTAIN | HTTP 200 but no profile markers (likely false positive) |")
    lines.append("")

    lines.append("## ✅ Found Profiles")
    if display_found_sorted:
        for r in display_found_sorted:
            emoji = CONFIDENCE_EMOJI.get(r["confidence"], "❓")
            reason = f" ← *{r['confidence_reason']}*" if r.get("confidence_reason") else ""
            lines.append(f"- {emoji} **{r['platform']}** `{r['confidence']}`{reason}")
            lines.append(f"  → [{r['url']}]({r['url']})")
    else:
        lines.append("- No profiles found on checked platforms")
    lines.append("")

    if not verified_only and found_uncertain:
        lines.append("## ⚠️ Uncertain Results (Likely False Positives)")
        lines.append("*These returned HTTP 200 but no profile markers were found. Verify manually.*")
        for r in found_uncertain:
            lines.append(f"- 🔴 **{r['platform']}** → [{r['url']}]({r['url']})")
        lines.append("")

    lines.append("## ❌ Not Found")
    if not_found:
        platforms_nf = ", ".join([r["platform"] for r in not_found])
        lines.append(platforms_nf)
    lines.append("")

    if errors:
        lines.append("## ⚠️ Errors / Timeouts")
        for r in errors:
            lines.append(f"- **{r['platform']}:** {r['error']}")
        lines.append("")

    lines.append("## Summary")
    lines.append(f"Username `{username}` found on **{len(found_all)}** of {len(results)} checked platforms.")
    lines.append(f"- 🟢 HIGH confidence: {len([r for r in found_all if r['confidence'] == CONFIDENCE_HIGH])}")
    lines.append(f"- 🟡 MEDIUM confidence: {len([r for r in found_all if r['confidence'] == CONFIDENCE_MEDIUM])}")
    lines.append(f"- 🔴 UNCERTAIN (investigate manually): {len(found_uncertain)}")
    lines.append("")
    lines.append("### Recommended Action")
    if found_verified:
        lines.append("**Confirmed profiles — investigate further:**")
        for r in found_verified:
            lines.append(f"- {r['platform']}: {r['url']}")
    if found_uncertain:
        lines.append("\n**Manually verify these (possible false positives):**")
        for r in found_uncertain:
            lines.append(f"- {r['platform']}: {r['url']}")
    lines.append("")
    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 1: Content Validation)*")
    lines.append("*Confidence scoring eliminates majority of false positives. Always verify HIGH/MEDIUM manually before acting.*")

    return "\n".join(lines)


def build_aliases_report(base_username, alias_scan_results):
    """
    Build a combined report for base username + all aliases (Phase 3).

    alias_scan_results: list of (alias, results_list) tuples
                        First entry should be (base_username, base_results).
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    # Flatten all found results
    all_found = []  # list of (alias, result)
    for alias, results in alias_scan_results:
        for r in results:
            if r["found"]:
                all_found.append((alias, r))

    # Group by platform — which aliases hit which platform
    platform_hits = {}  # platform -> list of (alias, result)
    for alias, r in all_found:
        p = r["platform"]
        platform_hits.setdefault(p, []).append((alias, r))

    aliases_scanned = [a for a, _ in alias_scan_results]
    base_results = dict(alias_scan_results).get(base_username, [])
    base_found = [r for r in base_results if r["found"]]
    base_platforms = {r["platform"] for r in base_found}

    # Platforms found ONLY via aliases (not base username)
    alias_only_platforms = set()
    for alias, results in alias_scan_results:
        if alias == base_username:
            continue
        for r in results:
            if r["found"]:
                alias_only_platforms.add(r["platform"])
    new_from_aliases = alias_only_platforms - base_platforms

    lines = []
    lines.append(f"# OSINT Alias Search Report: `{base_username}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Base username:** `{base_username}`  ")
    preview = ", ".join(f"`{a}`" for a in aliases_scanned[:8])
    if len(aliases_scanned) > 8:
        preview += f" + {len(aliases_scanned) - 8} more"
    lines.append(f"**Aliases scanned:** {len(alias_scan_results)} — {preview}  ")
    lines.append(f"**Total platforms checked:** {len(PLATFORMS)} × {len(alias_scan_results)} scans  ")
    unique_platforms = len({r["platform"] for _, r in all_found})
    lines.append(f"**Profiles found:** {len(all_found)} hits across {unique_platforms} platforms  ")
    lines.append("")

    lines.append("## Confidence Legend")
    lines.append("| Icon | Level | Meaning |")
    lines.append("|------|-------|---------|")
    lines.append("| 🟢 | HIGH | HTTP 200 + profile markers validated |")
    lines.append("| 🟡 | MEDIUM | HTTP 200 + username found in page content |")
    lines.append("| 🔴 | UNCERTAIN | HTTP 200 but no profile markers (likely false positive) |")
    lines.append("")

    # ── Section 1: Results grouped by alias ────────────────────────────────────
    lines.append("## 🔍 Results by Alias")
    lines.append("")

    has_any_hits = False
    for alias, results in alias_scan_results:
        found = [r for r in results if r["found"]]
        if not found:
            continue
        has_any_hits = True
        tag = " *(base)*" if alias == base_username else ""
        lines.append(f"### `{alias}`{tag}")
        sorted_found = sorted(found, key=lambda r: CONFIDENCE_ORDER.get(r["confidence"], 4))
        for r in sorted_found:
            emoji = CONFIDENCE_EMOJI.get(r["confidence"], "❓")
            reason = f" ← *{r['confidence_reason']}*" if r.get("confidence_reason") else ""
            lines.append(f"- {emoji} **{r['platform']}** `{r['confidence']}`{reason}")
            lines.append(f"  → [{r['url']}]({r['url']})")
        lines.append("")

    if not has_any_hits:
        lines.append("*No profiles found for base username or any alias.*")
        lines.append("")

    # ── Section 2: Cross-alias matches (same platform, multiple aliases) ───────
    multi_platform = {p: hits for p, hits in platform_hits.items() if len(hits) > 1}
    if multi_platform:
        lines.append("## 🔗 Cross-Alias Matches (Strong Identity Signal)")
        lines.append("*Same platform found under multiple aliases — high likelihood of same person.*")
        lines.append("")
        for platform in sorted(multi_platform.keys()):
            hits = multi_platform[platform]
            lines.append(f"### {platform}")
            for alias, r in hits:
                emoji = CONFIDENCE_EMOJI.get(r["confidence"], "❓")
                lines.append(f"- {emoji} `{alias}` `{r['confidence']}` → [{r['url']}]({r['url']})")
            lines.append("")

    # ── Section 3: New discoveries via aliases ─────────────────────────────────
    if new_from_aliases:
        lines.append("## 🆕 New Discoveries via Aliases")
        lines.append(f"*These platforms were NOT found under `{base_username}` but matched an alias:*")
        lines.append("")
        for alias, results in alias_scan_results:
            if alias == base_username:
                continue
            for r in results:
                if r["found"] and r["platform"] in new_from_aliases:
                    emoji = CONFIDENCE_EMOJI.get(r["confidence"], "❓")
                    lines.append(f"- {emoji} **{r['platform']}** via `{alias}` `{r['confidence']}`")
                    lines.append(f"  → [{r['url']}]({r['url']})")
        lines.append("")

    # ── Summary ────────────────────────────────────────────────────────────────
    lines.append("## Summary")
    lines.append(f"| Metric | Count |")
    lines.append(f"|--------|-------|")
    lines.append(f"| Base username `{base_username}` platform hits | {len(base_found)} |")
    lines.append(f"| Aliases scanned | {len(alias_scan_results) - 1} |")
    lines.append(f"| New platforms found via aliases | {len(new_from_aliases)} |")
    lines.append(f"| Total unique platforms with hits | {unique_platforms} |")
    lines.append(f"| Total profile hits (all aliases) | {len(all_found)} |")
    lines.append("")

    if base_found:
        lines.append(f"**Base `{base_username}` confirmed on:** " +
                     ", ".join(r["platform"] for r in base_found))
        lines.append("")
    if new_from_aliases:
        lines.append(f"**Alias-only hits:** {', '.join(sorted(new_from_aliases))}")
        lines.append("")

    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 3: Alias Detection)*")
    lines.append("*Always verify HIGH/MEDIUM confidence results manually before acting.*")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="OSINT Username Search (Phase 1+3: Content Validation + Alias Detection)")
    parser.add_argument("username", help="Username to search")
    parser.add_argument("--timeout", type=int, default=5, help="HTTP timeout in seconds")
    parser.add_argument("--threads", type=int, default=10, help="Parallel threads")
    parser.add_argument("--quiet", action="store_true", help="Only show found profiles")
    parser.add_argument("--verified-only", action="store_true",
                        help="Only show HIGH/MEDIUM confidence results (filters false positives)")
    parser.add_argument("--high-only", action="store_true",
                        help="Only show HIGH confidence results (strictest filter)")
    parser.add_argument("--no-save", action="store_true", help="Print to stdout only")
    parser.add_argument("--output", help="Output file path")
    parser.add_argument("--aliases", action="store_true",
                        help="Phase 3: also scan common username variations/aliases")
    args = parser.parse_args()

    username = args.username.strip()

    # ── Phase 3: Alias mode ────────────────────────────────────────────────────
    if args.aliases:
        aliases = generate_aliases(username, max_aliases=20)
        scan_targets = [username] + aliases

        print(f"\n🔍 OSINT Alias Search: '{username}'")
        print(f"   Generated {len(aliases)} aliases to scan")
        if not args.quiet:
            print(f"   Aliases: {', '.join(aliases[:10])}{'...' if len(aliases) > 10 else ''}")
        print(f"   Total scans: {len(scan_targets)} × {len(PLATFORMS)} platforms")
        if args.high_only:
            print("   Mode: --high-only (HIGH confidence only)")
        elif args.verified_only:
            print("   Mode: --verified-only (HIGH/MEDIUM only)")
        print("=" * 60)

        alias_scan_results = []  # list of (alias, results)
        for i, target in enumerate(scan_targets):
            tag = " (base)" if target == username else f" (alias {i}/{len(aliases)})"
            print(f"\n  🎯 Scanning: `{target}`{tag}")
            results = scan_username(
                target,
                timeout=args.timeout,
                threads=args.threads,
                quiet=True,           # suppress per-platform output for alias runs
                verified_only=args.verified_only,
                high_only=args.high_only,
                show_progress=False,
            )
            alias_scan_results.append((target, results))

            found = [r for r in results if r["found"]]
            verified = [r for r in found if r.get("confidence") in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM)]
            if found:
                for r in sorted(found, key=lambda r: CONFIDENCE_ORDER.get(r["confidence"], 4)):
                    emoji = CONFIDENCE_EMOJI.get(r["confidence"], "❓")
                    print(f"    {emoji} {r['platform']:<20} [{r['confidence']}] {r['url']}")
            else:
                if not args.quiet:
                    print(f"    ➖ No hits")

        # Summary counts
        all_hits = sum(1 for _, res in alias_scan_results for r in res if r["found"])
        print("\n" + "=" * 60)
        print(f"\n📊 Alias scan complete: {all_hits} total hits across {len(scan_targets)} usernames")

        # Build and save aliases report
        report = build_aliases_report(username, alias_scan_results)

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
                out_path = out_dir / f"{date_str}-aliases-{slug}.md"

            out_path.write_text(report)
            print(f"\n✅ Aliases report saved: {out_path}")

        return  # Done with alias mode

    # ── Phase 1: Normal mode (backward compatible) ─────────────────────────────
    print(f"\n🔍 OSINT Username Search: '{username}'")
    print(f"   Checking {len(PLATFORMS)} platforms with {args.threads} threads...")
    if args.high_only:
        print("   Mode: --high-only (HIGH confidence only)")
    elif args.verified_only:
        print("   Mode: --verified-only (HIGH/MEDIUM confidence only)")
    print("=" * 60)

    results = scan_username(
        username,
        timeout=args.timeout,
        threads=args.threads,
        quiet=args.quiet,
        verified_only=args.verified_only,
        high_only=args.high_only,
        show_progress=True,
    )

    # Summary
    found_count = sum(1 for r in results if r["found"])
    found_verified = [r for r in results if r["found"] and r.get("confidence") in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM)]
    found_uncertain = [r for r in results if r["found"] and r.get("confidence") == CONFIDENCE_UNCERTAIN]

    print("=" * 60)
    print(f"\n📊 Results: {found_count} found / {len(results)} checked")
    print(f"   🟢 HIGH:      {len([r for r in results if r.get('confidence') == CONFIDENCE_HIGH])}")
    print(f"   🟡 MEDIUM:    {len([r for r in results if r.get('confidence') == CONFIDENCE_MEDIUM])}")
    print(f"   🔴 UNCERTAIN: {len(found_uncertain)} (likely false positives)")

    # Build report
    report = build_report(username, results, verified_only=args.verified_only, high_only=args.high_only)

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
            out_path = out_dir / f"{date_str}-username-{slug}.md"

        out_path.write_text(report)
        print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
