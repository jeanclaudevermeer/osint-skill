#!/usr/bin/env python3
"""
OSINT Username Search — Extended Edition (Phase 9: Maigret Database)
Checks a username across 1,700+ platforms using the Maigret platform database.

Backed by: skills/osint/data/maigret-platforms.json
           (converted from github.com/soxoj/maigret)

Confidence Levels:
  HIGH       — HTTP 200 + positive_markers found in content
  MEDIUM     — HTTP 200 + username found in page content
  UNCERTAIN  — HTTP 200 but no markers found (possible false positive)
  NOT_FOUND  — Platform returned definitive "not found" signal (negative markers)

Usage:
    python3 osint-username-extended.py USERNAME
    python3 osint-username-extended.py USERNAME --max-platforms 100
    python3 osint-username-extended.py USERNAME --max-platforms 500 --timeout 5
    python3 osint-username-extended.py USERNAME --category social
    python3 osint-username-extended.py USERNAME --category gaming --max-platforms 50
    python3 osint-username-extended.py USERNAME --list-categories
    python3 osint-username-extended.py USERNAME --no-save
    python3 osint-username-extended.py USERNAME --verified-only
"""

import sys
import re
import json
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
DATA_FILE = Path(__file__).parent.parent / "data" / "maigret-platforms.json"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

CONFIDENCE_HIGH      = "HIGH"
CONFIDENCE_MEDIUM    = "MEDIUM"
CONFIDENCE_UNCERTAIN = "UNCERTAIN"
CONFIDENCE_NOT_FOUND = "NOT_FOUND"

CONFIDENCE_EMOJI = {
    CONFIDENCE_HIGH:      "🟢",
    CONFIDENCE_MEDIUM:    "🟡",
    CONFIDENCE_UNCERTAIN: "🔴",
    CONFIDENCE_NOT_FOUND: "❌",
}

CONFIDENCE_ORDER = {
    CONFIDENCE_HIGH:      0,
    CONFIDENCE_MEDIUM:    1,
    CONFIDENCE_UNCERTAIN: 2,
    CONFIDENCE_NOT_FOUND: 3,
    None:                 4,
}

# Platforms known to return false positives on MEDIUM confidence
# (username appears in page but not in meaningful profile context)
FALSE_POSITIVE_PRONE = {
    "spotify", "youtube", "pinterest", "google maps", "ebay",
    "mercadolivre", "studfile", "forums.drom.ru", "kaskus",
    "weibo", "roblox", "yandex", "wordpress", "duolingo",
    "you tube", "yt",  # YouTube returns valid pages for any username
    "instagram", "tiktok", "yelp",  # Always return 200 with username in page
    "dailymotion", "blogger", "steam",  # Generic pages, no real profile validation
}


# ── Content validation helpers ───────────────────────────────────────────────

def is_meaningful_username_context(body, username, platform_name):
    """
    Check if username appears in a meaningful context (not just random text).
    Returns True if username is found in profile-relevant patterns.
    """
    body_lower = body.lower()
    username_lower = username.lower()

    # Check for profile-relevant patterns
    esc = re.escape(username_lower)
    meaningful_patterns = [
        rf'@{esc}\b',  # @username
        rf'/\b{esc}\b',  # /username in URL path
        rf'"{esc}"',  # "username" in quotes
        rf"'{esc}'",  # 'username' in quotes
        rf'\b{esc}.*profile',  # username...profile
        rf'\b{esc}.*page',  # username...page
        rf'profile.*{esc}',  # profile ... username
        rf'user.*{esc}',  # user ... username
        rf'author.*{esc}',  # author ... username
        rf'member.*{esc}',  # member ... username
    ]

    for pattern in meaningful_patterns:
        if re.search(pattern, body_lower):
            return True

    # Check meta tags for username
    meta_patterns = [
        rf'<title[^>]*>.*{re.escape(username_lower)}.*</title>',
        rf'<meta[^>]*og:title[^>]*content="[^"]*{re.escape(username_lower)}[^"]*"',
        rf'<meta[^>]*og:url[^>]*content="[^"]*{re.escape(username_lower)}[^"]*"',
        rf'<meta[^>]*twitter:title[^>]*content="[^"]*{re.escape(username_lower)}[^"]*"',
    ]

    for pattern in meta_patterns:
        if re.search(pattern, body_lower, re.DOTALL):
            return True

    return False


def is_likely_false_positive(result, username):
    """
    Determine if a MEDIUM confidence result is likely a false positive.
    Returns True if the result should be downgraded to UNCERTAIN.
    """
    platform_name = result["platform"].lower()
    body = result.get("body", "")

    # Platform is in false-positive-prone list
    if any(fp in platform_name for fp in FALSE_POSITIVE_PRONE):
        return True

    # Content is too short (likely error/redirect page)
    if len(body) < 500:
        return True

    # Username not in meaningful context
    if not is_meaningful_username_context(body, username, platform_name):
        return True

    return False


# ── Platform loader ───────────────────────────────────────────────────────────

def load_platforms(data_file=DATA_FILE):
    """Load platforms from maigret-platforms.json."""
    if not Path(data_file).exists():
        print(f"❌ Platform database not found: {data_file}")
        print("   Run the converter script or check skills/osint/data/")
        sys.exit(1)

    with open(data_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    platforms = data.get("platforms", data)
    if isinstance(platforms, list):
        return platforms
    return list(platforms.values())


def filter_platforms(platforms, category=None, max_platforms=100, exclude_no_url=True):
    """
    Filter and limit platforms.

    - category: filter by tag/category string (e.g. 'social', 'gaming', 'coding')
    - max_platforms: cap on number of platforms to check
    - exclude_no_url: skip entries without a URL template
    """
    filtered = platforms

    # Exclude entries without URL template
    if exclude_no_url:
        filtered = [p for p in filtered if p.get("url_template", "").strip()]

    # Category filter
    if category:
        cat_lower = category.lower()
        filtered = [
            p for p in filtered
            if cat_lower in [c.lower() for c in p.get("category", [])]
        ]

    # Cap
    return filtered[:max_platforms]


def list_categories(platforms):
    """Return sorted list of (category, count) tuples."""
    from collections import Counter
    counts = Counter()
    for p in platforms:
        for c in p.get("category", []):
            counts[c] += 1
    return counts.most_common()


# ── Check engine ──────────────────────────────────────────────────────────────

def check_platform(platform, username, timeout=5):
    """
    Check a single platform for username existence.

    Returns result dict with: name, url, found, confidence, reason, status, error
    """
    name = platform["name"]
    url_tpl = platform.get("url_template", "")
    positive_markers = platform.get("positive_markers", [])
    negative_markers = platform.get("negative_markers", [])
    check_type = platform.get("check_type", "status_code")

    if not url_tpl or "{username}" not in url_tpl:
        return {
            "platform": name, "url": "", "found": False,
            "confidence": None, "confidence_reason": "no URL template",
            "status": None, "error": "no_url", "body": "",
        }

    url = url_tpl.replace("{username}", username)

    try:
        r = requests.get(
            url,
            headers=HEADERS,
            timeout=timeout,
            allow_redirects=True,
        )
        body = r.text
        body_lower = body.lower()
        status = r.status_code
        final_url = r.url

        # ── Redirect detection ────────────────────────────────────────────────
        # If final URL doesn't contain username, likely redirected to homepage
        username_in_final_url = username.lower() in final_url.lower()
        if status == 200 and not username_in_final_url:
            # Some platforms legitimately redirect, so check if it's a known pattern
            # For now, mark as redirect but don't automatically fail
            redirected_away = True
        else:
            redirected_away = False

        # ── Determine initial found/not-found ─────────────────────────────────
        if check_type == "status_code":
            # Simple 404/200 logic
            initial_found = (status == 200)
        elif check_type == "message":
            # Check negative markers — if any found, it's NOT there
            neg_hit = any(neg.lower() in body_lower for neg in negative_markers if neg)
            initial_found = (status == 200 and not neg_hit)
        elif check_type == "response_url":
            # Profile exists if the final URL still contains the username
            final_url_lower = final_url.lower()
            initial_found = (status == 200 and username.lower() in final_url_lower)
        else:
            # Default: treat 200 as found, non-2xx as not found
            initial_found = (200 <= status < 300)

        if not initial_found:
            return {
                "platform": name, "url": url, "found": False,
                "confidence": CONFIDENCE_NOT_FOUND,
                "confidence_reason": f"HTTP {status} or negative marker matched",
                "status": status, "error": None, "body": body,
            }

        # ── Confidence scoring for positive detections ────────────────────────
        # Markers that are too generic (appear on every page regardless of profile)
        GENERIC_MARKERS = {
            "style=", "birthday", "username", "password", "login", "sign up",
            "sign in", "register", "search", "home", "about", "contact",
            "cookie", "privacy", "terms", "</head>", "</body>", "<!doctype",
            # Maigret markers that appear on every page regardless of profile:
            "visitordata", "useragent", "first name", "last name", "email",
            "csrf", "token", "viewport", "charset", "robots", "description",
        }

        # HIGH: positive markers found — but skip generic markers
        for marker in positive_markers:
            if marker and marker.lower() in body_lower:
                if marker.lower().strip() in GENERIC_MARKERS:
                    continue  # skip generic marker, try next
                # Also verify username is actually on the page for HIGH
                if username.lower() in body_lower:
                    return {
                        "platform": name, "url": url, "found": True,
                        "confidence": CONFIDENCE_HIGH,
                        "confidence_reason": f"positive marker: {marker[:50]}",
                        "status": status, "error": None, "body": body,
                    }

        # Build result for MEDIUM check (may be downgraded to UNCERTAIN)
        result_base = {
            "platform": name, "url": url, "found": True,
            "status": status, "error": None, "body": body,
        }

        # MEDIUM: username appears in page
        if username.lower() in body_lower:
            result_base["confidence"] = CONFIDENCE_MEDIUM
            result_base["confidence_reason"] = "username found in page content"

            # Apply false positive filtering
            platform_name_lower = name.lower()

            # Check if platform is known for false positives
            is_fp_prone = any(fp in platform_name_lower for fp in FALSE_POSITIVE_PRONE)

            # Check content length
            content_too_short = len(body) < 500

            # Check redirect
            was_redirected = redirected_away

            # Check meaningful context
            has_meaningful_context = is_meaningful_username_context(body, username, name)

            # Downgrade logic: if any red flag, go to UNCERTAIN
            if is_fp_prone or content_too_short or was_redirected or not has_meaningful_context:
                reasons = []
                if is_fp_prone:
                    reasons.append("platform prone to false positives")
                if content_too_short:
                    reasons.append(f"content too short ({len(body)} chars)")
                if was_redirected:
                    reasons.append("redirected away from username URL")
                if not has_meaningful_context:
                    reasons.append("username not in meaningful context")

                result_base["confidence"] = CONFIDENCE_UNCERTAIN
                result_base["confidence_reason"] = "likely false positive: " + ", ".join(reasons)

            return result_base

        # UNCERTAIN: 200 but no markers
        return {
            "platform": name, "url": url, "found": True,
            "confidence": CONFIDENCE_UNCERTAIN,
            "confidence_reason": "HTTP 200 but no markers (possible false positive)",
            "status": status, "error": None, "body": body,
        }

    except requests.Timeout:
        return {
            "platform": name, "url": url, "found": False,
            "confidence": None, "confidence_reason": None,
            "status": None, "error": "timeout", "body": "",
        }
    except requests.ConnectionError:
        return {
            "platform": name, "url": url, "found": False,
            "confidence": None, "confidence_reason": None,
            "status": None, "error": "connection error", "body": "",
        }
    except Exception as e:
        return {
            "platform": name, "url": url, "found": False,
            "confidence": None, "confidence_reason": None,
            "status": None, "error": str(e)[:60], "body": "",
        }


def scan_username(username, platforms, timeout=5, max_workers=20,
                  quiet=False, verified_only=False):
    """
    Scan username across all given platforms using a thread pool.
    Prints progress as results come in.
    Returns list of result dicts.
    """
    results = []
    total = len(platforms)
    done = [0]

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(check_platform, p, username, timeout): p
            for p in platforms
        }
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            done[0] += 1

            if result["found"]:
                conf = result.get("confidence")
                emoji = CONFIDENCE_EMOJI.get(conf, "❓")
                reason = result.get("confidence_reason", "")

                if verified_only and conf not in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM):
                    continue

                if not quiet:
                    print(f"  {emoji} {result['platform']:<28} [{conf}] {result['url']}")
                    if reason and conf not in (CONFIDENCE_NOT_FOUND,):
                        print(f"     └─ {reason}")

            elif not quiet:
                err = result.get("error")
                if err and err not in ("no_url",):
                    pass  # Suppress errors by default (too noisy for 1700 platforms)

    return results


# ── Report builder ────────────────────────────────────────────────────────────

def build_report(username, results, platforms_used, category=None, verified_only=False):
    """Build markdown report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    found_all = [r for r in results if r["found"] and r.get("confidence") != CONFIDENCE_NOT_FOUND]
    found_high = [r for r in found_all if r.get("confidence") == CONFIDENCE_HIGH]
    found_med  = [r for r in found_all if r.get("confidence") == CONFIDENCE_MEDIUM]
    found_unc  = [r for r in found_all if r.get("confidence") == CONFIDENCE_UNCERTAIN]
    errors     = [r for r in results if r.get("error") and r["error"] not in (None, "no_url")]

    display = found_all if not verified_only else (found_high + found_med)
    display_sorted = sorted(display, key=lambda r: CONFIDENCE_ORDER.get(r.get("confidence"), 4))

    lines = []
    lines.append(f"# OSINT Extended Username Report: `{username}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Platforms checked:** {len(platforms_used)}  ")
    lines.append(f"**Database:** Maigret ({len(platforms_used)} platforms)  ")
    if category:
        lines.append(f"**Category filter:** `{category}`  ")
    lines.append(f"**Found:** {len(found_all)} total | 🟢 {len(found_high)} HIGH | "
                 f"🟡 {len(found_med)} MEDIUM | 🔴 {len(found_unc)} UNCERTAIN")
    lines.append("")

    lines.append("## Confidence Legend")
    lines.append("| Icon | Level | Meaning |")
    lines.append("|------|-------|---------|")
    lines.append("| 🟢 | HIGH | HTTP 200 + platform-specific profile markers |")
    lines.append("| 🟡 | MEDIUM | HTTP 200 + username found in page |")
    lines.append("| 🔴 | UNCERTAIN | HTTP 200 but no markers (investigate manually) |")
    lines.append("")

    lines.append("## ✅ Found Profiles")
    if display_sorted:
        for r in display_sorted:
            emoji = CONFIDENCE_EMOJI.get(r.get("confidence"), "❓")
            reason = f" ← *{r['confidence_reason']}*" if r.get("confidence_reason") else ""
            lines.append(f"- {emoji} **{r['platform']}** `{r.get('confidence', '?')}`{reason}")
            lines.append(f"  → [{r['url']}]({r['url']})")
    else:
        lines.append("- No profiles found on checked platforms")
    lines.append("")

    if not verified_only and found_unc:
        lines.append("## ⚠️ Uncertain (Verify Manually)")
        lines.append("*HTTP 200 but no profile markers — likely false positives, but worth checking:*")
        for r in found_unc[:20]:
            lines.append(f"- 🔴 **{r['platform']}** → [{r['url']}]({r['url']})")
        if len(found_unc) > 20:
            lines.append(f"- *...and {len(found_unc) - 20} more*")
        lines.append("")

    if errors:
        lines.append("## ⚠️ Errors / Timeouts")
        timeout_count = sum(1 for r in errors if r.get("error") == "timeout")
        other_count = len(errors) - timeout_count
        lines.append(f"- Timeouts: {timeout_count}")
        lines.append(f"- Connection errors: {other_count}")
        lines.append("")

    lines.append("## Summary")
    lines.append(f"Username `{username}` found on **{len(found_all)}** of {len(platforms_used)} checked platforms.")
    lines.append(f"- 🟢 HIGH confidence (validated): {len(found_high)}")
    lines.append(f"- 🟡 MEDIUM confidence: {len(found_med)}")
    lines.append(f"- 🔴 UNCERTAIN (investigate): {len(found_unc)}")
    lines.append("")

    if found_high or found_med:
        lines.append("### Confirmed Profiles")
        for r in sorted(found_high + found_med, key=lambda x: CONFIDENCE_ORDER.get(x.get("confidence"), 4)):
            emoji = CONFIDENCE_EMOJI.get(r.get("confidence"), "❓")
            lines.append(f"- {emoji} **{r['platform']}:** {r['url']}")
    lines.append("")

    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 9: Extended Maigret Database)*")
    lines.append("*Always verify HIGH/MEDIUM results manually before acting.*")

    return "\n".join(lines)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Username Search — Extended Edition (1700+ platforms via Maigret DB)"
    )
    parser.add_argument("username", help="Username to search")
    parser.add_argument("--timeout", type=int, default=5,
                        help="HTTP timeout in seconds (default: 5)")
    parser.add_argument("--max-platforms", type=int, default=100,
                        help="Max platforms to check (default: 100, sorted by popularity)")
    parser.add_argument("--category", type=str, default=None,
                        help="Filter by category (e.g. social, gaming, coding, crypto)")
    parser.add_argument("--max-workers", type=int, default=20,
                        help="Parallel thread workers (default: 20)")
    parser.add_argument("--quiet", action="store_true",
                        help="Only show found profiles")
    parser.add_argument("--verified-only", action="store_true",
                        help="Only show HIGH/MEDIUM confidence results")
    parser.add_argument("--no-save", action="store_true",
                        help="Print report to stdout, don't save file")
    parser.add_argument("--output", type=str, default=None,
                        help="Custom output file path")
    parser.add_argument("--list-categories", action="store_true",
                        help="List all available categories and exit")
    parser.add_argument("--data-file", type=str, default=str(DATA_FILE),
                        help="Path to maigret-platforms.json")
    args = parser.parse_args()

    # Load platform database
    all_platforms = load_platforms(args.data_file)

    # List categories mode
    if args.list_categories:
        cats = list_categories(all_platforms)
        print(f"\n📂 Available Categories ({len(cats)} total):\n")
        for cat, count in cats:
            print(f"  {cat:<20} ({count} platforms)")
        print(f"\nTotal platforms: {len(all_platforms)}")
        sys.exit(0)

    username = args.username.strip()

    # Filter platforms
    platforms = filter_platforms(
        all_platforms,
        category=args.category,
        max_platforms=args.max_platforms,
    )

    if not platforms:
        if args.category:
            print(f"❌ No platforms found for category '{args.category}'")
            print(f"   Use --list-categories to see available categories")
        else:
            print("❌ No platforms loaded. Check data file.")
        sys.exit(1)

    # Header
    print(f"\n🔍 OSINT Extended Username Search: '{username}'")
    print(f"   Database: Maigret ({len(all_platforms):,} total platforms)")
    print(f"   Checking: {len(platforms)} platforms", end="")
    if args.category:
        print(f" (category: {args.category})", end="")
    print(f" with {args.max_workers} threads")
    if args.verified_only:
        print("   Mode: --verified-only (HIGH/MEDIUM only)")
    print("=" * 60)

    start_time = time.time()

    results = scan_username(
        username,
        platforms,
        timeout=args.timeout,
        max_workers=args.max_workers,
        quiet=args.quiet,
        verified_only=args.verified_only,
    )

    elapsed = time.time() - start_time

    # Summary stats
    found_all  = [r for r in results if r["found"] and r.get("confidence") != CONFIDENCE_NOT_FOUND]
    found_high = [r for r in found_all if r.get("confidence") == CONFIDENCE_HIGH]
    found_med  = [r for r in found_all if r.get("confidence") == CONFIDENCE_MEDIUM]
    found_unc  = [r for r in found_all if r.get("confidence") == CONFIDENCE_UNCERTAIN]
    errors     = [r for r in results if r.get("error") and r["error"] not in (None, "no_url")]

    print("=" * 60)
    print(f"\n📊 Results: {len(found_all)} found / {len(platforms)} checked ({elapsed:.1f}s)")
    print(f"   🟢 HIGH:      {len(found_high)}")
    print(f"   🟡 MEDIUM:    {len(found_med)}")
    print(f"   🔴 UNCERTAIN: {len(found_unc)}")
    print(f"   ⚠️  Errors:    {len(errors)}")

    # Build report
    report = build_report(
        username, results, platforms,
        category=args.category,
        verified_only=args.verified_only,
    )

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
            cat_suffix = f"-{args.category}" if args.category else ""
            out_path = out_dir / f"{date_str}-username-extended{cat_suffix}-{slug}.md"

        out_path.write_text(report, encoding="utf-8")
        print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
