#!/usr/bin/env python3
"""
OSINT Maigret Platform Scanner — Phase 9
Checks a username against 1400+ platforms using Maigret's database.

No API keys required. All checks via HTTP.

CheckTypes handled:
  status_code   — HTTP 200 = found, 404 = not found
  message       — 200 + check for absenceStrs/presenceStrs in body
  response_url  — check if redirect URL differs from expected

Usage:
    python3 osint-maigret.py johndoe
    python3 osint-maigret.py johndoe --limit 100            # top 100 by Alexa rank
    python3 osint-maigret.py johndoe --tags coding,tech     # filter by category
    python3 osint-maigret.py johndoe --tags us,gb --limit 200
    python3 osint-maigret.py johndoe --skip-tags ru,ua,tr,jp,de,fr  # skip non-EN
    python3 osint-maigret.py johndoe --workers 50           # concurrent workers
    python3 osint-maigret.py johndoe --timeout 8            # per-request timeout
    python3 osint-maigret.py johndoe --top-en               # top English-speaking sites
    python3 osint-maigret.py johndoe --save                 # save results to file
    python3 osint-maigret.py --list-tags                    # list available tags
"""

import sys
import re
import json
import time
import argparse
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    print("Error: 'requests' not installed. Run: pip3 install requests")
    sys.exit(1)

# ── Paths ──────────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).parent
SKILL_DIR = SCRIPT_DIR.parent
WORKSPACE = SKILL_DIR.parent.parent
DATA_FILE = SKILL_DIR / "references" / "maigret-data.json"
RESULTS_DIR = WORKSPACE / "memory" / "osint"

# ── HTTP config ────────────────────────────────────────────────────────────────
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

# ── Non-English region tags to skip in --top-en mode ─────────────────────────
NON_EN_TAGS = {"ru", "ua", "tr", "jp", "de", "fr", "cn", "pl", "cz", "br", "es", "it", "ko", "nl", "ar"}

# ── Result constants ───────────────────────────────────────────────────────────
FOUND = "FOUND"
NOT_FOUND = "NOT_FOUND"
ERROR = "ERROR"
SKIPPED = "SKIPPED"


def load_database(data_file: Path) -> dict:
    """Load and parse Maigret's data.json."""
    if not data_file.exists():
        print(f"Error: Database not found at {data_file}")
        print("Run: curl -s https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json -o skills/osint/references/maigret-data.json")
        sys.exit(1)
    with open(data_file) as f:
        raw = json.load(f)
    return raw.get("sites", {})


def filter_sites(sites: dict, args) -> list[tuple[str, dict]]:
    """Filter and sort sites based on CLI args. Returns list of (name, config) tuples."""
    filtered = []

    for name, site in sites.items():
        # Must have a url template
        if "url" not in site:
            continue
        # Skip disabled sites
        if site.get("disabled", False):
            continue
        # Skip unknown/NO_URL check types
        check_type = site.get("checkType", "")
        if check_type not in ("status_code", "message", "response_url"):
            continue
        # Skip NSFW unless explicitly requested
        if not args.nsfw and "porn" in site.get("tags", []):
            continue

        site_tags = set(site.get("tags", []))

        # Tag inclusion filter
        if args.tags:
            required = set(args.tags.split(","))
            if not required.intersection(site_tags):
                continue

        # Tag exclusion filter
        if args.skip_tags:
            skip = set(args.skip_tags.split(","))
            if skip.intersection(site_tags):
                continue

        # Top-EN mode: skip non-English-specific sites
        if args.top_en:
            if NON_EN_TAGS.intersection(site_tags):
                continue

        filtered.append((name, site))

    # Sort by Alexa rank (lower = more popular; None = lowest priority)
    def sort_key(item):
        rank = item[1].get("alexaRank")
        return rank if rank else 999_999_999

    filtered.sort(key=sort_key)

    # Apply limit
    if args.limit:
        filtered = filtered[:args.limit]

    return filtered


def check_site(username: str, site_name: str, site: dict, timeout: int) -> dict:
    """Check a single site. Returns result dict."""
    url_template = site["url"]
    url = url_template.replace("{username}", username)
    check_type = site.get("checkType", "status_code")

    # Optional: use urlProbe for the actual check (display URL stays clean)
    probe_url = site.get("urlProbe", url).replace("{username}", username)

    result = {
        "site": site_name,
        "url": url,
        "check_type": check_type,
        "status": ERROR,
        "detail": "",
        "tags": site.get("tags", []),
        "alexa": site.get("alexaRank"),
    }

    try:
        # For response_url checks, we need full response (follow redirects off)
        allow_redirects = check_type != "response_url"
        head_only = site.get("requestHeadOnly", False) and check_type == "status_code"

        if head_only:
            resp = requests.head(
                probe_url, headers=HEADERS, timeout=timeout,
                allow_redirects=allow_redirects
            )
        else:
            resp = requests.get(
                probe_url, headers=HEADERS, timeout=timeout,
                allow_redirects=allow_redirects
            )

        # ── status_code check ──────────────────────────────────────────────
        if check_type == "status_code":
            if resp.status_code == 200:
                result["status"] = FOUND
                result["detail"] = f"HTTP 200"
            elif resp.status_code == 404:
                result["status"] = NOT_FOUND
                result["detail"] = "HTTP 404"
            elif resp.status_code in (403, 429):
                result["status"] = ERROR
                result["detail"] = f"HTTP {resp.status_code} (rate-limited or blocked)"
            else:
                result["status"] = NOT_FOUND
                result["detail"] = f"HTTP {resp.status_code}"

        # ── message check ──────────────────────────────────────────────────
        elif check_type == "message":
            body = resp.text

            # Check for absence strings (user not found indicators)
            absence_strs = site.get("absenceStrs", site.get("absenseStrs", []))
            presence_strs = site.get("presenceStrs", site.get("presenseStrs", []))

            absent_hit = any(s in body for s in absence_strs) if absence_strs else False
            present_hit = any(s in body for s in presence_strs) if presence_strs else False

            if absent_hit:
                result["status"] = NOT_FOUND
                result["detail"] = "Absence string found"
            elif presence_strs and present_hit:
                result["status"] = FOUND
                result["detail"] = "Presence string confirmed"
            elif not presence_strs and not absence_strs:
                # No markers defined — fall back to status code
                if resp.status_code == 200:
                    result["status"] = FOUND
                    result["detail"] = "HTTP 200 (no markers)"
                else:
                    result["status"] = NOT_FOUND
                    result["detail"] = f"HTTP {resp.status_code}"
            elif not absent_hit and not present_hit:
                # HTTP 200 but no markers matched
                if resp.status_code == 200:
                    result["status"] = FOUND
                    result["detail"] = "HTTP 200 (unverified)"
                else:
                    result["status"] = NOT_FOUND
                    result["detail"] = f"HTTP {resp.status_code}"

        # ── response_url check ─────────────────────────────────────────────
        elif check_type == "response_url":
            # If redirect target contains the username → found
            # If redirect goes to generic error/home page → not found
            final_url = resp.headers.get("Location", probe_url)
            if username.lower() in final_url.lower():
                result["status"] = FOUND
                result["detail"] = f"Redirect to {final_url[:80]}"
            elif resp.status_code in (301, 302, 303, 307, 308):
                result["status"] = NOT_FOUND
                result["detail"] = f"Redirect to {final_url[:80]}"
            elif resp.status_code == 200:
                result["status"] = FOUND
                result["detail"] = "HTTP 200 (no redirect)"
            else:
                result["status"] = NOT_FOUND
                result["detail"] = f"HTTP {resp.status_code}"

    except requests.Timeout:
        result["status"] = ERROR
        result["detail"] = f"Timeout after {timeout}s"
    except requests.ConnectionError as e:
        result["status"] = ERROR
        result["detail"] = f"Connection error"
    except Exception as e:
        result["status"] = ERROR
        result["detail"] = f"Error: {str(e)[:60]}"

    return result


def print_results(results: list[dict], username: str, elapsed: float):
    """Print grouped, sorted results."""
    found = [r for r in results if r["status"] == FOUND]
    not_found = [r for r in results if r["status"] == NOT_FOUND]
    errors = [r for r in results if r["status"] == ERROR]

    print(f"\n{'='*60}")
    print(f"  MAIGRET SCAN: {username}")
    print(f"  Checked: {len(results)} platforms in {elapsed:.1f}s")
    print(f"  Found: {len(found)}  |  Not found: {len(not_found)}  |  Errors: {len(errors)}")
    print(f"{'='*60}")

    if found:
        print(f"\n✅ FOUND ({len(found)}):\n")
        # Group by primary tag
        grouped = {}
        for r in found:
            primary_tag = r["tags"][0] if r["tags"] else "other"
            grouped.setdefault(primary_tag, []).append(r)

        for tag, group in sorted(grouped.items()):
            print(f"  [{tag.upper()}]")
            for r in sorted(group, key=lambda x: x.get("alexa") or 999_999_999):
                alexa = f" (#{r['alexa']:,})" if r.get("alexa") else ""
                print(f"    {r['site']:<30} {r['url']}")
            print()

    if errors and len(errors) < 20:
        print(f"\n⚠️  ERRORS ({len(errors)}):")
        for r in errors[:10]:
            print(f"  {r['site']:<30} {r['detail']}")

    print(f"\n{'='*60}")


def save_results(results: list[dict], username: str, args) -> Path:
    """Save results to OSINT results directory."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    date_str = datetime.now().strftime("%Y-%m-%d")
    out_file = RESULTS_DIR / f"{date_str}-maigret-{username}.md"

    found = [r for r in results if r["status"] == FOUND]
    not_found = [r for r in results if r["status"] == NOT_FOUND]
    errors = [r for r in results if r["status"] == ERROR]

    lines = [
        f"# OSINT Maigret Scan: {username}",
        f"",
        f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"**Platforms checked:** {len(results)}",
        f"**Found:** {len(found)} | **Not found:** {len(not_found)} | **Errors:** {len(errors)}",
        f"",
        f"## Found ({len(found)})",
        f"",
    ]

    grouped = {}
    for r in found:
        primary_tag = r["tags"][0] if r["tags"] else "other"
        grouped.setdefault(primary_tag, []).append(r)

    for tag, group in sorted(grouped.items()):
        lines.append(f"### {tag.capitalize()}")
        for r in sorted(group, key=lambda x: x.get("alexa") or 999_999_999):
            alexa = f" (Alexa #{r['alexa']:,})" if r.get("alexa") else ""
            tags_str = f" `{'` `'.join(r['tags'])}`" if r.get("tags") else ""
            lines.append(f"- [{r['site']}]({r['url']}){alexa} — {r['detail']}{tags_str}")
        lines.append("")

    lines += [
        f"## Errors ({len(errors)})",
        "",
    ]
    for r in errors:
        lines.append(f"- **{r['site']}**: {r['detail']}")

    with open(out_file, "w") as f:
        f.write("\n".join(lines))

    return out_file


def list_tags(sites: dict):
    """Print all available tags with counts."""
    tag_counts = {}
    for site in sites.values():
        for tag in site.get("tags", ["untagged"]):
            tag_counts[tag] = tag_counts.get(tag, 0) + 1
    print("\nAvailable tags (with platform count):\n")
    for tag, count in sorted(tag_counts.items(), key=lambda x: -x[1]):
        print(f"  {tag:<20} {count}")
    print(f"\nTotal: {sum(tag_counts.values())} tag assignments across {len(sites)} sites")


def main():
    parser = argparse.ArgumentParser(
        description="OSINT Maigret Scanner — 1400+ platforms",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("username", nargs="?", help="Username to search")
    parser.add_argument("--limit", type=int, default=None,
                        help="Max platforms to check (sorted by Alexa rank, most popular first)")
    parser.add_argument("--tags", type=str, default=None,
                        help="Comma-separated tags to include (e.g. coding,tech)")
    parser.add_argument("--skip-tags", type=str, default=None,
                        help="Comma-separated tags to exclude (e.g. ru,jp,de)")
    parser.add_argument("--top-en", action="store_true",
                        help="Skip non-English region sites (ru/ua/tr/jp/de/fr/etc.)")
    parser.add_argument("--workers", type=int, default=40,
                        help="Concurrent HTTP workers (default: 40)")
    parser.add_argument("--timeout", type=int, default=8,
                        help="Per-request timeout in seconds (default: 8)")
    parser.add_argument("--save", action="store_true",
                        help="Save results to memory/osint/YYYY-MM-DD-maigret-<username>.md")
    parser.add_argument("--nsfw", action="store_true",
                        help="Include NSFW/adult sites")
    parser.add_argument("--found-only", action="store_true",
                        help="Show only found results during scan")
    parser.add_argument("--list-tags", action="store_true",
                        help="List all available tags and exit")
    args = parser.parse_args()

    # Load database
    sites = load_database(DATA_FILE)

    if args.list_tags:
        list_tags(sites)
        return

    if not args.username:
        parser.print_help()
        sys.exit(1)

    username = args.username.strip()
    platforms = filter_sites(sites, args)

    if not platforms:
        print("No platforms match the given filters.")
        sys.exit(1)

    print(f"\n🔍 Scanning '{username}' across {len(platforms)} platforms...")
    print(f"   Workers: {args.workers} | Timeout: {args.timeout}s")
    if args.tags:
        print(f"   Tags filter: {args.tags}")
    if args.top_en:
        print(f"   Mode: English-speaking sites only")
    print()

    results = []
    start = time.time()
    done = 0

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_map = {
            executor.submit(check_site, username, name, site, args.timeout): (name, site)
            for name, site in platforms
        }

        for future in as_completed(future_map):
            result = future.result()
            results.append(result)
            done += 1

            # Progress indicator
            if result["status"] == FOUND:
                print(f"  ✅ FOUND  {result['site']:<30} {result['url']}")
            elif not args.found_only and done % 50 == 0:
                pct = done / len(platforms) * 100
                print(f"  ... {done}/{len(platforms)} ({pct:.0f}%) checked")

    elapsed = time.time() - start
    print_results(results, username, elapsed)

    if args.save:
        out_file = save_results(results, username, args)
        print(f"\n💾 Results saved: {out_file}")


if __name__ == "__main__":
    main()
