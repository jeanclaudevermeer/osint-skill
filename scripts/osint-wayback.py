#!/usr/bin/env python3
"""
OSINT Wayback Machine Script — Phase 10 (Historical Snapshots)
Checks the Internet Archive's Wayback Machine for historical snapshots of
a username's social profiles or a direct URL.

API: CDX (Capture Index) — no key required.

Usage:
    python3 osint-wayback.py USERNAME
    python3 osint-wayback.py --url https://orcdev.com
    python3 osint-wayback.py USERNAME --timeout 15
    python3 osint-wayback.py USERNAME --no-save

Output: knowledge/osint/YYYY-MM-DD-wayback-<username>.md
"""

import sys
import re
import json
import argparse
from datetime import datetime
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from urllib.parse import urlencode, quote
from concurrent.futures import ThreadPoolExecutor, as_completed

WORKSPACE = Path(__file__).parent.parent.parent.parent

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

CDX_BASE = "https://web.archive.org/cdx/search/cdx"
WB_BASE  = "https://web.archive.org/web"

# Platforms to check when a username is given
USERNAME_PROFILES = [
    ("Twitter/X",   "https://twitter.com/{username}"),
    ("GitHub",      "https://github.com/{username}"),
    ("Tumblr",      "https://{username}.tumblr.com"),
    ("Reddit",      "https://www.reddit.com/user/{username}"),
    ("YouTube",     "https://www.youtube.com/@{username}"),
    ("WordPress",   "https://{username}.wordpress.com"),
    ("Instagram",   "https://www.instagram.com/{username}"),
    ("Vanity",      "https://{username}.com"),
]


# ─── HTTP helper ──────────────────────────────────────────────────────────────

def http_get(url, timeout=10):
    """Fetch URL, return (text, error). No JSON parsing — CDX returns raw JSON."""
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace"), None
    except HTTPError as e:
        return None, f"HTTP {e.code}"
    except URLError as e:
        reason = str(e.reason) if hasattr(e, "reason") else str(e)
        if "timed out" in reason.lower():
            return None, "timeout"
        return None, f"connection error: {reason[:60]}"
    except Exception as e:
        return None, str(e)[:80]


# ─── CDX query ────────────────────────────────────────────────────────────────

def query_wayback(url, timeout=10, limit=50):
    """
    Query the CDX API for snapshots of `url`.
    Returns list of dicts: [{timestamp, original, statuscode, mimetype}, ...]
    or [] if none found / error.
    """
    params = {
        "url":      url,
        "output":   "json",
        "limit":    str(limit),
        "fl":       "timestamp,original,statuscode,mimetype",
        "collapse": "timestamp:6",   # one snapshot per month
    }
    cdx_url = CDX_BASE + "?" + urlencode(params)

    raw, err = http_get(cdx_url, timeout=timeout)
    if err or not raw:
        return [], err

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return [], "invalid JSON from CDX"

    if not data or len(data) < 2:
        # First row is header ["timestamp","original","statuscode","mimetype"]
        return [], None

    header = data[0]
    rows   = data[1:]

    results = []
    for row in rows:
        if len(row) < len(header):
            continue
        entry = dict(zip(header, row))
        results.append(entry)

    return results, None


# ─── Helpers ──────────────────────────────────────────────────────────────────

def format_ts(ts):
    """Convert 14-digit timestamp to readable date: 20210527143012 → 2021-05-27"""
    if not ts or len(ts) < 8:
        return ts
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"


def wb_link(ts, url):
    """Build a direct Wayback Machine URL."""
    return f"{WB_BASE}/{ts}/{url}"


# ─── Per-URL scan ─────────────────────────────────────────────────────────────

def scan_url(label, url, timeout=10):
    """Scan a single URL against the Wayback CDX API."""
    snapshots, err = query_wayback(url, timeout=timeout)
    return {
        "label":     label,
        "url":       url,
        "snapshots": snapshots,
        "error":     err,
        "count":     len(snapshots),
    }


# ─── Report builder ───────────────────────────────────────────────────────────

def build_report(target, results, is_url_mode=False):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = []

    lines.append(f"# OSINT Wayback Report: `{target}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Phase:** 10 — Wayback Machine Historical Snapshots  ")
    if is_url_mode:
        lines.append(f"**Mode:** Direct URL  ")
    else:
        lines.append(f"**Mode:** Username → {len(results)} profiles checked  ")

    found = [r for r in results if r["count"] > 0]
    lines.append(f"**Profiles with snapshots:** {len(found)} / {len(results)}  ")
    lines.append("")

    # ── Summary table ───────────────────────────────────────────────────────
    if found:
        lines.append("## 📅 Snapshot Summary")
        lines.append("")
        for r in found:
            snaps = r["snapshots"]
            earliest = format_ts(snaps[0]["timestamp"])
            latest   = format_ts(snaps[-1]["timestamp"])
            count    = r["count"]
            label    = r["label"]
            url      = r["url"]

            lines.append(f"### ✅ {label}")
            lines.append(f"**URL:** [{url}]({url})  ")
            lines.append(f"**Snapshots:** {count}  ")
            lines.append(f"**First seen:** {earliest}  ")
            lines.append(f"**Last seen:** {latest}  ")
            lines.append("")
            lines.append("**Wayback links:**  ")
            # Earliest, latest, and up to 3 in between
            shown = [snaps[0]]
            if count > 2:
                mid = snaps[len(snaps) // 2]
                shown.append(mid)
            if count > 1:
                shown.append(snaps[-1])
            seen_ts = set()
            for snap in shown:
                ts = snap["timestamp"]
                if ts in seen_ts:
                    continue
                seen_ts.add(ts)
                date    = format_ts(ts)
                sc      = snap.get("statuscode", "?")
                link    = wb_link(ts, r["url"])
                lines.append(f"- [{date} (HTTP {sc})]({link})")
            lines.append("")

    # ── Not found ────────────────────────────────────────────────────────────
    not_found = [r for r in results if r["count"] == 0]
    if not_found:
        lines.append("## ❌ No Snapshots Found")
        lines.append("")
        for r in not_found:
            err_note = f" — `{r['error']}`" if r.get("error") else ""
            lines.append(f"- **{r['label']}**: [{r['url']}]({r['url']}){err_note}")
        lines.append("")

    # ── Earliest-ever presence ───────────────────────────────────────────────
    if found:
        all_ts = [r["snapshots"][0]["timestamp"] for r in found]
        oldest = min(all_ts)
        lines.append("## 🕰️ Earliest Recorded Presence")
        lines.append("")
        lines.append(f"**{format_ts(oldest)}** (first snapshot across all checked URLs)")
        lines.append("")

    lines.append("---")
    lines.append("*Generated by osint-wayback.py — James Neural OSINT Toolkit*")

    return "\n".join(lines)


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Wayback Machine Script (Phase 10) — historical snapshot check"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("username", nargs="?", default=None,
                       help="Target username to check across common social profiles")
    group.add_argument("--url", metavar="URL",
                       help="Check a specific URL directly instead of username profiles")

    parser.add_argument("--timeout",  type=int, default=10,
                        help="HTTP timeout per CDX request (seconds, default: 10)")
    parser.add_argument("--limit",    type=int, default=50,
                        help="Max snapshots per URL (default: 50; collapsed to 1/month)")
    parser.add_argument("--threads",  type=int, default=6,
                        help="Parallel threads for platform checks (default: 6)")
    parser.add_argument("--no-save",  action="store_true",
                        help="Print report to stdout only, don't save to file")
    parser.add_argument("--output",   help="Custom output file path")
    args = parser.parse_args()

    # Build list of (label, url) to check
    is_url_mode = bool(args.url)
    if is_url_mode:
        target  = args.url
        to_scan = [("Direct URL", args.url)]
    else:
        target  = args.username
        to_scan = [
            (label, tmpl.replace("{username}", target))
            for label, tmpl in USERNAME_PROFILES
        ]

    print(f"\n🕵️  OSINT Wayback Machine — Phase 10")
    print(f"   Target:  {target}")
    if not is_url_mode:
        print(f"   Profiles: {len(to_scan)} URLs to check")
    print(f"   Timeout: {args.timeout}s per request")
    print("=" * 60)

    results = []

    def run_scan(item):
        label, url = item
        return scan_url(label, url, timeout=args.timeout)

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(run_scan, item): item for item in to_scan}
        for future in as_completed(futures):
            r = future.result()
            results.append(r)

            label = r["label"]
            count = r["count"]
            err   = r.get("error")

            if count > 0:
                snaps    = r["snapshots"]
                earliest = format_ts(snaps[0]["timestamp"])
                latest   = format_ts(snaps[-1]["timestamp"])
                print(f"  ✅ {label}: {count} snapshot(s) | {earliest} → {latest}")
            elif err:
                print(f"  ⚠️  {label}: {err}")
            else:
                print(f"  ❌ {label}: no snapshots")

    # Sort by label for consistent output
    results.sort(key=lambda r: r["label"])

    found_count = sum(1 for r in results if r["count"] > 0)
    print("\n" + "=" * 60)
    print(f"\n📊 Wayback scan complete for `{target}`")
    print(f"   Profiles with snapshots: {found_count} / {len(results)}")

    if found_count > 0:
        all_ts = [r["snapshots"][0]["timestamp"] for r in results if r["count"] > 0]
        oldest = min(all_ts)
        print(f"   Earliest presence:       {format_ts(oldest)}")

    report = build_report(target, results, is_url_mode=is_url_mode)

    if args.no_save:
        print("\n" + report)
    else:
        if args.output:
            out_path = Path(args.output)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now().strftime("%Y-%m-%d")
            slug     = re.sub(r"[^a-z0-9]", "-", target.lower())[:40]
            out_path = out_dir / f"{date_str}-wayback-{slug}.md"

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report)
        print(f"\n✅ Wayback report saved: {out_path}")


if __name__ == "__main__":
    main()
