#!/usr/bin/env python3
"""
OSINT Google Dorking Script — Phase 4 (Brave Search Dorking)
Uses the Brave Search API to surface public mentions of a target
username (or any search term) across social, professional, and web sources.

No scraping — uses official Brave Search API.
Requires: BRAVE_API_KEY environment variable (or skills/osint/config.json)

Usage:
    python3 osint-dorking.py johndoe
    python3 osint-dorking.py johndoe --quiet           # top results only
    python3 osint-dorking.py johndoe --count 10        # results per dork
    python3 osint-dorking.py johndoe --no-save         # print only
    python3 osint-dorking.py "John Doe" --count 5      # quoted phrases work too

Output: knowledge/osint/YYYY-MM-DD-dorking-<username>.md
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
from urllib.parse import quote_plus

WORKSPACE = Path(__file__).parent.parent.parent.parent

# ── Dork patterns ─────────────────────────────────────────────────────────────
# Each entry: (label, query_template)
# {username} is replaced with the actual search term.
DORK_PATTERNS = [
    ("reddit",       '"{username}" site:reddit.com'),
    ("linkedin",     '"{username}" site:linkedin.com'),
    ("medium",       '"{username}" site:medium.com'),
    ("stackoverflow", '"{username}" site:stackoverflow.com'),
    ("twitter_x",    '"{username}" site:twitter.com OR site:x.com'),
    ("github",       '"{username}" site:github.com'),
    ("facebook",     '"{username}" site:facebook.com'),
    ("contact",      '"{username}" email OR contact OR "@"'),
    ("identity",     '"{username}" real name OR about me'),
    ("portfolio",    '"{username}" portfolio OR resume OR CV'),
]


def get_brave_api_key():
    """
    Resolve the Brave Search API key.
    Priority: BRAVE_API_KEY env var → skills/osint/config.json
    """
    key = os.environ.get("BRAVE_API_KEY", "").strip()
    if key:
        return key

    config_path = Path(__file__).parent.parent / "config.json"
    if config_path.exists():
        try:
            cfg = json.loads(config_path.read_text())
            key = cfg.get("brave_api_key", "").strip()
            if key:
                return key
        except (json.JSONDecodeError, OSError):
            pass

    # Try OpenClaw config
    openclaw_config = Path.home() / ".openclaw" / "openclaw.json"
    if openclaw_config.exists():
        try:
            cfg = json.loads(openclaw_config.read_text())
            key = (cfg.get("tools", {}).get("web", {}).get("search", {}).get("apiKey", "")).strip()
            if key:
                return key
        except (json.JSONDecodeError, OSError):
            pass

    return None


def brave_search(query, api_key, count=5):
    """
    Execute a Brave Search API query via subprocess curl.

    Returns: (list_of_results, error_string_or_None)
    Each result: {"title": str, "url": str, "description": str}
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

        # Handle API-level errors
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


def run_all_dorks(username, api_key, count=5, verbose=True):
    """
    Run all dork patterns for a target username.

    Returns: list of (label, query, results, error) tuples
    """
    dork_results = []

    for label, pattern in DORK_PATTERNS:
        query = pattern.replace("{username}", username)
        label_display = label.replace("_", "/").title()

        if verbose:
            print(f"  🔎 {label_display:<22}", end=" ", flush=True)

        results, error = brave_search(query, api_key, count)
        dork_results.append((label, query, results, error))

        if verbose:
            if error:
                print(f"⚠️  {error[:60]}")
            elif results:
                print(f"✅ {len(results)} hit{'s' if len(results) != 1 else ''}")
            else:
                print("➖ no results")

        # Polite rate limiting (Brave free tier: ~1 req/sec safe)
        time.sleep(0.4)

    return dork_results


def build_report(username, dork_results, quiet=False):
    """
    Build a structured markdown report from dork results.

    quiet=True: show only top 2 results per dork, no descriptions
    quiet=False: show all results with titles, URLs, and descriptions
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    # Deduplicate URLs across all dorks
    seen_urls = set()
    all_unique_results = []  # (label, result) for final unique URL list

    lines = []
    lines.append(f"# OSINT Dorking Report: `{username}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Method:** Brave Search API dorking  ")
    lines.append(f"**Dork patterns:** {len(dork_results)}  ")
    if quiet:
        lines.append("**Mode:** `--quiet` (top results only)  ")
    lines.append("")

    # ── Per-dork sections ──────────────────────────────────────────────────────
    lines.append("## Dork Results")
    lines.append("")

    for label, query, results, error in dork_results:
        label_display = label.replace("_", "/").title()
        lines.append(f"### 🔍 {label_display}")
        lines.append(f"**Query:** `{query}`  ")
        lines.append("")

        if error:
            lines.append(f"> ⚠️ Error: {error}")
            lines.append("")
            continue

        if not results:
            lines.append("*No results found.*")
            lines.append("")
            continue

        # Filter to new (not yet seen) URLs for dedup tracking
        display_results = results[:2] if quiet else results

        for r in display_results:
            url = r["url"]
            title = r["title"] or url
            desc = r.get("description", "")

            lines.append(f"- **[{title}]({url})**")
            if desc and not quiet:
                # Truncate long descriptions
                desc_short = desc[:250] + ("…" if len(desc) > 250 else "")
                lines.append(f"  > {desc_short}")

            if url not in seen_urls:
                seen_urls.add(url)
                all_unique_results.append((label_display, r))

        lines.append("")

    # ── Unique URL digest ──────────────────────────────────────────────────────
    lines.append("---")
    lines.append("")
    lines.append("## 📋 All Unique URLs")
    lines.append(f"*{len(seen_urls)} unique URLs found across all dork patterns.*")
    lines.append("")

    if seen_urls:
        # Group by source domain for readability
        by_label = {}
        for label_disp, r in all_unique_results:
            by_label.setdefault(label_disp, []).append(r)

        for label_disp in [l.replace("_", "/").title() for l, _ in DORK_PATTERNS]:
            if label_disp not in by_label:
                continue
            lines.append(f"**{label_disp}:**")
            for r in by_label[label_disp]:
                lines.append(f"- [{r['title'] or r['url']}]({r['url']})")
            lines.append("")
    else:
        lines.append("*No URLs found.*")
        lines.append("")

    # ── Summary ────────────────────────────────────────────────────────────────
    lines.append("## Summary")

    total_hits = sum(len(r) for _, _, r, _ in dork_results)
    errors = [(l, e) for l, _, _, e in dork_results if e]
    empty = [l for l, _, r, e in dork_results if not r and not e]

    lines.append(f"| Metric | Value |")
    lines.append(f"|--------|-------|")
    lines.append(f"| Target | `{username}` |")
    lines.append(f"| Dork patterns run | {len(dork_results)} |")
    lines.append(f"| Total results (with dupes) | {total_hits} |")
    lines.append(f"| Unique URLs | {len(seen_urls)} |")
    lines.append(f"| Patterns with results | {len([r for _, _, r, _ in dork_results if r])} |")
    lines.append(f"| Patterns with errors | {len(errors)} |")
    lines.append("")

    if errors:
        lines.append("### ⚠️ Errors")
        for label, err in errors:
            lines.append(f"- **{label}:** {err}")
        lines.append("")

    lines.append("### 🎯 Recommended Next Steps")
    if seen_urls:
        lines.append("1. Open HIGH-value hits manually (LinkedIn, GitHub, StackOverflow)")
        lines.append("2. Check identity dork results for real name / about pages")
        lines.append("3. Cross-reference with username scan results")
        lines.append("4. Run `osint-username.py` for platform-level confirmation")
    else:
        lines.append("- No public web presence found via dorking")
        lines.append("- Try variations with `osint-username.py --aliases`")
        lines.append("- Consider broader search terms or real name if known")
    lines.append("")

    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 4: Google Dorking)*")
    lines.append("*Uses Brave Search API — results reflect public web index only.*")
    lines.append("*Always verify findings manually before acting on them.*")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="OSINT Dorking via Brave Search API (Phase 4)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 osint-dorking.py johndoe
  python3 osint-dorking.py johndoe --quiet
  python3 osint-dorking.py johndoe --count 10 --no-save
  python3 osint-dorking.py "John Doe" --count 5

Environment:
  BRAVE_API_KEY   Brave Search API key (required)
                  Or set brave_api_key in skills/osint/config.json
""",
    )
    parser.add_argument("username", help="Username or search term to dork")
    parser.add_argument("--quiet", action="store_true",
                        help="Show top 2 results per dork only (no descriptions)")
    parser.add_argument("--count", type=int, default=5,
                        help="Results per dork query (default: 5, max: 20)")
    parser.add_argument("--no-save", action="store_true",
                        help="Print report to stdout only, don't save file")
    parser.add_argument("--output", help="Custom output file path")
    args = parser.parse_args()

    # ── API key check ──────────────────────────────────────────────────────────
    api_key = get_brave_api_key()
    if not api_key:
        print("\n❌ Error: BRAVE_API_KEY not found.")
        print("   Set it with:  export BRAVE_API_KEY='your_key'")
        print("   Or add to:    skills/osint/config.json")
        print('   Format:       {"brave_api_key": "BSA..."}')
        print("")
        print("   Get a free key at: https://brave.com/search/api/")
        sys.exit(1)

    username = args.username.strip()
    count = max(1, min(args.count, 20))  # clamp 1–20

    print(f"\n🔍 OSINT Dorking: '{username}'")
    print(f"   Running {len(DORK_PATTERNS)} dork patterns via Brave Search API")
    print(f"   Results per query: {count}{' (quiet mode)' if args.quiet else ''}")
    print("=" * 60)

    # ── Run all dorks ──────────────────────────────────────────────────────────
    dork_results = run_all_dorks(username, api_key, count=count, verbose=True)

    # ── Print summary ──────────────────────────────────────────────────────────
    total_hits = sum(len(r) for _, _, r, _ in dork_results)
    unique_urls = len({r["url"] for _, _, results, _ in dork_results for r in results})

    print("=" * 60)
    print(f"\n📊 Results: {total_hits} hits / {unique_urls} unique URLs across {len(DORK_PATTERNS)} dorks")

    # ── Build report ───────────────────────────────────────────────────────────
    report = build_report(username, dork_results, quiet=args.quiet)

    if args.no_save:
        print("\n" + report)
        return

    # ── Save report ────────────────────────────────────────────────────────────
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        out_dir = WORKSPACE / "knowledge" / "osint"
        out_dir.mkdir(parents=True, exist_ok=True)
        date_str = datetime.now().strftime("%Y-%m-%d")
        slug = re.sub(r"[^a-z0-9]", "-", username.lower())[:30]
        out_path = out_dir / f"{date_str}-dorking-{slug}.md"

    out_path.write_text(report)
    print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
