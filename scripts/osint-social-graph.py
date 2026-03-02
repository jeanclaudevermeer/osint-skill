#!/usr/bin/env python3
"""
OSINT Social Graph Mapper — Phase 11
Analyze followers/following networks to map connections and discover related accounts.
Maps mutual connections, network hubs, org clusters, and geographic distribution.

Supports second-degree analysis (--depth 2) for deeper network traversal.

No API keys required. stdlib + urllib only.

Usage:
    python3 osint-social-graph.py USERNAME
    python3 osint-social-graph.py USERNAME --depth 2
    python3 osint-social-graph.py USERNAME --max-followers 50
    python3 osint-social-graph.py USERNAME --no-save
    python3 osint-social-graph.py USERNAME --timeout 15
"""

import sys
import os
import re
import json
import argparse
import time
import subprocess
import urllib.request
import urllib.error
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

WORKSPACE = Path(__file__).parent.parent.parent.parent

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; OSINT-SocialGraph/1.0; +https://github.com/yourusername)",
    "Accept": "application/json",
}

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


def get_github_headers():
    """Get headers for GitHub API requests, with auth if available."""
    headers = {
        "User-Agent": HEADERS["User-Agent"],
        "Accept": "application/vnd.github.v3+json",
    }
    token = get_github_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers

# GitHub rate limit is 60/hour unauthenticated — be conservative
MAX_WORKERS = 5
API_DELAY = 0.5  # seconds between requests per thread


# ─────────────────────────────────────────────────────────────────────────────
# HTTP helpers
# ─────────────────────────────────────────────────────────────────────────────

def fetch_json(url, timeout=10, extra_headers=None):
    """Fetch a URL and return parsed JSON. Returns (data, error_str)."""
    headers = dict(HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), None
    except urllib.error.HTTPError as e:
        if e.code == 403:
            return None, "rate_limit"
        if e.code == 404:
            return None, "not_found"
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


def check_rate_limit(error):
    """Return True and print a warning if we've been rate limited."""
    if error == "rate_limit":
        print("  ⚠️  GitHub rate limit hit (60 req/hr). Wait ~1 hour or use an API token.", flush=True)
        return True
    return False


# ─────────────────────────────────────────────────────────────────────────────
# GitHub API helpers
# ─────────────────────────────────────────────────────────────────────────────

_profile_cache = {}  # username -> profile dict (or None)


def fetch_github_profile(username, timeout=10):
    """Fetch a GitHub user profile. Cached to avoid double-fetching."""
    if username in _profile_cache:
        return _profile_cache[username]

    data, err = fetch_json(
        f"https://api.github.com/users/{username}",
        timeout=timeout,
        extra_headers=get_github_headers()
    )
    time.sleep(API_DELAY)

    if err:
        if check_rate_limit(err):
            _profile_cache[username] = None
            return None
        _profile_cache[username] = None
        return None

    _profile_cache[username] = data
    return data


def fetch_github_list(endpoint, timeout=10):
    """Fetch a paginated GitHub list (followers/following). Returns list of logins."""
    data, err = fetch_json(endpoint, timeout=timeout, extra_headers=get_github_headers())
    time.sleep(API_DELAY)

    if err:
        if check_rate_limit(err):
            return None, "rate_limit"
        return [], err

    logins = [entry.get("login", "") for entry in (data or []) if entry.get("login")]
    return logins, None


def fetch_github_repos(username, timeout=10):
    """Fetch top repos for a user. Returns list of repo dicts."""
    url = f"https://api.github.com/users/{username}/repos?sort=stars&per_page=10"
    data, err = fetch_json(url, timeout=timeout, extra_headers=get_github_headers())
    time.sleep(API_DELAY)
    return data or [], err


# ─────────────────────────────────────────────────────────────────────────────
# HackerNews helper
# ─────────────────────────────────────────────────────────────────────────────

def fetch_hn_user(username, timeout=10):
    """Fetch HackerNews user data. Returns (data, error)."""
    url = f"https://hacker-news.firebaseio.com/v0/user/{username}.json"
    data, err = fetch_json(url, timeout=timeout)
    return data, err


# ─────────────────────────────────────────────────────────────────────────────
# Network fetcher
# ─────────────────────────────────────────────────────────────────────────────

def fetch_network(username, max_followers=100, timeout=10):
    """
    Fetch followers + following for a GitHub username.
    Returns (followers_set, following_set, rate_limited).
    """
    print(f"  🐙 GitHub — fetching followers for @{username}...", flush=True)
    followers_url = f"https://api.github.com/users/{username}/followers?per_page={min(max_followers, 100)}"
    followers, err = fetch_github_list(followers_url, timeout=timeout)
    if err == "rate_limit":
        return set(), set(), True
    if err:
        print(f"     ⚠️  Followers: {err}", flush=True)
        followers = []

    print(f"  🐙 GitHub — fetching following for @{username}...", flush=True)
    following_url = f"https://api.github.com/users/{username}/following?per_page=100"
    following, err = fetch_github_list(following_url, timeout=timeout)
    if err == "rate_limit":
        return set(followers), set(), True
    if err:
        print(f"     ⚠️  Following: {err}", flush=True)
        following = []

    return set(followers), set(following), False


def fetch_profiles_parallel(usernames, timeout=10):
    """
    Fetch GitHub profiles for a list of usernames in parallel.
    Returns dict: username -> profile dict.
    """
    results = {}

    def _fetch(uname):
        return uname, fetch_github_profile(uname, timeout=timeout)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(_fetch, uname): uname for uname in usernames}
        for future in as_completed(futures):
            uname, profile = future.result()
            results[uname] = profile

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Analysis
# ─────────────────────────────────────────────────────────────────────────────

def analyze_network(
    target_username,
    followers,
    following,
    top_profiles,
    depth2_data=None,
    timeout=10,
):
    """
    Analyze the social network and extract patterns.
    Returns an analysis dict.
    """
    mutuals = followers & following

    # ── Organizations ─────────────────────────────────────────────────────────
    org_counter = Counter()
    for uname, profile in top_profiles.items():
        if not profile:
            continue
        company = (profile.get("company") or "").strip().lstrip("@")
        if company:
            org_counter[company] += 1

    # ── Locations ─────────────────────────────────────────────────────────────
    location_counter = Counter()
    for uname, profile in top_profiles.items():
        if not profile:
            continue
        loc = (profile.get("location") or "").strip()
        if loc:
            location_counter[loc] += 1

    # ── Tech overlap: languages from repos of top followers ────────────────────
    tech_counter = Counter()
    topic_counter = Counter()

    def _fetch_repos_for(uname):
        repos, err = fetch_github_repos(uname, timeout=timeout)
        return uname, repos, err

    # Fetch repos for top 10 mutuals (most connected)
    repo_targets = list(mutuals)[:10]
    if len(repo_targets) < 10:
        # Also add top followers that aren't mutual
        extras = [u for u in sorted(top_profiles.keys()) if u not in mutuals]
        repo_targets += extras[:max(0, 10 - len(repo_targets))]

    if repo_targets:
        print(f"  🔬 Fetching repos for tech overlap ({len(repo_targets)} users)...", flush=True)
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {executor.submit(_fetch_repos_for, u): u for u in repo_targets}
            for future in as_completed(futures):
                uname, repos, err = future.result()
                if err or not repos:
                    continue
                for repo in repos:
                    if repo.get("fork"):
                        continue
                    lang = repo.get("language")
                    if lang:
                        tech_counter[lang] += 1
                    for topic in repo.get("topics", []):
                        topic_counter[topic] += 1

    # ── Network hubs: who is in both followers AND following ──────────────────
    # Already captured as `mutuals`

    # ── Second-degree connections ──────────────────────────────────────────────
    second_degree = Counter()
    if depth2_data:
        # Count how many top-5 mutuals' networks each account appears in
        for mutual_uname, (m_followers, m_following) in depth2_data.items():
            m_network = m_followers | m_following
            for account in m_network:
                if account != target_username and account not in followers and account not in following:
                    second_degree[account] += 1

    # ── Suggested related accounts ─────────────────────────────────────────────
    # Accounts that appear frequently in second-degree networks (not already connected)
    suggested = [
        (acc, count)
        for acc, count in second_degree.most_common(20)
        if count >= 2  # appeared in at least 2 people's networks
    ]

    # ── Top followers by influence ─────────────────────────────────────────────
    top_by_influence = []
    for uname, profile in top_profiles.items():
        if not profile:
            continue
        top_by_influence.append({
            "login": uname,
            "name": profile.get("name") or "",
            "bio": (profile.get("bio") or "")[:100],
            "company": profile.get("company") or "",
            "location": profile.get("location") or "",
            "followers": profile.get("followers", 0),
            "following": profile.get("following", 0),
            "public_repos": profile.get("public_repos", 0),
            "is_mutual": uname in mutuals,
            "url": f"https://github.com/{uname}",
        })

    top_by_influence.sort(key=lambda x: x["followers"], reverse=True)

    return {
        "followers_count": len(followers),
        "following_count": len(following),
        "mutuals": sorted(mutuals),
        "mutuals_count": len(mutuals),
        "top_by_influence": top_by_influence,
        "org_counter": org_counter.most_common(15),
        "location_counter": location_counter.most_common(15),
        "tech_counter": tech_counter.most_common(15),
        "topic_counter": topic_counter.most_common(10),
        "second_degree": second_degree,
        "suggested": suggested,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Report builder
# ─────────────────────────────────────────────────────────────────────────────

def build_report(username, target_profile, analysis, depth2_data=None):
    """Build a markdown intelligence report for the social graph."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    fc = analysis["followers_count"]
    fwc = analysis["following_count"]
    mc = analysis["mutuals_count"]
    mutuals = analysis["mutuals"]
    top = analysis["top_by_influence"]
    orgs = analysis["org_counter"]
    locs = analysis["location_counter"]
    tech = analysis["tech_counter"]
    topics = analysis["topic_counter"]
    suggested = analysis["suggested"]

    lines = []
    lines.append(f"# 🕸️ Social Graph: `{username}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Source:** GitHub public API (unauthenticated)  ")
    if depth2_data:
        lines.append(f"**Depth:** 2 (second-degree connections included)  ")
    lines.append("")

    # ── Target profile ────────────────────────────────────────────────────────
    if target_profile:
        name = target_profile.get("name") or username
        bio = target_profile.get("bio") or ""
        company = target_profile.get("company") or ""
        location = target_profile.get("location") or ""
        blog = target_profile.get("blog") or ""
        twitter = target_profile.get("twitter_username") or ""
        t_followers = target_profile.get("followers", 0)
        t_following = target_profile.get("following", 0)
        t_repos = target_profile.get("public_repos", 0)

        lines.append("## 👤 Target Profile")
        lines.append(f"- **Name:** {name}")
        if bio:
            lines.append(f"- **Bio:** {bio}")
        if company:
            lines.append(f"- **Company:** {company}")
        if location:
            lines.append(f"- **Location:** {location}")
        if blog:
            lines.append(f"- **Blog/Website:** {blog}")
        if twitter:
            lines.append(f"- **Twitter:** @{twitter}")
        lines.append(f"- **GitHub:** {t_followers} followers | {t_following} following | {t_repos} repos")
        lines.append(f"- **URL:** https://github.com/{username}")
        lines.append("")

    # ── Network summary ───────────────────────────────────────────────────────
    lines.append(f"## 📊 Network Summary")
    lines.append("")
    lines.append(f"| Metric | Count |")
    lines.append(f"|--------|-------|")
    lines.append(f"| Followers fetched | {fc} |")
    lines.append(f"| Following | {fwc} |")
    lines.append(f"| **Mutual follows** | **{mc}** |")
    if depth2_data:
        d2_unique = len(analysis["second_degree"])
        lines.append(f"| 2nd-degree unique accounts | {d2_unique} |")
    lines.append("")

    # ── Mutual connections ────────────────────────────────────────────────────
    lines.append("## 🤝 Mutual Connections (Bidirectional Follows)")
    lines.append("")
    if mutuals:
        lines.append(f"*{mc} accounts that follow each other — strongest real connections.*")
        lines.append("")
        # Group into rows of 4
        for i in range(0, len(mutuals), 4):
            row = mutuals[i:i+4]
            lines.append("  ".join(f"[`@{u}`](https://github.com/{u})" for u in row))
        lines.append("")
    else:
        lines.append("*No mutual follows found in the fetched network.*")
        lines.append("")

    # ── Top followers by influence ────────────────────────────────────────────
    lines.append("## 🌟 Top Followers (by Influence)")
    lines.append("")
    if top:
        for i, entry in enumerate(top[:20], 1):
            mutual_tag = " 🤝" if entry["is_mutual"] else ""
            name_str = f" — {entry['name']}" if entry["name"] else ""
            org_str = f" @ {entry['company'].lstrip('@')}" if entry["company"] else ""
            loc_str = f" 📍 {entry['location']}" if entry["location"] else ""
            bio_str = f"\n  > {entry['bio']}" if entry["bio"] else ""
            lines.append(
                f"{i}. [`@{entry['login']}`]({entry['url']}){name_str}{org_str}{mutual_tag}"
            )
            lines.append(
                f"   {entry['followers']} followers | {entry['public_repos']} repos{loc_str}"
            )
            if entry["bio"]:
                lines.append(f"   > {entry['bio']}")
        lines.append("")
    else:
        lines.append("*No profile data retrieved for top followers.*")
        lines.append("")

    # ── Organizations ─────────────────────────────────────────────────────────
    lines.append("## 🏢 Organizations in Network")
    lines.append("")
    if orgs:
        lines.append("*Companies/orgs appearing most frequently in your connections:*")
        lines.append("")
        for org, count in orgs[:12]:
            bar = "█" * count
            lines.append(f"- **{org}** — {count} connection(s) {bar}")
        lines.append("")
    else:
        lines.append("*No organization data found in connections.*")
        lines.append("")

    # ── Geographic distribution ───────────────────────────────────────────────
    lines.append("## 🌍 Geographic Distribution")
    lines.append("")
    if locs:
        lines.append("*Locations of your top connections:*")
        lines.append("")
        for loc, count in locs[:12]:
            bar = "█" * count
            lines.append(f"- **{loc}** — {count} connection(s) {bar}")
        lines.append("")
    else:
        lines.append("*No location data found in connections.*")
        lines.append("")

    # ── Tech stack overlap ────────────────────────────────────────────────────
    lines.append("## 💻 Tech Stack Overlap")
    lines.append("")
    if tech:
        lines.append("*Languages and topics used across your connections' repos:*")
        lines.append("")
        lines.append("**Languages:**")
        lang_items = [f"`{lang}` ×{count}" for lang, count in tech[:12]]
        lines.append("  ".join(lang_items))
        lines.append("")
        if topics:
            lines.append("**Topics:**")
            topic_items = [f"`{t}` ×{c}" for t, c in topics[:10]]
            lines.append("  ".join(topic_items))
            lines.append("")
    else:
        lines.append("*No tech stack data retrieved from connections' repos.*")
        lines.append("")

    # ── Second-degree connections ─────────────────────────────────────────────
    if depth2_data:
        lines.append("## 🔗 Second-Degree Connections")
        lines.append("")
        lines.append(
            "*Accounts that appear in multiple mutual follows' networks — "
            "strong candidates for discovery:*"
        )
        lines.append("")
        top_d2 = analysis["second_degree"].most_common(20)
        if top_d2:
            for uname, count in top_d2:
                lines.append(
                    f"- [`@{uname}`](https://github.com/{uname}) — "
                    f"appears in **{count}** mutual networks"
                )
        else:
            lines.append("*No significant second-degree connections found.*")
        lines.append("")

    # ── Suggested accounts ────────────────────────────────────────────────────
    lines.append("## 💡 Suggested Related Accounts")
    lines.append("")
    if suggested:
        lines.append(
            "*Accounts not yet in your network that appear frequently in "
            "your connections' circles:*"
        )
        lines.append("")
        for uname, count in suggested[:15]:
            lines.append(
                f"- [`@{uname}`](https://github.com/{uname}) — "
                f"shared by {count} of your connections"
            )
        lines.append("")
    else:
        if depth2_data:
            lines.append(
                "*No accounts appeared in 2+ mutual networks. "
                "Try with more connections or a different target.*"
            )
        else:
            lines.append(
                "*Run with `--depth 2` to discover suggested accounts "
                "via second-degree network analysis.*"
            )
        lines.append("")

    lines.append("---")
    lines.append(
        "*Generated by skills/osint — James Neural (Phase 11: Social Graph Mapper)*"
    )
    lines.append("*All data from public GitHub API. Verify findings before acting.*")

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Social Graph Mapper — Phase 11 (Network Analysis)"
    )
    parser.add_argument("username", help="GitHub username to map")
    parser.add_argument(
        "--depth",
        type=int,
        default=1,
        choices=[1, 2],
        help="Network traversal depth (1=direct, 2=second-degree). Default: 1",
    )
    parser.add_argument(
        "--max-followers",
        type=int,
        default=100,
        help="Max followers to fetch (max 100 due to API page limit). Default: 100",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP timeout in seconds. Default: 10",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Print report to stdout only, do not save file",
    )
    parser.add_argument(
        "--output",
        help="Custom output file path",
    )
    args = parser.parse_args()

    username = args.username.strip()
    max_followers = min(args.max_followers, 100)  # API hard cap per page
    depth = args.depth
    timeout = args.timeout

    print(f"\n🕸️  OSINT Social Graph Mapper — Phase 11")
    print(f"   Target:       @{username}")
    print(f"   Depth:        {depth}")
    print(f"   Max followers:{max_followers}")
    print(f"   Timeout:      {timeout}s")
    print("=" * 60)

    # ── Step 1: Fetch target profile ──────────────────────────────────────────
    print(f"\n[STEP 1] Fetching target profile...")
    target_profile = fetch_github_profile(username, timeout=timeout)
    if not target_profile:
        print(f"  ❌ Could not fetch profile for @{username}. Aborting.")
        sys.exit(1)
    print(
        f"  ✅ @{username}: {target_profile.get('followers', 0)} followers, "
        f"{target_profile.get('following', 0)} following"
    )

    # ── Step 2: Fetch followers + following ───────────────────────────────────
    print(f"\n[STEP 2] Mapping network...")
    followers, following, rate_limited = fetch_network(
        username, max_followers=max_followers, timeout=timeout
    )
    if rate_limited:
        print("  ❌ Rate limited. Aborting.")
        sys.exit(1)

    mutuals = followers & following
    print(
        f"  ✅ {len(followers)} followers | {len(following)} following | "
        f"{len(mutuals)} mutuals"
    )

    # ── Step 3: Fetch top follower profiles ───────────────────────────────────
    # Prioritize mutuals first, then fill up to 20 from all followers
    priority = list(mutuals) + [u for u in followers if u not in mutuals]
    top_usernames = priority[:20]

    print(f"\n[STEP 3] Fetching profiles for top {len(top_usernames)} connections...")
    top_profiles = fetch_profiles_parallel(top_usernames, timeout=timeout)

    fetched_ok = sum(1 for p in top_profiles.values() if p)
    print(f"  ✅ Retrieved {fetched_ok}/{len(top_usernames)} profiles")

    # ── Step 4: Analyze network ───────────────────────────────────────────────
    print(f"\n[STEP 4] Analyzing network patterns...")

    # Second-degree connections (optional)
    depth2_data = None
    if depth == 2:
        print(f"\n[STEP 4b] Second-degree: fetching networks of top 5 mutuals...")
        top5_mutuals = sorted(mutuals)[:5]
        depth2_data = {}

        for mutual_uname in top5_mutuals:
            print(f"  🔍 Fetching network of @{mutual_uname}...", flush=True)
            m_followers, m_following, rl = fetch_network(
                mutual_uname, max_followers=50, timeout=timeout
            )
            if rl:
                print("  ⚠️  Rate limited during depth-2 fetch. Stopping depth-2.", flush=True)
                break
            depth2_data[mutual_uname] = (m_followers, m_following)

    analysis = analyze_network(
        target_username=username,
        followers=followers,
        following=following,
        top_profiles=top_profiles,
        depth2_data=depth2_data,
        timeout=timeout,
    )

    # ── Print summary ─────────────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print(f"📊 Network Analysis Complete")
    print(f"   Followers: {analysis['followers_count']} | Following: {analysis['following_count']} | Mutuals: {analysis['mutuals_count']}")

    if analysis["org_counter"]:
        top_org = analysis["org_counter"][0]
        print(f"   Top org cluster: {top_org[0]} ({top_org[1]} connections)")

    if analysis["location_counter"]:
        top_loc = analysis["location_counter"][0]
        print(f"   Top location: {top_loc[0]} ({top_loc[1]} connections)")

    if analysis["tech_counter"]:
        top_tech = ", ".join(t for t, _ in analysis["tech_counter"][:5])
        print(f"   Tech overlap: {top_tech}")

    if analysis["suggested"]:
        top_suggested = ", ".join(f"@{u}" for u, _ in analysis["suggested"][:3])
        print(f"   Suggested accounts: {top_suggested}")

    # ── Build + save report ───────────────────────────────────────────────────
    report = build_report(username, target_profile, analysis, depth2_data=depth2_data)

    if args.no_save:
        print("\n" + report)
    else:
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now().strftime("%Y-%m-%d")
            slug = re.sub(r"[^a-z0-9]", "-", username.lower())[:30]
            out_path = out_dir / f"{date_str}-social-graph-{slug}.md"

        out_path.write_text(report, encoding="utf-8")
        print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
