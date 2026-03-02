#!/usr/bin/env python3
"""
OSINT Profile Scraper — Phase 6
Deep profile analyzer: scrapes public data from confirmed accounts
across GitHub, Reddit, Dev.to, HackerNews, and npm.
Builds an intelligence summary with tech stack, activity patterns,
influence metrics, and cross-platform professional profile.

No API keys required. stdlib + urllib only.

Usage:
    python3 osint-profile.py USERNAME
    python3 osint-profile.py USERNAME --platforms github,reddit,devto
    python3 osint-profile.py USERNAME --timeout 10
    python3 osint-profile.py USERNAME --no-save
"""

import sys
import os
import re
import json
import argparse
import subprocess
import time
import urllib.request
import urllib.error
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path(__file__).parent.parent.parent.parent

HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; OSINT-Profile/1.0; +https://github.com/yourusername)",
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

ALL_PLATFORMS = ["github", "reddit", "devto", "hackernews", "npm"]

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


# ─────────────────────────────────────────────────────────────────────────────
# GitHub scraper
# ─────────────────────────────────────────────────────────────────────────────

def scrape_github(username, timeout=10):
    """Scrape GitHub profile, repos, and events."""
    print(f"  🐙 GitHub — fetching profile...", flush=True)
    result = {"platform": "github", "found": False, "data": {}, "error": None}

    # Profile
    profile, err = fetch_json(
        f"https://api.github.com/users/{username}",
        timeout=timeout,
        extra_headers=get_github_headers()
    )
    if err:
        result["error"] = err
        print(f"     ⚠️  Profile: {err}")
        return result
    if not profile or profile.get("message") == "Not Found":
        result["error"] = "user not found"
        print(f"     ❌ User not found")
        return result

    result["found"] = True
    p = result["data"]
    p["name"] = profile.get("name", "")
    p["bio"] = profile.get("bio", "")
    p["company"] = profile.get("company", "")
    p["location"] = profile.get("location", "")
    p["blog"] = profile.get("blog", "")
    p["email"] = profile.get("email", "")
    p["followers"] = profile.get("followers", 0)
    p["following"] = profile.get("following", 0)
    p["public_repos"] = profile.get("public_repos", 0)
    p["created_at"] = profile.get("created_at", "")
    p["updated_at"] = profile.get("updated_at", "")
    p["hireable"] = profile.get("hireable")
    p["twitter_username"] = profile.get("twitter_username", "")
    p["profile_url"] = f"https://github.com/{username}"

    print(f"     ✅ Profile: {p['name'] or username} — {p['public_repos']} repos, {p['followers']} followers")

    # Repos
    print(f"  🐙 GitHub — fetching repos...", flush=True)
    repos, err = fetch_json(
        f"https://api.github.com/users/{username}/repos?sort=updated&per_page=30",
        timeout=timeout,
        extra_headers=get_github_headers()
    )
    if err:
        print(f"     ⚠️  Repos: {err}")
        p["repos"] = []
    else:
        lang_counter = Counter()
        topic_counter = Counter()
        total_stars = 0
        most_starred = None
        most_starred_stars = -1
        repo_list = []

        for repo in (repos or []):
            if repo.get("fork"):
                continue  # skip forks for language analysis
            stars = repo.get("stargazers_count", 0)
            total_stars += stars
            lang = repo.get("language")
            if lang:
                lang_counter[lang] += 1
            for topic in repo.get("topics", []):
                topic_counter[topic] += 1
            if stars > most_starred_stars:
                most_starred_stars = stars
                most_starred = repo.get("full_name", "")
            repo_list.append({
                "name": repo.get("name"),
                "description": repo.get("description", ""),
                "language": lang,
                "stars": stars,
                "topics": repo.get("topics", []),
                "updated_at": repo.get("updated_at", ""),
            })

        p["repos"] = repo_list
        p["top_languages"] = lang_counter.most_common(8)
        p["top_topics"] = topic_counter.most_common(10)
        p["total_stars"] = total_stars
        p["most_starred_repo"] = most_starred
        p["most_starred_stars"] = most_starred_stars
        print(f"     ✅ Repos: {len(repo_list)} repos, {total_stars} ⭐ total, top lang: {lang_counter.most_common(1)[0][0] if lang_counter else 'N/A'}")

    # Public events (activity pattern)
    print(f"  🐙 GitHub — fetching activity...", flush=True)
    events, err = fetch_json(
        f"https://api.github.com/users/{username}/events/public?per_page=30",
        timeout=timeout,
        extra_headers=get_github_headers()
    )
    if err:
        print(f"     ⚠️  Events: {err}")
        p["events"] = []
    else:
        hour_counter = Counter()
        day_counter = Counter()
        event_type_counter = Counter()
        days_map = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

        for event in (events or []):
            created = event.get("created_at", "")
            if created:
                try:
                    dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    hour_counter[dt.hour] += 1
                    day_counter[days_map[dt.weekday()]] += 1
                except Exception:
                    pass
            event_type_counter[event.get("type", "Unknown")] += 1

        p["activity_hours"] = dict(hour_counter.most_common())
        p["activity_days"] = dict(day_counter)
        p["event_types"] = dict(event_type_counter.most_common(8))

        # Estimate timezone from peak hour
        peak_hour = hour_counter.most_common(1)[0][0] if hour_counter else None
        p["peak_activity_hour_utc"] = peak_hour
        if peak_hour is not None:
            # Heuristic: developers typically peak 10am–2pm local time
            # So local offset ≈ peak_hour - 12 (rough midpoint of 10-14)
            tz_offset_est = peak_hour - 12
            p["estimated_tz_offset"] = f"UTC{tz_offset_est:+d}"
        print(f"     ✅ Events: {sum(event_type_counter.values())} events, peak hour: {peak_hour}:00 UTC")

    return result


# ─────────────────────────────────────────────────────────────────────────────
# Reddit scraper
# ─────────────────────────────────────────────────────────────────────────────

def scrape_reddit(username, timeout=10):
    """Scrape Reddit profile, posts, and comments."""
    print(f"  🤖 Reddit — fetching profile...", flush=True)
    result = {"platform": "reddit", "found": False, "data": {}, "error": None}

    # About
    about, err = fetch_json(
        f"https://www.reddit.com/user/{username}/about.json",
        timeout=timeout,
        extra_headers={"User-Agent": "OSINT-Profile/1.0"},
    )
    if err:
        result["error"] = err
        print(f"     ⚠️  Profile: {err}")
        return result

    data = about.get("data", {}) if about else {}
    if not data or about.get("error"):
        result["error"] = "user not found or suspended"
        print(f"     ❌ User not found or suspended")
        return result

    result["found"] = True
    p = result["data"]
    p["name"] = data.get("name", username)
    p["link_karma"] = data.get("link_karma", 0)
    p["comment_karma"] = data.get("comment_karma", 0)
    p["total_karma"] = data.get("total_karma", p["link_karma"] + p["comment_karma"])
    created_utc = data.get("created_utc", 0)
    p["created_at"] = datetime.utcfromtimestamp(created_utc).strftime("%Y-%m-%dT%H:%M:%SZ") if created_utc else ""
    p["description"] = data.get("subreddit", {}).get("public_description", "")
    p["profile_url"] = f"https://www.reddit.com/u/{username}"
    p["is_verified"] = data.get("verified", False)
    p["has_premium"] = data.get("is_gold", False)
    print(f"     ✅ Profile: {p['total_karma']} karma, joined: {p['created_at'][:10] if p['created_at'] else 'N/A'}")

    # Submitted posts
    print(f"  🤖 Reddit — fetching posts...", flush=True)
    submitted, err = fetch_json(
        f"https://www.reddit.com/user/{username}/submitted.json?limit=25",
        timeout=timeout,
        extra_headers={"User-Agent": "OSINT-Profile/1.0"},
    )
    if err:
        print(f"     ⚠️  Posts: {err}")
        p["posts"] = []
    else:
        posts_data = (submitted or {}).get("data", {}).get("children", [])
        sub_counter = Counter()
        post_list = []
        for item in posts_data:
            pd = item.get("data", {})
            sub_counter[pd.get("subreddit", "")] += 1
            post_list.append({
                "title": pd.get("title", ""),
                "subreddit": pd.get("subreddit", ""),
                "score": pd.get("score", 0),
                "created_utc": pd.get("created_utc", 0),
            })
        p["posts"] = post_list
        p["top_subreddits_posted"] = sub_counter.most_common(8)
        print(f"     ✅ Posts: {len(post_list)} posts, top sub: {sub_counter.most_common(1)[0][0] if sub_counter else 'N/A'}")

    # Comments
    print(f"  🤖 Reddit — fetching comments...", flush=True)
    comments, err = fetch_json(
        f"https://www.reddit.com/user/{username}/comments.json?limit=25",
        timeout=timeout,
        extra_headers={"User-Agent": "OSINT-Profile/1.0"},
    )
    if err:
        print(f"     ⚠️  Comments: {err}")
        p["comments"] = []
    else:
        comments_data = (comments or {}).get("data", {}).get("children", [])
        sub_counter_c = Counter()
        hour_counter = Counter()
        days_map = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        day_counter = Counter()
        comment_list = []
        for item in comments_data:
            cd = item.get("data", {})
            sub_counter_c[cd.get("subreddit", "")] += 1
            created = cd.get("created_utc", 0)
            if created:
                dt = datetime.utcfromtimestamp(created)
                hour_counter[dt.hour] += 1
                day_counter[days_map[dt.weekday()]] += 1
            comment_list.append({
                "subreddit": cd.get("subreddit", ""),
                "body_preview": cd.get("body", "")[:120],
                "score": cd.get("score", 0),
                "created_utc": created,
            })
        p["comments"] = comment_list
        p["top_subreddits_commented"] = sub_counter_c.most_common(8)
        p["activity_hours"] = dict(hour_counter.most_common())
        p["activity_days"] = dict(day_counter)
        print(f"     ✅ Comments: {len(comment_list)} comments, active in {len(sub_counter_c)} subreddits")

    return result


# ─────────────────────────────────────────────────────────────────────────────
# Dev.to scraper
# ─────────────────────────────────────────────────────────────────────────────

def scrape_devto(username, timeout=10):
    """Scrape Dev.to profile and articles."""
    print(f"  📝 Dev.to — fetching profile...", flush=True)
    result = {"platform": "devto", "found": False, "data": {}, "error": None}

    profile, err = fetch_json(
        f"https://dev.to/api/users/by_username?url={username}", timeout=timeout
    )
    if err:
        result["error"] = err
        print(f"     ⚠️  Profile: {err}")
        return result
    if not profile or profile.get("error"):
        result["error"] = "user not found"
        print(f"     ❌ User not found")
        return result

    result["found"] = True
    p = result["data"]
    p["name"] = profile.get("name", "")
    p["username"] = profile.get("username", username)
    p["summary"] = profile.get("summary", "")
    p["location"] = profile.get("location", "")
    p["website_url"] = profile.get("website_url", "")
    p["twitter_username"] = profile.get("twitter_username", "")
    p["github_username"] = profile.get("github_username", "")
    p["joined_at"] = profile.get("joined_at", "")
    p["profile_image"] = profile.get("profile_image", "")
    p["profile_url"] = f"https://dev.to/{username}"
    print(f"     ✅ Profile: {p['name'] or username}")

    # Articles
    print(f"  📝 Dev.to — fetching articles...", flush=True)
    articles, err = fetch_json(
        f"https://dev.to/api/articles?username={username}&per_page=10", timeout=timeout
    )
    if err:
        print(f"     ⚠️  Articles: {err}")
        p["articles"] = []
    else:
        tag_counter = Counter()
        total_reactions = 0
        total_comments = 0
        article_list = []
        for art in (articles or []):
            for tag in art.get("tag_list", []):
                tag_counter[tag] += 1
            total_reactions += art.get("positive_reactions_count", 0)
            total_comments += art.get("comments_count", 0)
            article_list.append({
                "title": art.get("title", ""),
                "tags": art.get("tag_list", []),
                "reactions": art.get("positive_reactions_count", 0),
                "comments": art.get("comments_count", 0),
                "published_at": art.get("published_at", ""),
                "url": art.get("url", ""),
            })
        p["articles"] = article_list
        p["top_tags"] = tag_counter.most_common(10)
        p["total_reactions"] = total_reactions
        p["total_comments"] = total_comments
        print(f"     ✅ Articles: {len(article_list)} articles, {total_reactions} 💙 total")

    return result


# ─────────────────────────────────────────────────────────────────────────────
# HackerNews scraper
# ─────────────────────────────────────────────────────────────────────────────

def scrape_hackernews(username, timeout=10):
    """Scrape HackerNews user via Firebase API."""
    print(f"  🟠 HackerNews — fetching profile...", flush=True)
    result = {"platform": "hackernews", "found": False, "data": {}, "error": None}

    user, err = fetch_json(
        f"https://hacker-news.firebaseio.com/v0/user/{username}.json", timeout=timeout
    )
    if err:
        result["error"] = err
        print(f"     ⚠️  Profile: {err}")
        return result
    if not user:
        result["error"] = "user not found"
        print(f"     ❌ User not found")
        return result

    result["found"] = True
    p = result["data"]
    p["id"] = user.get("id", username)
    p["karma"] = user.get("karma", 0)
    p["about"] = _strip_html(user.get("about", ""))
    created_unix = user.get("created", 0)
    p["created_at"] = datetime.utcfromtimestamp(created_unix).strftime("%Y-%m-%dT%H:%M:%SZ") if created_unix else ""
    p["submitted_count"] = len(user.get("submitted", []))
    p["profile_url"] = f"https://news.ycombinator.com/user?id={username}"
    print(f"     ✅ Profile: {p['karma']} karma, {p['submitted_count']} submissions, joined: {p['created_at'][:10] if p['created_at'] else 'N/A'}")

    return result


def _strip_html(text):
    """Very basic HTML tag stripper."""
    if not text:
        return ""
    return re.sub(r"<[^>]+>", "", text).strip()


# ─────────────────────────────────────────────────────────────────────────────
# npm scraper
# ─────────────────────────────────────────────────────────────────────────────

def scrape_npm(username, timeout=10):
    """Scrape npm packages maintained by this user."""
    print(f"  📦 npm — searching packages...", flush=True)
    result = {"platform": "npm", "found": False, "data": {}, "error": None}

    data, err = fetch_json(
        f"https://registry.npmjs.org/-/v1/search?text=maintainer:{username}&size=10",
        timeout=timeout,
    )
    if err:
        result["error"] = err
        print(f"     ⚠️  Search: {err}")
        return result

    objects = (data or {}).get("objects", [])
    total = (data or {}).get("total", 0)

    if total == 0:
        result["error"] = "no packages found"
        print(f"     ➖ No packages found for maintainer: {username}")
        return result

    result["found"] = True
    p = result["data"]
    p["total_packages"] = total
    p["profile_url"] = f"https://www.npmjs.com/~{username}"

    keyword_counter = Counter()
    pkg_list = []
    for obj in objects:
        pkg = obj.get("package", {})
        for kw in pkg.get("keywords", []):
            keyword_counter[kw] += 1
        pkg_list.append({
            "name": pkg.get("name", ""),
            "description": pkg.get("description", ""),
            "version": pkg.get("version", ""),
            "date": pkg.get("date", ""),
            "keywords": pkg.get("keywords", []),
            "links": {
                "npm": pkg.get("links", {}).get("npm", ""),
                "homepage": pkg.get("links", {}).get("homepage", ""),
                "repository": pkg.get("links", {}).get("repository", ""),
            },
        })

    p["packages"] = pkg_list
    p["top_keywords"] = keyword_counter.most_common(8)
    print(f"     ✅ Found {total} package(s): {', '.join(x['name'] for x in pkg_list[:5])}")

    return result


# ─────────────────────────────────────────────────────────────────────────────
# Intelligence analyzer
# ─────────────────────────────────────────────────────────────────────────────

def analyze(username, platform_results):
    """Cross-platform intelligence synthesis."""
    intel = {
        "tech_stack": Counter(),
        "interests": Counter(),
        "locations": [],
        "names": [],
        "bios": [],
        "emails": [],
        "social_links": [],
        "timelines": [],
        "influence": {},
        "activity_hours_utc": Counter(),
        "estimated_tz": None,
    }

    for res in platform_results:
        if not res.get("found"):
            continue
        d = res.get("data", {})
        platform = res["platform"]

        # ── Names ─────────────────────────────────────────────────────────────
        name = d.get("name", "")
        if name:
            intel["names"].append(f"{name} ({platform})")

        # ── Bio / About ────────────────────────────────────────────────────────
        for bio_field in ("bio", "summary", "description", "about"):
            val = d.get(bio_field, "")
            if val and len(val) > 5:
                intel["bios"].append(f"[{platform}] {val[:200]}")
                break

        # ── Email ─────────────────────────────────────────────────────────────
        email = d.get("email", "")
        if email:
            intel["emails"].append(f"{email} ({platform})")

        # ── Location ──────────────────────────────────────────────────────────
        loc = d.get("location", "")
        if loc:
            intel["locations"].append(f"{loc} ({platform})")

        # ── Timeline ──────────────────────────────────────────────────────────
        created = d.get("created_at", "")
        if created:
            intel["timelines"].append({"platform": platform, "created_at": created})

        # ── Tech stack from GitHub ─────────────────────────────────────────────
        if platform == "github":
            for lang, count in d.get("top_languages", []):
                intel["tech_stack"][lang] += count
            for topic, count in d.get("top_topics", []):
                intel["interests"][topic] += count
            # GitHub social links
            blog = d.get("blog", "")
            if blog:
                intel["social_links"].append(f"Blog: {blog}")
            tw = d.get("twitter_username", "")
            if tw:
                intel["social_links"].append(f"Twitter: @{tw}")
            intel["influence"]["github_followers"] = d.get("followers", 0)
            intel["influence"]["github_stars"] = d.get("total_stars", 0)
            intel["influence"]["github_repos"] = d.get("public_repos", 0)
            # Activity
            for h, cnt in d.get("activity_hours", {}).items():
                intel["activity_hours_utc"][int(h)] += cnt

        # ── Tech stack from Dev.to ─────────────────────────────────────────────
        elif platform == "devto":
            for tag, count in d.get("top_tags", []):
                intel["tech_stack"][tag] += count
                intel["interests"][tag] += count
            tw = d.get("twitter_username", "")
            if tw:
                intel["social_links"].append(f"Twitter: @{tw} (dev.to)")
            gh = d.get("github_username", "")
            if gh and gh.lower() != username.lower():
                intel["social_links"].append(f"GitHub alias: {gh} (dev.to)")
            web = d.get("website_url", "")
            if web:
                intel["social_links"].append(f"Website: {web} (dev.to)")
            intel["influence"]["devto_reactions"] = d.get("total_reactions", 0)
            intel["influence"]["devto_articles"] = len(d.get("articles", []))

        # ── Interests from Reddit ─────────────────────────────────────────────
        elif platform == "reddit":
            for sub, count in d.get("top_subreddits_posted", []):
                intel["interests"][f"r/{sub}"] += count
            for sub, count in d.get("top_subreddits_commented", []):
                intel["interests"][f"r/{sub}"] += count
            intel["influence"]["reddit_karma"] = d.get("total_karma", 0)
            for h, cnt in d.get("activity_hours", {}).items():
                intel["activity_hours_utc"][int(h)] += cnt

        # ── HackerNews ────────────────────────────────────────────────────────
        elif platform == "hackernews":
            intel["influence"]["hn_karma"] = d.get("karma", 0)
            hn_about = d.get("about", "")
            if hn_about:
                intel["bios"].append(f"[hackernews] {hn_about[:200]}")

        # ── npm ───────────────────────────────────────────────────────────────
        elif platform == "npm":
            for kw, count in d.get("top_keywords", []):
                intel["tech_stack"][kw] += count
                intel["interests"][kw] += count
            intel["influence"]["npm_packages"] = d.get("total_packages", 0)

    # ── Timezone estimation ───────────────────────────────────────────────────
    if intel["activity_hours_utc"]:
        peak = intel["activity_hours_utc"].most_common(1)[0][0]
        # Assume peak activity is around noon (12:00) local time
        offset = peak - 12
        if offset > 12:
            offset -= 24
        if offset < -12:
            offset += 24
        intel["estimated_tz"] = f"UTC{offset:+d} (rough estimate from activity peaks)"
        intel["peak_utc_hour"] = peak

    # Deduplicate
    intel["tech_stack"] = intel["tech_stack"].most_common(15)
    intel["interests"] = intel["interests"].most_common(15)
    intel["locations"] = list(dict.fromkeys(intel["locations"]))
    intel["names"] = list(dict.fromkeys(intel["names"]))
    intel["emails"] = list(dict.fromkeys(intel["emails"]))
    intel["social_links"] = list(dict.fromkeys(intel["social_links"]))

    return intel


# ─────────────────────────────────────────────────────────────────────────────
# Report builder
# ─────────────────────────────────────────────────────────────────────────────

def build_report(username, platform_results, intel):
    """Build the full markdown intelligence report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    found_platforms = [r["platform"] for r in platform_results if r.get("found")]
    failed_platforms = [r["platform"] for r in platform_results if not r.get("found")]

    lines = []
    lines.append(f"# 🕵️ OSINT Profile Report: `{username}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Platforms found:** {len(found_platforms)} — {', '.join(found_platforms) or 'none'}  ")
    if failed_platforms:
        lines.append(f"**Not found / errors:** {', '.join(failed_platforms)}  ")
    lines.append("")

    # ── Intelligence Summary ─────────────────────────────────────────────────
    lines.append("## 🧠 Intelligence Summary")
    lines.append("")

    # Identity
    lines.append("### 👤 Identity")
    if intel["names"]:
        lines.append(f"- **Names:** {' | '.join(intel['names'])}")
    if intel["emails"]:
        lines.append(f"- **Email(s):** {' | '.join(intel['emails'])}")
    if intel["locations"]:
        lines.append(f"- **Location(s):** {' | '.join(intel['locations'])}")
    if intel["estimated_tz"]:
        lines.append(f"- **Estimated timezone:** {intel['estimated_tz']}")
    if intel["social_links"]:
        lines.append(f"- **Social/web:** {' | '.join(intel['social_links'])}")
    if not any([intel["names"], intel["emails"], intel["locations"], intel["social_links"]]):
        lines.append("*No identity data found across platforms.*")
    lines.append("")

    # Bio/about
    if intel["bios"]:
        lines.append("### 📋 Self-Description")
        for bio in intel["bios"]:
            lines.append(f"> {bio}")
        lines.append("")

    # Tech stack
    lines.append("### 💻 Tech Stack")
    if intel["tech_stack"]:
        tech_items = [f"`{lang}` ×{cnt}" for lang, cnt in intel["tech_stack"][:10]]
        lines.append("  ".join(tech_items))
    else:
        lines.append("*No tech stack data found.*")
    lines.append("")

    # Interests
    lines.append("### 🎯 Interests & Topics")
    if intel["interests"]:
        interest_items = [f"`{topic}` ×{cnt}" for topic, cnt in intel["interests"][:12]]
        lines.append("  ".join(interest_items))
    else:
        lines.append("*No interest data found.*")
    lines.append("")

    # Influence
    lines.append("### 📊 Influence Metrics")
    inf = intel["influence"]
    if inf:
        if "github_followers" in inf:
            lines.append(f"- **GitHub:** {inf['github_followers']} followers | {inf.get('github_stars', 0)} ⭐ stars | {inf.get('github_repos', 0)} repos")
        if "reddit_karma" in inf:
            lines.append(f"- **Reddit:** {inf['reddit_karma']} karma")
        if "devto_reactions" in inf:
            lines.append(f"- **Dev.to:** {inf['devto_reactions']} 💙 reactions | {inf.get('devto_articles', 0)} articles")
        if "hn_karma" in inf:
            lines.append(f"- **HackerNews:** {inf['hn_karma']} karma")
        if "npm_packages" in inf:
            lines.append(f"- **npm:** {inf['npm_packages']} package(s)")
    else:
        lines.append("*No influence data found.*")
    lines.append("")

    # Timeline
    lines.append("### 📅 Account Timeline")
    if intel["timelines"]:
        sorted_tl = sorted(intel["timelines"], key=lambda x: x["created_at"])
        for item in sorted_tl:
            plat = item["platform"].capitalize()
            date = item["created_at"][:10]
            lines.append(f"- **{plat}:** joined {date}")
        # Account age estimate
        if sorted_tl:
            oldest = sorted_tl[0]["created_at"][:10]
            try:
                oldest_dt = datetime.strptime(oldest, "%Y-%m-%d")
                years = (datetime.now() - oldest_dt).days / 365
                lines.append(f"\n*Oldest account: {sorted_tl[0]['platform']} ({oldest}) — ~{years:.1f} years online*")
            except Exception:
                pass
    else:
        lines.append("*No timeline data found.*")
    lines.append("")

    # Activity pattern
    if intel.get("peak_utc_hour") is not None:
        lines.append("### ⏰ Activity Pattern")
        peak = intel["peak_utc_hour"]
        lines.append(f"- **Peak activity:** ~{peak:02d}:00 UTC")
        if intel.get("estimated_tz"):
            lines.append(f"- **Estimated local timezone:** {intel['estimated_tz']}")
        lines.append("")

    lines.append("---")
    lines.append("")

    # ── Per-platform raw data ────────────────────────────────────────────────
    lines.append("## 📡 Per-Platform Data")
    lines.append("")

    for res in platform_results:
        platform = res["platform"]
        found = res.get("found", False)
        error = res.get("error")
        d = res.get("data", {})

        status_icon = "✅" if found else "❌"
        lines.append(f"### {status_icon} {platform.capitalize()}")

        if not found:
            lines.append(f"*{error or 'Not found'}*")
            lines.append("")
            continue

        profile_url = d.get("profile_url", "")
        if profile_url:
            lines.append(f"**URL:** [{profile_url}]({profile_url})")

        if platform == "github":
            _section_github(lines, d)
        elif platform == "reddit":
            _section_reddit(lines, d)
        elif platform == "devto":
            _section_devto(lines, d)
        elif platform == "hackernews":
            _section_hackernews(lines, d)
        elif platform == "npm":
            _section_npm(lines, d)

        lines.append("")

    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 6: Deep Profile Scraper)*")
    lines.append("*All data from public APIs. Verify findings before acting.*")

    return "\n".join(lines)


def _section_github(lines, d):
    """Format GitHub section."""
    fields = [
        ("Name", d.get("name")),
        ("Bio", d.get("bio")),
        ("Company", d.get("company")),
        ("Location", d.get("location")),
        ("Blog", d.get("blog")),
        ("Email", d.get("email")),
        ("Twitter", f"@{d['twitter_username']}" if d.get("twitter_username") else None),
        ("Hireable", d.get("hireable")),
        ("Followers", d.get("followers")),
        ("Following", d.get("following")),
        ("Public repos", d.get("public_repos")),
        ("Total stars", d.get("total_stars")),
        ("Most starred repo", f"{d.get('most_starred_repo')} ({d.get('most_starred_stars')} ⭐)" if d.get("most_starred_repo") else None),
        ("Member since", d.get("created_at", "")[:10] if d.get("created_at") else None),
    ]
    for label, val in fields:
        if val is not None and val != "" and val is not False:
            lines.append(f"- **{label}:** {val}")

    if d.get("top_languages"):
        langs = ", ".join(f"{l} ×{c}" for l, c in d["top_languages"][:8])
        lines.append(f"- **Top languages:** {langs}")
    if d.get("top_topics"):
        topics = ", ".join(f"{t}" for t, c in d["top_topics"][:8])
        lines.append(f"- **Top topics:** {topics}")
    if d.get("activity_days"):
        active_days = ", ".join(f"{day}" for day, _ in Counter(d["activity_days"]).most_common(3))
        lines.append(f"- **Most active days:** {active_days}")
    if d.get("event_types"):
        etypes = ", ".join(f"{et} ×{c}" for et, c in sorted(d["event_types"].items(), key=lambda x: -x[1])[:5])
        lines.append(f"- **Event types:** {etypes}")
    if d.get("estimated_tz_offset"):
        lines.append(f"- **Estimated TZ:** {d['estimated_tz_offset']} (from commit hour patterns)")

    # Top repos
    repos = d.get("repos", [])
    if repos:
        lines.append("")
        lines.append("**Top repos (by stars):**")
        top_repos = sorted(repos, key=lambda r: r.get("stars", 0), reverse=True)[:5]
        for repo in top_repos:
            desc = f" — {repo['description'][:60]}" if repo.get("description") else ""
            lang = f" [{repo['language']}]" if repo.get("language") else ""
            lines.append(f"- `{repo['name']}`{lang} ⭐{repo.get('stars', 0)}{desc}")


def _section_reddit(lines, d):
    """Format Reddit section."""
    fields = [
        ("Username", d.get("name")),
        ("Link karma", d.get("link_karma")),
        ("Comment karma", d.get("comment_karma")),
        ("Total karma", d.get("total_karma")),
        ("Verified", d.get("is_verified")),
        ("Reddit Premium", d.get("has_premium")),
        ("Member since", d.get("created_at", "")[:10] if d.get("created_at") else None),
    ]
    for label, val in fields:
        if val is not None and val != "" and val is not False:
            lines.append(f"- **{label}:** {val}")

    if d.get("description"):
        lines.append(f"- **Description:** {d['description'][:200]}")

    if d.get("top_subreddits_posted"):
        subs = ", ".join(f"r/{s} ×{c}" for s, c in d["top_subreddits_posted"][:6])
        lines.append(f"- **Posts in:** {subs}")
    if d.get("top_subreddits_commented"):
        subs = ", ".join(f"r/{s} ×{c}" for s, c in d["top_subreddits_commented"][:6])
        lines.append(f"- **Comments in:** {subs}")


def _section_devto(lines, d):
    """Format Dev.to section."""
    fields = [
        ("Name", d.get("name")),
        ("Summary", d.get("summary")),
        ("Location", d.get("location")),
        ("Website", d.get("website_url")),
        ("Twitter", f"@{d['twitter_username']}" if d.get("twitter_username") else None),
        ("GitHub", d.get("github_username")),
        ("Joined", d.get("joined_at", "")[:10] if d.get("joined_at") else None),
        ("Total reactions", d.get("total_reactions")),
        ("Total articles", len(d.get("articles", []))),
    ]
    for label, val in fields:
        if val is not None and val != "" and val is not False:
            lines.append(f"- **{label}:** {val}")

    if d.get("top_tags"):
        tags = ", ".join(f"`{t}`" for t, c in d["top_tags"][:8])
        lines.append(f"- **Top tags:** {tags}")

    articles = d.get("articles", [])
    if articles:
        lines.append("")
        lines.append("**Recent articles:**")
        for art in articles[:5]:
            tags = ", ".join(art.get("tags", []))
            reactions = art.get("reactions", 0)
            lines.append(f"- [{art['title']}]({art['url']}) — 💙{reactions} — `{tags}`")


def _section_hackernews(lines, d):
    """Format HackerNews section."""
    fields = [
        ("Karma", d.get("karma")),
        ("Submissions", d.get("submitted_count")),
        ("Member since", d.get("created_at", "")[:10] if d.get("created_at") else None),
    ]
    for label, val in fields:
        if val is not None and val != "":
            lines.append(f"- **{label}:** {val}")
    if d.get("about"):
        lines.append(f"- **About:** {d['about'][:300]}")


def _section_npm(lines, d):
    """Format npm section."""
    lines.append(f"- **Total packages maintained:** {d.get('total_packages', 0)}")
    if d.get("top_keywords"):
        kws = ", ".join(f"`{k}`" for k, c in d["top_keywords"][:8])
        lines.append(f"- **Package keywords:** {kws}")

    pkgs = d.get("packages", [])
    if pkgs:
        lines.append("")
        lines.append("**Packages:**")
        for pkg in pkgs[:8]:
            desc = f" — {pkg['description'][:60]}" if pkg.get("description") else ""
            npm_url = pkg.get("links", {}).get("npm", "")
            if npm_url:
                lines.append(f"- [`{pkg['name']}`]({npm_url}) v{pkg.get('version', '?')}{desc}")
            else:
                lines.append(f"- `{pkg['name']}` v{pkg.get('version', '?')}{desc}")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Profile Scraper — Phase 6 (Deep Profile Analysis)"
    )
    parser.add_argument("username", help="Username to profile")
    parser.add_argument(
        "--platforms",
        default=",".join(ALL_PLATFORMS),
        help=f"Comma-separated platforms to check (default: all). Options: {', '.join(ALL_PLATFORMS)}",
    )
    parser.add_argument(
        "--timeout", type=int, default=10, help="HTTP timeout in seconds (default: 10)"
    )
    parser.add_argument(
        "--no-save", action="store_true", help="Print report to stdout only, do not save"
    )
    parser.add_argument(
        "--output", help="Custom output file path"
    )
    args = parser.parse_args()

    username = args.username.strip()
    platforms = [p.strip().lower() for p in args.platforms.split(",")]
    invalid = [p for p in platforms if p not in ALL_PLATFORMS]
    if invalid:
        print(f"⚠️  Unknown platform(s): {', '.join(invalid)}")
        print(f"   Valid options: {', '.join(ALL_PLATFORMS)}")
        sys.exit(1)

    print(f"\n🕵️  OSINT Profile Scraper — Phase 6")
    print(f"   Target: {username}")
    print(f"   Platforms: {', '.join(platforms)}")
    print(f"   Timeout: {args.timeout}s")
    print("=" * 60)

    scraper_map = {
        "github": scrape_github,
        "reddit": scrape_reddit,
        "devto": scrape_devto,
        "hackernews": scrape_hackernews,
        "npm": scrape_npm,
    }

    platform_results = []
    for platform in platforms:
        print(f"\n[{platform.upper()}]")
        scraper = scraper_map[platform]
        result = scraper(username, timeout=args.timeout)
        platform_results.append(result)

    print("\n" + "=" * 60)
    print("🔬 Analyzing cross-platform intelligence...")
    intel = analyze(username, platform_results)

    # Summary to terminal
    found_count = sum(1 for r in platform_results if r.get("found"))
    print(f"\n📊 Results: found on {found_count}/{len(platforms)} platforms")
    if intel["names"]:
        print(f"   👤 Names:    {' | '.join(intel['names'])}")
    if intel["locations"]:
        print(f"   📍 Location: {' | '.join(intel['locations'][:2])}")
    if intel["tech_stack"]:
        top_tech = ", ".join(t for t, _ in intel["tech_stack"][:5])
        print(f"   💻 Tech:     {top_tech}")
    if intel["estimated_tz"]:
        print(f"   🕐 TZ est:   {intel['estimated_tz']}")
    if intel["influence"]:
        inf_str = " | ".join(f"{k.replace('_', ' ')}: {v}" for k, v in intel["influence"].items())
        print(f"   📈 Influence:{inf_str}")

    # Build and save report
    report = build_report(username, platform_results, intel)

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
            out_path = out_dir / f"{date_str}-profile-{slug}.md"

        out_path.write_text(report, encoding="utf-8")
        print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
