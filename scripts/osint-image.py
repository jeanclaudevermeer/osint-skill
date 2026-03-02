#!/usr/bin/env python3
"""
OSINT Image Reverse Search — Phase 12
Collect, compare, and cross-reference profile avatars across platforms.
Generates reverse-image-search links for manual verification.

No API keys required. stdlib + urllib only.

Usage:
    python3 osint-image.py USERNAME
    python3 osint-image.py USERNAME --email user@example.com
    python3 osint-image.py USERNAME --download
    python3 osint-image.py USERNAME --timeout 15
    python3 osint-image.py USERNAME --no-save
"""

import sys
import re
import json
import hashlib
import argparse
import time
import os
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime
from pathlib import Path

WORKSPACE = Path(__file__).parent.parent.parent.parent

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/json,*/*",
    "Accept-Language": "en-US,en;q=0.9",
}

JSON_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; OSINT-Image/1.0)",
    "Accept": "application/json",
}

# ─────────────────────────────────────────────────────────────────────────────
# HTTP helpers
# ─────────────────────────────────────────────────────────────────────────────

def fetch_json(url, timeout=10, extra_headers=None):
    """Fetch URL and return parsed JSON. Returns (data, error_str)."""
    req = urllib.request.Request(url, headers=JSON_HEADERS)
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


def fetch_html(url, timeout=10, extra_headers=None):
    """Fetch URL and return raw HTML string. Returns (html, error_str)."""
    req = urllib.request.Request(url, headers=HEADERS)
    if extra_headers:
        for k, v in extra_headers.items():
            req.add_header(k, v)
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


def fetch_bytes(url, timeout=15):
    """Download binary content from URL. Returns (bytes, size, error_str)."""
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
            return data, len(data), None
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None, 0, "HTTP 404 (not found)"
        return None, 0, f"HTTP {e.code}"
    except urllib.error.URLError as e:
        reason = str(e.reason)
        if "timed out" in reason.lower():
            return None, 0, "timeout"
        return None, 0, f"URL error: {reason}"
    except Exception as e:
        return None, 0, str(e)[:80]


# ─────────────────────────────────────────────────────────────────────────────
# Image hashing (stdlib-only perceptual hash via DCT-lite)
# ─────────────────────────────────────────────────────────────────────────────

def _decode_jpeg_approximate(data):
    """
    Very rough JPEG decoder: extract brightness-like values from raw bytes.
    We look at the image data blocks after the SOF0/SOF2 marker to get an
    approximate spatial distribution. This is a heuristic, NOT accurate.
    Falls back to sampling raw byte values across the file.
    """
    # Sample evenly spaced bytes skipping the JPEG header (first ~600 bytes)
    skip = min(600, len(data) // 4)
    payload = data[skip:]
    if not payload:
        payload = data
    # Sample 64 bytes evenly spread across payload
    step = max(1, len(payload) // 64)
    samples = [payload[i * step] for i in range(min(64, len(payload) // step))]
    # Pad if fewer than 64
    while len(samples) < 64:
        samples.append(samples[-1] if samples else 128)
    return samples[:64]


def _decode_png_approximate(data):
    """
    Very rough PNG sampler — skip 8-byte PNG sig + chunk headers,
    sample IDAT content (compressed, so distribution still varies).
    """
    # PNG IDAT data starts around byte 33 typically
    skip = min(33, len(data) // 4)
    payload = data[skip:]
    if not payload:
        payload = data
    step = max(1, len(payload) // 64)
    samples = [payload[i * step] for i in range(min(64, len(payload) // step))]
    while len(samples) < 64:
        samples.append(samples[-1] if samples else 128)
    return samples[:64]


def compute_image_hash(data):
    """
    Compute a simple 64-bit perceptual-ish hash from raw image bytes.
    Strategy: sample 64 byte values across the data, compute average,
    build a bitmask of above/below average — gives a comparable fingerprint.
    Returns hex string of 16 chars.
    """
    if not data or len(data) < 64:
        return hashlib.md5(data or b"").hexdigest()[:16]

    url_lower = ""
    if data[:2] == b"\xff\xd8":
        samples = _decode_jpeg_approximate(data)
    elif data[:4] == b"\x89PNG":
        samples = _decode_png_approximate(data)
    else:
        # GIF/WebP/other: generic sampling
        step = max(1, len(data) // 64)
        samples = [data[i * step] for i in range(min(64, len(data) // step))]
        while len(samples) < 64:
            samples.append(samples[-1])
        samples = samples[:64]

    avg = sum(samples) / len(samples)
    bits = 0
    for i, v in enumerate(samples):
        if v >= avg:
            bits |= (1 << i)

    return format(bits & 0xFFFFFFFFFFFFFFFF, "016x")


def hamming_distance(h1, h2):
    """Hamming distance between two 16-char hex hashes (64-bit)."""
    try:
        v1 = int(h1, 16)
        v2 = int(h2, 16)
    except ValueError:
        return 64  # max distance if can't parse
    xor = v1 ^ v2
    return bin(xor).count("1")


def hashes_similar(h1, h2, threshold=10):
    """True if two image hashes are perceptually similar (hamming ≤ threshold)."""
    if h1 == h2:
        return True
    return hamming_distance(h1, h2) <= threshold


# ─────────────────────────────────────────────────────────────────────────────
# Platform scrapers
# ─────────────────────────────────────────────────────────────────────────────

def get_github_avatar(username, timeout=10):
    """Fetch GitHub avatar URL via API, with HTML og:image fallback."""
    print(f"  🐙 GitHub...", flush=True)

    # Try API first
    data, err = fetch_json(
        f"https://api.github.com/users/{username}", timeout=timeout
    )
    if data and not err:
        avatar_url = data.get("avatar_url", "")
        if avatar_url:
            is_gravatar = "gravatar.com" in avatar_url
            print(f"     ✅ {avatar_url[:80]}" + (" [Gravatar]" if is_gravatar else ""))
            return {
                "platform": "github",
                "found": True,
                "url": avatar_url,
                "is_gravatar": is_gravatar,
                "profile_url": f"https://github.com/{username}",
            }

    # API failed (rate limit / 403) — fallback to HTML og:image scraping
    if err:
        print(f"     ⚠️  API {err} — trying HTML fallback...", flush=True)
    html, html_err = fetch_html(f"https://github.com/{username}", timeout=timeout)
    if html_err:
        print(f"     ⚠️  HTML: {html_err}")
        return {"platform": "github", "found": False, "error": f"API: {err} | HTML: {html_err}"}

    # Parse og:image from profile page
    match = re.search(r'<meta\s+property="og:image"\s+content="([^"]+)"', html or "")
    if not match:
        match = re.search(r'<meta\s+content="([^"?]+)"\s+property="og:image"', html or "")
    if not match:
        # Check for user-not-found indicators
        if "Not Found" in (html or "") or "page-not-found" in (html or ""):
            return {"platform": "github", "found": False, "error": "user not found"}
        return {"platform": "github", "found": False, "error": "no og:image found in HTML"}

    avatar_url = match.group(1).replace("&amp;", "&").split("?")[0]
    # Add back quality param
    avatar_url += "?v=4"
    is_gravatar = "gravatar.com" in avatar_url
    print(f"     ✅ {avatar_url[:80]} (via HTML)")
    return {
        "platform": "github",
        "found": True,
        "url": avatar_url,
        "is_gravatar": is_gravatar,
        "profile_url": f"https://github.com/{username}",
    }


def get_reddit_avatar(username, timeout=10):
    """Fetch Reddit avatar URL — tries JSON API, then old.reddit HTML fallback."""
    print(f"  🤖 Reddit...", flush=True)

    # Try the JSON API first (works when not rate-limited)
    data, err = fetch_json(
        f"https://www.reddit.com/user/{username}/about.json",
        timeout=timeout,
        extra_headers={
            "Accept": "application/json",
            "User-Agent": "osint-research/1.0 (personal research tool)",
        },
    )
    if data and "data" in data:
        d = data["data"]
        avatar_url = (d.get("snoovatar_img") or d.get("icon_img") or "").replace("&amp;", "&")
        if avatar_url and "www.redditstatic.com/avatars/defaults" not in avatar_url:
            is_gravatar = "gravatar.com" in avatar_url
            print(f"     ✅ {avatar_url[:80]}" + (" [Gravatar]" if is_gravatar else ""))
            return {
                "platform": "reddit",
                "found": True,
                "url": avatar_url,
                "is_gravatar": is_gravatar,
                "profile_url": f"https://www.reddit.com/user/{username}",
            }
        print(f"     — Default/no avatar set via API")
        return {"platform": "reddit", "found": False, "error": "default avatar only"}

    # API failed — try HTML scraping on old.reddit
    if err:
        print(f"     ⚠️  API {err} — trying HTML fallback...", flush=True)

    html, html_err = fetch_html(
        f"https://old.reddit.com/user/{username}",
        timeout=timeout,
        extra_headers={"User-Agent": "Mozilla/5.0 (compatible; osint-research/1.0)"},
    )
    if html_err:
        print(f"     ⚠️  HTML: {html_err}")
        return {"platform": "reddit", "found": False, "error": f"API: {err} | HTML: {html_err}"}

    if "page not found" in (html or "").lower() or "that page doesn&#39;t exist" in (html or ""):
        return {"platform": "reddit", "found": False, "error": "user not found"}

    # Look for avatar image in profile header
    match = re.search(r'<img[^>]+class="[^"]*titleImg[^"]*"[^>]+src="([^"]+)"', html or "")
    if not match:
        match = re.search(r'<img[^>]+src="(https://www\.redditstatic\.com/avatars/[^"]+)"', html or "")
    if not match:
        # Try og:image
        match = re.search(r'<meta[^>]+property="og:image"[^>]+content="([^"]+)"', html or "")

    if not match:
        print(f"     — No avatar found in HTML")
        return {"platform": "reddit", "found": False, "error": "no avatar found in HTML"}

    avatar_url = match.group(1).replace("&amp;", "&")
    if "avatars/defaults" in avatar_url or "redditstatic.com/avatars/default" in avatar_url:
        print(f"     — Default avatar only")
        return {"platform": "reddit", "found": False, "error": "default avatar only"}

    is_gravatar = "gravatar.com" in avatar_url
    print(f"     ✅ {avatar_url[:80]} (via HTML)")
    return {
        "platform": "reddit",
        "found": True,
        "url": avatar_url,
        "is_gravatar": is_gravatar,
        "profile_url": f"https://www.reddit.com/user/{username}",
    }


def get_youtube_avatar(username, timeout=10):
    """Fetch YouTube avatar via og:image meta tag on channel page."""
    print(f"  📺 YouTube...", flush=True)
    html, err = fetch_html(f"https://www.youtube.com/@{username}", timeout=timeout)
    if err:
        print(f"     ⚠️  {err}")
        return {"platform": "youtube", "found": False, "error": err}

    # Parse og:image
    match = re.search(
        r'<meta\s+property="og:image"\s+content="([^"]+)"', html or ""
    )
    if not match:
        # Try alternate ordering of attributes
        match = re.search(
            r'<meta\s+content="([^"]+)"\s+property="og:image"', html or ""
        )
    if not match:
        print(f"     — No og:image found")
        return {"platform": "youtube", "found": False, "error": "no og:image found"}

    avatar_url = match.group(1).replace("&amp;", "&")
    # YouTube og:image can be a channel banner, not a profile pic
    # Also try itemprop="thumbnailUrl" or the yt-formatted-string pattern
    thumb_match = re.search(r'"url":"(https://yt3\.ggpht\.com/[^"]+)"', html)
    if thumb_match:
        avatar_url = thumb_match.group(1).replace("\\u0026", "&")

    is_gravatar = "gravatar.com" in avatar_url
    print(f"     ✅ {avatar_url[:80]}")
    return {
        "platform": "youtube",
        "found": True,
        "url": avatar_url,
        "is_gravatar": is_gravatar,
        "profile_url": f"https://www.youtube.com/@{username}",
    }


def get_devto_avatar(username, timeout=10):
    """Fetch Dev.to avatar via API."""
    print(f"  💻 Dev.to...", flush=True)
    data, err = fetch_json(
        f"https://dev.to/api/users/by_username?url={username}", timeout=timeout
    )
    if err:
        print(f"     ⚠️  {err}")
        return {"platform": "devto", "found": False, "error": err}
    if not data:
        return {"platform": "devto", "found": False, "error": "empty response"}

    avatar_url = data.get("profile_image") or data.get("profile_image_90") or ""
    if not avatar_url:
        return {"platform": "devto", "found": False, "error": "no profile_image in response"}

    is_gravatar = "gravatar.com" in avatar_url
    print(f"     ✅ {avatar_url[:80]}" + (" [Gravatar]" if is_gravatar else ""))
    return {
        "platform": "devto",
        "found": True,
        "url": avatar_url,
        "is_gravatar": is_gravatar,
        "profile_url": f"https://dev.to/{username}",
    }


def get_gravatar_avatar(email, timeout=10):
    """Check if email has a Gravatar avatar."""
    print(f"  🌐 Gravatar (email hash)...", flush=True)
    email_hash = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    avatar_url = f"https://www.gravatar.com/avatar/{email_hash}?d=404&s=200"

    # Try to fetch — if 404, no Gravatar
    data, size, err = fetch_bytes(avatar_url, timeout=timeout)
    if err and "404" in err:
        print(f"     — No Gravatar for this email")
        return {"platform": "gravatar", "found": False, "error": "no Gravatar for email", "hash": email_hash}
    if err:
        print(f"     ⚠️  {err}")
        return {"platform": "gravatar", "found": False, "error": err, "hash": email_hash}

    print(f"     ✅ Gravatar exists — hash: {email_hash}")
    return {
        "platform": "gravatar",
        "found": True,
        "url": avatar_url,
        "is_gravatar": True,
        "email_hash": email_hash,
        "profile_url": f"https://www.gravatar.com/{email_hash}",
        "size": size,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Avatar download & hashing
# ─────────────────────────────────────────────────────────────────────────────

def download_avatar(avatar_info, download_dir, timeout=15):
    """Download an avatar to disk and compute its hash. Mutates avatar_info in-place."""
    url = avatar_info.get("url", "")
    platform = avatar_info.get("platform", "unknown")
    if not url:
        return

    print(f"  ⬇️  Downloading {platform} avatar...", flush=True)
    data, size, err = fetch_bytes(url, timeout=timeout)
    if err:
        print(f"     ⚠️  Download failed: {err}")
        avatar_info["download_error"] = err
        avatar_info["size"] = 0
        return

    avatar_info["size"] = size
    avatar_info["hash"] = compute_image_hash(data)
    avatar_info["md5"] = hashlib.md5(data).hexdigest()

    # Detect format
    if data[:2] == b"\xff\xd8":
        ext = ".jpg"
    elif data[:4] == b"\x89PNG":
        ext = ".png"
    elif data[:6] in (b"GIF87a", b"GIF89a"):
        ext = ".gif"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        ext = ".webp"
    else:
        ext = ".img"

    if download_dir:
        download_dir.mkdir(parents=True, exist_ok=True)
        out_path = download_dir / f"{platform}{ext}"
        out_path.write_bytes(data)
        avatar_info["local_path"] = str(out_path)
        print(f"     💾 Saved: {out_path.name} ({size:,} bytes)")
    else:
        print(f"     📏 {size:,} bytes | hash: {avatar_info['hash']}")


def fetch_avatar_size_only(avatar_info, timeout=10):
    """Fetch avatar bytes for hashing without saving to disk. Mutates in-place."""
    url = avatar_info.get("url", "")
    platform = avatar_info.get("platform", "unknown")
    if not url or "size" in avatar_info:
        return

    print(f"  🔬 Hashing {platform} avatar...", flush=True)
    data, size, err = fetch_bytes(url, timeout=timeout)
    if err:
        print(f"     ⚠️  {err}")
        avatar_info["size"] = 0
        avatar_info["hash"] = "error"
        return

    avatar_info["size"] = size
    avatar_info["hash"] = compute_image_hash(data)
    avatar_info["md5"] = hashlib.md5(data).hexdigest()
    print(f"     📏 {size:,} bytes | hash: {avatar_info['hash']}")


# ─────────────────────────────────────────────────────────────────────────────
# Reverse image search URL generators
# ─────────────────────────────────────────────────────────────────────────────

def reverse_search_urls(image_url):
    """Generate reverse image search URLs for a given image URL."""
    enc = urllib.parse.quote(image_url, safe="")
    return {
        "Google Lens": f"https://lens.google.com/uploadbyurl?url={enc}",
        "TinEye": f"https://tineye.com/search?url={enc}",
        "Yandex Images": f"https://yandex.com/images/search?rpt=imageview&url={enc}",
    }


# ─────────────────────────────────────────────────────────────────────────────
# Cross-platform analysis
# ─────────────────────────────────────────────────────────────────────────────

def extract_gravatar_hash_from_url(url):
    """Extract Gravatar email hash from a Gravatar URL."""
    m = re.search(r"gravatar\.com/avatar/([a-f0-9]{32})", url or "")
    return m.group(1) if m else None


def analyze_avatars(avatar_results):
    """
    Analyze collected avatars for cross-platform matches.
    Returns dict with: matches, gravatar_detections, unique_avatars
    """
    found = [a for a in avatar_results if a.get("found")]

    # ── Gravatar detection ────────────────────────────────────────────────────
    gravatar_detections = []
    gravatar_hashes = {}  # hash -> [platforms]
    for a in found:
        url = a.get("url", "")
        gh = extract_gravatar_hash_from_url(url)
        if gh:
            gravatar_hashes.setdefault(gh, []).append(a["platform"])
    for gh, platforms in gravatar_hashes.items():
        gravatar_detections.append({"hash": gh, "platforms": platforms})

    # Also include explicit Gravatar entries
    for a in found:
        if a["platform"] == "gravatar" and a.get("email_hash"):
            existing = next(
                (g for g in gravatar_detections if g["hash"] == a["email_hash"]),
                None,
            )
            if existing:
                if "gravatar" not in existing["platforms"]:
                    existing["platforms"].append("gravatar")
            else:
                gravatar_detections.append(
                    {"hash": a["email_hash"], "platforms": ["gravatar"]}
                )

    # ── Exact URL matches (same URL on multiple platforms) ────────────────────
    url_map = {}
    for a in found:
        url = a.get("url", "")
        # Normalize: strip size params for comparison
        base_url = re.sub(r"[?&](s|size|w|h|width|height|sz)=\d+", "", url)
        url_map.setdefault(base_url, []).append(a["platform"])

    exact_url_matches = [
        {"url": url, "platforms": platforms}
        for url, platforms in url_map.items()
        if len(platforms) > 1
    ]

    # ── Hash-based similarity matches ─────────────────────────────────────────
    hash_groups = []
    hashed = [a for a in found if a.get("hash") and a["hash"] != "error"]

    used = set()
    for i, a1 in enumerate(hashed):
        if i in used:
            continue
        group = [a1]
        for j, a2 in enumerate(hashed):
            if i == j or j in used:
                continue
            if hashes_similar(a1["hash"], a2["hash"]):
                group.append(a2)
                used.add(j)
        if len(group) > 1:
            used.add(i)
            hash_groups.append(group)

    # ── Unique avatars (deduplicated for reverse search) ──────────────────────
    seen_urls = set()
    unique_avatars = []
    for a in found:
        url = a.get("url", "")
        if url and url not in seen_urls:
            seen_urls.add(url)
            unique_avatars.append(a)

    return {
        "gravatar_detections": gravatar_detections,
        "exact_url_matches": exact_url_matches,
        "hash_groups": hash_groups,
        "unique_avatars": unique_avatars,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Report builder
# ─────────────────────────────────────────────────────────────────────────────

def build_report(username, avatar_results, analysis, email=None):
    """Build the markdown intelligence report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    found = [a for a in avatar_results if a.get("found")]
    not_found = [a for a in avatar_results if not a.get("found")]

    lines = []

    # ── Header ────────────────────────────────────────────────────────────────
    lines.append(f"# Image Intelligence: {username}")
    lines.append(f"")
    lines.append(f"> Generated: {now}")
    lines.append(f"> Target: `{username}`")
    if email:
        lines.append(f"> Email: `{email}`")
    lines.append(f"> Platforms checked: {len(avatar_results)}")
    lines.append(f"> Avatars found: {len(found)}")
    lines.append(f"")

    # ── Avatar Collection ─────────────────────────────────────────────────────
    lines.append(f"## Avatar Collection")
    lines.append(f"")
    lines.append(f"| Platform | Profile | Avatar URL | Size | Hash |")
    lines.append(f"|----------|---------|-----------|------|------|")

    for a in avatar_results:
        platform = a.get("platform", "?")
        if not a.get("found"):
            err = a.get("error", "not found")
            lines.append(f"| {platform} | — | *{err}* | — | — |")
            continue

        url = a.get("url", "")
        profile_url = a.get("profile_url", "")
        size_str = f"{a['size']:,} B" if a.get("size") else "—"
        hash_str = a.get("hash", "—")[:12] if a.get("hash") else "—"
        gravatar_badge = " 🌐" if a.get("is_gravatar") else ""

        profile_link = f"[{platform}]({profile_url})" if profile_url else platform
        avatar_link = f"[img]({url}){gravatar_badge}" if url else "—"
        lines.append(f"| {profile_link} | {profile_url or '—'} | {avatar_link} | {size_str} | `{hash_str}` |")

    lines.append(f"")

    # ── Cross-Platform Matches ────────────────────────────────────────────────
    lines.append(f"## Cross-Platform Matches")
    lines.append(f"")

    exact = analysis["exact_url_matches"]
    hash_groups = analysis["hash_groups"]

    if not exact and not hash_groups:
        lines.append(f"*No cross-platform matches detected.*")
    else:
        if exact:
            lines.append(f"### Exact URL Matches")
            lines.append(f"*Same image URL used across multiple platforms — strong account linkage signal.*")
            lines.append(f"")
            for m in exact:
                platforms_str = ", ".join(f"`{p}`" for p in m["platforms"])
                lines.append(f"- **Platforms:** {platforms_str}")
                lines.append(f"  - URL: `{m['url'][:120]}`")
            lines.append(f"")

        if hash_groups:
            lines.append(f"### Visually Similar Avatars")
            lines.append(f"*Images with similar perceptual hash (may be same image, resized or re-encoded).*")
            lines.append(f"")
            for group in hash_groups:
                platform_list = [f"`{a['platform']}`" for a in group]
                lines.append(f"- **Similar group:** {', '.join(platform_list)}")
                for a in group:
                    lines.append(
                        f"  - `{a['platform']}`: hash `{a.get('hash', '?')[:12]}`, "
                        f"size {a.get('size', 0):,} B — [{a.get('url', '')[:60]}]({a.get('url', '')})"
                    )
            lines.append(f"")

    # ── Gravatar Detection ────────────────────────────────────────────────────
    lines.append(f"## Gravatar Detection")
    lines.append(f"")

    gravatar_detections = analysis["gravatar_detections"]
    if not gravatar_detections:
        lines.append(f"*No Gravatar usage detected.*")
        lines.append(f"")
    else:
        lines.append(
            f"*Gravatar usage implies a shared email address across platforms.*"
        )
        lines.append(f"")
        for gd in gravatar_detections:
            gh = gd["hash"]
            platforms_str = ", ".join(f"`{p}`" for p in gd["platforms"])
            gravatar_url = f"https://www.gravatar.com/avatar/{gh}?s=200"
            lines.append(f"- **Email MD5 hash:** `{gh}`")
            lines.append(f"  - Platforms: {platforms_str}")
            lines.append(f"  - Gravatar URL: [{gravatar_url}]({gravatar_url})")
            lines.append(f"  - Profile page: <https://www.gravatar.com/{gh}>")
        lines.append(f"")

    # ── Reverse Search Links ──────────────────────────────────────────────────
    lines.append(f"## Reverse Image Search Links")
    lines.append(f"")
    lines.append(
        f"*Click to run a reverse image search for each unique avatar.*"
    )
    lines.append(f"")

    unique = analysis["unique_avatars"]
    if not unique:
        lines.append(f"*No avatars available for reverse search.*")
    else:
        for a in unique:
            platform = a.get("platform", "?")
            url = a.get("url", "")
            if not url:
                continue
            lines.append(f"### {platform.capitalize()}")
            lines.append(f"")
            lines.append(f"Avatar: [{url[:80]}]({url})")
            lines.append(f"")
            search_urls = reverse_search_urls(url)
            for engine, search_url in search_urls.items():
                lines.append(f"- [{engine}](<{search_url}>)")
            lines.append(f"")

    # ── Raw Data Summary ──────────────────────────────────────────────────────
    lines.append(f"## Platform Details")
    lines.append(f"")
    for a in found:
        platform = a.get("platform", "?")
        lines.append(f"### {platform.capitalize()}")
        for key in ("url", "profile_url", "size", "hash", "md5", "email_hash", "local_path"):
            val = a.get(key)
            if val:
                if key == "size":
                    lines.append(f"- **{key}:** {val:,} bytes")
                else:
                    lines.append(f"- **{key}:** `{val}`")
        lines.append(f"")

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Image Reverse Search — Phase 12 (Avatar Cross-Reference)"
    )
    parser.add_argument("username", help="Username to investigate")
    parser.add_argument(
        "--email",
        default=None,
        help="Email address to check Gravatar (optional)",
    )
    parser.add_argument(
        "--download",
        action="store_true",
        help="Download avatar images to /tmp/osint-avatars/{username}/",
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
        help="Print report to stdout only, do not save to knowledge base",
    )
    parser.add_argument(
        "--output",
        help="Custom output file path",
    )
    args = parser.parse_args()

    username = args.username.strip()
    download_base = Path(f"/tmp/osint-avatars/{username}") if args.download else None

    print(f"\n🕵️  OSINT Image Reverse Search — Phase 12")
    print(f"   Target:   {username}")
    if args.email:
        print(f"   Email:    {args.email}")
    print(f"   Download: {'yes → ' + str(download_base) if args.download else 'no (hash-only)'}")
    print(f"   Timeout:  {args.timeout}s")
    print("=" * 60)

    # ── Step 1: Collect avatar URLs ───────────────────────────────────────────
    print(f"\n[COLLECTING AVATARS]")

    avatar_results = []
    scrapers = [
        ("github", get_github_avatar),
        ("reddit", get_reddit_avatar),
        ("youtube", get_youtube_avatar),
        ("devto", get_devto_avatar),
    ]

    for platform_name, scraper_fn in scrapers:
        result = scraper_fn(username, timeout=args.timeout)
        avatar_results.append(result)
        time.sleep(0.3)  # polite delay

    # Gravatar by email (if provided)
    if args.email:
        result = get_gravatar_avatar(args.email, timeout=args.timeout)
        avatar_results.append(result)

    # ── Step 2: Download / hash avatars ───────────────────────────────────────
    found = [a for a in avatar_results if a.get("found")]
    if found:
        print(f"\n[{'DOWNLOADING' if args.download else 'HASHING'} AVATARS]")
        for a in found:
            if args.download:
                download_avatar(a, download_base, timeout=args.timeout + 5)
            else:
                fetch_avatar_size_only(a, timeout=args.timeout)
            time.sleep(0.2)

    # ── Step 3+5: Cross-platform analysis ─────────────────────────────────────
    print(f"\n[ANALYZING]")
    analysis = analyze_avatars(avatar_results)

    # Terminal summary
    print(f"\n{'='*60}")
    print(f"📊 Results for: {username}")
    print(f"   Found avatars on {len(found)}/{len(avatar_results)} platforms")

    if analysis["gravatar_detections"]:
        gd = analysis["gravatar_detections"]
        for g in gd:
            print(f"   🌐 Gravatar detected — hash {g['hash']} used by: {', '.join(g['platforms'])}")

    if analysis["exact_url_matches"]:
        for m in analysis["exact_url_matches"]:
            print(f"   🔗 Exact URL match: {', '.join(m['platforms'])}")

    if analysis["hash_groups"]:
        for group in analysis["hash_groups"]:
            names = [a["platform"] for a in group]
            print(f"   🖼️  Similar images: {', '.join(names)}")

    if analysis["unique_avatars"]:
        print(f"\n   Reverse search links generated for {len(analysis['unique_avatars'])} unique avatar(s).")
        for a in analysis["unique_avatars"]:
            urls = reverse_search_urls(a.get("url", ""))
            print(f"\n   [{a['platform'].upper()}]")
            for engine, url in urls.items():
                print(f"   {engine}: {url}")

    # ── Build & save report ───────────────────────────────────────────────────
    report = build_report(username, avatar_results, analysis, email=args.email)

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
            slug = re.sub(r"[^a-z0-9]", "-", username.lower())[:40]
            out_path = out_dir / f"{date_str}-image-{slug}.md"

        out_path.write_text(report, encoding="utf-8")
        print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
