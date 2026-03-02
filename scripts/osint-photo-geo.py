#!/usr/bin/env python3
"""
osint-photo-geo.py — GeoGuessr-style photo geolocation for OSINT

Layers:
  1. EXIF fast path (GPS metadata → exact coordinates)
  2. Full EXIF dump (device, timestamp, software fingerprint)
  3. Vision AI geo-reasoning (Claude → top country/region candidates)
  4. Landmark pivot (Brave Search dork on detected landmarks)
  5. Nominatim reverse geocode (lat/lon → address, country, timezone)
  6. Report generation (Markdown with map links + evidence chain)

Usage:
  python3 osint-photo-geo.py photo.jpg
  python3 osint-photo-geo.py https://example.com/photo.jpg
  python3 osint-photo-geo.py photo.jpg --no-vision      # EXIF only
  python3 osint-photo-geo.py photo.jpg --output report.md
  python3 osint-photo-geo.py --batch /path/to/folder/   # all images in folder

Requires:
  - pillow, piexif (pip install pillow piexif)
  - ANTHROPIC_API_KEY (for vision layer)
  - BRAVE_API_KEY or skills/osint/config.json (for landmark pivot)
"""

import sys
import os
import json
import base64
import urllib.request
import urllib.parse
import math
import re
import time
import glob
from datetime import datetime
from pathlib import Path

# ── Config ─────────────────────────────────────────────────────────────────

SCRIPT_DIR = Path(__file__).parent
CONFIG_FILE = SCRIPT_DIR.parent / "config.json"
OSINT_DIR = Path.home() / ".openclaw" / "workspace" / "skills" / "osint"

SUPPORTED_EXTS = {'.jpg', '.jpeg', '.png', '.tiff', '.tif', '.webp', '.heic', '.heif'}

GEO_REASONING_PROMPT = """You are a world-class geolocation expert analyzing a photograph.
Apply systematic reasoning like a GeoGuessr champion. Work through each category carefully.

**CATEGORY ANALYSIS:**

1. VEGETATION: Tree/plant species, leaf state (on/off/dry), grass color (green/yellow/brown), crops visible, biome indicators (tropical, temperate, boreal, arid, mediterranean)

2. TERRAIN: Topography (flat, rolling, mountainous), geology/rock type, drainage, elevation hints, coastal vs inland

3. BUILT ENVIRONMENT: Architecture style and era, construction materials (brick/concrete/wood/adobe), utility infrastructure (wooden poles, concrete, underground), road/pavement type, fence craft

4. TRANSPORTATION: Road surface quality, lane markings (yellow center → North America; white → EU/Asia), signage style and colors, vehicles visible (make/model/driving side), license plate shape and color

5. LANGUAGE & SCRIPT: Any text visible on signs, logos, graffiti, shop fronts, labels — note the script (Latin, Cyrillic, Arabic, CJK, Devanagari, Thai, etc.) and language if identifiable

6. LIGHTING: Sun angle relative to shadows (suggests latitude range and time of day/season)

7. META CLUES: Image quality artifacts, aspect ratio, any watermarks, compression style

**OUTPUT FORMAT (use exactly this structure):**

CANDIDATE_1: [Country] — [Region/City if possible] (Confidence: [X]%)
EVIDENCE_1: [comma-separated deciding clues]

CANDIDATE_2: [Country] — [Region] (Confidence: [Y]%)
EVIDENCE_2: [clues]

CANDIDATE_3: [Country] — [Region] (Confidence: [Z]%)
EVIDENCE_3: [clues]

KEY_CLUE: [Single most diagnostic visual element that narrows it down]
LANDMARK: [Specific landmark name if one is clearly visible, else "none"]
COORD_ESTIMATE: [lat_min,lat_max,lon_min,lon_max or "unknown"]
INDOOR: [yes/no — is this an interior shot with no geographic clues?]
"""


# ── Helpers ────────────────────────────────────────────────────────────────

def log(msg, prefix="📍"):
    print(f"{prefix} {msg}", file=sys.stderr)


def get_config():
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE) as f:
            return json.load(f)
    return {}


def get_brave_key():
    key = os.environ.get("BRAVE_API_KEY")
    if key:
        return key
    cfg = get_config()
    return cfg.get("brave_api_key", "")


def get_anthropic_key():
    key = os.environ.get("ANTHROPIC_API_KEY")
    if key:
        return key
    # Try openclaw config
    oc_cfg = Path.home() / ".openclaw" / "config.json"
    if oc_cfg.exists():
        try:
            with open(oc_cfg) as f:
                cfg = json.load(f)
            # navigate nested structure
            providers = cfg.get("providers", {})
            for pname, pval in providers.items():
                if "anthropic" in pname.lower():
                    if isinstance(pval, dict):
                        k = pval.get("apiKey") or pval.get("api_key")
                        if k:
                            return k
        except Exception:
            pass
    return ""


# ── Layer 1 & 2: EXIF ─────────────────────────────────────────────────────

def dms_to_decimal(dms_tuple, ref):
    """Convert GPS DMS tuple from piexif to decimal degrees."""
    try:
        deg = dms_tuple[0][0] / dms_tuple[0][1]
        mn = dms_tuple[1][0] / dms_tuple[1][1]
        sec = dms_tuple[2][0] / dms_tuple[2][1]
        decimal = deg + mn / 60 + sec / 3600
        if ref in ('S', 'W'):
            decimal = -decimal
        return round(decimal, 7)
    except (ZeroDivisionError, TypeError, IndexError):
        return None


def extract_exif(image_path):
    """Extract all EXIF data from image. Returns dict with gps, device, datetime, etc."""
    result = {
        "gps": None,        # (lat, lon, alt) or None
        "gps_raw": None,    # raw string
        "device": None,
        "datetime": None,
        "software": None,
        "image_size": None,
        "orientation": None,
        "error": None,
    }

    try:
        from PIL import Image
        import piexif

        img = Image.open(image_path)
        result["image_size"] = f"{img.width}×{img.height}"

        exif_bytes = img.info.get("exif", b"")
        if not exif_bytes:
            result["error"] = "No EXIF data found"
            return result

        exif = piexif.load(exif_bytes)

        # GPS
        gps = exif.get("GPS", {})
        lat_dms = gps.get(piexif.GPSIFD.GPSLatitude)
        lat_ref = gps.get(piexif.GPSIFD.GPSLatitudeRef, b"N")
        lon_dms = gps.get(piexif.GPSIFD.GPSLongitude)
        lon_ref = gps.get(piexif.GPSIFD.GPSLongitudeRef, b"E")
        alt_rat = gps.get(piexif.GPSIFD.GPSAltitude)

        if isinstance(lat_ref, bytes):
            lat_ref = lat_ref.decode("ascii", errors="replace").strip("\x00")
        if isinstance(lon_ref, bytes):
            lon_ref = lon_ref.decode("ascii", errors="replace").strip("\x00")

        if lat_dms and lon_dms:
            lat = dms_to_decimal(lat_dms, lat_ref)
            lon = dms_to_decimal(lon_dms, lon_ref)
            alt = None
            if alt_rat:
                try:
                    alt = round(alt_rat[0] / alt_rat[1], 1)
                except (ZeroDivisionError, TypeError):
                    pass
            if lat is not None and lon is not None:
                result["gps"] = (lat, lon, alt)
                result["gps_raw"] = f"{lat}°{'N' if lat >= 0 else 'S'}, {abs(lon)}°{'E' if lon >= 0 else 'W'}"

        # Device info (0th IFD)
        ifd0 = exif.get("0th", {})
        make = ifd0.get(piexif.ImageIFD.Make, b"")
        model_tag = ifd0.get(piexif.ImageIFD.Model, b"")
        software = ifd0.get(piexif.ImageIFD.Software, b"")

        def decode_bytes(b):
            if isinstance(b, bytes):
                return b.decode("utf-8", errors="replace").strip("\x00").strip()
            return str(b)

        make_str = decode_bytes(make)
        model_str = decode_bytes(model_tag)
        if make_str or model_str:
            result["device"] = f"{make_str} {model_str}".strip()

        if software:
            result["software"] = decode_bytes(software)

        # DateTime (Exif IFD)
        exif_ifd = exif.get("Exif", {})
        dt_orig = exif_ifd.get(piexif.ExifIFD.DateTimeOriginal, b"")
        if dt_orig:
            result["datetime"] = decode_bytes(dt_orig)
        elif ifd0.get(piexif.ImageIFD.DateTime):
            result["datetime"] = decode_bytes(ifd0[piexif.ImageIFD.DateTime])

        # Orientation
        orient = ifd0.get(piexif.ImageIFD.Orientation)
        if orient:
            result["orientation"] = orient

    except ImportError as e:
        result["error"] = f"Missing dependency: {e}. Run: pip3 install pillow piexif"
    except Exception as e:
        result["error"] = f"EXIF extraction error: {e}"

    return result


# ── Layer 3: Vision AI ─────────────────────────────────────────────────────

def analyze_image_with_claude(image_path_or_url, api_key):
    """Send image to Claude for geo-reasoning. Returns structured analysis string."""
    if not api_key:
        return None, "No Anthropic API key found"

    try:
        import urllib.request
        import json

        # Build the image content block
        if image_path_or_url.startswith("http://") or image_path_or_url.startswith("https://"):
            # URL-based
            image_block = {
                "type": "image",
                "source": {
                    "type": "url",
                    "url": image_path_or_url,
                }
            }
        else:
            # File-based — base64 encode
            with open(image_path_or_url, "rb") as f:
                image_data = base64.b64encode(f.read()).decode("utf-8")

            # Detect media type
            ext = Path(image_path_or_url).suffix.lower()
            mime_map = {
                ".jpg": "image/jpeg",
                ".jpeg": "image/jpeg",
                ".png": "image/png",
                ".gif": "image/gif",
                ".webp": "image/webp",
            }
            media_type = mime_map.get(ext, "image/jpeg")

            image_block = {
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": media_type,
                    "data": image_data,
                }
            }

        payload = {
            "model": "claude-sonnet-4-6",
            "max_tokens": 1024,
            "messages": [{
                "role": "user",
                "content": [
                    image_block,
                    {"type": "text", "text": GEO_REASONING_PROMPT}
                ]
            }]
        }

        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=req_data,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            method="POST",
        )

        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read())

        text = data["content"][0]["text"]
        return text, None

    except Exception as e:
        return None, f"Vision API error: {e}"


def parse_vision_response(text):
    """Parse structured vision response into dict."""
    result = {
        "candidates": [],
        "key_clue": None,
        "landmark": None,
        "coord_estimate": None,
        "indoor": False,
        "raw": text,
    }

    if not text:
        return result

    lines = text.splitlines()
    for line in lines:
        line = line.strip()
        if line.startswith("CANDIDATE_"):
            match = re.match(r'CANDIDATE_\d+:\s*(.+?)\s*\(Confidence:\s*(\d+)%\)', line)
            if match:
                result["candidates"].append({
                    "location": match.group(1).strip(),
                    "confidence": int(match.group(2)),
                    "evidence": [],
                })
        elif line.startswith("EVIDENCE_"):
            match = re.match(r'EVIDENCE_\d+:\s*(.+)', line)
            if match and result["candidates"]:
                result["candidates"][-1]["evidence"] = [e.strip() for e in match.group(1).split(",")]
        elif line.startswith("KEY_CLUE:"):
            result["key_clue"] = line.replace("KEY_CLUE:", "").strip()
        elif line.startswith("LANDMARK:"):
            val = line.replace("LANDMARK:", "").strip()
            if val.lower() != "none":
                result["landmark"] = val
        elif line.startswith("COORD_ESTIMATE:"):
            val = line.replace("COORD_ESTIMATE:", "").strip()
            if val.lower() != "unknown":
                result["coord_estimate"] = val
        elif line.startswith("INDOOR:"):
            val = line.replace("INDOOR:", "").strip().lower()
            result["indoor"] = val == "yes"

    return result


# ── Layer 4: Landmark Pivot ────────────────────────────────────────────────

def brave_search(query, api_key, count=5):
    """Run a Brave search and return list of results."""
    if not api_key:
        return []
    try:
        params = urllib.parse.urlencode({"q": query, "count": count})
        url = f"https://api.search.brave.com/res/v1/web/search?{params}"
        req = urllib.request.Request(url, headers={
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
            "X-Subscription-Token": api_key,
        })
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
        results = data.get("web", {}).get("results", [])
        return [{"title": r.get("title", ""), "url": r.get("url", ""), "snippet": r.get("description", "")} for r in results]
    except Exception:
        return []


def landmark_pivot(landmark_name, brave_key):
    """Search for landmark coordinates via Brave."""
    if not landmark_name or not brave_key:
        return None

    log(f"Pivoting on landmark: {landmark_name}", "🏛️")
    query = f'"{landmark_name}" coordinates latitude longitude location'
    results = brave_search(query, brave_key, count=5)

    # Also try Wikipedia API directly
    wiki_data = None
    try:
        wiki_title = urllib.parse.quote(landmark_name.replace(" ", "_"))
        url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{wiki_title}"
        req = urllib.request.Request(url, headers={"User-Agent": "OSINT-Photo-Geo/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            wiki_data = json.loads(resp.read())
    except Exception:
        pass

    pivot_result = {
        "landmark": landmark_name,
        "brave_results": results[:3],
        "wikipedia": None,
        "coordinates": None,
    }

    if wiki_data:
        coord = wiki_data.get("coordinates")
        extract = wiki_data.get("extract", "")
        pivot_result["wikipedia"] = {
            "title": wiki_data.get("title", ""),
            "description": wiki_data.get("description", ""),
            "extract": extract[:300] if extract else "",
            "url": wiki_data.get("content_urls", {}).get("desktop", {}).get("page", ""),
        }
        if coord:
            pivot_result["coordinates"] = (coord.get("lat"), coord.get("lon"))
            log(f"Wikipedia coordinates: {pivot_result['coordinates']}", "✅")

    return pivot_result


# ── Layer 5: Nominatim ─────────────────────────────────────────────────────

def reverse_geocode(lat, lon):
    """Reverse geocode using Nominatim (OpenStreetMap). Returns address dict."""
    try:
        params = urllib.parse.urlencode({
            "lat": lat,
            "lon": lon,
            "format": "json",
            "addressdetails": 1,
            "zoom": 18,
        })
        url = f"https://nominatim.openstreetmap.org/reverse?{params}"
        req = urllib.request.Request(url, headers={"User-Agent": "OSINT-Photo-Geo/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())

        address = data.get("address", {})
        return {
            "display_name": data.get("display_name", ""),
            "country": address.get("country", ""),
            "country_code": address.get("country_code", "").upper(),
            "state": address.get("state", address.get("province", "")),
            "city": address.get("city", address.get("town", address.get("village", ""))),
            "postcode": address.get("postcode", ""),
            "road": address.get("road", ""),
        }
    except Exception as e:
        return {"error": str(e)}


def get_timezone_estimate(lat, lon):
    """Get timezone from TimeZoneDB-style free API."""
    try:
        # Use timeapi.io (free, no key)
        params = urllib.parse.urlencode({"latitude": lat, "longitude": lon})
        url = f"https://timeapi.io/api/TimeZone/coordinate?{params}"
        req = urllib.request.Request(url, headers={"User-Agent": "OSINT-Photo-Geo/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())
        return data.get("timeZone", "")
    except Exception:
        return ""


# ── Country Flag ───────────────────────────────────────────────────────────

def country_flag(code):
    """Convert 2-letter country code to flag emoji."""
    if not code or len(code) != 2:
        return ""
    return chr(0x1F1E6 + ord(code[0].upper()) - ord('A')) + \
           chr(0x1F1E6 + ord(code[1].upper()) - ord('A'))


# ── Report Generation ──────────────────────────────────────────────────────

def build_report(image_source, exif, vision, landmark_data, geocode, timezone_tz, final_coords):
    """Build markdown report from all layers."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    filename = Path(image_source).name if not image_source.startswith("http") else image_source.split("/")[-1]

    # Determine confidence level
    if exif.get("gps"):
        confidence_label = "HIGH — GPS EXIF confirmed"
        confidence_emoji = "🟢"
    elif landmark_data and landmark_data.get("coordinates"):
        confidence_label = "MEDIUM-HIGH — Landmark Wikipedia confirmed"
        confidence_emoji = "🟡"
    elif vision and vision.get("candidates") and vision["candidates"][0]["confidence"] >= 70:
        confidence_label = f"MEDIUM — Vision AI ({vision['candidates'][0]['confidence']}%)"
        confidence_emoji = "🟡"
    elif vision and vision.get("candidates"):
        confidence_label = f"LOW — Vision AI inference only ({vision['candidates'][0]['confidence']}%)"
        confidence_emoji = "🔴"
    else:
        confidence_label = "UNKNOWN — No location data"
        confidence_emoji = "⚫"

    lines = [
        f"# 📍 Photo Geolocation Report: {filename}",
        f"**Date:** {now}  ",
        f"**Confidence:** {confidence_emoji} {confidence_label}",
        "",
        "---",
        "",
    ]

    # Location summary
    if final_coords:
        lat, lon = final_coords
        flag = country_flag(geocode.get("country_code", "")) if geocode else ""
        country = geocode.get("country", "") if geocode else ""
        city = geocode.get("city", "") if geocode else ""
        state = geocode.get("state", "") if geocode else ""
        display = geocode.get("display_name", "") if geocode else ""

        lines += [
            "## 📌 Location",
            f"- **Coordinates:** `{lat}, {lon}`",
            f"- **Address:** {display}" if display else "",
            f"- **Country:** {country} {flag}" if country else "",
            f"- **Region:** {state}" if state else "",
            f"- **City:** {city}" if city else "",
            f"- **Timezone:** {timezone_tz}" if timezone_tz else "",
            "",
            "## 🗺️ Map Links",
            f"- [Google Maps](https://maps.google.com/?q={lat},{lon})",
            f"- [OpenStreetMap](https://www.openstreetmap.org/?mlat={lat}&mlon={lon}&zoom=15)",
            f"- [Satellite View](https://maps.google.com/?q={lat},{lon}&t=k)",
            "",
        ]
    else:
        lines += [
            "## 📌 Location",
            "- **Coordinates:** Not determined",
            "",
        ]

    # EXIF section
    lines += ["## 📷 EXIF Data", ""]
    if exif.get("gps"):
        lat, lon, alt = exif["gps"]
        lines.append(f"- **GPS:** ✅ `{exif['gps_raw']}`" + (f" (altitude: {alt}m)" if alt else ""))
    else:
        lines.append("- **GPS:** ❌ Not present (stripped or not recorded)")
    if exif.get("device"):
        lines.append(f"- **Device:** {exif['device']}")
    if exif.get("software"):
        lines.append(f"- **Software:** {exif['software']}")
    if exif.get("datetime"):
        lines.append(f"- **Shot at:** {exif['datetime']}")
    if exif.get("image_size"):
        lines.append(f"- **Resolution:** {exif['image_size']}")
    if exif.get("error"):
        lines.append(f"- **EXIF error:** {exif['error']}")
    lines.append("")

    # Vision AI section
    if vision:
        lines += ["## 🤖 Vision AI Analysis", ""]
        if vision.get("indoor"):
            lines.append("⚠️ **Interior shot detected** — geographic clues limited")
            lines.append("")
        if vision.get("candidates"):
            lines.append("**Top candidates:**")
            for i, c in enumerate(vision["candidates"], 1):
                lines.append(f"{i}. **{c['location']}** ({c['confidence']}%)")
                if c.get("evidence"):
                    lines.append(f"   - Evidence: {', '.join(c['evidence'])}")
            lines.append("")
        if vision.get("key_clue"):
            lines.append(f"**🔑 Key deciding clue:** {vision['key_clue']}")
            lines.append("")
        if vision.get("coord_estimate"):
            lines.append(f"**Coordinate estimate:** `{vision['coord_estimate']}`")
            lines.append("")
        if vision.get("landmark"):
            lines.append(f"**Landmark detected:** {vision['landmark']}")
            lines.append("")

    # Landmark section
    if landmark_data:
        lines += ["## 🏛️ Landmark Pivot", ""]
        lines.append(f"**Landmark:** {landmark_data['landmark']}")
        if landmark_data.get("wikipedia"):
            w = landmark_data["wikipedia"]
            lines.append(f"**Wikipedia:** [{w['title']}]({w['url']})")
            if w.get("description"):
                lines.append(f"> {w['description']}")
            if w.get("extract"):
                lines.append(f"> {w['extract'][:200]}...")
            if landmark_data.get("coordinates"):
                lc = landmark_data["coordinates"]
                lines.append(f"**Landmark coords:** `{lc[0]}, {lc[1]}`")
        if landmark_data.get("brave_results"):
            lines.append("")
            lines.append("**Web sources:**")
            for r in landmark_data["brave_results"][:2]:
                lines.append(f"- [{r['title']}]({r['url']})")
        lines.append("")

    # Evidence chain
    lines += ["## 🔗 Evidence Chain", ""]
    chain_items = []
    if exif.get("gps"):
        chain_items.append(f"1. ✅ GPS EXIF → `{exif['gps_raw']}` → Nominatim reverse geocode → confirmed")
    if vision and vision.get("candidates"):
        chain_items.append(f"2. 🤖 Vision AI → Top candidate: {vision['candidates'][0]['location']} ({vision['candidates'][0]['confidence']}%)")
    if landmark_data and landmark_data.get("coordinates"):
        chain_items.append(f"3. 🏛️ Landmark pivot → {landmark_data['landmark']} → Wikipedia coordinates confirmed")
    if geocode and geocode.get("display_name"):
        chain_items.append(f"4. 📍 Nominatim → {geocode['display_name']}")

    if chain_items:
        lines.extend(chain_items)
    else:
        lines.append("- No location signals detected")
    lines.append("")

    # Ethics note
    lines += [
        "---",
        "",
        "*⚠️ Photo geolocation is dual-use. Use responsibly: journalism, fact-checking, personal privacy audits only. Do not use to track or harass individuals.*",
        "",
        f"*Generated by osint-photo-geo.py | James Neural OSINT Suite*",
    ]

    # Filter empty strings
    return "\n".join(line for line in lines if line is not None)


# ── Core Pipeline ──────────────────────────────────────────────────────────

def analyze_photo(image_source, use_vision=True, output_path=None):
    """Run the full photo geolocation pipeline on a single image."""
    log(f"Analyzing: {image_source}", "🔍")

    anthropic_key = get_anthropic_key()
    brave_key = get_brave_key()

    is_url = image_source.startswith("http://") or image_source.startswith("https://")

    # ── Download if URL ──
    local_path = image_source
    temp_file = None
    if is_url:
        log("Downloading image...", "⬇️")
        try:
            ext = Path(urllib.parse.urlparse(image_source).path).suffix or ".jpg"
            temp_file = f"/tmp/osint_photo_geo_temp{ext}"
            req = urllib.request.Request(image_source, headers={"User-Agent": "OSINT-Photo-Geo/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                with open(temp_file, "wb") as f:
                    f.write(resp.read())
            local_path = temp_file
            log("Downloaded OK", "✅")
        except Exception as e:
            log(f"Download failed: {e}", "❌")
            local_path = None

    # ── Layer 1+2: EXIF ──
    log("Extracting EXIF...", "📷")
    exif = {"gps": None, "error": "File not accessible"}
    if local_path:
        exif = extract_exif(local_path)
        if exif.get("gps"):
            log(f"GPS found: {exif['gps_raw']}", "✅")
        else:
            log("No GPS in EXIF", "⚠️")

    # ── Layer 3: Vision AI ──
    vision_parsed = None
    if use_vision and (not exif.get("gps")):  # Skip vision if GPS already found
        if not anthropic_key:
            log("No Anthropic API key — skipping vision layer", "⚠️")
        else:
            log("Running Vision AI geo-reasoning...", "🤖")
            vision_source = image_source if is_url else local_path
            vision_raw, err = analyze_image_with_claude(vision_source, anthropic_key)
            if err:
                log(f"Vision error: {err}", "❌")
            else:
                vision_parsed = parse_vision_response(vision_raw)
                if vision_parsed["candidates"]:
                    top = vision_parsed["candidates"][0]
                    log(f"Top candidate: {top['location']} ({top['confidence']}%)", "✅")
                if vision_parsed["indoor"]:
                    log("Interior shot — limited geo clues", "⚠️")

    elif use_vision and exif.get("gps"):
        log("GPS found — skipping Vision AI (not needed)", "ℹ️")

    # ── Layer 4: Landmark Pivot ──
    landmark_data = None
    if vision_parsed and vision_parsed.get("landmark"):
        landmark_data = landmark_pivot(vision_parsed["landmark"], brave_key)
        time.sleep(1)  # Nominatim rate limit

    # ── Determine final coordinates ──
    final_coords = None
    if exif.get("gps"):
        lat, lon, _ = exif["gps"]
        final_coords = (lat, lon)
    elif landmark_data and landmark_data.get("coordinates"):
        final_coords = landmark_data["coordinates"]

    # ── Layer 5: Nominatim Reverse Geocode ──
    geocode = None
    timezone_tz = None
    if final_coords:
        log(f"Reverse geocoding {final_coords}...", "🌍")
        geocode = reverse_geocode(*final_coords)
        if geocode.get("display_name"):
            log(f"Location: {geocode['display_name'][:80]}", "✅")
        time.sleep(1)  # Nominatim rate limit
        timezone_tz = get_timezone_estimate(*final_coords)
        if timezone_tz:
            log(f"Timezone: {timezone_tz}", "🕐")

    # ── Layer 6: Report ──
    log("Building report...", "📝")
    report = build_report(image_source, exif, vision_parsed, landmark_data, geocode, timezone_tz, final_coords)

    # Output
    if output_path:
        Path(output_path).write_text(report)
        log(f"Report saved: {output_path}", "💾")
    else:
        print(report)

    # Cleanup temp file
    if temp_file and Path(temp_file).exists():
        Path(temp_file).unlink()

    return {
        "image": image_source,
        "final_coords": final_coords,
        "confidence": "HIGH" if exif.get("gps") else ("MEDIUM" if (landmark_data and landmark_data.get("coordinates")) else "LOW"),
        "country": geocode.get("country", "") if geocode else "",
        "city": geocode.get("city", "") if geocode else "",
        "report": report,
    }


def batch_mode(folder_path, output_dir=None, use_vision=True):
    """Process all images in a folder."""
    folder = Path(folder_path)
    images = []
    for ext in SUPPORTED_EXTS:
        images.extend(folder.glob(f"*{ext}"))
        images.extend(folder.glob(f"*{ext.upper()}"))

    if not images:
        log(f"No images found in {folder_path}", "❌")
        return

    log(f"Found {len(images)} images", "📁")
    results = []

    for i, img in enumerate(images, 1):
        log(f"[{i}/{len(images)}] {img.name}", "📸")
        out = None
        if output_dir:
            out = Path(output_dir) / f"{img.stem}_geo.md"
        result = analyze_photo(str(img), use_vision=use_vision, output_path=out)
        results.append(result)
        time.sleep(1)

    # Summary
    print(f"\n# 📍 Batch Geolocation Summary")
    print(f"Processed: {len(results)} images\n")
    for r in results:
        img_name = Path(r["image"]).name
        coords = f"`{r['final_coords'][0]}, {r['final_coords'][1]}`" if r["final_coords"] else "unknown"
        location = f"{r['city']}, {r['country']}".strip(", ") or "unknown"
        print(f"- **{img_name}** → {location} [{r['confidence']}] ({coords})")


# ── CLI ────────────────────────────────────────────────────────────────────

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="osint-photo-geo.py — GeoGuessr-style photo geolocation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python3 osint-photo-geo.py photo.jpg
  python3 osint-photo-geo.py https://example.com/photo.jpg
  python3 osint-photo-geo.py photo.jpg --no-vision --output report.md
  python3 osint-photo-geo.py --batch /path/to/photos/ --output-dir /path/to/reports/
"""
    )

    parser.add_argument("image", nargs="?", help="Image path or URL to analyze")
    parser.add_argument("--no-vision", action="store_true", help="Skip Claude Vision AI layer (EXIF only)")
    parser.add_argument("--output", "-o", help="Save report to file instead of stdout")
    parser.add_argument("--batch", help="Folder path for batch processing")
    parser.add_argument("--output-dir", help="Output directory for batch reports")

    args = parser.parse_args()

    if args.batch:
        batch_mode(args.batch, output_dir=args.output_dir, use_vision=not args.no_vision)
    elif args.image:
        analyze_photo(
            args.image,
            use_vision=not args.no_vision,
            output_path=args.output,
        )
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
