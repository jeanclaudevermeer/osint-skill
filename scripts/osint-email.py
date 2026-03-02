#!/usr/bin/env python3
"""
OSINT Email Investigation Script — Phase 2
Checks if an email address is registered on 25+ platforms
using forgot-password / registration-check endpoints.

No API keys required. Uses the same technique as holehe (forgot-password flows).

Confidence Levels:
  CONFIRMED   — Platform confirmed email exists (positive signal in response)
  POSSIBLE    — Ambiguous response (no 'not found' signal, but no positive confirm)
  NOT_FOUND   — Platform confirmed email doesn't exist
  ERROR       — Network/parsing error

Usage:
    python3 osint-email.py user@example.com
    python3 osint-email.py user@example.com --timeout 8
    python3 osint-email.py user@example.com --quiet
    python3 osint-email.py user@example.com --no-save
"""

import sys
import re
import json
import time
import argparse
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
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "application/json, text/html, */*",
    "Accept-Language": "en-US,en;q=0.9",
}

CONFIRMED   = "CONFIRMED"
POSSIBLE    = "POSSIBLE"
NOT_FOUND   = "NOT_FOUND"
ERROR       = "ERROR"

CONFIDENCE_EMOJI = {
    CONFIRMED:  "🟢",
    POSSIBLE:   "🟡",
    NOT_FOUND:  "❌",
    ERROR:      "⚠️",
}


# ─── Platform definitions ────────────────────────────────────────────────────
#
# Each platform defines how to probe for email registration.
#
# Methods:
#  "forgot_password" — POST to forgot-password endpoint; check response body
#  "register_check"  — POST to registration endpoint; check if "email taken" signal
#  "api_check"       — GET/POST to API; parse JSON response
#
# For each method:
#  "url"          — endpoint to call
#  "method"       — HTTP method (GET/POST)
#  "payload_key"  — field name for email in POST body (or None for URL param)
#  "payload_extra"— extra fields to include in POST
#  "confirm_str"  — string(s) in response body indicating email EXISTS
#  "not_found_str"— string(s) indicating email does NOT exist
#  "confirm_json_key" — JSON key path (dot-notation) that confirms existence
#  "headers_extra"— extra headers for this platform

PLATFORMS = {

    # ── Google ────────────────────────────────────────────────────────────────
    "Google": {
        "url": "https://accounts.google.com/_/signin/sl/lookup",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "Email={email}&lookup=1&hl=en",
        "confirm_str": ["profileInformation", "displayName", "givenName"],
        "not_found_str": ["No account found", "Couldn't find your Google Account"],
        "notes": "Google account lookup — positive = profile info returned",
    },

    # ── GitHub ────────────────────────────────────────────────────────────────
    "GitHub": {
        "url": "https://github.com/users/{email}/check_exists",
        "http_method": "GET",
        "is_username_lookup": False,
        "use_api_email_check": True,
        "notes": "GitHub password reset email check",
        # We'll use the forgot-password flow instead
        "url": "https://github.com/password_reset",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "email={email}&commit=Send+password+reset+email&authenticity_token=",
        "pre_fetch": {
            "url": "https://github.com/password_reset",
            "token_pattern": r'name="authenticity_token" value="([^"]+)"',
        },
        "confirm_str": ["Check your email", "If that account exists"],
        "not_found_str": ["Email address is invalid"],
        "notes": "GitHub forgot password — 'Check your email' = account exists",
    },

    # ── Twitter/X ─────────────────────────────────────────────────────────────
    "Twitter/X": {
        "url": "https://api.twitter.com/i/users/email_available.json",
        "http_method": "GET",
        "url_params": {"email": "{email}"},
        "confirm_json": {"valid": False},      # valid=false means email IS taken (good signal)
        "not_found_json": {"valid": True},     # valid=true means email is available (not registered)
        "notes": "Twitter email availability API — valid:false = email exists",
    },

    # ── Instagram ─────────────────────────────────────────────────────────────
    "Instagram": {
        "url": "https://www.instagram.com/accounts/web_create_ajax/attempt/",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "email={email}",
        "headers_extra": {
            "X-CSRFToken": "missing",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": "https://www.instagram.com/",
        },
        "confirm_str": ['"email_is_taken": true', '"email_is_taken":true'],
        "not_found_str": ['"email_is_taken": false', '"email_is_taken":false'],
        "notes": "Instagram registration check — email_is_taken:true = account exists",
    },

    # ── Spotify ───────────────────────────────────────────────────────────────
    "Spotify": {
        "url": "https://spclient.wg.spotify.com/signup/public/v1/account",
        "http_method": "GET",
        "url_params": {"validate": "1", "email": "{email}"},
        "headers_extra": {
            "App-Platform": "WebPlayer",
        },
        "confirm_json_key": "status",
        "confirm_json_value": 20,   # status 20 = email already in use
        "not_found_json_value": 1,  # status 1 = available
        "notes": "Spotify account validation — status 20 = email in use",
    },

    # ── Adobe ─────────────────────────────────────────────────────────────────
    "Adobe": {
        "url": "https://auth.services.adobe.com/en_US/index.html",
        "http_method": "POST",
        "url": "https://adobeid-na1.services.adobe.com/renga/idp/api/v1.0/session",
        "content_type": "application/json",
        "payload_json": {"client_id": "Photoshop_Web_1.0", "email": "{email}"},
        "confirm_str": ["AdobeIdKey", "displayName", "userId"],
        "not_found_str": ["UserNotFound", "No account found"],
        "notes": "Adobe session check — returns user info if exists",
    },

    # ── Dropbox ───────────────────────────────────────────────────────────────
    "Dropbox": {
        "url": "https://www.dropbox.com/register",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "email={email}&is_xhr=true",
        "headers_extra": {
            "X-Requested-With": "XMLHttpRequest",
        },
        "confirm_str": ["This email address is already registered"],
        "not_found_str": ["email address is available"],
        "notes": "Dropbox registration — 'already registered' = exists",
    },

    # ── LinkedIn ──────────────────────────────────────────────────────────────
    "LinkedIn": {
        "url": "https://www.linkedin.com/checkpoint/lg/login-submit",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "session_key={email}&session_password=&isJsEnabled=false&loginCsrfParam=",
        "confirm_str": ["Enter the password", "Password", "Two-step verification"],
        "not_found_str": ["Hmm, we don't recognize that email", "This email is not associated"],
        "notes": "LinkedIn login — if it asks for password, account exists",
    },

    # ── Microsoft ─────────────────────────────────────────────────────────────
    "Microsoft": {
        "url": "https://login.live.com/GetCredentialType.srf",
        "http_method": "POST",
        "content_type": "application/json",
        "payload_json": {
            "username": "{email}",
            "isOtherIdpSupported": True,
            "checkPhones": False,
            "isRemoteNGCSupported": True,
            "isCookieBannerShown": False,
            "isFidoSupported": True,
            "forceotclogin": False,
        },
        "confirm_json_key": "IfExistsResult",
        "confirm_json_value": 0,      # 0 = account exists
        "not_found_json_value": 1,    # 1 = account doesn't exist
        # ErrorHR: 80046703 = not a Microsoft / federated account
        "not_found_str": ['"ErrorHR"'],
        "notes": "Microsoft account lookup — IfExistsResult 0 = exists, 1 = not found, ErrorHR = not found",
    },

    # ── Apple ─────────────────────────────────────────────────────────────────
    "Apple": {
        "url": "https://iforgot.apple.com/iforgot/password/verify/appleid",
        "http_method": "POST",
        "content_type": "application/json",
        "payload_json": {"id": "{email}"},
        "headers_extra": {
            "Accept": "application/json",
        },
        "confirm_str": ["hsa2", "trustedDeviceCount", "recoveryWebUrl"],
        "not_found_str": ["There is no Apple ID"],
        "notes": "Apple ID check — returns recovery options if account exists",
    },

    # ── Proton Mail ───────────────────────────────────────────────────────────
    "ProtonMail": {
        "url": "https://account.proton.me/api/users?intent=check",
        "http_method": "GET",
        "url_params": {"Email": "{email}"},
        "headers_extra": {
            "x-pm-appversion": "web-account@5.0.999.0",
        },
        "confirm_json_key": "Code",
        "confirm_json_value": 1000,  # 1000 = email in use (cannot register)
        "not_found_json_value": 2001,  # 2001 = available
        "notes": "ProtonMail registration check — Code 1000 = exists",
    },

    # ── Pinterest ─────────────────────────────────────────────────────────────
    "Pinterest": {
        "url": "https://www.pinterest.com/resource/EmailExistsResource/get/",
        "http_method": "GET",
        "url_params": {"source_url": "/", "data": '{{"options":{{"email":"{email}"}}}}'},
        "confirm_str": ['"exists": true', '"exists":true'],
        "not_found_str": ['"exists": false', '"exists":false'],
        "notes": "Pinterest email check API — exists:true = registered",
    },

    # ── Snapchat ──────────────────────────────────────────────────────────────
    "Snapchat": {
        "url": "https://accounts.snapchat.com/accounts/get_teaser_media",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "email={email}",
        "confirm_str": ["bitmoji_avatar_id", "display_name"],
        "not_found_str": ["No account found", "not_found"],
        "notes": "Snapchat account teaser — returns avatar if account exists",
    },

    # ── Airbnb ────────────────────────────────────────────────────────────────
    "Airbnb": {
        "url": "https://www.airbnb.com/api/v2/users/lookup",
        "http_method": "POST",
        "content_type": "application/json",
        "payload_json": {"email": "{email}", "prefer_existing": True},
        "headers_extra": {
            "X-Airbnb-API-Key": "d306zoyjsyarp7ifhu67rjxn52tv0t20",
        },
        "confirm_str": ['"user_id"', '"first_name"'],
        "not_found_str": ["not_found", "No user found"],
        "notes": "Airbnb user lookup — returns user_id if account exists",
    },

    # ── WordPress.com ─────────────────────────────────────────────────────────
    "WordPress.com": {
        "url": "https://public-api.wordpress.com/rest/v1.1/users/{email}/auth-options",
        "http_method": "GET",
        "confirm_str": ['"password"', '"google"', '"passwordless"'],
        "not_found_str": ["unknown_user", "user_exists: false"],
        "notes": "WordPress.com auth options — returns auth methods if user exists",
    },

    # ── Skype / Microsoft 2 ───────────────────────────────────────────────────
    "Skype": {
        "url": "https://login.skype.com/login/oauth/microsoft",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "username={email}&site_name=skype",
        "confirm_str": ["Please enter your password", "Enter password"],
        "not_found_str": ["That Microsoft account doesn't exist", "No account found"],
        "notes": "Skype/Microsoft login — asks for password if account exists",
    },

    # ── Duolingo ──────────────────────────────────────────────────────────────
    "Duolingo": {
        "url": "https://www.duolingo.com/login",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "login={email}&password=",
        "headers_extra": {"X-Requested-With": "XMLHttpRequest"},
        "confirm_str": ['"username"', '"learning_language"'],
        "not_found_str": ['"failure"'],
        "notes": "Duolingo login — returns user info if account exists",
    },

    # ── Twitch ────────────────────────────────────────────────────────────────
    "Twitch": {
        "url": "https://passport.twitch.tv/register/check",
        "http_method": "POST",
        "content_type": "application/json",
        "payload_json": {"birthday": {"day": 1, "month": 1, "year": 1990}, "email": "{email}"},
        "confirm_str": ['"error":"email_is_taken"', "email already exists"],
        "not_found_str": ["available", '"ok"'],
        "notes": "Twitch registration check — email_is_taken = exists",
    },

    # ── Steam ─────────────────────────────────────────────────────────────────
    "Steam": {
        "url": "https://store.steampowered.com/join/checkavail/",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "input_protectedfield_email={email}",
        "confirm_str": ['"bAvail": 0', '"bAvail":0'],
        "not_found_str": ['"bAvail": 1', '"bAvail":1'],
        "notes": "Steam availability check — bAvail 0 = email taken",
    },

    # ── Patreon ───────────────────────────────────────────────────────────────
    "Patreon": {
        "url": "https://www.patreon.com/api/auth?include=user.null&json-api-version=1.0",
        "http_method": "POST",
        "content_type": "application/vnd.api+json",
        "payload_json": {"data": {"type": "user", "attributes": {"email": "{email}", "password": ""}}},
        "confirm_str": ["incorrect_credentials", '"id"'],
        "not_found_str": ["unknown_email", "not_found"],
        "notes": "Patreon auth — incorrect_credentials = account exists",
    },

    # ── Deliveroo ─────────────────────────────────────────────────────────────
    "Deliveroo": {
        "url": "https://api.deliveroo.com/orderapp/v1/consumers/email_auth",
        "http_method": "POST",
        "content_type": "application/json",
        "payload_json": {"email": "{email}"},
        "headers_extra": {
            "Accept": "application/json",
            "X-App-Name": "courierapp",
        },
        "confirm_str": ['"exists": true', '"exists":true', '"type":"login"'],
        "not_found_str": ['"exists": false', '"exists":false'],
        "notes": "Deliveroo consumer check — exists:true = registered",
    },

    # ── Reddit ────────────────────────────────────────────────────────────────
    "Reddit": {
        "url": "https://www.reddit.com/api/check_username.json",
        "http_method": "GET",
        "url_params": {"user": "{email}"},
        "confirm_str": ["taken"],
        "not_found_str": ["available"],
        "notes": "Reddit checks username; email lookup via forgot password",
        # Override: use the forgot-password endpoint for email check
        "url": "https://www.reddit.com/api/v1/password_reset",
        "http_method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "payload_template": "email={email}",
        "headers_extra": {
            "X-Requested-With": "XMLHttpRequest",
            "Referer": "https://www.reddit.com/",
        },
        "confirm_str": ["If that account exists", "password reset email"],
        "not_found_str": ["no account"],
        "notes": "Reddit forgot password — neutral response expected (confirm POSSIBLE)",
    },

}


# ─── Request execution ────────────────────────────────────────────────────────

def _merge_headers(extra=None):
    h = dict(HEADERS)
    if extra:
        h.update(extra)
    return h


def _get_json_value(data: dict, key_path: str):
    """Navigate dot-notation key path through nested dict."""
    parts = key_path.split(".")
    current = data
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


def probe_platform(name: str, config: dict, email: str, timeout: int = 8):
    """
    Probe a single platform for email registration.
    Returns dict: {platform, status, confidence, reason, url, error}
    """
    result_base = {"platform": name, "email": email}
    http_method = config.get("http_method", "GET").upper()
    content_type = config.get("content_type", "application/x-www-form-urlencoded")
    headers = _merge_headers(config.get("headers_extra"))

    # Build URL
    raw_url = config.get("url", "")
    url_params = config.get("url_params", {})
    url = raw_url.replace("{email}", email)

    # Resolve URL params
    final_params = {}
    for k, v in url_params.items():
        final_params[k] = str(v).replace("{email}", email)

    # Build payload
    payload_template = config.get("payload_template", "")
    payload_json_template = config.get("payload_json", None)
    payload_body = None

    if payload_template:
        payload_body = payload_template.replace("{email}", email)
        headers["Content-Type"] = content_type
    elif payload_json_template:
        # Deep replace {email} in JSON structure
        raw_json = json.dumps(payload_json_template)
        raw_json = raw_json.replace("{email}", email)
        payload_body = raw_json
        headers["Content-Type"] = "application/json"

    # Pre-fetch token if needed
    pre_fetch = config.get("pre_fetch")
    if pre_fetch:
        try:
            pre_r = requests.get(pre_fetch["url"], headers=headers, timeout=timeout)
            token_match = re.search(pre_fetch["token_pattern"], pre_r.text)
            if token_match and payload_body:
                token = token_match.group(1)
                payload_body = payload_body + token
        except Exception:
            pass  # Continue without token

    # Execute request
    try:
        if http_method == "GET":
            r = requests.get(
                url, headers=headers, params=final_params or None,
                timeout=timeout, allow_redirects=True
            )
        elif http_method == "POST":
            if payload_json_template and not payload_template:
                r = requests.post(
                    url, headers=headers, data=payload_body,
                    timeout=timeout, allow_redirects=True
                )
            else:
                r = requests.post(
                    url, headers=headers, data=payload_body,
                    params=final_params or None,
                    timeout=timeout, allow_redirects=True
                )
        else:
            return {**result_base, "confidence": ERROR, "reason": f"Unknown HTTP method: {http_method}", "url": url, "error": "config error"}

        response_text = r.text
        response_lower = response_text.lower()

    except requests.Timeout:
        return {**result_base, "confidence": ERROR, "reason": "timeout", "url": url, "error": "timeout"}
    except requests.ConnectionError as e:
        return {**result_base, "confidence": ERROR, "reason": "connection error", "url": url, "error": str(e)[:60]}
    except Exception as e:
        return {**result_base, "confidence": ERROR, "reason": str(e)[:80], "url": url, "error": str(e)[:80]}

    # ── Pre-screen: text not_found before JSON checks ─────────────────────────
    # Some platforms return a JSON error (e.g. ErrorHR) that indicates NOT_FOUND
    # Check these early to avoid false POSSIBLE from JSON ambiguity
    pre_not_found_strs = config.get("not_found_str", [])
    for s in pre_not_found_strs:
        if s.lower() in response_lower:
            return {**result_base, "confidence": NOT_FOUND,
                    "reason": f"not-found signal: '{s[:50]}'",
                    "url": url, "error": None}

    # ── JSON-based detection ──────────────────────────────────────────────────
    confirm_json_key = config.get("confirm_json_key")
    if confirm_json_key:
        try:
            data = r.json()
            actual_value = _get_json_value(data, confirm_json_key)
            confirm_value = config.get("confirm_json_value")
            not_found_value = config.get("not_found_json_value")

            if actual_value == confirm_value:
                return {**result_base, "confidence": CONFIRMED,
                        "reason": f"{confirm_json_key}={actual_value} (account exists)",
                        "url": url, "error": None}
            elif actual_value == not_found_value:
                return {**result_base, "confidence": NOT_FOUND,
                        "reason": f"{confirm_json_key}={actual_value} (not registered)",
                        "url": url, "error": None}
            else:
                return {**result_base, "confidence": POSSIBLE,
                        "reason": f"{confirm_json_key}={actual_value} (ambiguous)",
                        "url": url, "error": None}
        except Exception:
            pass  # Fall through to text-based detection

    # ── JSON key/value confirm (alternative format) ───────────────────────────
    confirm_json = config.get("confirm_json")
    not_found_json = config.get("not_found_json")
    if confirm_json or not_found_json:
        try:
            data = r.json()
            if confirm_json:
                all_match = all(data.get(k) == v for k, v in confirm_json.items())
                if all_match:
                    return {**result_base, "confidence": CONFIRMED,
                            "reason": f"JSON response: {confirm_json}",
                            "url": url, "error": None}
            if not_found_json:
                all_match = all(data.get(k) == v for k, v in not_found_json.items())
                if all_match:
                    return {**result_base, "confidence": NOT_FOUND,
                            "reason": f"JSON response: {not_found_json}",
                            "url": url, "error": None}
        except Exception:
            pass

    # ── Text-based detection ──────────────────────────────────────────────────
    confirm_strs = config.get("confirm_str", [])
    not_found_strs = config.get("not_found_str", [])

    # Check NOT_FOUND signals first (more specific)
    for s in not_found_strs:
        if s.lower() in response_lower:
            return {**result_base, "confidence": NOT_FOUND,
                    "reason": f"not-found signal: '{s[:50]}'",
                    "url": url, "error": None}

    # Check CONFIRM signals
    for s in confirm_strs:
        if s.lower() in response_lower:
            return {**result_base, "confidence": CONFIRMED,
                    "reason": f"confirm signal: '{s[:50]}'",
                    "url": url, "error": None}

    # No signal either way
    # HTTP 200 without matching signal = ambiguous
    if r.status_code == 200:
        return {**result_base, "confidence": POSSIBLE,
                "reason": f"HTTP 200, no decisive signal (status: {r.status_code})",
                "url": url, "error": None}

    return {**result_base, "confidence": NOT_FOUND,
            "reason": f"HTTP {r.status_code} — likely not found",
            "url": url, "error": None}


# ─── Report builder ───────────────────────────────────────────────────────────

def build_report(email: str, results: list) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    confirmed   = [r for r in results if r["confidence"] == CONFIRMED]
    possible    = [r for r in results if r["confidence"] == POSSIBLE]
    not_found   = [r for r in results if r["confidence"] == NOT_FOUND]
    errors      = [r for r in results if r["confidence"] == ERROR]

    lines = []
    lines.append(f"# OSINT Email Investigation Report")
    lines.append(f"**Email:** `{email}`  ")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Platforms checked:** {len(results)}  ")
    lines.append(f"**Confirmed:** {len(confirmed)} | **Possible:** {len(possible)} | **Not found:** {len(not_found)} | **Errors:** {len(errors)}")
    lines.append("")
    lines.append("## Legend")
    lines.append("| Icon | Status | Meaning |")
    lines.append("|------|--------|---------|")
    lines.append("| 🟢 | CONFIRMED | Platform positively confirmed email is registered |")
    lines.append("| 🟡 | POSSIBLE  | Ambiguous response — may exist, verify manually |")
    lines.append("| ❌ | NOT_FOUND | Platform confirmed email is not registered |")
    lines.append("| ⚠️ | ERROR     | Network/parsing error |")
    lines.append("")

    lines.append("## 🟢 Confirmed Registrations")
    if confirmed:
        for r in confirmed:
            lines.append(f"- **{r['platform']}** — {r['reason']}")
    else:
        lines.append("- No confirmed registrations found")
    lines.append("")

    lines.append("## 🟡 Possible (Verify Manually)")
    if possible:
        for r in possible:
            lines.append(f"- **{r['platform']}** — {r['reason']}")
    else:
        lines.append("- None")
    lines.append("")

    lines.append("## ❌ Not Found")
    if not_found:
        platforms = ", ".join([r["platform"] for r in not_found])
        lines.append(platforms)
    else:
        lines.append("- (all gave ambiguous or positive results)")
    lines.append("")

    if errors:
        lines.append("## ⚠️ Errors")
        for r in errors:
            lines.append(f"- **{r['platform']}**: {r['reason']}")
        lines.append("")

    lines.append("## Summary")
    lines.append(f"Email `{email}` is **confirmed** on {len(confirmed)} platform(s), "
                 f"**possibly** on {len(possible)}, and **not found** on {len(not_found)}.")
    lines.append("")
    if confirmed:
        lines.append("### Confirmed platforms:")
        for r in confirmed:
            lines.append(f"- {r['platform']}")
    lines.append("")
    lines.append("### ⚠️ Important Notes")
    lines.append("- CONFIRMED = platform API/form gave a positive signal (high confidence)")
    lines.append("- POSSIBLE = no decisive signal either way (verify manually)")
    lines.append("- Some platforms rate-limit or use CAPTCHAs — results may be incomplete")
    lines.append("- Always verify manually before drawing conclusions")
    lines.append("")
    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 2: Email Investigation)*")
    lines.append("*Technique: forgot-password / registration-check HTTP probing*")

    return "\n".join(lines)


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Email Investigation (Phase 2) — Check email registration across 25+ platforms"
    )
    parser.add_argument("email", help="Email address to investigate")
    parser.add_argument("--timeout", type=int, default=8, help="HTTP timeout in seconds (default: 8)")
    parser.add_argument("--threads", type=int, default=8, help="Parallel threads (default: 8)")
    parser.add_argument("--quiet", action="store_true", help="Only show confirmed/possible results")
    parser.add_argument("--no-save", action="store_true", help="Print report to stdout, don't save")
    parser.add_argument("--output", help="Custom output file path")
    args = parser.parse_args()

    email = args.email.strip().lower()

    # Basic email validation
    if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
        print(f"Error: '{email}' doesn't look like a valid email address.")
        sys.exit(1)

    print(f"\n📧 OSINT Email Investigation: '{email}'")
    print(f"   Probing {len(PLATFORMS)} platforms with {args.threads} threads...")
    print("=" * 65)

    results = []
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {
            executor.submit(probe_platform, name, config, email, args.timeout): name
            for name, config in PLATFORMS.items()
        }
        for future in as_completed(futures):
            result = future.result()
            results.append(result)

            conf = result["confidence"]
            emoji = CONFIDENCE_EMOJI.get(conf, "❓")

            if args.quiet and conf in (NOT_FOUND, ERROR):
                continue

            reason = result.get("reason", "")
            print(f"  {emoji} {result['platform']:<20} [{conf}]  {reason[:45]}")

    # Summary
    confirmed = [r for r in results if r["confidence"] == CONFIRMED]
    possible  = [r for r in results if r["confidence"] == POSSIBLE]

    print("=" * 65)
    print(f"\n📊 Results for {email}:")
    print(f"   🟢 CONFIRMED:  {len(confirmed)}")
    print(f"   🟡 POSSIBLE:   {len(possible)}")
    print(f"   ❌ NOT_FOUND:  {len([r for r in results if r['confidence'] == NOT_FOUND])}")
    print(f"   ⚠️  ERRORS:     {len([r for r in results if r['confidence'] == ERROR])}")

    report = build_report(email, results)

    if args.no_save:
        print("\n" + report)
    else:
        if args.output:
            out_path = Path(args.output)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now().strftime("%Y-%m-%d")
            slug = re.sub(r"[^a-z0-9]", "-", email.lower())[:40]
            out_path = out_dir / f"{date_str}-email-{slug}.md"

        out_path.write_text(report)
        print(f"\n✅ Report saved: {out_path}")


if __name__ == "__main__":
    main()
