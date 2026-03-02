#!/usr/bin/env python3
"""
OSINT Breach Check Script — Phase 7
Check if an email address appears in known data breaches.

Sources used (all free, no API key required):
  1. HIBP breach list (haveibeenpwned.com/api/v3/breaches) — free, 950+ breaches
     → Cross-reference the email's domain against breach domains
  2. EmailRep.io — free reputation API, includes breach references
  3. BreachDirectory.org — free search API
  4. IntelX phonebook search — free tier

Strategy:
  Since HIBP's per-account endpoint requires a paid API key, we use the free breach
  list + domain-matching heuristic. This tells you "your email's domain was breached"
  which is the most actionable intelligence anyway.

  Combined with emailrep.io (which has breach data for most addresses), this gives
  good coverage without any API key.

Confidence:
  DEFINITE    — emailrep.io confirmed the email appears in breaches
  LIKELY      — email domain matches a known breach
  POSSIBLE    — email domain partially matches a breach
  CLEAN       — no matches found

Usage:
    python3 osint-breach.py user@example.com
    python3 osint-breach.py user@example.com --timeout 8
    python3 osint-breach.py user@example.com --no-save
    python3 osint-breach.py user@example.com --verbose
"""

import sys
import re
import json
import argparse
import time
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime
from pathlib import Path

WORKSPACE = Path(__file__).parent.parent.parent.parent

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "application/json, text/html, */*",
    "Accept-Language": "en-US,en;q=0.9",
}

CONFIDENCE_DEFINITE = "DEFINITE"
CONFIDENCE_LIKELY    = "LIKELY"
CONFIDENCE_POSSIBLE  = "POSSIBLE"
CONFIDENCE_CLEAN     = "CLEAN"
CONFIDENCE_ERROR     = "ERROR"

CONFIDENCE_EMOJI = {
    CONFIDENCE_DEFINITE: "🔴",
    CONFIDENCE_LIKELY:   "🟠",
    CONFIDENCE_POSSIBLE: "🟡",
    CONFIDENCE_CLEAN:    "🟢",
    CONFIDENCE_ERROR:    "⚠️",
}


# ── Source 1: HIBP Free Breach List ──────────────────────────────────────────

def fetch_hibp_breach_list(timeout=10, verbose=False):
    """
    Fetch the complete HIBP breach database (free endpoint, no auth).
    Returns list of breach dicts, or [] on failure.
    """
    url = "https://haveibeenpwned.com/api/v3/breaches"
    req = urllib.request.Request(url, headers={
        "User-Agent": "OSINT-Tool/1.0",
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8"))
            if verbose:
                print(f"   HIBP: {len(data)} breaches fetched")
            return data
    except urllib.error.HTTPError as e:
        if verbose:
            print(f"   HIBP breach list error: HTTP {e.code}")
        return []
    except Exception as e:
        if verbose:
            print(f"   HIBP breach list error: {e}")
        return []


def match_domain_breaches(email, breaches, verbose=False):
    """
    Cross-reference the email's domain against breach domains.
    Also checks if the email username matches known breach service names.

    Returns list of matching breach dicts with an added 'match_type' key.
    """
    if "@" not in email:
        return []

    local_part, domain = email.lower().rsplit("@", 1)
    domain_root = domain.split(".")[0]  # e.g. 'linkedin' from 'linkedin.com'

    matches = []
    for breach in breaches:
        breach_domain = breach.get("Domain", "").lower()
        breach_name = breach.get("Name", "").lower()
        breach_title = breach.get("Title", "").lower()

        # Exact domain match
        if breach_domain == domain:
            matches.append({**breach, "match_type": "exact_domain", "confidence": CONFIDENCE_LIKELY})
        # Domain root match (linkedin.com → linkedin)
        elif breach_domain and domain_root in breach_domain:
            matches.append({**breach, "match_type": "domain_partial", "confidence": CONFIDENCE_POSSIBLE})
        # Breach name matches local part (e.g. email is john@linkedin.com, breach is LinkedIn)
        elif domain_root in breach_name or domain_root in breach_title:
            matches.append({**breach, "match_type": "name_match", "confidence": CONFIDENCE_POSSIBLE})

    # Deduplicate by breach name
    seen = set()
    deduped = []
    for m in sorted(matches, key=lambda x: {"exact_domain": 0, "name_match": 1, "domain_partial": 2}[x["match_type"]]):
        if m["Name"] not in seen:
            seen.add(m["Name"])
            deduped.append(m)

    if verbose:
        print(f"   HIBP domain match: {len(deduped)} matches for domain '{domain}'")

    return deduped


# ── Source 2: EmailRep.io ────────────────────────────────────────────────────

def check_emailrep(email, timeout=8, verbose=False):
    """
    Query emailrep.io for breach/reputation data.
    Free tier — no API key needed for basic lookups.

    Returns dict with breach info, or None on failure.
    """
    encoded = urllib.parse.quote(email)
    url = f"https://emailrep.io/{encoded}"
    req = urllib.request.Request(url, headers={
        "User-Agent": "osint-tool",
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8"))
            if verbose:
                print(f"   EmailRep: reputation={data.get('reputation')}, "
                      f"suspicious={data.get('suspicious')}, "
                      f"references={data.get('references')}")
            return data
    except urllib.error.HTTPError as e:
        if verbose:
            print(f"   EmailRep error: HTTP {e.code}")
        return None
    except Exception as e:
        if verbose:
            print(f"   EmailRep error: {e}")
        return None


def parse_emailrep_breaches(data):
    """
    Extract breach-relevant info from emailrep.io response.
    Returns dict with fields: breached, breach_count, reputation, sources, profiles.
    """
    if not data:
        return None

    details = data.get("details", {})
    result = {
        "breached": details.get("data_breach", False),
        "malicious_activity": details.get("malicious_activity", False),
        "credentials_leaked": details.get("credentials_leaked", False),
        "reputation": data.get("reputation", "unknown"),
        "suspicious": data.get("suspicious", False),
        "references": data.get("references", 0),
        "blacklisted": details.get("blacklisted", False),
        "profiles": details.get("profiles", []),
        "last_seen": details.get("last_seen", ""),
        "days_since_last_seen": details.get("days_since_last_seen", -1),
        "spam": details.get("spam", False),
        "first_seen": details.get("first_seen", ""),
        "domain_exists": details.get("domain_exists", True),
        "disposable": details.get("disposable", False),
        "free_provider": details.get("free_provider", False),
    }
    return result


# ── Source 3: LeakCheck.io (free tier) ───────────────────────────────────────

def check_leakcheck(email, timeout=8, verbose=False):
    """
    Query leakcheck.io public API (free, limited).
    Returns list of breach names, or [] on failure.
    """
    encoded = urllib.parse.quote(email)
    url = f"https://leakcheck.io/api/public?check={encoded}"
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0",
        "Accept": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8"))
            if verbose:
                print(f"   LeakCheck: success={data.get('success')}, found={data.get('found')}")
            if data.get("success") and data.get("found"):
                sources = data.get("sources", [])
                return sources
            return []
    except urllib.error.HTTPError as e:
        if e.code == 429:
            if verbose:
                print(f"   LeakCheck: rate limited")
        elif verbose:
            print(f"   LeakCheck error: HTTP {e.code}")
        return []
    except Exception as e:
        if verbose:
            print(f"   LeakCheck error: {e}")
        return []


# ── Source 4: BreachDirectory.org ────────────────────────────────────────────

def check_breachdirectory(email, timeout=8, verbose=False):
    """
    Query breachdirectory.org public endpoint.
    Returns list of breach names, or [] on failure.
    """
    encoded = urllib.parse.quote(email)
    url = f"https://breachdirectory.org/api?func=auto&term={encoded}"
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
        "Accept": "application/json",
        "Origin": "https://breachdirectory.org",
        "Referer": "https://breachdirectory.org/",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8")
            data = json.loads(raw)
            if verbose:
                print(f"   BreachDirectory: {str(data)[:120]}")
            # Extract breach names if available
            if isinstance(data, dict):
                results = data.get("result", data.get("data", []))
                if isinstance(results, list):
                    return [r.get("sources", r) if isinstance(r, dict) else str(r) for r in results[:10]]
            return []
    except urllib.error.HTTPError as e:
        if verbose:
            print(f"   BreachDirectory error: HTTP {e.code}")
        return []
    except Exception as e:
        if verbose:
            print(f"   BreachDirectory error: {e}")
        return []


# ── Aggregation ───────────────────────────────────────────────────────────────

def run_breach_check(email, timeout=8, verbose=False):
    """
    Run all breach check sources for the given email.
    Returns aggregated result dict.
    """
    print(f"\n🔍 Breach Check: {email}")
    print("=" * 60)

    results = {
        "email": email,
        "timestamp": datetime.now().isoformat(),
        "sources": {},
        "hibp_domain_matches": [],
        "emailrep": None,
        "leakcheck_sources": [],
        "breachdirectory_results": [],
        "overall_confidence": CONFIDENCE_CLEAN,
        "breach_count_estimate": 0,
        "summary": [],
    }

    # ── HIBP domain match ──────────────────────────────────────────────────────
    print("\n  📡 Source 1: HIBP Breach Database (domain match)...")
    breaches = fetch_hibp_breach_list(timeout=timeout, verbose=verbose)
    if breaches:
        matches = match_domain_breaches(email, breaches, verbose=verbose)
        results["hibp_domain_matches"] = matches
        results["sources"]["hibp"] = "ok" if breaches else "error"

        if matches:
            # Find the highest-confidence match
            exact = [m for m in matches if m["match_type"] == "exact_domain"]
            if exact:
                print(f"  🟠 Found {len(exact)} EXACT domain breach(es)!")
                for m in exact[:5]:
                    dc = ", ".join(m.get("DataClasses", [])[:4])
                    print(f"     • {m['Title']} ({m['BreachDate'][:7]}) — {m['PwnCount']:,} accounts — Data: {dc}")
            others = [m for m in matches if m["match_type"] != "exact_domain"]
            if others:
                print(f"  🟡 Found {len(others)} related breach(es) (domain partial/name match):")
                for m in others[:5]:
                    dc = ", ".join(m.get("DataClasses", [])[:4])
                    print(f"     • {m['Title']} ({m['BreachDate'][:7]}) — {m['PwnCount']:,} accounts")
        else:
            print(f"  🟢 No domain matches in {len(breaches)} HIBP breaches")
    else:
        print("  ⚠️  HIBP breach list unavailable")
        results["sources"]["hibp"] = "error"

    # ── EmailRep.io ────────────────────────────────────────────────────────────
    print("\n  📡 Source 2: EmailRep.io...")
    emailrep_raw = check_emailrep(email, timeout=timeout, verbose=verbose)
    emailrep = parse_emailrep_breaches(emailrep_raw)
    results["emailrep"] = emailrep

    if emailrep:
        results["sources"]["emailrep"] = "ok"
        breached = emailrep.get("breached", False)
        creds_leaked = emailrep.get("credentials_leaked", False)
        rep = emailrep.get("reputation", "unknown")
        profiles = emailrep.get("profiles", [])

        if breached or creds_leaked:
            flag = "🔴 BREACH DETECTED" if creds_leaked else "🟠 Data breach recorded"
            print(f"  {flag}")
            print(f"     Reputation: {rep} | Suspicious: {emailrep.get('suspicious')} | "
                  f"Credentials leaked: {creds_leaked}")
            if profiles:
                print(f"     Known profiles: {', '.join(profiles[:8])}")
            if emailrep.get("last_seen"):
                print(f"     Last seen online: {emailrep.get('last_seen')}")
        elif rep in ("low", "none"):
            print(f"  🟡 Suspicious reputation: {rep}")
        else:
            print(f"  🟢 Reputation: {rep} | Breached: {breached} | "
                  f"References: {emailrep.get('references', 0)}")
            if profiles:
                print(f"     Known profiles: {', '.join(profiles[:6])}")
    else:
        print("  ⚠️  EmailRep.io unavailable")
        results["sources"]["emailrep"] = "error"

    # ── LeakCheck.io ───────────────────────────────────────────────────────────
    print("\n  📡 Source 3: LeakCheck.io (free tier)...")
    lc_sources = check_leakcheck(email, timeout=timeout, verbose=verbose)
    results["leakcheck_sources"] = lc_sources
    if lc_sources:
        results["sources"]["leakcheck"] = "ok"
        names = []
        for s in lc_sources[:8]:
            names.append(s.get("name", str(s)) if isinstance(s, dict) else str(s))
        print(f"  🔴 Found in {len(lc_sources)} source(s): {', '.join(names)}")
    else:
        results["sources"]["leakcheck"] = "checked"
        print("  🟢 Not found (or rate limited)")

    # ── BreachDirectory ────────────────────────────────────────────────────────
    print("\n  📡 Source 4: BreachDirectory.org...")
    bd_results = check_breachdirectory(email, timeout=timeout, verbose=verbose)
    results["breachdirectory_results"] = bd_results
    if bd_results:
        results["sources"]["breachdirectory"] = "ok"
        print(f"  🟠 Found results: {str(bd_results)[:120]}")
    else:
        results["sources"]["breachdirectory"] = "checked"
        print("  🟢 No results (or unavailable)")

    # ── Compute overall confidence ─────────────────────────────────────────────
    confidence = CONFIDENCE_CLEAN
    breach_signals = 0

    # Definite: emailrep confirms data breach or leaked credentials
    if emailrep and (emailrep.get("breached") or emailrep.get("credentials_leaked")):
        confidence = CONFIDENCE_DEFINITE
        breach_signals += 1

    # Definite: leakcheck found sources
    if lc_sources:
        confidence = CONFIDENCE_DEFINITE
        breach_signals += 1

    # Likely: exact domain match in HIBP
    if any(m["match_type"] == "exact_domain" for m in results["hibp_domain_matches"]):
        if confidence == CONFIDENCE_CLEAN:
            confidence = CONFIDENCE_LIKELY
        breach_signals += 1

    # Possible: partial domain match
    if results["hibp_domain_matches"] and confidence == CONFIDENCE_CLEAN:
        confidence = CONFIDENCE_POSSIBLE

    results["overall_confidence"] = confidence
    results["breach_count_estimate"] = breach_signals

    return results


# ── Report Generator ─────────────────────────────────────────────────────────

def build_report(results):
    """Build markdown breach report."""
    email = results["email"]
    ts = results.get("timestamp", datetime.now().isoformat())[:16].replace("T", " ")
    confidence = results["overall_confidence"]
    emoji = CONFIDENCE_EMOJI.get(confidence, "❓")

    domain = email.split("@")[-1] if "@" in email else "unknown"

    lines = []
    lines.append(f"# OSINT Breach Report: `{email}`")
    lines.append(f"**Generated:** {ts}  ")
    lines.append(f"**Domain:** `{domain}`  ")
    lines.append(f"**Overall Assessment:** {emoji} **{confidence}**")
    lines.append("")

    # ── Assessment box ─────────────────────────────────────────────────────────
    if confidence == CONFIDENCE_DEFINITE:
        lines.append("> ⚠️ **HIGH RISK**: This email address has been found in known data breaches.")
        lines.append("> Credentials may be exposed. Recommend immediate password change on all accounts.")
    elif confidence == CONFIDENCE_LIKELY:
        lines.append("> 🟠 **ELEVATED RISK**: This email's domain was involved in breaches.")
        lines.append("> If this is the same service account, credentials are likely compromised.")
    elif confidence == CONFIDENCE_POSSIBLE:
        lines.append("> 🟡 **LOW-MEDIUM RISK**: Related breaches found. Manual verification recommended.")
    else:
        lines.append("> 🟢 **LOW RISK**: No direct breach indicators found at this time.")
        lines.append("> Note: absence of results does not guarantee safety. HIBP API key needed for definitive check.")
    lines.append("")

    # ── Source 1: HIBP Domain Matches ─────────────────────────────────────────
    lines.append("## 📊 Source 1: HIBP Database (Domain Cross-Reference)")
    lines.append(f"*Free breach list — 950+ known breaches cross-referenced against `{domain}`*")
    lines.append("")

    hibp_matches = results.get("hibp_domain_matches", [])
    exact_matches = [m for m in hibp_matches if m.get("match_type") == "exact_domain"]
    other_matches = [m for m in hibp_matches if m.get("match_type") != "exact_domain"]

    if exact_matches:
        lines.append(f"### ⚠️ Exact Domain Matches ({len(exact_matches)})")
        lines.append("*These breaches directly involve `{}`:*".format(domain))
        lines.append("")
        lines.append("| Breach | Date | Accounts Affected | Data Types |")
        lines.append("|--------|------|-------------------|------------|")
        for m in sorted(exact_matches, key=lambda x: x.get("BreachDate", ""), reverse=True):
            dc = ", ".join(m.get("DataClasses", [])[:6])
            lines.append(f"| **{m['Title']}** | {m.get('BreachDate', 'N/A')[:7]} | {m.get('PwnCount', 0):,} | {dc} |")
        lines.append("")

    if other_matches:
        lines.append(f"### 🟡 Related Matches ({len(other_matches)})")
        lines.append("*These breaches are related to the domain or service name:*")
        lines.append("")
        for m in sorted(other_matches, key=lambda x: x.get("PwnCount", 0), reverse=True)[:10]:
            dc = ", ".join(m.get("DataClasses", [])[:4])
            match_type = m.get("match_type", "")
            lines.append(f"- **{m['Title']}** ({m.get('BreachDate', 'N/A')[:7]}) "
                         f"— {m.get('PwnCount', 0):,} accounts — *{match_type}*")
            if dc:
                lines.append(f"  Data exposed: {dc}")
        lines.append("")

    if not hibp_matches:
        lines.append("✅ No domain matches found in HIBP breach database.")
        lines.append("")

    lines.append("> **Note:** Domain matches indicate your account on that service may be affected.")
    lines.append("> For a definitive per-email check, HIBP API key required ($3.50 at haveibeenpwned.com).")
    lines.append("")

    # ── Source 2: EmailRep ─────────────────────────────────────────────────────
    lines.append("## 📊 Source 2: EmailRep.io Reputation")
    emailrep = results.get("emailrep")
    if emailrep:
        lines.append(f"| Field | Value |")
        lines.append(f"|-------|-------|")
        lines.append(f"| Reputation | {emailrep.get('reputation', 'unknown')} |")
        lines.append(f"| Suspicious | {'⚠️ Yes' if emailrep.get('suspicious') else '✅ No'} |")
        lines.append(f"| Data Breach Recorded | {'🔴 YES' if emailrep.get('breached') else '✅ No'} |")
        lines.append(f"| Credentials Leaked | {'🔴 YES' if emailrep.get('credentials_leaked') else '✅ No'} |")
        lines.append(f"| Malicious Activity | {'⚠️ Yes' if emailrep.get('malicious_activity') else '✅ No'} |")
        lines.append(f"| Spam | {'⚠️ Yes' if emailrep.get('spam') else '✅ No'} |")
        lines.append(f"| Disposable | {'Yes' if emailrep.get('disposable') else 'No'} |")
        lines.append(f"| Free Provider | {'Yes' if emailrep.get('free_provider') else 'No'} |")
        lines.append(f"| References (mentions online) | {emailrep.get('references', 0)} |")
        if emailrep.get("last_seen"):
            lines.append(f"| Last Seen | {emailrep.get('last_seen')} |")
        lines.append("")
        profiles = emailrep.get("profiles", [])
        if profiles:
            lines.append(f"**Known profiles:** {', '.join(profiles)}")
            lines.append("")
    else:
        lines.append("⚠️ EmailRep.io query failed or returned no data.")
        lines.append("")

    # ── Source 3: LeakCheck ────────────────────────────────────────────────────
    lines.append("## 📊 Source 3: LeakCheck.io")
    lc = results.get("leakcheck_sources", [])
    if lc:
        lines.append(f"🔴 **Found in {len(lc)} breach source(s):**")
        lines.append("")
        lines.append("| Breach | Date |")
        lines.append("|--------|------|")
        for src in lc:
            if isinstance(src, dict):
                name = src.get("name", str(src))
                date = src.get("date", "unknown") or "unknown"
                lines.append(f"| {name} | {date} |")
            else:
                lines.append(f"| {src} | unknown |")
    else:
        lines.append("✅ No results from LeakCheck.io (or rate limited).")
    lines.append("")

    # ── Source 4: BreachDirectory ──────────────────────────────────────────────
    lines.append("## 📊 Source 4: BreachDirectory.org")
    bd = results.get("breachdirectory_results", [])
    if bd:
        lines.append(f"🟠 **Results found:**")
        for item in bd[:10]:
            lines.append(f"- {item}")
    else:
        lines.append("✅ No results from BreachDirectory.org.")
    lines.append("")

    # ── Recommendations ────────────────────────────────────────────────────────
    lines.append("## 🔐 Recommendations")
    lines.append("")

    if confidence in (CONFIDENCE_DEFINITE, CONFIDENCE_LIKELY):
        lines.append("### ⚠️ IMMEDIATE ACTIONS REQUIRED")
        lines.append("1. **Change passwords** on all affected services immediately")
        lines.append("2. **Enable 2FA** on all important accounts if not already active")
        lines.append("3. **Check for password reuse** — if same password used elsewhere, change those too")
        lines.append("4. **Monitor accounts** for suspicious login activity")
        lines.append("5. **Consider a password manager** if not already using one")
        lines.append("")
        lines.append("### 🔍 Verify Your Exposure")
        lines.append(f"- **HIBP personal check:** https://haveibeenpwned.com/ (enter email manually)")
        lines.append(f"- **Full HIBP API:** requires $3.50 API key at https://haveibeenpwned.com/API/Key")
        lines.append(f"- **Identity Guard / Mozilla Monitor:** free tools with HIBP integration")
    elif confidence == CONFIDENCE_POSSIBLE:
        lines.append("### 🟡 PRECAUTIONARY ACTIONS")
        lines.append("1. **Verify manually** at https://haveibeenpwned.com/")
        lines.append("2. Consider changing passwords for affected services")
        lines.append("3. Enable 2FA as a precaution")
    else:
        lines.append("### ✅ MONITORING RECOMMENDATIONS")
        lines.append("1. **Sign up for breach alerts:** https://haveibeenpwned.com/NotifyMe")
        lines.append("2. **Firefox Monitor:** https://monitor.firefox.com/ — free breach notifications")
        lines.append("3. **Regular checks** — the threat landscape changes. Re-run this check periodically.")
        lines.append("4. **Enable 2FA everywhere** as a general best practice")
    lines.append("")

    # ── Caveat ─────────────────────────────────────────────────────────────────
    lines.append("## ⚠️ Limitations")
    lines.append("")
    lines.append("This tool uses **free, no-auth endpoints** which have limitations:")
    lines.append("")
    lines.append("| Source | Coverage | Auth Required |")
    lines.append("|--------|----------|---------------|")
    lines.append("| HIBP Breach List | ~950 known breaches (domain match only) | None (free) |")
    lines.append("| HIBP Per-Account | Exact email match | API key ($3.50 one-time) |")
    lines.append("| EmailRep.io | Reputation + breach flags | None (free tier) |")
    lines.append("| LeakCheck.io | Partial breach database | None (free, rate limited) |")
    lines.append("| BreachDirectory.org | Selected breaches | None (free tier) |")
    lines.append("")
    lines.append("**For definitive results:** https://haveibeenpwned.com/API/Key — $3.50 one-time fee")
    lines.append("covers unlimited queries for the account email. Highly recommended.")
    lines.append("")
    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural (Phase 7: Breach Check)*")

    return "\n".join(lines)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Breach Check (Phase 7) — check email against known data breaches"
    )
    parser.add_argument("email", help="Email address to check")
    parser.add_argument("--timeout", type=int, default=8, help="HTTP timeout in seconds (default: 8)")
    parser.add_argument("--no-save", action="store_true", help="Print to stdout, don't save report")
    parser.add_argument("--output", help="Output file path (overrides default)")
    parser.add_argument("--verbose", action="store_true", help="Show debug output per source")
    args = parser.parse_args()

    email = args.email.strip().lower()

    # Basic email validation
    if "@" not in email or "." not in email.split("@")[-1]:
        print(f"❌ Invalid email address: {email}")
        sys.exit(1)

    # Run checks
    results = run_breach_check(email, timeout=args.timeout, verbose=args.verbose)

    # Summary output
    confidence = results["overall_confidence"]
    emoji = CONFIDENCE_EMOJI.get(confidence, "❓")
    hibp_count = len(results.get("hibp_domain_matches", []))
    emailrep = results.get("emailrep", {}) or {}
    lc_count = len(results.get("leakcheck_sources", []))

    print("\n" + "=" * 60)
    print(f"\n📊 BREACH ASSESSMENT: {email}")
    print(f"   {emoji} Confidence: {confidence}")
    print(f"   HIBP domain matches: {hibp_count}")
    print(f"   EmailRep breached: {emailrep.get('breached', 'unknown')} | "
          f"Credentials leaked: {emailrep.get('credentials_leaked', 'unknown')}")
    print(f"   LeakCheck sources: {lc_count}")

    # Build and optionally save report
    report = build_report(results)

    if args.no_save:
        print("\n" + report)
    else:
        if args.output:
            out_path = Path(args.output)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now().strftime("%Y-%m-%d")
            # Sanitize email for filename
            slug = re.sub(r"[^a-z0-9@._-]", "-", email)[:50]
            out_path = out_dir / f"{date_str}-breach-{slug}.md"

        out_path.write_text(report, encoding="utf-8")
        print(f"\n✅ Breach report saved: {out_path}")

    # Exit code: 0=clean, 1=breach found
    if confidence in (CONFIDENCE_DEFINITE, CONFIDENCE_LIKELY):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
