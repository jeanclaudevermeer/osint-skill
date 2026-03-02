#!/usr/bin/env python3
"""
OSINT Unified Investigation Tool — combines username + person investigation
===============================================================================
Master script that unifies osint-full.py (username-based) and osint-person.py
(name-based) into a single comprehensive investigation tool.

Usage:
    # Person mode (name-based)
    python3 osint-investigate.py --name "Federico Lubbert" --location "Belgium"
    
    # Username mode (backward compat with osint-full.py)
    python3 osint-investigate.py --username "Feed-dev" --email "user@example.com"
    
    # Combined mode (both name + username)
    python3 osint-investigate.py --name "Federico Lubbert" --username "Feed-dev" \
        --email "user@email.com" --location "Belgium"

Output: skills/osint/output/YYYY-MM-DD-investigate-<slug>.md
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
from concurrent.futures import ThreadPoolExecutor, as_completed

# Workspace paths
WORKSPACE = Path(__file__).parent.parent.parent.parent
SCRIPTS   = Path(__file__).parent
OUTPUT_DIR = Path(__file__).parent.parent / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Import region modules
sys.path.insert(0, str(SCRIPTS))
try:
    from regions import get_region_module, REGISTRY
except ImportError:
    REGISTRY = {}
    def get_region_module(location):
        return None

# ─── Confidence Levels ───────────────────────────────────────────────────────
CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_LOW = "LOW"

# ─── API Keys ─────────────────────────────────────────────────────────────────

def get_brave_api_key():
    """Resolve the Brave Search API key."""
    key = os.environ.get("BRAVE_API_KEY", "").strip()
    if key:
        return key

    # Try OpenClaw config
    openclaw_config = Path.home() / ".openclaw" / "config.json"
    if openclaw_config.exists():
        try:
            cfg = json.loads(openclaw_config.read_text())
            key = cfg.get("plugins", {}).get("brave", {}).get("apiKey", "").strip()
            if key:
                return key
        except (json.JSONDecodeError, OSError):
            pass

    # Try old location
    openclaw_config = Path.home() / ".openclaw" / "openclaw.json"
    if openclaw_config.exists():
        try:
            cfg = json.loads(openclaw_config.read_text())
            key = cfg.get("tools", {}).get("web", {}).get("search", {}).get("apiKey", "").strip()
            if key:
                return key
        except (json.JSONDecodeError, OSError):
            pass

    config_path = Path(__file__).parent.parent / "config.json"
    if config_path.exists():
        try:
            cfg = json.loads(config_path.read_text())
            key = cfg.get("brave_api_key", "").strip()
            if key:
                return key
        except (json.JSONDecodeError, OSError):
            pass

    return None


def brave_search(query, api_key, count=5):
    """Execute a Brave Search API query via subprocess curl."""
    encoded = quote_plus(query)
    url = f"https://api.search.brave.com/res/v1/web/search?q={encoded}&count={count}"

    cmd = [
        "curl", "--silent", "--max-time", "15",
        "-H", f"X-Subscription-Token: {api_key}",
        "-H", "Accept: application/json",
        "-H", "Accept-Encoding: gzip",
        "--compressed", url,
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            return [], f"curl error (exit {proc.returncode}): {proc.stderr.strip()[:200]}"
        if not proc.stdout.strip():
            return [], "empty response"

        data = json.loads(proc.stdout)
        if "error" in data:
            return [], f"API error: {data['error']}"

        results = []
        for item in data.get("web", {}).get("results", []):
            results.append({
                "title": item.get("title", "").strip(),
                "url": item.get("url", "").strip(),
                "description": item.get("description", "").strip(),
            })
        return results, None

    except subprocess.TimeoutExpired:
        return [], "timeout (>20s)"
    except json.JSONDecodeError as e:
        return [], f"JSON error: {e}"
    except Exception as e:
        return [], str(e)[:150]


# ─── Layer 1: Universal Components ───────────────────────────────────────────

def run_subprocess_script(script_name, args_list, timeout=300):
    """Run an OSINT sub-script via subprocess."""
    script_path = SCRIPTS / script_name
    if not script_path.exists():
        return False, 0.0, "", f"Script not found: {script_path}"

    cmd = [sys.executable, str(script_path)] + args_list
    t0 = time.time()

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, 
                               cwd=str(WORKSPACE), timeout=timeout)
        duration = time.time() - t0
        success = result.returncode == 0
        return success, duration, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return False, time.time() - t0, "", f"timed out after {timeout}s"
    except Exception as exc:
        return False, time.time() - t0, "", str(exc)[:200]


class UniversalInvestigation:
    """Layer 1: Universal components that always run."""

    def __init__(self, name=None, usernames=None, email=None, location=None, api_key=None):
        self.name = name
        self.usernames = usernames or []
        self.email = email
        self.location = location
        self.api_key = api_key
        self.results = {
            "dorking": [],
            "social_media": [],
            "username_scans": {},
            "breach": None,
            "wayback": [],
            "news": [],
            "cross_references": [],
        }

    def run_google_dorking(self):
        """Run Google dorking for name AND/OR username."""
        if not self.api_key:
            return

        queries = []
        
        # Name-based dorks
        if self.name:
            queries.extend([
                ("linkedin", f'intitle:"{self.name}" site:linkedin.com/in'),
                ("professional", f'"{self.name}" "profile" OR "about" OR "resume"'),
                ("social", f'"{self.name}" site:facebook.com OR site:instagram.com'),
                ("news", f'"{self.name}" site:news.google.com OR "interview" OR "quoted"'),
                ("academic", f'author:"{self.name}" site:scholar.google.com'),
            ])

        # Username-based dorks
        for username in self.usernames:
            queries.extend([
                (f"user_{username}", f'"{username}" site:github.com'),
                (f"user_{username}", f'"{username}" site:twitter.com OR site:x.com'),
                (f"user_{username}", f'"{username}" site:reddit.com'),
                (f"user_{username}", f'intitle:"{username}"'),
            ])

        # Cross-reference dorks (if both name and username provided)
        if self.name and self.usernames:
            for username in self.usernames:
                queries.append(("cross_ref", f'"{self.name}" "{username}"'))

        all_results = []
        for label, query in queries:
            results, error = brave_search(query, self.api_key, count=5)
            if results:
                all_results.append((label, query, results))
            time.sleep(0.2)  # Rate limiting

        self.results["dorking"] = all_results
        return all_results

    def run_social_media_search(self):
        """Search for social media presence."""
        if not self.api_key:
            return

        queries = []
        search_terms = []
        
        if self.name:
            search_terms.append(self.name)
        for username in self.usernames:
            search_terms.append(username)

        for term in search_terms:
            queries.extend([
                ("facebook", f'"{term}" site:facebook.com'),
                ("instagram", f'"{term}" site:instagram.com'),
                ("twitter", f'"{term}" site:twitter.com OR site:x.com'),
                ("linkedin", f'"{term}" site:linkedin.com'),
            ])

        all_results = []
        for label, query in queries:
            results, error = brave_search(query, self.api_key, count=3)
            if results:
                all_results.append((label, results))

        self.results["social_media"] = all_results
        return all_results

    def run_username_scans(self):
        """Run username scans if usernames provided."""
        if not self.usernames:
            return {}

        scans = {}
        for username in self.usernames:
            # Run osint-username.py
            success, duration, stdout, stderr = run_subprocess_script(
                "osint-username.py", [username, "--aliases"], timeout=180
            )
            scans[username] = {
                "success": success,
                "duration": duration,
                "stdout": stdout,
                "stderr": stderr,
            }
        
        self.results["username_scans"] = scans
        return scans

    def run_extended_username_scan(self):
        """Run extended platform scan if usernames provided."""
        if not self.usernames:
            return {}

        scans = {}
        for username in self.usernames:
            success, duration, stdout, stderr = run_subprocess_script(
                "osint-username-extended.py", 
                [username, "--max-platforms", "100"],
                timeout=300
            )
            scans[username] = {
                "success": success,
                "duration": duration,
                "stdout": stdout,
                "stderr": stderr,
            }
        
        return scans

    def run_breach_check(self):
        """Run breach check if email provided."""
        if not self.email:
            return None

        success, duration, stdout, stderr = run_subprocess_script(
            "osint-breach.py", [self.email], timeout=120
        )
        self.results["breach"] = {
            "success": success,
            "duration": duration,
            "stdout": stdout,
            "stderr": stderr,
        }
        return self.results["breach"]

    def run_wayback_search(self):
        """Search Wayback Machine for usernames."""
        if not self.usernames:
            return []

        all_results = []
        for username in self.usernames:
            success, duration, stdout, stderr = run_subprocess_script(
                "osint-wayback.py", [username], timeout=120
            )
            all_results.append({
                "username": username,
                "success": success,
                "stdout": stdout,
            })

        self.results["wayback"] = all_results
        return all_results

    def run_news_search(self):
        """Search news and academic sources if name provided."""
        if not self.name or not self.api_key:
            return []

        queries = [
            ("news", f'"{self.name}" site:news.google.com OR site:bbc.com OR site:reuters.com'),
            ("local", f'"{self.name}" "interview" OR "quoted" OR "said"'),
        ]
        if self.location:
            queries.append(("local_news", f'"{self.name}" "{self.location}" news'))

        all_results = []
        for label, query in queries:
            results, error = brave_search(query, self.api_key, count=5)
            if results:
                all_results.append((label, results))

        self.results["news"] = all_results
        return all_results

    def find_cross_references(self):
        """Find links between name and usernames in results."""
        if not self.name or not self.usernames:
            return []

        links = []
        # Check dorking results for name + username co-occurrence
        for label, query, results in self.results.get("dorking", []):
            for result in results:
                title_lower = result.get("title", "").lower()
                desc_lower = result.get("description", "").lower()
                content = title_lower + " " + desc_lower
                
                name_lower = self.name.lower()
                for username in self.usernames:
                    if name_lower in content and username.lower() in content:
                        links.append({
                            "name": self.name,
                            "username": username,
                            "source": label,
                            "url": result.get("url"),
                            "title": result.get("title"),
                            "confidence": CONFIDENCE_HIGH,
                        })

        self.results["cross_references"] = links
        return links


# ─── Layer 2: Region-Specific Investigation ─────────────────────────────────

class RegionalInvestigation:
    """Layer 2: Region-specific public records."""

    def __init__(self, name, location, location_detail=None):
        self.name = name
        self.location = location
        self.location_detail = location_detail
        self.region_module = get_region_module(location)

    def run(self):
        """Run region-specific investigation."""
        if not self.region_module:
            return None

        try:
            findings = self.region_module.investigate(self.name, self.location_detail)
            return findings
        except Exception as e:
            return [{"error": str(e), "source": "regional_module"}]


# ─── Layer 3: Dossier Assembly ──────────────────────────────────────────────

def assemble_dossier(name, usernames, email, location, universal, regional, total_time):
    """Assemble the master dossier markdown."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = []

    # Slug for filename
    slug_source = name or (usernames[0] if usernames else "unknown")
    slug = re.sub(r"[^a-z0-9]", "-", slug_source.lower())[:30]

    # ── Header ────────────────────────────────────────────────────────────────
    title = name or (usernames[0] if usernames else "Unknown")
    lines.append(f"# 🕵️ OSINT Investigation: {title}")
    lines.append("")
    lines.append(f"**Generated:** {now}")
    lines.append(f"**Total time:** {total_time:.1f}s")
    lines.append("")

    # ── Target Information ────────────────────────────────────────────────────
    lines.append("## Target Information")
    lines.append("")
    if name:
        lines.append(f"- **Name:** {name}")
    if usernames:
        lines.append(f"- **Usernames:** {', '.join(usernames)}")
    if email:
        lines.append(f"- **Email:** {email}")
    if location:
        lines.append(f"- **Location:** {location}")
    lines.append("")

    # ── Executive Summary ─────────────────────────────────────────────────────
    lines.append("## Executive Summary")
    lines.append("")
    
    summary_parts = []
    if name:
        summary_parts.append(f"Investigation target: **{name}**")
    if usernames:
        summary_parts.append(f"Username(s): **{', '.join(usernames)}**")
    if location:
        summary_parts.append(f"Location context: **{location}**")
    
    lines.append(" | ".join(summary_parts))
    lines.append("")

    # Stats
    dork_count = len(universal.results.get("dorking", []))
    xref_count = len(universal.results.get("cross_references", []))
    social_count = len(universal.results.get("social_media", []))
    
    lines.append("### Investigation Metrics")
    lines.append("")
    lines.append(f"| Metric | Value |")
    lines.append(f"|--------|-------|")
    lines.append(f"| Dorking queries | {dork_count} |")
    lines.append(f"| Social media hits | {social_count} |")
    lines.append(f"| Cross-references found | {xref_count} |")
    if usernames:
        lines.append(f"| Username scans | {len(usernames)} |")
    if email:
        breach_status = "✅ Checked" if universal.results.get("breach") else "❌ Failed"
        lines.append(f"| Breach check | {breach_status} |")
    if regional:
        lines.append(f"| Regional records | {'✅ Found' if regional else '❌ None'} |")
    lines.append("")

    # ── Identity Links (Cross-References) ─────────────────────────────────────
    lines.append("## 🔗 Identity Links")
    lines.append("")
    lines.append("*Cross-references between name ↔ usernames*")
    lines.append("")

    xrefs = universal.results.get("cross_references", [])
    if xrefs:
        lines.append("| Name | Username | Confidence | Source |")
        lines.append("|------|----------|------------|--------|")
        for link in xrefs[:20]:
            lines.append(f"| {link['name']} | {link['username']} | {link['confidence']} | {link['source']} |")
        lines.append("")
        
        lines.append("### Direct Links")
        lines.append("")
        for link in xrefs[:10]:
            lines.append(f"- [{link['title'][:60]}]({link['url']})")
            lines.append(f"  - Username `{link['username']}` appears with name on {link['source']}")
        lines.append("")
    else:
        lines.append("*No direct cross-references found between name and usernames.*")
        lines.append("")

    # ── Platform Presence ─────────────────────────────────────────────────────
    lines.append("## 💻 Platform Presence")
    lines.append("")
    
    username_scans = universal.results.get("username_scans", {})
    if username_scans:
        for username, scan_data in username_scans.items():
            lines.append(f"### Username: `{username}`")
            lines.append("")
            if scan_data.get("success"):
                lines.append(f"✅ Scan completed in {scan_data.get('duration', 0):.1f}s")
                # Extract findings from stdout
                stdout = scan_data.get("stdout", "")
                if "CONFIRMED" in stdout or "HIGH" in stdout:
                    lines.append("- High-confidence profiles found")
                if "MEDIUM" in stdout:
                    lines.append("- Medium-confidence profiles found")
            else:
                lines.append(f"❌ Scan failed: {scan_data.get('stderr', 'Unknown error')[:100]}")
            lines.append("")
    else:
        lines.append("*No username scans performed.*")
        lines.append("")

    # LinkedIn manual check
    lines.append("### 🔗 LinkedIn (Manual Verification Required)")
    lines.append("")
    lines.append("LinkedIn blocks automated scraping. Check these links manually:")
    if name:
        encoded_name = name.replace(" ", "%20")
        lines.append(f"- Search: <https://www.linkedin.com/search/results/all/?keywords={encoded_name}>")
    for uname in usernames:
        lines.append(f"- Profile: <https://www.linkedin.com/in/{uname}>")
    lines.append("")

    # Phase 11-13 results
    social_graph = universal.results.get("social_graph", [])
    if social_graph:
        lines.append("### 🕸️ Social Graph")
        lines.append("")
        for sg in social_graph:
            lines.append(f"**{sg['username']}:**")
            # Extract key lines from output
            for line in sg.get("output", "").split("\n"):
                if any(kw in line.lower() for kw in ["followers", "following", "mutual", "cluster", "top"]):
                    lines.append(f"- {line.strip()}")
        lines.append("")

    image_intel = universal.results.get("image_intel", [])
    if image_intel:
        lines.append("### 🖼️ Image Intelligence")
        lines.append("")
        for img in image_intel:
            lines.append(f"**{img['username']}:**")
            for line in img.get("output", "").split("\n"):
                if any(kw in line.lower() for kw in ["found", "avatar", "lens", "tineye", "yandex"]):
                    lines.append(f"- {line.strip()}")
        lines.append("")

    geo_data = universal.results.get("geolocation", [])
    if geo_data:
        lines.append("### 🌍 Geolocation Intelligence")
        lines.append("")
        for geo in geo_data:
            lines.append(f"**{geo['username']}:**")
            for line in geo.get("output", "").split("\n"):
                if any(kw in line.lower() for kw in ["assessment", "timezone", "location", "country", "signal"]):
                    lines.append(f"- {line.strip()}")
        lines.append("")

    # ── Digital Footprint ─────────────────────────────────────────────────────
    lines.append("## 🌐 Digital Footprint")
    lines.append("")
    lines.append("*Results from Google dorking and web search*")
    lines.append("")

    dork_results = universal.results.get("dorking", [])
    if dork_results:
        # Group by category
        categories = {}
        for label, query, results in dork_results:
            cat = label.split("_")[0]
            categories.setdefault(cat, []).extend(results)

        for cat, results in categories.items():
            lines.append(f"### {cat.title()}")
            lines.append("")
            seen_urls = set()
            for r in results[:10]:
                url = r.get("url", "")
                if url in seen_urls:
                    continue
                seen_urls.add(url)
                title = r.get("title", "Untitled")[:70]
                lines.append(f"- **[{title}]({url})**")
            lines.append("")
    else:
        lines.append("*No dorking results.*")
        lines.append("")

    # ── Regional Records ──────────────────────────────────────────────────────
    lines.append("## 🗂️ Regional Records")
    lines.append("")
    
    if regional:
        for finding in regional[:20]:
            if "error" in finding:
                lines.append(f"❌ Error: {finding['error']}")
            else:
                title = finding.get("title", "Record")
                url = finding.get("url", "")
                desc = finding.get("description", "")
                source = finding.get("source", "Unknown")
                
                if url:
                    lines.append(f"- **[{title}]({url})** ({source})")
                else:
                    lines.append(f"- **{title}** ({source})")
                if desc:
                    lines.append(f"  > {desc[:200]}")
        lines.append("")
    else:
        if location:
            lines.append(f"*No specific regional records found for {location}.*")
        else:
            lines.append("*No location specified for regional search.*")
        lines.append("")

    # ── Breach History ────────────────────────────────────────────────────────
    lines.append("## 🔓 Breach History")
    lines.append("")
    
    if email:
        breach_data = universal.results.get("breach")
        if breach_data:
            if breach_data.get("success"):
                stdout = breach_data.get("stdout", "")
                lines.append(f"Breach check completed for: `{email}`")
                lines.append("")
                # Extract key findings
                if "breach" in stdout.lower() or "leaked" in stdout.lower():
                    lines.append("⚠️ **Potential breaches detected** — review full output")
                lines.append("")
                lines.append("```")
                lines.append(stdout[:2000])
                lines.append("```")
            else:
                lines.append(f"❌ Breach check failed: {breach_data.get('stderr', 'Unknown')[:100]}")
        else:
            lines.append("*Breach check not completed.*")
    else:
        lines.append("*No email provided — breach check skipped.*")
    lines.append("")

    # ── Social Media ──────────────────────────────────────────────────────────
    lines.append("## 📱 Social Media")
    lines.append("")
    
    social_results = universal.results.get("social_media", [])
    if social_results:
        for label, results in social_results:
            if results:
                lines.append(f"### {label.title()}")
                for r in results[:5]:
                    title = r.get("title", "Untitled")[:60]
                    url = r.get("url", "")
                    lines.append(f"- [{title}]({url})")
                lines.append("")
    else:
        lines.append("*No social media results.*")
        lines.append("")

    # ── News & Media ──────────────────────────────────────────────────────────
    lines.append("## 📰 News & Media")
    lines.append("")
    
    news_results = universal.results.get("news", [])
    if news_results:
        for label, results in news_results:
            if results:
                lines.append(f"### {label.replace('_', ' ').title()}")
                for r in results[:5]:
                    title = r.get("title", "Untitled")[:70]
                    url = r.get("url", "")
                    desc = r.get("description", "")[:150]
                    lines.append(f"- **[{title}]({url})**")
                    if desc:
                        lines.append(f"  > {desc}...")
                lines.append("")
    else:
        lines.append("*No news results.*")
        lines.append("")

    # ── Timeline ──────────────────────────────────────────────────────────────
    lines.append("## 📅 Timeline")
    lines.append("")
    lines.append("*Chronological activity (earliest to latest)*")
    lines.append("")
    
    # Compile timeline from wayback results
    wayback_results = universal.results.get("wayback", [])
    timeline_entries = []
    for wb in wayback_results:
        if wb.get("success"):
            timeline_entries.append({
                "date": "Various dates",
                "event": f"Wayback snapshots for {wb.get('username')}",
                "source": "Wayback Machine",
            })
    
    if timeline_entries:
        lines.append("| Date | Event | Source |")
        lines.append("|------|-------|--------|")
        for entry in timeline_entries:
            lines.append(f"| {entry['date']} | {entry['event']} | {entry['source']} |")
    else:
        lines.append("*No timeline data available.*")
    lines.append("")

    # ── Confidence Assessment ─────────────────────────────────────────────────
    lines.append("## 🎯 Confidence Assessment")
    lines.append("")
    
    if xrefs:
        lines.append(f"- **{CONFIDENCE_HIGH}:** {len([x for x in xrefs if x['confidence'] == CONFIDENCE_HIGH])} validated name↔username connections")
    if username_scans:
        lines.append(f"- **{CONFIDENCE_MEDIUM}:** {len(username_scans)} username scan(s) completed")
    if dork_results:
        lines.append(f"- **{CONFIDENCE_LOW}:** {len(dork_results)} web search hits (unvalidated)")
    
    lines.append("")
    lines.append("---")
    lines.append(f"*Generated by osint-investigate.py — James Neural OSINT Toolkit*")

    return "\n".join(lines), slug


# ─── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSINT Unified Investigation — combines username + person investigation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Person mode
  python3 osint-investigate.py --name "Federico Lubbert" --location "Belgium"
  
  # Username mode
  python3 osint-investigate.py --username "Feed-dev" --email "user@example.com"
  
  # Combined mode
  python3 osint-investigate.py --name "Federico Lubbert" --username "Feed-dev" \\
      --email "user@email.com" --location "Belgium"
  
  # Multiple usernames
  python3 osint-investigate.py --name "John Doe" --usernames "user1,user2,user3"
""",
    )
    parser.add_argument("--name", help="Full name of the person to investigate")
    parser.add_argument("--username", help="Single username to investigate")
    parser.add_argument("--usernames", help="Comma-separated list of usernames")
    parser.add_argument("--email", help="Email address for breach check")
    parser.add_argument("--location", help="Location hint (city, country, or region)")
    parser.add_argument("--location-detail", help="Additional location details (city, province)")
    parser.add_argument("--skip-username-scan", action="store_true",
                        help="Skip extended username scanning")
    parser.add_argument("--no-save", action="store_true",
                        help="Print to stdout only, don't save file")
    parser.add_argument("--output", help="Custom output file path")
    parser.add_argument("--quick", action="store_true",
                        help="Quick mode: skip extended scans")
    args = parser.parse_args()

    # Validate input
    if not args.name and not args.username and not args.usernames:
        print("Error: Must provide at least --name or --username/--usernames")
        sys.exit(1)

    # Compile usernames list
    usernames = []
    if args.username:
        usernames.append(args.username)
    if args.usernames:
        usernames.extend([u.strip() for u in args.usernames.split(",")])
    usernames = list(dict.fromkeys(usernames))  # Deduplicate while preserving order

    # API key
    api_key = get_brave_api_key()
    if not api_key:
        print("⚠️  Warning: No Brave API key found. Dorking will be skipped.")
        print("   Set BRAVE_API_KEY env var or configure in ~/.openclaw/config.json")

    # Print header
    print("\n🕵️  OSINT Unified Investigation")
    print("=" * 60)
    if args.name:
        print(f"   Name:     {args.name}")
    if usernames:
        print(f"   Username: {', '.join(usernames)}")
    if args.email:
        print(f"   Email:    {args.email}")
    if args.location:
        print(f"   Location: {args.location}")
        region = get_region_module(args.location)
        if region:
            print(f"   Region:   ✅ {region.__name__.split('.')[-1].replace('_', ' ').title()} module loaded")
        else:
            print(f"   Region:   ⚠️  No specific module for this location")
    print("=" * 60)

    overall_start = time.time()

    # ── Layer 1: Universal Investigation ─────────────────────────────────────
    print("\n📋 Layer 1: Universal Investigation")
    print("-" * 40)

    universal = UniversalInvestigation(
        name=args.name,
        usernames=usernames,
        email=args.email,
        location=args.location,
        api_key=api_key,
    )

    # Run dorking
    if api_key:
        print("   🔍 Google dorking...", end=" ", flush=True)
        universal.run_google_dorking()
        print(f"✅ ({len(universal.results['dorking'])} queries)")

        print("   📱 Social media search...", end=" ", flush=True)
        universal.run_social_media_search()
        print(f"✅ ({len(universal.results['social_media'])} hits)")

        print("   📰 News search...", end=" ", flush=True)
        universal.run_news_search()
        print(f"✅ ({len(universal.results['news'])} sources)")
    else:
        print("   ⏭️  Skipping web search (no API key)")

    # Username scans
    if usernames and not args.skip_username_scan:
        print(f"   💻 Username scan ({len(usernames)} username(s))...", end=" ", flush=True)
        universal.run_username_scans()
        print("✅")

        if not args.quick:
            print("   🔎 Extended username scan...", end=" ", flush=True)
            universal.run_extended_username_scan()
            print("✅")

    # Wayback
    if usernames:
        print("   🕐 Wayback Machine...", end=" ", flush=True)
        universal.run_wayback_search()
        print("✅")

    # Breach check
    if args.email:
        print("   🔓 Breach check...", end=" ", flush=True)
        universal.run_breach_check()
        print("✅")

    # Social graph (Phase 11)
    if usernames:
        print("   🕸️  Social graph...", end=" ", flush=True)
        for uname in usernames[:2]:  # limit to first 2 usernames
            success, dur, stdout, stderr = run_subprocess_script(
                "osint-social-graph.py", [uname, "--max-followers", "15"], timeout=60
            )
            if success:
                universal.results.setdefault("social_graph", []).append({"username": uname, "output": stdout})
        print(f"✅")

    # Image intelligence (Phase 12)
    if usernames:
        print("   🖼️  Image intelligence...", end=" ", flush=True)
        for uname in usernames[:3]:
            success, dur, stdout, stderr = run_subprocess_script(
                "osint-image.py", [uname, "--download"], timeout=30
            )
            if success:
                universal.results.setdefault("image_intel", []).append({"username": uname, "output": stdout})
        print(f"✅")

    # Geolocation (Phase 13)
    if usernames:
        print("   🌍 Geolocation...", end=" ", flush=True)
        for uname in usernames[:2]:
            success, dur, stdout, stderr = run_subprocess_script(
                "osint-geo.py", [uname], timeout=30
            )
            if success:
                universal.results.setdefault("geolocation", []).append({"username": uname, "output": stdout})
        print(f"✅")

    # Cross-references
    if args.name and usernames:
        print("   🔗 Finding cross-references...", end=" ", flush=True)
        universal.find_cross_references()
        print(f"✅ ({len(universal.results['cross_references'])} links)")

    # ── Layer 2: Regional Investigation ──────────────────────────────────────
    regional_results = None
    if args.location and args.name:
        print("\n📋 Layer 2: Regional Investigation")
        print("-" * 40)
        
        regional = RegionalInvestigation(args.name, args.location, args.location_detail)
        if regional.region_module:
            print(f"   🌍 Running {args.location} specific checks...", end=" ", flush=True)
            regional_results = regional.run()
            print(f"✅ ({len(regional_results) if regional_results else 0} records)")
        else:
            print(f"   ⚠️  No regional module for '{args.location}'")

    # ── Layer 3: Assemble Dossier ────────────────────────────────────────────
    print("\n📋 Layer 3: Assembling Dossier")
    print("-" * 40)

    total_time = time.time() - overall_start
    dossier, slug = assemble_dossier(
        args.name, usernames, args.email, args.location,
        universal, regional_results, total_time
    )

    # Output
    if args.no_save:
        print(dossier)
    else:
        today_str = datetime.now().strftime("%Y-%m-%d")
        if args.output:
            output_path = Path(args.output)
        else:
            output_path = OUTPUT_DIR / f"{today_str}-investigate-{slug}.md"

        output_path.write_text(dossier)
        print(f"   ✅ Dossier saved to: {output_path}")

    print(f"\n✅ Investigation complete in {total_time:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
