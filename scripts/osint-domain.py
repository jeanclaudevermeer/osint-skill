#!/usr/bin/env python3
"""
OSINT Domain Investigation Script
Gathers public intelligence on a domain or IP address.

Usage:
    python3 osint-domain.py example.com
    python3 osint-domain.py 8.8.8.8
    python3 osint-domain.py example.com --output /tmp/report.md
"""

import subprocess
import sys
import json
import re
import argparse
import os
import time
from datetime import datetime
from pathlib import Path

try:
    import requests
except ImportError:
    print("Error: 'requests' not installed. Run: pip3 install requests")
    sys.exit(1)

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
}
TIMEOUT = 5
WORKSPACE = Path(__file__).parent.parent.parent.parent  # workspace root


def run_cmd(cmd, timeout=10):
    """Run a system command, return stdout."""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        return "(timeout)"
    except Exception as e:
        return f"(error: {e})"


def get_whois(target):
    """Run whois and extract key fields."""
    raw = run_cmd(f"whois {target}", timeout=15)
    if not raw or "error" in raw.lower()[:50]:
        return {"raw": raw, "parsed": {}}

    parsed = {}
    patterns = {
        "registrar": r"(?i)registrar:\s*(.+)",
        "created": r"(?i)(?:creation date|created|registered):\s*(.+)",
        "expires": r"(?i)(?:expiry date|expires|expiration):\s*(.+)",
        "updated": r"(?i)(?:updated date|last updated):\s*(.+)",
        "registrant_org": r"(?i)registrant\s+organization:\s*(.+)",
        "name_servers": r"(?i)name server:\s*(.+)",
        "status": r"(?i)(?:domain status):\s*(.+)",
        "dnssec": r"(?i)dnssec:\s*(.+)",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, raw)
        if match:
            parsed[key] = match.group(1).strip()

    # Multi-value: name servers
    ns_matches = re.findall(r"(?i)name server:\s*(.+)", raw)
    if ns_matches:
        parsed["name_servers"] = [ns.strip().lower() for ns in ns_matches[:4]]

    return {"raw": raw[:2000], "parsed": parsed}


def get_dns(domain):
    """Get DNS records using Cloudflare DNS-over-HTTPS (more reliable than dig)."""
    records = {}
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    type_map = {"A": 1, "AAAA": 28, "MX": 15, "NS": 2, "TXT": 16, "CNAME": 5, "SOA": 6}

    for rtype in record_types:
        try:
            r = requests.get(
                f"https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}",
                headers={**HEADERS, "accept": "application/dns-json"},
                timeout=TIMEOUT,
            )
            if r.status_code == 200:
                data = r.json()
                answers = data.get("Answer", [])
                if answers:
                    records[rtype] = [a["data"] for a in answers if "data" in a]
        except Exception:
            # Fallback to dig
            result = run_cmd(f"dig +short {rtype} {domain}")
            if result and not result.startswith("("):
                records[rtype] = [r.strip() for r in result.split("\n") if r.strip()]

    return records


def get_cert_transparency(domain):
    """Query crt.sh for certificate transparency records."""
    # Strip subdomains to get base domain
    # Note: %25 is URL-encoded % for crt.sh wildcard query
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = requests.get(url, headers=HEADERS, timeout=10)
        if r.status_code == 200:
            data = r.json()
            # Collect unique subdomain names
            subdomains = set()
            issuers = set()
            dates = []
            for cert in data:
                name = cert.get("name_value", "").lower()
                for sub in name.split("\n"):
                    sub = sub.strip().lstrip("*.")
                    if sub and domain in sub:
                        subdomains.add(sub)
                issuer = cert.get("issuer_ca_id", "")
                issuers.add(cert.get("issuer_name", ""))
                not_before = cert.get("not_before", "")
                if not_before:
                    dates.append(not_before)

            return {
                "total_certs": len(data),
                "unique_subdomains": sorted(list(subdomains))[:50],
                "earliest_cert": min(dates)[:10] if dates else None,
                "latest_cert": max(dates)[:10] if dates else None,
            }
    except Exception as e:
        return {"error": str(e)}
    return {}


def get_ip_info(ip):
    """Get geolocation and ASN info for an IP."""
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,regionName,city,isp,org,as,query",
            headers=HEADERS,
            timeout=TIMEOUT,
        )
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        return {"error": str(e)}
    return {}


def get_http_headers(domain):
    """Fetch HTTP headers and extract tech fingerprints."""
    results = {}
    for scheme in ["https", "http"]:
        try:
            r = requests.head(
                f"{scheme}://{domain}",
                headers=HEADERS,
                timeout=TIMEOUT,
                allow_redirects=True,
            )
            headers = dict(r.headers)
            results = {
                "status_code": r.status_code,
                "final_url": str(r.url),
                "server": headers.get("Server", headers.get("server", "—")),
                "x_powered_by": headers.get("X-Powered-By", "—"),
                "content_type": headers.get("Content-Type", "—"),
                "security_headers": {
                    "strict_transport_security": "Strict-Transport-Security" in headers,
                    "content_security_policy": "Content-Security-Policy" in headers,
                    "x_frame_options": "X-Frame-Options" in headers,
                    "x_xss_protection": "X-XSS-Protection" in headers,
                    "x_content_type_options": "X-Content-Type-Options" in headers,
                    "referrer_policy": "Referrer-Policy" in headers,
                    "permissions_policy": "Permissions-Policy" in headers,
                },
                "raw_headers": {k: v for k, v in list(headers.items())[:20]},
            }
            break
        except Exception:
            continue
    return results


def get_wayback(domain):
    """Check Wayback Machine for historical snapshots."""
    try:
        url = f"http://archive.org/wayback/available?url={domain}"
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
        available = r.json() if r.status_code == 200 else {}

        # CDX API for count and date range
        cdx_url = (
            f"http://web.archive.org/cdx/search/cdx"
            f"?url={domain}&output=json&fl=timestamp&limit=1&from=19900101"
        )
        cdx = requests.get(cdx_url, headers=HEADERS, timeout=8)
        first_seen = None
        if cdx.status_code == 200:
            data = cdx.json()
            if len(data) > 1:
                first_seen = data[1][0][:8]  # YYYYMMDD

        # Count (just get last few)
        cdx_last = (
            f"http://web.archive.org/cdx/search/cdx"
            f"?url={domain}&output=json&fl=timestamp&limit=1&from=20250101"
        )
        last_r = requests.get(cdx_last, headers=HEADERS, timeout=8)
        last_seen = None
        if last_r.status_code == 200:
            data = last_r.json()
            if len(data) > 1:
                last_seen = data[-1][0][:8]

        snapshot = available.get("archived_snapshots", {}).get("closest", {})
        return {
            "first_seen": first_seen,
            "last_seen": last_seen,
            "latest_snapshot": snapshot.get("url"),
            "latest_snapshot_date": snapshot.get("timestamp", "")[:8] if snapshot else None,
        }
    except Exception as e:
        return {"error": str(e)}


def is_ip(target):
    return bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target))


def build_report(target, data):
    """Build a structured markdown report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = []
    lines.append(f"# OSINT Report: `{target}`")
    lines.append(f"**Generated:** {now}  ")
    lines.append(f"**Target:** `{target}`")
    lines.append("")

    # --- WHOIS ---
    lines.append("## 1. WHOIS")
    whois = data.get("whois", {})
    parsed = whois.get("parsed", {})
    if parsed:
        for k, v in parsed.items():
            if isinstance(v, list):
                v = ", ".join(v)
            lines.append(f"- **{k.replace('_', ' ').title()}:** {v}")
    else:
        lines.append("- No WHOIS data available")
    lines.append("")

    # --- DNS ---
    lines.append("## 2. DNS Records")
    dns = data.get("dns", {})
    if dns:
        for rtype, values in dns.items():
            lines.append(f"### {rtype}")
            for v in values:
                lines.append(f"- `{v}`")
    else:
        lines.append("- No DNS data")
    lines.append("")

    # --- IP INFO ---
    lines.append("## 3. IP / Geolocation")
    ip_info = data.get("ip_info", {})
    if ip_info and ip_info.get("status") == "success":
        lines.append(f"- **IP:** `{ip_info.get('query')}`")
        lines.append(f"- **Country:** {ip_info.get('country')} ({ip_info.get('countryCode')})")
        lines.append(f"- **Region:** {ip_info.get('regionName')}, {ip_info.get('city')}")
        lines.append(f"- **ISP:** {ip_info.get('isp')}")
        lines.append(f"- **Org:** {ip_info.get('org')}")
        lines.append(f"- **ASN:** {ip_info.get('as')}")
    elif ip_info:
        lines.append(f"- {ip_info}")
    else:
        lines.append("- No IP info retrieved")
    lines.append("")

    # --- HTTP HEADERS ---
    lines.append("## 4. HTTP Headers & Tech Stack")
    http = data.get("http", {})
    if http:
        lines.append(f"- **Status:** {http.get('status_code')}")
        lines.append(f"- **Final URL:** {http.get('final_url')}")
        lines.append(f"- **Server:** {http.get('server')}")
        lines.append(f"- **X-Powered-By:** {http.get('x_powered_by')}")
        lines.append(f"- **Content-Type:** {http.get('content_type')}")
        lines.append("")
        lines.append("### Security Headers")
        sec = http.get("security_headers", {})
        for header, present in sec.items():
            icon = "✅" if present else "❌"
            lines.append(f"- {icon} `{header.replace('_', '-').title()}`")
    else:
        lines.append("- Could not connect to host")
    lines.append("")

    # --- CERT TRANSPARENCY ---
    lines.append("## 5. Certificate Transparency (crt.sh)")
    ct = data.get("cert_transparency", {})
    if ct and not ct.get("error"):
        lines.append(f"- **Total certificates issued:** {ct.get('total_certs', 0)}")
        lines.append(f"- **First cert:** {ct.get('earliest_cert')}")
        lines.append(f"- **Latest cert:** {ct.get('latest_cert')}")
        subs = ct.get("unique_subdomains", [])
        if subs:
            lines.append(f"- **Unique subdomains found ({len(subs)}):**")
            for sub in subs[:30]:
                lines.append(f"  - `{sub}`")
            if len(subs) > 30:
                lines.append(f"  - *(+{len(subs)-30} more)*")
    else:
        lines.append(f"- {ct.get('error', 'No certificate data found')}")
    lines.append("")

    # --- WAYBACK ---
    lines.append("## 6. Web Archive (Wayback Machine)")
    wb = data.get("wayback", {})
    if wb and not wb.get("error"):
        lines.append(f"- **First seen:** {wb.get('first_seen') or 'unknown'}")
        lines.append(f"- **Last snapshot (2025+):** {wb.get('last_seen') or 'none'}")
        if wb.get("latest_snapshot"):
            lines.append(f"- **Latest snapshot:** {wb.get('latest_snapshot')}")
    else:
        lines.append(f"- {wb.get('error', 'No Wayback data')}")
    lines.append("")

    # --- SUMMARY ---
    lines.append("## Summary")
    lines.append(f"Investigation of `{target}` completed at {now}.")
    lines.append("")
    lines.append("---")
    lines.append("*Generated by skills/osint — James Neural*")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="OSINT Domain Investigation")
    parser.add_argument("target", help="Domain name or IP address")
    parser.add_argument("--output", help="Output file path (default: auto in knowledge/osint/)")
    parser.add_argument("--no-save", action="store_true", help="Print to stdout only")
    args = parser.parse_args()

    target = args.target.strip().lower().rstrip("/").replace("https://", "").replace("http://", "")
    print(f"\n🔍 OSINT Investigation: {target}")
    print("=" * 50)

    data = {}
    target_is_ip = is_ip(target)

    # 1. WHOIS
    print("[1/6] Running WHOIS...")
    data["whois"] = get_whois(target)

    # 2. DNS (only for domains)
    if not target_is_ip:
        print("[2/6] Querying DNS records...")
        data["dns"] = get_dns(target)
    else:
        print("[2/6] Skipping DNS (target is IP)...")
        data["dns"] = {}

    # 3. IP Info
    print("[3/6] Getting IP geolocation...")
    if target_is_ip:
        data["ip_info"] = get_ip_info(target)
    else:
        # Get A record from DNS data (already queried via DoH)
        a_records = data["dns"].get("A", [])
        if a_records:
            # Filter to actual IPs (not CNAMEs)
            real_ips = [a for a in a_records if re.match(r"^\d+\.\d+\.\d+\.\d+$", a)]
            if real_ips:
                data["ip_info"] = get_ip_info(real_ips[0])
            else:
                data["ip_info"] = {}
        else:
            data["ip_info"] = {}

    # 4. HTTP Headers
    if not target_is_ip:
        print("[4/6] Fetching HTTP headers...")
        data["http"] = get_http_headers(target)
    else:
        print("[4/6] Skipping HTTP (target is IP)...")
        data["http"] = {}

    # 5. Certificate Transparency
    if not target_is_ip:
        print("[5/6] Querying certificate transparency (crt.sh)...")
        data["cert_transparency"] = get_cert_transparency(target)
    else:
        print("[5/6] Skipping CT (target is IP)...")
        data["cert_transparency"] = {}

    # 6. Wayback Machine
    print("[6/6] Checking Wayback Machine...")
    data["wayback"] = get_wayback(target)

    # Build report
    report = build_report(target, data)

    # Save output
    if args.no_save:
        print("\n" + report)
    else:
        if args.output:
            out_path = Path(args.output)
        else:
            out_dir = WORKSPACE / "knowledge" / "osint"
            out_dir.mkdir(parents=True, exist_ok=True)
            date_str = datetime.now().strftime("%Y-%m-%d")
            slug = re.sub(r"[^a-z0-9]", "-", target)[:40]
            out_path = out_dir / f"{date_str}-domain-{slug}.md"

        out_path.write_text(report)
        print(f"\n✅ Report saved to: {out_path}")
        print(f"   Subdomains found: {len(data.get('cert_transparency', {}).get('unique_subdomains', []))}")
        dns = data.get("dns", {})
        print(f"   DNS records: {', '.join(dns.keys()) if dns else 'none'}")
        ip_info = data.get("ip_info", {})
        if ip_info.get("country"):
            print(f"   Host location: {ip_info.get('city')}, {ip_info.get('country')}")


if __name__ == "__main__":
    main()
