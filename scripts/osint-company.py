#!/usr/bin/env python3
"""
osint-company.py — Belgian Corporate Intelligence Brief
Usage: python osint-company.py --company "Guardsquare" --domain "guardsquare.com"

Layers:
  1. DNS analysis  (MX/NS → mail + cloud provider)
  2. Subdomain enum (crt.sh certificate transparency → infra map)
  3. HTTP headers  (server software, security posture)
  4. GitHub org    (engineering culture, tech stack from repos)
  5. Job decoder   (paste job posting → red/green flag analysis)
  6. Dork generator (ready-to-use Google queries)
  7. Consolidated report
"""

import argparse
import os
import subprocess
import json
import re
import sys
import textwrap
from datetime import datetime

try:
    import requests
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────
TIMEOUT = 12

MAIL_PROVIDERS = {
    "google":       "Google Workspace (Gmail infra)",
    "aspmx":        "Google Workspace (Gmail infra)",
    "outlook":      "Microsoft 365 (Exchange Online)",
    "microsoft":    "Microsoft 365 (Exchange Online)",
    "protection.outlook": "Microsoft 365 (ATP enabled)",
    "protonmail":   "ProtonMail (privacy-focused)",
    "amazonses":    "Amazon SES (custom mail)",
    "mailjet":      "Mailjet / transactional",
    "sendgrid":     "SendGrid / transactional",
    "mimecast":     "Mimecast (email security gateway)",
}

DNS_PROVIDERS = {
    "cloudflare":   "Cloudflare (WAF + DDoS protection → security-aware)",
    "awsdns":       "AWS Route53",
    "azure":        "Azure DNS / Microsoft stack",
    "google":       "Google Cloud DNS",
    "ns1":          "NS1 (developer-focused)",
    "dnsimple":     "DNSimple",
}

RED_FLAGS = {
    "wear many hats":           "Klein team, brede scope — risico burnout",
    "fast-paced environment":   "Chaos, weinig structuur / processen",
    "fast-paced":               "Chaos, weinig structuur / processen",
    "self-starter":             "Geen begeleiding / mentoring aangeboden",
    "on-call":                  "Weekendwerk / reachability buiten uren verwacht",
    "marktconform":             "Loon waarschijnlijk aan onderkant markt",
    "competitive salary":       "Vaag — vraag altijd concreet getal",
    "startup environment":      "Lange uren, weinig formele processen",
    "no two days are the same": "Gebrek aan documentatie / consistentie",
    "other duties as assigned": "Grenzen onduidelijk — scope creep",
    "must be able to work independently": "Klein of geen IT-team",
    "legacy systems":           "Technische schuld, mogelijk saaier beheerwerk",
    "proven track record":      "Veel druk op resultaten, weinig inlooptijd",
    "can-do attitude":          "Cultuur van 'ja zeggen' zonder pushback",
    "passionate":               "Emotionele taal = overtime zonder extra pay",
    "entrepreneurial":          "Je doet het werk van meerdere mensen",
    "agile environment":        "Kan goed zijn; kan ook 'constant fire-fighting' betekenen",
    "must handle pressure":     "Hoge stress is norm, niet uitzondering",
}

GREEN_FLAGS = {
    "remote":                   "Remote-friendly of hybride cultuur",
    "learning budget":          "Investeert financieel in medewerkers",
    "training budget":          "Investeert financieel in medewerkers",
    "flexible hours":           "Autonomie en werk-privébalans gerespecteerd",
    "flexible working":         "Autonomie en werk-privébalans gerespecteerd",
    "clear career path":        "Groeistructuur aanwezig en gecommuniceerd",
    "documentation":            "Ze waarderen structuur en kennisoverdracht",
    "work-life balance":        "Bewust van employee wellbeing",
    "team of":                  "Team-grootte expliciet → weet wat je krijgt",
    "mentoring":                "Groeibegeleiding aanwezig",
    "certifications":           "Certificaten worden vergoed of gevaloriseerd",
    "lunch provided":           "Kleine extra's tonen zorg voor personeel",
    "open source":              "Engineering-driven, modern mindset",
    "modern stack":             "Geen legacy-hel, interessanter werk",
    "transparent":              "Communicatiecultuur is volwassen",
}

NACE_MAP = {
    "6201": "Ontwikkeling van computerprogrammatuur",
    "6202": "Advisering op het gebied van informatietechnologie",
    "6203": "Beheer van computerfaciliteiten (MSP/outsourcing)",
    "6209": "Overige IT-diensten",
    "6311": "Gegevensverwerking / webhosting",
    "6312": "Webportalen",
    "6399": "Overige informatiedienstverlening",
    "7010": "Advisering over bedrijfsvoering en management",
    "8412": "Openbaar bestuur (overheid)",
}

# ─────────────────────────────────────────────
# NEW: Company Registry APIs
# ─────────────────────────────────────────────

def companies_house_search(company_name: str, api_key: str = None) -> dict:
    """
    Search UK Companies House API.
    Requires COMPANIES_HOUSE_API_KEY environment variable or passed api_key.
    Free registration: https://developer.company-information.service.gov.uk/
    """
    if not REQUESTS_OK:
        return {"error": "requests not installed"}
    
    # Get API key
    if not api_key:
        api_key = os.environ.get("COMPANIES_HOUSE_API_KEY")
    
    if not api_key:
        return {"skipped": True, "reason": "COMPANIES_HOUSE_API_KEY not set (free at developer.company-information.service.gov.uk)"}
    
    # Companies House API - requires API key
    # Rate limit: 600 requests/5 minutes
    url = f"https://api.company-information.service.gov.uk/search/companies?q={requests.utils.quote(company_name)}"
    headers = {"Authorization": f"Bearer {api_key}"}
    
    try:
        r = requests.get(url, headers=headers, timeout=TIMEOUT)
        if r.status_code == 200:
            data = r.json()
            items = data.get("items", [])
            if items:
                # Return the first (best match) result
                best_match = items[0]
                return {
                    "found": True,
                    "company_number": best_match.get("company_number"),
                    "title": best_match.get("title"),
                    "company_type": best_match.get("company_type"),
                    "company_status": best_match.get("company_status"),
                    "date_of_creation": best_match.get("date_of_creation"),
                    "address": best_match.get("address_snippet"),
                    "url": f"https://find-and-update.company-information.service.gov.uk/company/{best_match.get('company_number')}",
                }
            return {"found": False, "reason": "no results"}
        elif r.status_code == 401:
            return {"found": False, "error": "invalid API key"}
        elif r.status_code == 429:
            return {"found": False, "error": "rate limited"}
        else:
            return {"found": False, "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"found": False, "error": str(e)}


def opencorporates_search(company_name: str, api_key: str = None) -> dict:
    """
    Search OpenCorporates API (free tier available).
    International company search - always run this.
    Get API key at: https://opencorporates.com/users/sign_up
    """
    if not REQUESTS_OK:
        return {"error": "requests not installed"}
    
    # Get API key (optional but recommended)
    if not api_key:
        api_key = os.environ.get("OPENCORPORATES_API_KEY")
    
    # OpenCorporates API - free tier for open data
    url = f"https://api.opencorporates.com/v0.4/companies/search?q={requests.utils.quote(company_name)}&per_page=5"
    headers = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    
    try:
        r = requests.get(url, headers=headers, timeout=TIMEOUT)
        if r.status_code == 200:
            data = r.json()
            companies = data.get("results", {}).get("companies", [])
            if companies:
                # Return top matches
                matches = []
                for c in companies[:3]:
                    company = c.get("company", {})
                    matches.append({
                        "name": company.get("name"),
                        "jurisdiction": company.get("jurisdiction_code"),
                        "company_number": company.get("company_number"),
                        "incorporation_date": company.get("incorporation_date"),
                        "dissolution_date": company.get("dissolution_date"),
                        "current_status": company.get("current_status"),
                        "registry_url": company.get("registry_url"),
                        "opencorporates_url": company.get("opencorporates_url"),
                    })
                return {"found": True, "matches": matches}
            return {"found": False, "reason": "no results"}
        elif r.status_code == 401:
            # Try without auth (some endpoints work without key)
            return {"found": False, "error": "authentication required - get free API key at opencorporates.com"}
        elif r.status_code == 429:
            return {"found": False, "error": "rate limited - consider getting API key"}
        else:
            return {"found": False, "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"found": False, "error": str(e)}


# ─────────────────────────────────────────────
# LAYER 1: DNS INTELLIGENCE
# ─────────────────────────────────────────────
def dns_intelligence(domain: str) -> dict:
    result = {}

    # MX → mail provider
    try:
        mx_raw = subprocess.run(
            ["dig", "+short", domain, "MX"],
            capture_output=True, text=True, timeout=8
        ).stdout.strip()
        mail = "Unknown"
        for key, label in MAIL_PROVIDERS.items():
            if key in mx_raw.lower():
                mail = label
                break
        result["mail"] = mail
        result["mx_raw"] = mx_raw or "(geen MX records)"
    except Exception as e:
        result["mail"] = f"Error: {e}"

    # NS → DNS provider
    try:
        ns_raw = subprocess.run(
            ["dig", "+short", domain, "NS"],
            capture_output=True, text=True, timeout=8
        ).stdout.strip()
        dns = "Unknown/Custom"
        for key, label in DNS_PROVIDERS.items():
            if key in ns_raw.lower():
                dns = label
                break
        result["dns"] = dns
        result["ns_raw"] = ns_raw or "(geen NS records)"
    except Exception as e:
        result["dns"] = f"Error: {e}"

    # A record → IP
    try:
        ip = subprocess.run(
            ["dig", "+short", domain, "A"],
            capture_output=True, text=True, timeout=8
        ).stdout.strip().split("\n")[0]
        result["ip"] = ip or "N/A"
    except:
        result["ip"] = "N/A"

    return result


# ─────────────────────────────────────────────
# LAYER 2: SUBDOMAIN ENUMERATION (crt.sh)
# ─────────────────────────────────────────────
def subdomain_enum(domain: str) -> list:
    if not REQUESTS_OK:
        return ["[requests not installed — install with: pip install requests]"]
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        r = requests.get(url, timeout=TIMEOUT)
        data = r.json()
        subdomains = set()
        for entry in data:
            for name in entry.get("name_value", "").split("\n"):
                name = name.strip().lstrip("*.")
                if name.endswith(domain) and name != domain:
                    subdomains.add(name)
        return sorted(subdomains)
    except Exception as e:
        return [f"crt.sh error: {e}"]


# ─────────────────────────────────────────────
# LAYER 3: HTTP HEADERS (security posture)
# ─────────────────────────────────────────────
def http_headers(domain: str) -> dict:
    if not REQUESTS_OK:
        return {"error": "requests not installed"}
    try:
        r = requests.get(f"https://{domain}", timeout=TIMEOUT,
                        allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
        headers = dict(r.headers)
        html_content = r.text[:50000]  # First 50KB for analysis
        signals = []
        detected_tech = []

        # Server/WAF detection
        server = headers.get("server", "").lower()
        if "cloudflare" in server:
            signals.append("Cloudflare (DDoS/WAF layer)")
            detected_tech.append("Cloudflare")
        if "awselb" in server or "elb.amazonaws" in server:
            detected_tech.append("AWS ELB")
        if "nginx" in server:
            detected_tech.append("Nginx")
        if "apache" in server:
            detected_tech.append("Apache")
        if "microsoft-iis" in server:
            detected_tech.append("Microsoft IIS")
        
        # X-Powered-By detection
        if "x-powered-by" in headers:
            xpb = headers["x-powered-by"]
            signals.append(f"Tech leak: X-Powered-By = {xpb}")
            if "php" in xpb.lower():
                detected_tech.append(f"PHP ({xpb})")
            if "asp.net" in xpb.lower():
                detected_tech.append(f"ASP.NET ({xpb})")
        
        # Security headers
        if "strict-transport-security" in headers:
            signals.append("HSTS enabled (security-conscious)")
        if "content-security-policy" in headers:
            signals.append("CSP enabled (XSS protection)")
        if "x-frame-options" in headers:
            signals.append("X-Frame-Options set (clickjacking protection)")
        if "x-content-type-options" in headers:
            signals.append("X-Content-Type-Options set (MIME sniffing protection)")
        
        # Generator meta tag detection (from HTML)
        generator_match = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
        if not generator_match:
            generator_match = re.search(r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']generator["\']', html_content, re.IGNORECASE)
        if generator_match:
            generator = generator_match.group(1).strip()
            signals.append(f"Generator meta tag: {generator}")
            detected_tech.append(f"Generator: {generator}")
        
        # CMS detection from HTML patterns
        if "wp-content" in html_content or "wordpress" in html_content.lower():
            detected_tech.append("WordPress")
        if "drupal" in html_content.lower():
            detected_tech.append("Drupal")
        if "joomla" in html_content.lower():
            detected_tech.append("Joomla")
        if "next.js" in html_content.lower() or "_next/" in html_content:
            detected_tech.append("Next.js")
        if "nuxt.js" in html_content.lower() or "_nuxt/" in html_content:
            detected_tech.append("Nuxt.js")
        if "react" in html_content.lower() and ("reactjs" in html_content.lower() or "data-reactroot" in html_content):
            detected_tech.append("React")
        if "vue.js" in html_content.lower() or "vuejs" in html_content.lower() or "__VUE__" in html_content:
            detected_tech.append("Vue.js")
        if "angular" in html_content.lower():
            detected_tech.append("Angular")
        
        # Framework detection from headers
        if "x-drupal" in headers:
            detected_tech.append("Drupal")
        if "x-generator" in headers:
            detected_tech.append(f"X-Generator: {headers['x-generator']}")
        
        # CDN detection
        if "x-amz-cf-id" in headers or "cloudfront" in headers.get("via", "").lower():
            detected_tech.append("AWS CloudFront")
        if "fastly" in headers.get("via", "").lower():
            detected_tech.append("Fastly CDN")
        
        if not signals:
            signals.append("No notable security headers — basic setup")

        return {
            "server": headers.get("server", "hidden"),
            "status": r.status_code,
            "signals": signals,
            "final_url": r.url,
            "detected_tech": list(set(detected_tech)),  # Deduplicate
        }
    except Exception as e:
        return {"error": str(e)}


# ─────────────────────────────────────────────
# LAYER 4: GITHUB INTELLIGENCE
# ─────────────────────────────────────────────
def github_check(company_name: str) -> dict:
    if not REQUESTS_OK:
        return {"found": False, "error": "requests not installed"}
    slug = company_name.lower().replace(" ", "-").replace(".", "")
    
    headers = {"Accept": "application/vnd.github.v3+json"}
    
    # Try org
    try:
        r = requests.get(f"https://api.github.com/orgs/{slug}", 
                        headers=headers, timeout=TIMEOUT)
        if r.status_code == 200:
            org = r.json()
            repos_r = requests.get(
                f"https://api.github.com/orgs/{slug}/repos?sort=pushed&per_page=8",
                headers=headers, timeout=TIMEOUT
            )
            repos = repos_r.json() if repos_r.status_code == 200 else []
            recent = [
                {"name": repo["name"], "lang": repo.get("language", "?"), 
                 "stars": repo.get("stargazers_count", 0)}
                for repo in repos if isinstance(repo, dict)
            ]
            # Infer stack from languages
            langs = [r["lang"] for r in recent if r["lang"] and r["lang"] != "?"]
            
            return {
                "found": True,
                "url": f"https://github.com/{slug}",
                "public_repos": org.get("public_repos", 0),
                "followers": org.get("followers", 0),
                "recent_repos": recent,
                "detected_languages": list(set(langs)),
                "culture_signal": _github_culture(org.get("public_repos", 0), recent),
            }
        # Try user (some companies use user accounts)
        r2 = requests.get(f"https://api.github.com/users/{slug}",
                         headers=headers, timeout=TIMEOUT)
        if r2.status_code == 200:
            return {"found": True, "url": f"https://github.com/{slug}", 
                   "note": "User account (not org)"}
        return {"found": False, "slug_tried": slug}
    except Exception as e:
        return {"found": False, "error": str(e)}

def _github_culture(num_repos: int, repos: list) -> str:
    if num_repos == 0:
        return "Gesloten broncode — traditioneel / enterprise bedrijf"
    elif num_repos < 5:
        return "Minimale open source aanwezigheid"
    elif num_repos < 20:
        return "Matige engineering-cultuur, selectief open source"
    else:
        return "Sterke engineering-cultuur — aktief open source, DevOps-minded"


# ─────────────────────────────────────────────
# LAYER 5: JOB POSTING DECODER
# ─────────────────────────────────────────────
def job_posting_decoder(text: str) -> dict:
    text_lower = text.lower()
    found_red = {k: v for k, v in RED_FLAGS.items() if k in text_lower}
    found_green = {k: v for k, v in GREEN_FLAGS.items() if k in text_lower}

    score = len(found_green) - (len(found_red) * 1.5)
    if score > 1:
        verdict = "🟢 Positief — meer green flags dan red flags"
    elif score < -1:
        verdict = "🔴 Riskant — meerdere red flags gedetecteerd"
    else:
        verdict = "🟡 Neutraal — gemengde signalen, meer research nodig"

    # Extract salary info
    salary_pattern = r'[€$][\s]?[\d,\.]+(?:\s*[-–]\s*[€$]?[\s]?[\d,\.]+)?'
    salaries = re.findall(salary_pattern, text)

    # Extract tech stack mentions
    tech_keywords = [
        "Linux", "Windows Server", "Active Directory", "Azure", "AWS", "GCP",
        "Kubernetes", "Docker", "VMware", "Ansible", "Terraform", "Python",
        "PowerShell", "M365", "Office 365", "ServiceNow", "Jira", "Confluence",
        "Cisco", "Fortinet", "pfSense", "SIEM", "SOC", "Zabbix", "Nagios",
    ]
    tech_found = [t for t in tech_keywords if t.lower() in text_lower]

    return {
        "verdict": verdict,
        "score": round(score, 1),
        "red_flags": found_red,
        "green_flags": found_green,
        "salary_mentions": salaries or ["(geen salarisinfo gevonden)"],
        "tech_stack_required": tech_found or ["(geen specifieke tech vermeld)"],
    }


# ─────────────────────────────────────────────
# LAYER 6: DORK GENERATOR
# ─────────────────────────────────────────────
def job_search_brave(company: str, api_key: str = None) -> dict:
    """
    Search for recent job postings via Brave Search API.
    Dork: "COMPANY" site:linkedin.com/jobs OR site:indeed.com OR site:glassdoor.com
    
    Requires BRAVE_API_KEY environment variable or passed api_key.
    """
    if not REQUESTS_OK:
        return {"error": "requests not installed"}
    
    # Get API key
    if not api_key:
        api_key = os.environ.get("BRAVE_API_KEY")
    
    if not api_key:
        return {"skipped": True, "reason": "BRAVE_API_KEY not set"}
    
    # Build search query for job postings
    query = f'"{company}" site:linkedin.com/jobs OR site:indeed.com OR site:glassdoor.com'
    url = "https://api.search.brave.com/res/v1/web/search"
    
    headers = {
        "X-Subscription-Token": api_key,
        "Accept": "application/json",
    }
    params = {
        "q": query,
        "count": 10,
        "offset": 0,
        "mkt": "en-US",
        "safesearch": "off",
        "freshness": "week",  # Recent postings
    }
    
    try:
        r = requests.get(url, headers=headers, params=params, timeout=TIMEOUT)
        if r.status_code == 200:
            data = r.json()
            results = []
            
            web_results = data.get("web", {}).get("results", [])
            for result in web_results[:8]:
                results.append({
                    "title": result.get("title"),
                    "url": result.get("url"),
                    "description": result.get("description", "")[:200],
                })
            
            # Extract tech stack signals from job descriptions
            tech_signals = []
            tech_keywords = [
                "python", "java", "javascript", "typescript", "go", "golang", "rust",
                "kubernetes", "docker", "aws", "azure", "gcp", "terraform", "ansible",
                "react", "vue", "angular", "node.js", "django", "flask", "spring",
                "sql", "postgresql", "mysql", "mongodb", "redis", "elasticsearch",
                "linux", "devops", "sre", "platform engineer", "sysadmin",
            ]
            
            all_text = " ".join([r.get("description", "") + " " + r.get("title", "") for r in results]).lower()
            for tech in tech_keywords:
                if tech in all_text:
                    tech_signals.append(tech)
            
            return {
                "found": True,
                "job_count": len(results),
                "jobs": results,
                "tech_signals": list(set(tech_signals)),
                "growth_signal": len(results) >= 3,  # Multiple postings = likely hiring
            }
        elif r.status_code == 401:
            return {"error": "Invalid API key"}
        elif r.status_code == 429:
            return {"error": "Rate limited"}
        else:
            return {"error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"error": str(e)}


def dork_generator(company: str, domain: str) -> list:
    return [
        f'site:glassdoor.com "{company}" reviews',
        f'site:indeed.com "{company}" reviews OR beoordelingen',
        f'"{company}" (ontslag OR layoff OR reorganisatie OR faillissement OR "going concern")',
        f'"{company}" ("great place to work" OR award OR "best employer" OR bekroond)',
        f'"{company}" (hack OR breach OR datalek OR cyberaanval OR "security incident")',
        f'site:datanews.be OR site:ict.be OR site:computable.be "{company}"',
        f'site:linkedin.com/in "{company}" "system administrator" OR sysadmin OR "IT engineer"',
        f'site:github.com "{domain}" OR "{company.lower().replace(" ", "")}"',
        f'site:ejustice.just.fgov.be "{company}"',  # Belgian Official Gazette
        f'"{company}" vacature OR "we are hiring" OR jobs site:linkedin.com OR site:ictjob.be',
        f'"{domain}" filetype:pdf OR inurl:careers OR inurl:jobs',
    ]


# ─────────────────────────────────────────────
# REPORT GENERATION
# ─────────────────────────────────────────────
def generate_report(company: str, domain: str, data: dict) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    dns = data.get("dns", {})
    http = data.get("http", {})
    gh = data.get("github", {})
    job = data.get("job", {})
    subdomains = data.get("subdomains", [])
    dorks = data.get("dorks", [])
    opencorp = data.get("opencorporates", {})
    companies_house = data.get("companies_house", {})
    brave_jobs = data.get("brave_jobs", {})

    lines = [
        f"# 🏢 Company Intelligence Brief: {company}",
        f"**Domein:** {domain}  |  **Gegenereerd:** {now}",
        "",
        "---",
        "",
    ]
    
    # ── Company Registry Data ───────────────────────────────────────────────
    lines.append("## 📋 Company Registry Data")
    lines.append("")
    
    # OpenCorporates (always shown if found)
    if opencorp.get("skipped"):
        lines.append(f"*OpenCorporates: {opencorp.get('reason', 'API key required')}*")
        lines.append("")
    elif opencorp.get("found") and opencorp.get("matches"):
        lines.append("### 🌍 OpenCorporates (International)")
        for match in opencorp["matches"][:2]:  # Show top 2
            lines.append(f"- **{match.get('name', '?')}** ({match.get('jurisdiction', '?')})")
            lines.append(f"  - Status: {match.get('current_status', 'unknown')}")
            if match.get("incorporation_date"):
                lines.append(f"  - Incorporated: {match['incorporation_date']}")
            if match.get("opencorporates_url"):
                lines.append(f"  - URL: {match['opencorporates_url']}")
        lines.append("")
    elif opencorp.get("error"):
        lines.append(f"*OpenCorporates: {opencorp['error']}*")
        lines.append("")
    
    # Companies House (UK only)
    if companies_house.get("skipped"):
        lines.append(f"*Companies House: {companies_house.get('reason', 'API key required')}*")
        lines.append("")
    elif companies_house.get("found"):
        lines.append("### 🇬🇧 UK Companies House")
        lines.append(f"- **Company:** {companies_house.get('title', '?')}")
        lines.append(f"- **Number:** {companies_house.get('company_number', '?')}")
        lines.append(f"- **Type:** {companies_house.get('company_type', '?')}")
        lines.append(f"- **Status:** {companies_house.get('company_status', '?')}")
        if companies_house.get("date_of_creation"):
            lines.append(f"- **Created:** {companies_house['date_of_creation']}")
        if companies_house.get("address"):
            lines.append(f"- **Address:** {companies_house['address']}")
        if companies_house.get("url"):
            lines.append(f"- **URL:** {companies_house['url']}")
        lines.append("")
    
    # Fallback if no registry data found
    if not opencorp.get("found") and not companies_house.get("found"):
        lines.append("*No registry data found via OpenCorporates or Companies House*")
        lines.append("")
    
    # ── DNS & Infrastructure ────────────────────────────────────────────────
    lines.extend([
        "## 📡 DNS & Infrastructure",
        f"- **Mailprovider:** {dns.get('mail', '?')}",
        f"- **DNS provider:** {dns.get('dns', '?')}",
        f"- **IP:** {dns.get('ip', '?')}",
        f"- **HTTP Status:** {http.get('status', '?')}  |  **Server:** {http.get('server', '?')}",
    ])

    if http.get("signals"):
        lines.append("- **Security signalen:**")
        for s in http["signals"]:
            lines.append(f"  - {s}")
    
    # NEW: Tech detection
    if http.get("detected_tech"):
        lines.append(f"- **Detected Technologies:** {', '.join(http['detected_tech'])}")

    lines += ["", "## 🌐 Subdomains (via crt.sh)"]
    if subdomains and not subdomains[0].startswith("["):
        lines.append(f"**{len(subdomains)} subdomains gevonden** — toont infrastructuurkaart:")
        for s in subdomains[:15]:
            # Add annotations for known patterns
            note = ""
            if "vpn." in s: note = "← VPN toegang"
            elif "mail." in s or "smtp." in s: note = "← Mailserver"
            elif "dev." in s or "staging." in s or "test." in s: note = "← Ontwikkelomgeving"
            elif "admin." in s or "portal." in s: note = "← Admin interface"
            elif "git." in s or "gitlab." in s: note = "← Eigen Git server"
            elif "monitor." in s or "grafana." in s or "zabbix." in s: note = "← Monitoring"
            lines.append(f"  - `{s}` {note}")
        if len(subdomains) > 15:
            lines.append(f"  - ... en {len(subdomains)-15} meer")
    else:
        lines.append("- Geen subdomains gevonden / crt.sh fout")

    lines += ["", "## 👨‍💻 GitHub Aanwezigheid"]
    if gh.get("found"):
        lines += [
            f"- **URL:** {gh.get('url')}",
            f"- **Public repos:** {gh.get('public_repos', '?')}",
            f"- **Followers:** {gh.get('followers', '?')}",
            f"- **Cultuur:** {gh.get('culture_signal', '?')}",
        ]
        if gh.get("detected_languages"):
            lines.append(f"- **Talen in repos:** {', '.join(gh['detected_languages'])}")
        if gh.get("recent_repos"):
            lines.append("- **Recente repos:**")
            for repo in gh["recent_repos"][:5]:
                lines.append(f"  - `{repo['name']}` ({repo['lang']}, ⭐{repo['stars']})")
    else:
        lines += [
            "- Geen publieke GitHub org gevonden",
            "- Betekenis: gesloten broncode / traditioneel bedrijf / gebruikt GitLab/Bitbucket",
        ]

    # ── Job Posting Analysis ───────────────────────────────────────────────
    # From file upload
    if job:
        lines += [
            "", "## 📋 Job Posting Analyse (from file)",
            f"**Verdict:** {job['verdict']}  (score: {job['score']})",
            "",
            f"**Tech stack vermeld:** {', '.join(job['tech_stack_required'])}",
            f"**Salaris info:** {', '.join(job['salary_mentions'])}",
        ]
        if job["red_flags"]:
            lines += ["", "**🚩 Red Flags:**"]
            for phrase, meaning in job["red_flags"].items():
                lines.append(f"  - `\"{phrase}\"` → {meaning}")
        if job["green_flags"]:
            lines += ["", "**✅ Green Flags:**"]
            for phrase, meaning in job["green_flags"].items():
                lines.append(f"  - `\"{phrase}\"` → {meaning}")
    
    # From Brave Search API
    if brave_jobs and not brave_jobs.get("skipped"):
        lines += ["", "## 💼 Recent Job Postings (Brave Search)"]
        if brave_jobs.get("error"):
            lines.append(f"*Error: {brave_jobs['error']}*")
        elif brave_jobs.get("found"):
            lines.append(f"**{brave_jobs.get('job_count', 0)} recent postings found**")
            if brave_jobs.get("growth_signal"):
                lines.append("🚀 *Active hiring detected — company is growing*")
            if brave_jobs.get("tech_signals"):
                lines.append(f"**Tech signals:** {', '.join(brave_jobs['tech_signals'][:10])}")
            lines.append("")
            lines.append("**Recent postings:**")
            for job_posting in brave_jobs.get("jobs", [])[:5]:
                title = job_posting.get("title", "Untitled")
                url = job_posting.get("url", "")
                desc = job_posting.get("description", "")[:100]
                if url:
                    lines.append(f"- [{title}]({url})")
                else:
                    lines.append(f"- {title}")
                if desc:
                    lines.append(f"  > {desc}...")
        lines.append("")

    lines += ["", "## 🔍 Google Dork Queries", "Kopieer en plak in Google:"]
    for dork in dorks:
        lines.append(f"```\n{dork}\n```")

    lines += ["", "## 💡 Interview Hooks"]
    hooks = []
    mail = dns.get("mail", "")
    if "Microsoft" in mail:
        hooks.append("Noem je MS-900 studie + M365 admin ervaring — dat is precies hun omgeving")
    if "Google Workspace" in mail:
        hooks.append("Noem je Google Workspace kennis (Drive, Admin console, Groups)")
    if gh.get("found") and gh.get("public_repos", 0) > 10:
        hooks.append("Complimenteer hun open source bijdragen — toont dat je research deed")
    if job.get("tech_stack_required"):
        stack = job["tech_stack_required"]
        hooks.append(f"Bereid concrete verhalen voor over: {', '.join(stack[:4])}")

    sub_intel = [s for s in subdomains if any(x in s for x in ["vpn", "git", "monitor", "dev"])]
    if sub_intel:
        hooks.append(f"Je zag subdomains die infra tonen: {', '.join(sub_intel[:3])} — vraag ernaar")

    if not hooks:
        hooks.append("Gebruik de dork queries hierboven om nieuws/cultuur te vinden voor interview hooks")

    for hook in hooks:
        lines.append(f"- {hook}")

    lines += [
        "", "---",
        "",
        "## 🗺️ Handmatige Vervolgstappen",
        "- [ ] KBO opzoeken → https://kbopub.economie.fgov.be (oprichtingsjaar, NACE, rechtsvorm)",
        "- [ ] FinCheck → https://fincheck.be/en (omzet, personeelsgroei, schuldratio)",
        "- [ ] Glassdoor reviews lezen (filter: recent + IT medewerkers)",
        "- [ ] LinkedIn company page → headcount trend, recent hires in IT",
        "- [ ] Wappalyzer extensie op hun website draaien",
        "",
        f"*Gegenereerd door osint-company.py — James Neural — {now}*",
    ]

    return "\n".join(lines)


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Corporate OSINT Intelligence Brief — Belgian Focus",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Examples:
          python osint-company.py --company "Guardsquare" --domain "guardsquare.com"
          python osint-company.py --company "Smals" --domain "smals.be" --job-posting job.txt
          python osint-company.py --company "KBC" --domain "kbc.be" --skip-http
        """)
    )
    parser.add_argument("--company", required=True, help="Company name")
    parser.add_argument("--domain", required=True, help="Primary domain (e.g. guardsquare.com)")
    parser.add_argument("--job-posting", help="Path to job posting text file to decode")
    parser.add_argument("--skip-http", action="store_true", help="Skip HTTP header scan")
    parser.add_argument("--skip-subdomains", action="store_true", help="Skip crt.sh subdomain enum")
    parser.add_argument("--output", help="Save report to file (default: prints to stdout)")
    parser.add_argument("--json", action="store_true", help="Output raw JSON data")

    args = parser.parse_args()

    if not REQUESTS_OK:
        print("[!] Warning: 'requests' library not installed. Some layers disabled.")
        print("[!] Install with: pip install requests\n")

    data = {}

    print(f"[*] Analyseren: {args.company} ({args.domain})", file=sys.stderr)
    
    # ── Company Registry Lookups ────────────────────────────────────────────
    print("[*] OpenCorporates lookup...", file=sys.stderr)
    data["opencorporates"] = opencorporates_search(args.company)
    if data["opencorporates"].get("found"):
        print(f"    → Found in {len(data['opencorporates'].get('matches', []))} jurisdiction(s)", file=sys.stderr)
    
    # UK Companies House (if location suggests UK or always try)
    print("[*] UK Companies House lookup...", file=sys.stderr)
    data["companies_house"] = companies_house_search(args.company)
    if data["companies_house"].get("found"):
        print(f"    → UK company found: {data['companies_house'].get('title', '')}", file=sys.stderr)

    print("[*] DNS intelligence...", file=sys.stderr)
    data["dns"] = dns_intelligence(args.domain)

    if not args.skip_subdomains:
        print("[*] Subdomain enumeration (crt.sh)...", file=sys.stderr)
        data["subdomains"] = subdomain_enum(args.domain)
        print(f"    → {len(data['subdomains'])} subdomains gevonden", file=sys.stderr)

    if not args.skip_http:
        print("[*] HTTP headers scan...", file=sys.stderr)
        data["http"] = http_headers(args.domain)

    print("[*] GitHub check...", file=sys.stderr)
    data["github"] = github_check(args.company)

    data["dorks"] = dork_generator(args.company, args.domain)
    
    # ── Brave Search Job Analysis ───────────────────────────────────────────
    print("[*] Brave Search job analysis...", file=sys.stderr)
    data["brave_jobs"] = job_search_brave(args.company)

    if args.job_posting:
        print(f"[*] Job posting decoder: {args.job_posting}", file=sys.stderr)
        try:
            with open(args.job_posting, "r") as f:
                data["job"] = job_posting_decoder(f.read())
        except FileNotFoundError:
            print(f"[!] Job posting file niet gevonden: {args.job_posting}", file=sys.stderr)

    if args.json:
        print(json.dumps(data, indent=2, default=str))
        return

    report = generate_report(args.company, args.domain, data)

    if args.output:
        with open(args.output, "w") as f:
            f.write(report)
        print(f"[✓] Report opgeslagen in: {args.output}", file=sys.stderr)
    else:
        print(report)


if __name__ == "__main__":
    main()
