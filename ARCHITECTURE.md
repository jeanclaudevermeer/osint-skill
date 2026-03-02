# OSINT Skill — Architecture Documentation

**Version:** 3.0 — Orchestrated Intelligence  
**Total Lines:** ~15,000  
**Scripts:** 17 Python modules (tools layer)  
**Last Updated:** 2026-02-26  
**Architecture:** Opus orchestrates, Sonnet executes (Anthropic Orchestrator-Workers pattern)

---

## Overview

The OSINT skill is a modular intelligence gathering system. v3.0 introduces **Opus-orchestrated investigations** based on Anthropic's Orchestrator-Workers pattern (ref: `memory/research/anthropic-orchestration.md`).

### v3.0 Architecture: Intelligence Layer Separation

```
┌─────────────────────────────────────────────────┐
│                INTELLIGENCE LAYER                │
│            (Opus — Orchestrator)                 │
│                                                 │
│  1. Understand target (disambiguate)            │
│  2. Recon (web_search + browser, direct)        │
│  3. Plan (which tools, which identifiers)       │
│  4. Evaluate worker output (filter, correlate)  │
│  5. Synthesize (write dossier with analysis)    │
└──────────────┬──────────────────────────────────┘
               │ spawn with tight instructions
               ▼
┌─────────────────────────────────────────────────┐
│                 TOOLS LAYER                      │
│           (Sonnet Workers + Python Scripts)      │
│                                                 │
│  osint-dorking.py    osint-profile.py           │
│  osint-username.py   osint-breach.py            │
│  osint-pivot.py      osint-social-graph.py      │
│  osint-wayback.py    osint-geo.py               │
│  osint-image.py      osint-company.py           │
│  osint-recon.py      osint-person.py            │
│  osint-investigate.py  osint-domain.py          │
└─────────────────────────────────────────────────┘
```

**Key principle:** Scripts are dumb tools that gather data. Intelligence (disambiguation, false positive filtering, correlation, analysis) lives in the orchestrator. Sonnet executes specific phases with explicit instructions. Opus evaluates and synthesizes.

**Previous architecture (v2.0):** Single sub-agent runs `osint-full.py --recon` which blindly executes all phases. Still available as legacy/automated mode but produces lower quality results, especially for common names or non-tech targets.

---

## Script Inventory

| Script | Lines | Purpose | Phase |
|--------|-------|---------|-------|
| `osint-recon.py` | 1047 | Intelligent pre-research (Brave + page reading) | 0 |
| `osint-username.py` | 991 | Core username scan across 31 platforms | 1 |
| `osint-email.py` | 715 | Email registration checking | 2 |
| `osint-username-extended.py` | 615 | Extended scan using Maigret DB (1700+ platforms) | 3 |
| `osint-dorking.py` | 386 | Brave Search API dorking | 4 |
| `osint-pivot.py` | 1097 | Cross-platform pivot engine | 5 |
| `osint-profile.py` | 1049 | Deep profile scraping | 6 |
| `osint-breach.py` | 657 | Data breach checking | 7 |
| `osint-full.py` | 1257 | Full pipeline orchestrator | 8 |
| `osint-maigret.py` | 430 | Standalone Maigret scanner | 9 |
| `osint-wayback.py` | 330 | Wayback Machine historical snapshots | 10 |
| `osint-social-graph.py` | 731 | GitHub network graph analysis | 11 |
| `osint-image.py` | 881 | Avatar collection and cross-matching | 12 |
| `osint-geo.py` | 1041 | Geolocation intelligence | 13 |
| `osint-company.py` | 883 | Corporate intelligence briefs | — |
| `osint-person.py` | 674 | Name-based person search | — |
| `osint-investigate.py` | 938 | Unified investigation (person/username/email) | — |
| `osint-domain.py` | 436 | Domain/IP reconnaissance | — |
| `generate-dossier-pdf.py` | 792 | PDF dossier generator | — |

---

## Phase 0: Recon (osint-recon.py) ← NEW IN v2.0

### Purpose
Intelligent iterative pre-research. Given a name/username/domain, discover who the target is, what platforms they use, and what their professional profile looks like — before running any downstream scans.

### Architecture: 3-Round Iterative Search

```
Input (name/username/location/company/domain)
    │
    ▼
Round 1 — Broad Discovery
    • Generate 5-8 search queries from input
    • Query Brave Search API
    • Read top-ranked pages (fetch + parse meta/title/body)
    • Extract: names, usernames, emails, locations, roles, platforms
    • Score relevance (domain ownership boost, dictionary penalty)
    │
    ▼
Round 2 — Targeted Follow-up
    • Generate queries from Round 1 findings
    • Focus on gaps: missing email, unclear role, unconfirmed platforms
    • Re-score with accumulated context
    │
    ▼
Round 3 — Gap Fill
    • Identify what's still missing from structured profile
    • Targeted queries to fill specific gaps
    │
    ▼
Output
    • target.json — structured machine-readable profile
    • <slug>-recon.md — human-readable intelligence report
```

### target.json Schema

```json
{
  "identity": {
    "names": ["Full Name", "Nickname"],
    "usernames": ["handle1", "handle2"],
    "emails": ["user@example.com"],
    "locations": ["City, Country"]
  },
  "professional": {
    "role": "Developer, entrepreneur, educator",
    "skills": ["JavaScript", "React", "Python"],
    "companies": ["Acme Corp", "Side Project LLC"]
  },
  "platforms": [
    {
      "platform": "GitHub",
      "url": "https://github.com/handle",
      "confidence": 0.9
    },
    {
      "platform": "Twitter",
      "url": "https://twitter.com/handle",
      "confidence": 0.85
    }
  ],
  "organizations": ["React Summit", "GraphQL Conf"],
  "gaps": ["phone", "linkedin_url", "dob"]
}
```

### Key Algorithms

**Name Disambiguation:**
- Builds a name fingerprint from input (surname tokens)
- Scores each search result against expected name tokens
- Filters results where name mismatch exceeds threshold
- Example: searching "Kitze" filters out "Sabine Kitze" (wrong person)

**Noise Domain Filtering:**
- Blocklist of 30+ domains: dictionaries, people-search aggregators, translation sites
- These generate false positives but carry no actionable data

**Relevance Scoring:**
```python
score = base_relevance
if target_domain_in_url:      score += 0.3   # Domain ownership boost
if dictionary_site:           score -= 0.5   # Dictionary penalty
if linkedin_mismatch:         score -= 0.4   # Wrong person penalty
if name_tokens_match:         score += 0.2   # Name match boost
```

**Professional Extraction:**
- Parses page `<title>` and `<meta description>` for role keywords
- Recognizes patterns: "X | Developer", "Y - Founder at Z", "About John Doe"
- Extracts tech skills from keyword frequency in page content

---

## Phase 0→N: Multi-Target Execution (osint-full.py v2.0)

### Data Flow

```
User
  │
  ├── --recon flag
  │     │
  │     ▼
  │   Phase 0: osint-recon.py
  │     → Brave Search (3 rounds)
  │     → target.json saved
  │     │
  │     ▼
  │   Parse target.json
  │     → extract all usernames
  │     → extract all emails
  │     │
  │     ▼
  │   For each username × each phase:
  │     Phase 1: osint-username.py  (username scan)
  │     Phase 2: osint-email.py     (each email)
  │     Phase 4: osint-dorking.py   (each username)
  │     Phase 5: osint-pivot.py     (each username)
  │     Phase 6: osint-profile.py   (each username)
  │     Phase 7: osint-breach.py    (each email)
  │     Phase 10: osint-wayback.py  (each username)
  │     Phase 11: osint-social-graph.py
  │     Phase 12: osint-image.py
  │     Phase 13: osint-geo.py
  │     │
  │     ▼
  │   Assemble master dossier
  │     + "Recon Intelligence" section at top
  │     → FULL-DOSSIER-<slug>.md
  │
  └── --target path/to/target.json (skip Phase 0, use existing recon)
        │
        └── (same flow as above, starting from Parse target.json)
```

### Multi-Target Pattern
When recon discovers multiple usernames (e.g., `thekitze` and `kitze`), **each username is run through every applicable phase**. Results are merged in the dossier with source attribution.

### Recon Intelligence Section
The final dossier opens with a dedicated section summarizing:
- Discovered identity (names, usernames, emails)
- Professional profile (role, skills, companies)
- Confirmed platforms with confidence scores
- Data gaps identified during recon
- Round-by-round discovery summary

---

## Phases 1–13: Individual Module Architecture

### Phase 1: Username Discovery (osint-username.py)

**Confidence Algorithm:**
```python
if status == 200 and profile_markers_present:
    confidence = "HIGH"
elif status == 200 and username_in_content:
    confidence = "MEDIUM"
elif status == 200:
    confidence = "UNCERTAIN"
else:
    confidence = "NOT_FOUND"
```

Features: 31 platforms, smart alias generation (20 variations), confidence filtering.

---

### Phase 2: Email Enumeration (osint-email.py)

**Technique:** Forgot-password / registration probe (same as `holehe` tool).

| Signal | Confidence |
|--------|------------|
| email_is_taken: true | CONFIRMED |
| "Enter password" | CONFIRMED |
| HTTP 200 + no error | POSSIBLE |
| "Not found" | NOT_FOUND |

---

### Phase 3: Extended Scanning

**osint-username-extended.py** — 1,727 platforms from cleaned Maigret data, category filtering.  
**osint-maigret.py** — Direct Maigret JSON, tag-based filtering, 40 concurrent workers.

---

### Phase 4: Web Dorking (osint-dorking.py)

**API:** Brave Search API (2000 queries/month free).

10 dork categories: reddit, linkedin, medium, stackoverflow, twitter, github, facebook, contact, identity, professional.

---

### Phase 5: Cross-Pivot (osint-pivot.py)

Extracts alternate usernames, email patterns, website links from: GitHub, Reddit, Dev.to, Linktree, YouTube, HackerNews.

---

### Phase 6: Deep Profile (osint-profile.py)

Platforms: GitHub, Reddit, Dev.to, HackerNews, npm. Extracts: tech stack, activity patterns, influence metrics.

---

### Phase 7: Breach Check (osint-breach.py)

Sources: HIBP (k-anonymity SHA-1), EmailRep.io, LeakCheck, BreachDirectory.

---

### Phase 8: Pipeline Orchestrator (osint-full.py)

Runs phases in sequence, assembles master dossier with executive summary, identity correlation, platform presence, timeline, confidence matrix.

---

### Phase 9: Maigret Integration

**Data pipeline:** Load Maigret `data.json` → filter usable platforms → sort by Alexa rank → export to `maigret-platforms.json`.

CheckTypes: `status_code`, `message`, `response_url`.

---

### Phase 10–13: Wayback, Social Graph, Image, Geo

See individual module docs. All support `--no-save`, `--output`, `--timeout`.

---

## Corporate Module (osint-company.py)

**Layers:** DNS/MX/NS/TXT, crt.sh (subdomains), HTTP fingerprinting, GitHub org analysis, job posting NLP decoder.

**Regional modules:** Belgium (KBO, Staatsblad, Pagesdor), Netherlands (KvK, Overheid.nl), USA (SEC EDGAR, OpenCorporates).

---

## Shared Patterns

All scripts use:
- Browser-like User-Agent headers
- `requests.Session` with retry logic (3 retries, exponential backoff)
- Standard markdown report format with executive summary
- `--no-save` / `--output` flags for output control
- Consistent confidence levels: HIGH / MEDIUM / UNCERTAIN / NOT_FOUND

---

## Data Sources Reference

| Source | Rate Limit | Auth |
|--------|------------|------|
| Brave Search | 2000/mo | API key |
| crt.sh | None | None |
| ip-api.com | 45/min | None |
| archive.org CDX | Reasonable | None |
| GitHub API | 60-5000/hr | Optional |
| HIBP | 1.5s delay | None (k-anon) |
| EmailRep | 30/day free | Optional |
| Shodan | 1 req/s | API key |

---

## Future Enhancements

1. Telegram username enumeration (tg:// links)
2. Discord server membership reverse lookup
3. EXIF photo metadata extraction
4. Blockchain address correlation
5. Dark web search (Tor .onion)
