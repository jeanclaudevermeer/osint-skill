"""
USA Regional Investigation Module
==================================
Public records and sources specific to the United States.
"""

from urllib.parse import quote_plus


def investigate(name, location_detail=None):
    """
    Investigate a person in US public records.
    Returns a list of findings.
    """
    findings = []
    
    # Split name for searching
    name_parts = name.split()
    first_name = name_parts[0] if name_parts else ""
    last_name = name_parts[-1] if len(name_parts) > 1 else ""
    
    # Whitepages
    whitepages_url = f"https://www.whitepages.com/name/{name.replace(' ', '-')}" if last_name else f"https://www.whitepages.com/name/{name}"
    findings.append({
        "title": f"Whitepages: {name}",
        "url": whitepages_url,
        "description": "People search including addresses, phone numbers, and public records. Note: Some features require payment.",
        "source": "Whitepages",
        "type": "people_search",
    })
    
    # Spokeo
    spokeo_url = f"https://www.spokeo.com/{name.replace(' ', '-')}" if last_name else f"https://www.spokeo.com/{name}"
    findings.append({
        "title": f"Spokeo: {name}",
        "url": spokeo_url,
        "description": "People search aggregator with public records, social media, and contact info.",
        "source": "Spokeo",
        "type": "people_search",
    })
    
    # SEC EDGAR (if might be involved in public companies)
    edgar_url = f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&owner=include&fname={quote_plus(first_name)}&lname={quote_plus(last_name)}"
    findings.append({
        "title": f"SEC EDGAR: {name}",
        "url": "https://www.sec.gov/edgar/searchedgar/peoplesearch",
        "description": "Search SEC filings for corporate officers, directors, and beneficial owners of public companies.",
        "source": "SEC EDGAR",
        "type": "securities_filings",
    })
    
    # PACER (Federal Court Records) - note: requires account
    findings.append({
        "title": f"PACER (Federal Court Records)",
        "url": "https://pacer.uscourts.gov/",
        "description": f"Search federal court cases involving {name}. Requires PACER account and payment for document access.",
        "source": "PACER",
        "type": "court_records",
    })
    
    # State-specific court records hint
    findings.append({
        "title": "State Court Records",
        "url": "https://www.ncsc.org/information-and-resources/state-court-websites",
        "description": f"Search state court records for {name}. Access varies by state; some require in-person requests.",
        "source": "State Courts",
        "type": "court_records",
    })
    
    # Property records
    findings.append({
        "title": "County Property Records",
        "url": "https://www.netronline.com/public_records/",
        "description": f"Search county assessor and recorder records for property ownership by {name}.",
        "source": "County Records",
        "type": "property_records",
    })
    
    # Voter records (where public)
    findings.append({
        "title": "Voter Records",
        "url": "https://voterrecords.com/",
        "description": f"Search public voter registration records (availability varies by state).",
        "source": "Voter Records",
        "type": "voter_records",
    })
    
    # Professional licenses
    findings.append({
        "title": "Professional License Verification",
        "url": "https://www.licenselookup.org/",
        "description": f"Search state professional licensing boards for licenses held by {name} (medical, legal, contracting, etc.).",
        "source": "License Lookup",
        "type": "professional_license",
    })
    
    # US News Sources
    news_sources = [
        ("Google News", f"https://news.google.com/search?q={quote_plus(name)}"),
        ("Reuters", f"https://www.reuters.com/search/news?blob={quote_plus(name)}"),
        ("AP News", f"https://apnews.com/search?q={quote_plus(name)}"),
        ("CNN", f"https://www.cnn.com/search?q={quote_plus(name)}"),
    ]
    
    for source_name, url in news_sources:
        findings.append({
            "title": f"{source_name}: {name}",
            "url": url,
            "description": f"Search {source_name} for news articles mentioning {name}.",
            "source": source_name,
            "type": "news",
        })
    
    # LinkedIn (strong professional network in US)
    findings.append({
        "title": f"LinkedIn: {name}",
        "url": f"https://www.linkedin.com/search/results/people/?keywords={quote_plus(name)}",
        "description": "Search LinkedIn for professional profiles.",
        "source": "LinkedIn",
        "type": "professional_network",
    })
    
    # Location-specific hints
    if location_detail:
        location_lower = location_detail.lower()
        
        # Check for state references
        state_hints = []
        if any(x in location_lower for x in ["california", "ca"]):
            state_hints.append(("California", "https://businesssearch.sos.ca.gov/"))
        if any(x in location_lower for x in ["new york", "ny"]):
            state_hints.append(("New York", "https://apps.dos.ny.gov/publicInquiry/"))
        if any(x in location_lower for x in ["texas", "tx"]):
            state_hints.append(("Texas", "https://mycpa.cpa.state.tx.us/coa/"))
        if any(x in location_lower for x in ["florida", "fl"]):
            state_hints.append(("Florida", "https://search.sunbiz.org/"))
        
        for state_name, url in state_hints:
            findings.append({
                "title": f"{state_name} Business Entity Search",
                "url": url,
                "description": f"Search {state_name} Secretary of State business registry for companies associated with {name}.",
                "source": f"{state_name} SOS",
                "type": "state_business_registry",
            })
    
    return findings
