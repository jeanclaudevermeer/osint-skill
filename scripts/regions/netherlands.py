"""
Netherlands Regional Investigation Module
==========================================
Public records and sources specific to the Netherlands.
"""

from urllib.parse import quote_plus


def investigate(name, location_detail=None):
    """
    Investigate a person in Dutch public records.
    Returns a list of findings.
    """
    findings = []
    
    # KvK (Kamer van Koophandel) - Chamber of Commerce
    kvk_url = f"https://www.kvk.nl/zoeken/?q={quote_plus(name)}"
    findings.append({
        "title": f"KvK (Chamber of Commerce): {name}",
        "url": kvk_url,
        "description": "Search Dutch Chamber of Commerce for business registrations, directorships, and company associations. Basic info free; detailed extracts paid.",
        "source": "KvK",
        "type": "business_registry",
    })
    
    # Overheid.nl - Central government portal
    overheid_url = f"https://www.overheid.nl/zoekresultaten?query={quote_plus(name)}"
    findings.append({
        "title": f"Overheid.nl: {name}",
        "url": overheid_url,
        "description": "Search Dutch government publications, announcements, and official records.",
        "source": "Overheid.nl",
        "type": "government_records",
    })
    
    # Handelsregister (Trade Register)
    handelsregister_url = "https://www.kvk.nl/handelsregister/"
    findings.append({
        "title": f"Handelsregister (Trade Register): {name}",
        "url": handelsregister_url,
        "description": "Dutch Trade Register for business ownership and directorship information.",
        "source": "Handelsregister",
        "type": "trade_register",
    })
    
    # Dutch News Sources
    news_sources = [
        ("NOS Nieuws", f"https://nos.nl/zoeken/?q={quote_plus(name)}"),
        ("NU.nl", f"https://www.nu.nl/zoeken?q={quote_plus(name)}"),
        ("De Telegraaf", f"https://www.telegraaf.nl/zoeken?query={quote_plus(name)}"),
        ("Volkskrant", f"https://www.volkskrant.nl/zoeken?q={quote_plus(name)}"),
        ("AD.nl", f"https://www.ad.nl/zoeken?q={quote_plus(name)}"),
        ("NRC", f"https://www.nrc.nl/search/?q={quote_plus(name)}"),
    ]
    
    for source_name, url in news_sources:
        findings.append({
            "title": f"{source_name}: {name}",
            "url": url,
            "description": f"Search {source_name} for news articles mentioning {name}.",
            "source": source_name,
            "type": "news",
        })
    
    # LinkedIn Netherlands (professional network is strong in NL)
    findings.append({
        "title": f"LinkedIn Netherlands: {name}",
        "url": f"https://www.linkedin.com/search/results/people/?keywords={quote_plus(name)}",
        "description": "Search LinkedIn for professional profiles in the Netherlands.",
        "source": "LinkedIn",
        "type": "professional_network",
    })
    
    return findings
