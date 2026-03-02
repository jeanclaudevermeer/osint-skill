"""
Belgium Regional Investigation Module
=====================================
Public records and sources specific to Belgium.
"""

from urllib.parse import quote_plus


def investigate(name, location_detail=None):
    """
    Investigate a person in Belgian public records.
    Returns a list of findings.
    """
    findings = []
    
    # KBO/BCE (Crossroads Bank for Enterprises)
    # Public search - manual lookup required
    kbo_search_url = f"https://kbopub.economie.fgov.be/kbopub/zoeknaamfonetischform.html?naam={quote_plus(name)}"
    findings.append({
        "title": f"KBO/BCE Search: {name}",
        "url": kbo_search_url,
        "description": "Search Crossroads Bank for Enterprises for companies, self-employed status, and business associations. Manual lookup required.",
        "source": "KBO/BCE",
        "type": "business_registry",
    })
    
    # Staatsblad / Moniteur Belge (Official Gazette)
    staatsblad_url = f"https://www.ejustice.just.fgov.be/tsv/tsv_nL.htm"
    findings.append({
        "title": f"Staatsblad/Moniteur Belge Search",
        "url": staatsblad_url,
        "description": f"Search Belgian Official Gazette for legal notices, appointments, company changes, and official publications related to {name}.",
        "source": "Staatsblad/Moniteur",
        "type": "legal_gazette",
    })
    
    # Justice portal (court cases, insolvencies)
    justice_url = f"https://www.ejustice.just.fgov.be/tsv/tsv_nL.htm"
    findings.append({
        "title": f"Justice Portal: {name}",
        "url": justice_url,
        "description": "Search for court decisions, insolvencies, and legal proceedings. Note: Limited public access; some records require login.",
        "source": "Federal Justice Portal",
        "type": "legal_records",
    })
    
    # Pagesdor (Golden Pages) - business directory
    pagesdor_url = f"https://www.pagesdor.be/q/business/1/{quote_plus(name.replace(' ', '+'))}"
    findings.append({
        "title": f"Pagesdor (Golden Pages): {name}",
        "url": pagesdor_url,
        "description": "Search Belgian business directory for professional listings and contact information.",
        "source": "Pagesdor",
        "type": "business_directory",
    })
    
    # Belgian News Sources
    news_sources = [
        ("De Standaard", f"https://www.standaard.be/search?q={quote_plus(name)}"),
        ("De Morgen", f"https://www.demorgen.be/search?q={quote_plus(name)}"),
        ("Nieuwsblad", f"https://www.nieuwsblad.be/zoeken?q={quote_plus(name)}"),
        ("Het Belang van Limburg", f"https://www.hbvl.be/zoeken?q={quote_plus(name)}"),
        ("Het Laatste Nieuws", f"https://www.hln.be/zoeken?q={quote_plus(name)}"),
    ]
    
    for source_name, url in news_sources:
        findings.append({
            "title": f"{source_name}: {name}",
            "url": url,
            "description": f"Search {source_name} for news articles mentioning {name}.",
            "source": source_name,
            "type": "news",
        })
    
    # Regional/provincial sources if location_detail provided
    if location_detail:
        location_lower = location_detail.lower()
        
        # Flanders
        if any(x in location_lower for x in ["leuven", "brussel", "antwerpen", "gent", "vlaams", "vlaanderen"]):
            findings.append({
                "title": f"Vlaams Belastingssysteem (Flemish Tax System)",
                "url": "https://www.vlaanderen.be/",
                "description": "Flemish regional government portal. May contain property and tax records.",
                "source": "Vlaanderen.be",
                "type": "regional_government",
            })
        
        # Wallonia
        if any(x in location_lower for x in ["liege", "namur", "wallon", "wallonie"]):
            findings.append({
                "title": f"Wallonie Regional Portal",
                "url": "https://www.wallonie.be/",
                "description": "Walloon regional government portal.",
                "source": "Wallonie.be",
                "type": "regional_government",
            })
    
    return findings
