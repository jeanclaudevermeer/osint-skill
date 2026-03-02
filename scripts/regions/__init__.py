"""
Regional Investigation Modules
==============================
Auto-detect and load region-specific investigation modules.
"""

from pathlib import Path
import sys

# Registry of supported regions
REGISTRY = {
    # Belgium
    "belgium": "belgium",
    "belgië": "belgium",
    "belgie": "belgium",
    "belgique": "belgium",
    "be": "belgium",
    # Major Belgian cities
    "brussels": "belgium",
    "bruxelles": "belgium",
    "brussel": "belgium",
    "antwerp": "belgium",
    "antwerpen": "belgium",
    "anvers": "belgium",
    "ghent": "belgium",
    "gent": "belgium",
    "gand": "belgium",
    "leuven": "belgium",
    "bruges": "belgium",
    "brugge": "belgium",
    "liege": "belgium",
    "luik": "belgium",
    "namur": "belgium",
    
    # Netherlands
    "netherlands": "netherlands",
    "nederland": "netherlands",
    "pays-bas": "netherlands",
    "holland": "netherlands",
    "nl": "netherlands",
    # Major Dutch cities
    "amsterdam": "netherlands",
    "rotterdam": "netherlands",
    "den haag": "netherlands",
    "the hague": "netherlands",
    "utrecht": "netherlands",
    "eindhoven": "netherlands",
    "tilburg": "netherlands",
    "groningen": "netherlands",
    "almere": "netherlands",
    "breda": "netherlands",
    "nijmegen": "netherlands",
    "enschede": "netherlands",
    "haarlem": "netherlands",
    
    # USA
    "usa": "usa",
    "united states": "usa",
    "united states of america": "usa",
    "america": "usa",
    "us": "usa",
    # US states (abbreviations)
    "ca": "usa", "ny": "usa", "tx": "usa", "fl": "usa", "il": "usa",
    "pa": "usa", "oh": "usa", "ga": "usa", "nc": "usa", "mi": "usa",
    "nj": "usa", "va": "usa", "wa": "usa", "az": "usa", "ma": "usa",
    "tn": "usa", "in": "usa", "mo": "usa", "md": "usa", "wi": "usa",
}


def get_region_module(location):
    """
    Auto-detect region module from location string.
    Returns the module or None if not found.
    """
    if not location:
        return None
    
    location_lower = location.lower().strip()
    
    # Direct lookup
    if location_lower in REGISTRY:
        module_name = REGISTRY[location_lower]
    else:
        # Partial match
        for key, module_name in REGISTRY.items():
            if key in location_lower or location_lower in key:
                break
        else:
            return None
    
    # Try to import the module
    try:
        # Handle relative import
        from . import belgium, netherlands, usa
        
        modules = {
            "belgium": belgium,
            "netherlands": netherlands,
            "usa": usa,
        }
        return modules.get(module_name)
    except ImportError as e:
        print(f"Warning: Could not import {module_name} module: {e}")
        return None


def list_supported_regions():
    """Return a list of all supported region keywords."""
    return sorted(set(REGISTRY.keys()))
