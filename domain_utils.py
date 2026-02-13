from typing import Set

# Specific suffixes for government/official domains
# Verified against official IANA/Governing body lists
GOV_SUFFIXES = (
    ".gov",          # US Government
    ".gov.uk",       # UK Government
    ".gov.in",       # Indian Government
    ".gov.au",       # Australian Government
    ".gc.ca",        # Canadian Government
    ".gouv.fr",      # French Government
    ".gov.sg",       # Singapore Government
    ".gov.br",       # Brazilian Government
    ".gov.za",       # South African Government
    ".gov.ru",       # Russian Government
    ".gov.cn",       # Chinese Government
    ".gov.jp",       # Japanese Government (usually go.jp)
    ".go.jp",
    ".go.kr",        # South Korean Government
    ".eu.int",       # EU Institutions (older)
    ".europa.eu",    # EU Institutions
    ".int",          # International Organizations (UN, NATO, WHO)
    ".edu",          # US Education
    ".ac.uk",        # UK Education
    ".ac.in",        # Indian Education
    ".edu.au",       # Australian Education
    ".edu.sg",       # Singapore Education
    ".mil",          # US Military
)

def is_safe(domain: str, whitelist: Set[str]) -> str:
    """
    Checks if a domain is trusted based on a strict whitelist OR legitimate government/edu suffix.
    
    Args:
        domain: The domain string to check (e.g. 'irs.gov', 'fakegov.com')
        whitelist: A set of trusted base domains (e.g. {'google.com', 'amazon.com'})
        
    Returns:
        "SAFE" or "CHECK_FURTHER"
    """
    domain = domain.lower().strip()
    
    # 1. Check Whitelist (Exact Match or Subdomain)
    if domain in whitelist:
        return "SAFE"
    
    # Check if it's a subdomain of a whitelisted domain
    parts = domain.split('.')
    if len(parts) > 2:
        # Check base domain (e.g. mail.google.com -> google.com)
        parent = ".".join(parts[-2:])
        if parent in whitelist:
            return "SAFE"
        
        # Check extended base (e.g. news.bbc.co.uk -> bbc.co.uk)
        if len(parts) > 3:
             grandparent = ".".join(parts[-3:])
             if grandparent in whitelist: return "SAFE"

    # 2. Check Suffixes (Strict)
    # The domain MUST end with the suffix.
    # To prevent "fakegov.com" matching ".gov", we assume the input is a valid domain/hostname.
    # If the input is just a domain like 'irs.gov', endswith works.
    # If the input is 'fakegov.com', it ends with '.com', not '.gov'.
    # If the input is 'gov.com', it ends with '.com'.
    # If the input is 'secure.irs.gov', it ends with '.gov'.
    # We must ensure that we are matching the TLD/SLD part.
    
    if domain.endswith(GOV_SUFFIXES):
        return "SAFE"
        
    return "CHECK_FURTHER"

def load_whitelist(filepath: str) -> Set[str]:
    """Loads trusted domains from a text file into a Set for O(1) lookup."""
    whitelist = set()
    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip().lower()
                if not line or "@" in line: continue # Skip empty or emails? usually whitelists are domains
                
                # Remove path if present (e.g. unity.com/asset-store)
                if "/" in line:
                    line = line.split("/")[0]
                    
                # Basic validation: verify it has a dot
                if "." in line and not line.startswith("#"): 
                    whitelist.add(line)
        return whitelist
    except FileNotFoundError:
        return set()

# Example Usage for Testing
if __name__ == "__main__":
    whitelist = load_whitelist("trusted_domains.txt")
    
    test_domains = [
        "irs.gov",          # Should be SAFE (Suffix)
        "amazon.com",       # Should be SAFE (Whitelist)
        "fakegov.com",      # Should be CHECK_FURTHER
        "secure-login.net", # Should be CHECK_FURTHER
        "mit.edu",          # Should be SAFE (Suffix or Whitelist)
        "my-bank.xyz"       # Should be CHECK_FURTHER
    ]
    
    print(f"Loaded {len(whitelist)} trusted domains.")
    
    for d in test_domains:
        result = is_safe(d, whitelist)
        print(f"Domain: {d:<20} -> {result}")
