import requests
import os

# Configuration
# Source: https://github.com/scrapy/protego
TOP_DOMAINS_URL = "https://raw.githubusercontent.com/scrapy/protego/master/tests/top-10000-websites.txt"
TARGET_FILE = "trusted_domains.txt"

# Extra Indian/Global domains
EXTRA_DOMAINS = [
    "irctc.co.in", "uidai.gov.in", "licindia.in", "sbi.co.in", 
    "swiggy.com", "zomato.com", "myntra.com", "meesho.com", 
    "ola.cabs", "uber.com", "razorpay.com", "paytm.com", 
    "phonepe.com", "zerodha.com", "cred.club", "groww.in",
    "hotstar.com", "sonyliv.com", "jio.com", "airtel.in",
    "makemytrip.com", "goibibo.com", "bookmyshow.com",
    "naukri.com", "linkedin.com", "indeed.co.in"
]

# Extra Tech Domains (User Requested)
TECH_DOMAINS = [
    "mongodb.com", "qlik.com", "nodejs.org", "postgresql.org", 
    "mysql.com", "oracle.com", "redis.io", "elastic.co", 
    "hashicorp.com", "docker.com", "kubernetes.io", "terraform.io", 
    "jenkins.io", "gitlab.com", "github.com", "bitbucket.org",
    "npm.im", "npmjs.com", "yarnpkg.com", "pypi.org", 
    "stackoverflow.com", "serverfault.com", "superuser.com",
    "digitalocean.com", "linode.com", "vultr.com", "heroku.com",
    "vercel.com", "netlify.com", "cloudflare.com", "aws.amazon.com",
    "azure.microsoft.com", "cloud.google.com"
]

def update_trusted_domains():
    print(f"Fetching top domains from {TOP_DOMAINS_URL}...")
    try:
        resp = requests.get(TOP_DOMAINS_URL)
        if resp.status_code != 200:
            print(f"Failed to fetch: {resp.status_code}")
            return
            
        new_domains = resp.text.splitlines()
        print(f"fetched {len(new_domains)} domains.")
        
    except Exception as e:
        print(f"Error fetching: {e}")
        new_domains = []

    # Read existing
    existing_domains = set()
    if os.path.exists(TARGET_FILE):
        with open(TARGET_FILE, 'r') as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    existing_domains.add(d)
    
    # Merge
    added_count = 0
    
    # 1. Add Downloaded
    for d in new_domains:
        d = d.strip().lower()
        if d and d not in existing_domains:
            existing_domains.add(d)
            added_count += 1
            
    # 2. Add Extras
    for d in EXTRA_DOMAINS + TECH_DOMAINS:
        d = d.strip().lower()
        if d and d not in existing_domains:
            # Handle potential subdomains like aws.amazon.com properly
            existing_domains.add(d)
            added_count += 1
            
    # Write back
    print(f"Adding {added_count} new domains to {TARGET_FILE}...")
    
    final_list = sorted(list(existing_domains))
    
    with open(TARGET_FILE, 'w') as f:
        for d in final_list:
            f.write(f"{d}\n")
            
    print(f"Done. Total trusted domains: {len(final_list)}")

if __name__ == "__main__":
    update_trusted_domains()
