import requests
import sys
import time

BASE_URL = "http://127.0.0.1:8000"
EMAIL = "simulation_user@mailshield.ai"
PASSWORD = "password123"

def run_simulation():
    # 1. Register/Login
    session = requests.Session()
    
    print("1. Logging in...")
    try:
        resp = session.post(f"{BASE_URL}/login", data={"username": EMAIL, "password": PASSWORD})
        if resp.status_code != 200:
            print("   Login failed, registering...")
            resp = session.post(f"{BASE_URL}/register", json={"email": EMAIL, "password": PASSWORD, "name": "Sim User"})
            if resp.status_code != 200:
                print(f"   Registration failed: {resp.text}")
                # Try login again just in case
                resp = session.post(f"{BASE_URL}/login", data={"username": EMAIL, "password": PASSWORD})
                if resp.status_code != 200:
                    return
        
        data = resp.json()
        token = data["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        print("   Logged in successfully.")
    except Exception as e:
        print(f"   Connection failed: {e}")
        return

    # 2. Add Trusted Domain
    TRUSTED_SENDER = "account@garena.com"
    print(f"2. Adding '{TRUSTED_SENDER}' to whitelist...")
    
    current_whitelist = session.get(f"{BASE_URL}/trusted-domains", headers=headers).json()
    if not any(d['domain'] == TRUSTED_SENDER for d in current_whitelist):
        resp = session.post(f"{BASE_URL}/trusted-domains", json={"domain": TRUSTED_SENDER}, headers=headers)
        if resp.status_code == 200:
            print("   Added.")
        else:
            print(f"   Failed to add: {resp.text}")
    else:
        print("   Already in whitelist.")

    # 3. Analyze Email (Dirty)
    DIRTY_SENDER = "Garena Support <account@garena.com>"
    print(f"3. Analyzing email from '{DIRTY_SENDER}'...")
    
    payload = {
        "subject": "Urgent Action Required",
        "sender": DIRTY_SENDER,
        "body": "Your account is compromised. Click here immediately."
    }
    
    resp = session.post(f"{BASE_URL}/analyze", json=payload, headers=headers)
    result = resp.json()
    
    print("\n--- RESULT ---")
    print(f"Risk Score: {result['risk_score']}%")
    print(f"Classification: {result['classification']}")
    print(f"Reasons: {result['reasons']}")
    
    if result['risk_score'] == 0.0:
        print("\nSUCCESS: Whitelist logic worked!")
    else:
        print("\nFAILURE: Logic failed.")

if __name__ == "__main__":
    run_simulation()
