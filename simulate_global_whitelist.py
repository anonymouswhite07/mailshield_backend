import requests
import sys

BASE_URL = "http://127.0.0.1:8000"

def run_simulation():
    print("--- Testing Global Default Whitelist ---")
    
    # 1. Test Trusted Domain (from file: trusted_domains.txt)
    trusted_sender = "support@nvidia.com"
    print(f"1. Analyzing Trusted Sender: '{trusted_sender}' (should be 0%)")
    
    payload = {
        "subject": "Driver Update Available",
        "sender": trusted_sender,
        "body": "Download the latest GeForce drivers now. Urgent security patch.",
        "display_sender": "NVIDIA Support"
    }
    
    # Send anonymously to test GLOBAL (system) trust, not user trust
    try:
        resp = requests.post(f"{BASE_URL}/analyze", json=payload)
        if resp.status_code == 200:
            result = resp.json()
            print(f"   Risk: {result['risk_score']}%")
            print(f"   Reasons: {result['reasons']}")
            
            if result['risk_score'] == 0.0 and "Global" in str(result['reasons']):
                print("   SUCCESS: Global Whitelist enforced.")
            else:
                print("   FAILURE: Did not force safe.")
        else:
            print(f"   Error: {resp.status_code}")
    except Exception as e:
        print(f"   Connection Error: {e}")

    # 2. Test Untrusted Domain
    untrusted_sender = "support@random-phish.com"
    print(f"\n2. Analyzing Untrusted Sender: '{untrusted_sender}'")
    
    payload2 = {
        "subject": "Urgent Action Required",
        "sender": untrusted_sender, 
        "body": "Update your account immediately or be locked out."
    }
    
    try:
        resp = requests.post(f"{BASE_URL}/analyze", json=payload2)
        if resp.status_code == 200:
            result = resp.json()
            print(f"   Risk: {result['risk_score']}%")
        else:
            print(f"   Error: {resp.status_code}")
    except Exception as e:
        print(f"   Connection Error: {e}")

if __name__ == "__main__":
    run_simulation()
