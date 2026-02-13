import requests
import json

def test_analyze():
    url = "http://127.0.0.1:8000/analyze"
    payload = {
        "subject": "Urgent: Update your password",
        "sender": "security@paypa1.com",
        "body": "Your account has been compromised. Click here to reset: http://paypa1-secure.com"
    }
    
    try:
        print(f"Sending request to {url}...")
        response = requests.post(url, json=payload)
        
        print(f"Status Code: {response.status_code}")
        if response.status_code == 200:
            print("Success! Backend is reachable and working anonymously.")
            print("Response:", json.dumps(response.json(), indent=2))
        else:
            print("Failed! Backend returned error.")
            print(response.text)
            
    except Exception as e:
        print(f"Connection Error: {e}")
        print("Ensure 'python -m uvicorn app:app --reload' is running in another terminal!")

if __name__ == "__main__":
    test_analyze()
