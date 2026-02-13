import pandas as pd
import random

# --- Data Generation Config ---
SAMPLES_BEC = 1000
SAMPLES_CORPORATE = 800
SAMPLES_MARKETING = 1200 # New Class
SAMPLES_PHISHING = 1000

# --- BEC Templates (CEO Fraud, Wire Transfer) ---
BEC_SUBJECTS = [
    "Urgent Wire Transfer Request", "Confidential: Acquisition", "Change of Payroll Account", 
    "Gift Cards for Employees", "Quick Request", "Are you available?", "Payment for Vendor", 
    "Update Routing Number", "Strictly Confidential", "CEO Request"
]
BEC_BODIES = [
    "I need you to process a wire transfer immediately. I am in a meeting and cannot take calls.",
    "Changing my direct deposit account. Please update effective next pay cycle.",
    "We need to buy gift cards for the team. Can you handle this confidentially?",
    "Attached involves a confidential acquisition. Do not discuss with anyone.",
    "Wire $45,000 to the attached vendor details. Urgent.",
    "Are you at your desk? I need a quick favor regarding a payment.",
    "Strictly confidential: Please transfer funds to the new account."
]
BEC_SENDERS = [
    "ceo@company-executive.com", "director@internal-office.net", "president@corp-secure.org",
    "cfo@finance-dept.io", "admin@executive-mail.com"
]

# --- Corporate Templates (Safe) ---
CORP_SUBJECTS = [
    "Meeting: Q3 Review", "Weekly Standup Notes", "Invoice #1023 for review", 
    "Project Update", "Lunch Plan", "OOTO: Vacation", "System Maintenance", 
    "New Hire Announcement", "Budget Approval", "Feedback on presentation"
]
CORP_BODIES = [
    "See you in the conference room at 2 PM.",
    "Attached is the invoice for last month's services.",
    "Please review the project timeline attached.",
    "I will be out of office next week. Please contact Sarah for emergencies.",
    "System maintenance scheduled for Saturday at 10 PM.",
    "Welcome our new engineer to the team!",
    "The budget has been approved for Q4."
]
CORP_SENDERS = [
    "hr@company.com", "billing@vendor.com", "manager@company.com", 
    "support@internal.com", "team@company.com"
]

# --- Marketing/Newsletter Templates (Safe) ---
# Critical for reducing False Positives on newsletters
MARKETING_SUBJECTS = [
    "Weekly Digest: Top Stories", "Your Daily News Brief", "50% Off Everything Today",
    "Webinar: AI for Business", "New Course Available: Python Masterclass", 
    "Your Subscription Receipt", "Welcome to Garena", "Steam Sale is Live",
    "LinkedIn: You appeared in 5 searches", "TripAdvisor: Places you might like",
    "Medium Daily Digest", "Quora Digest", "Youtube: New video from..."
]
MARKETING_BODIES = [
    "Check out the top stories selected for you this week. Read more.",
    "Don't miss our flash sale. 50% discount on all items. Shop now.",
    "Join our live webinar to learn about the latest trends. Register here.",
    "Thank you for your purchase. Here is your receipt #99283.",
    "See who viewed your profile this week. Connect now.",
    "New videos are available from your subscribed channels.",
    "Top questions for you: What is the best way to learn coding?"
]
MARKETING_SENDERS = [
    "newsletter@medium.com", "digest@quora.com", "noreply@linkedin.com",
    "deals@amazon.com", "updates@udemy.com", "info@meetup.com",
    "marketing@brand.com", "no-reply@notifications.com"
]

# --- Phishing Templates (Account, Security) ---
PHISH_SUBJECTS = [
    "Verify your account", "Suspicious login attempt", "Password Expiration Warning", 
    "Urgent: Account Locked", "Action Required: Update Payment", "Security Alert", 
    "Your account will be suspended", "Verify Identity", "Unusual Activity Detected"
]
PHISH_BODIES = [
    "We detected a login from a new device. Click here to verify your identity.",
    "Your password will expire in 24 hours. Login to update it now.",
    "We could not process your payment. Update your billing information immediately.",
    "Your account has been locked due to suspicious activity.",
    "You have a secure message. Click to view.",
    "Immediate action required to avoid account suspension."
]
PHISH_SENDERS = [
    "security@account-update.com", "support@verify-login.net", "alert@bank-secure.io",
    "admin@service-mail.org", "no-reply@auth-check.com"
]

def generate_data():
    data = []
    
    # Generate BEC (Label 1)
    for _ in range(SAMPLES_BEC):
        subj = random.choice(BEC_SUBJECTS)
        body = random.choice(BEC_BODIES)
        sender = random.choice(BEC_SENDERS)
        # Combine text to mirror app.py logic
        text_content = f"{subj} {body} {sender}"
        data.append({
            "text": text_content,
            "sender": sender,
            "links": "http://malicious-link.com", # Mock
            "label": 1
        })

    # Generate Corporate (Label 0)
    for _ in range(SAMPLES_CORPORATE):
        subj = random.choice(CORP_SUBJECTS)
        body = random.choice(CORP_BODIES)
        sender = random.choice(CORP_SENDERS)
        text_content = f"{subj} {body} {sender}"
        data.append({
            "text": text_content,
            "sender": sender,
            "links": "http://company-internal.com",
            "label": 0
        })

    # Generate Phishing (Label 1)
    for _ in range(SAMPLES_PHISHING):
        subj = random.choice(PHISH_SUBJECTS)
        body = random.choice(PHISH_BODIES)
        sender = random.choice(PHISH_SENDERS)
        text_content = f"{subj} {body} {sender}"
        data.append({
            "text": text_content,
            "sender": sender,
            "links": "http://phishing-site.net",
            "label": 1
        })
        
    # Generate Marketing (Label 0)
    for _ in range(SAMPLES_MARKETING):
        subj = random.choice(MARKETING_SUBJECTS)
        body = random.choice(MARKETING_BODIES)
        sender = random.choice(MARKETING_SENDERS)
        text_content = f"{subj} {body} {sender}"
        data.append({
            "text": text_content,
            "sender": sender,
            "links": "http://legit-marketing.com",
            "label": 0
        })
        
    df = pd.DataFrame(data)
    
    # Try to merge with existing
    try:
        existing = pd.read_csv("phishing_data.csv")
        # Ensure columns match
        if 'text' in existing.columns and 'label' in existing.columns:
            print(f"Merging with {len(existing)} existing samples...")
            df = pd.concat([existing, df], ignore_index=True)
    except:
        pass
        
    # Shuffle
    df = df.sample(frac=1).reset_index(drop=True)
    
    # Save
    df.to_csv("enhanced_dataset.csv", index=False)
    print(f"Saved enhanced_dataset.csv with {len(df)} samples.")

if __name__ == "__main__":
    generate_data()
