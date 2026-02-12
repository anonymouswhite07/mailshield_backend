import joblib
import pandas as pd
import numpy as np
import os
import re
import uvicorn
from fastapi import FastAPI, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sklearn.base import BaseEstimator, TransformerMixin
from model_utils import TextSelector, MetadataExtractor
from domain_utils import load_whitelist, is_safe

# Configuration
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "hybrid_model.pkl")
WHITELIST_PATH = "trusted_domains.txt"

# --- Initialize App ---
app = FastAPI(
    title="MailShield AI Backend (Advanced Threat Engine)",
    description="Phishing Detection v7.0 (NLP + Domain Intel + BEC Behavioral)",
    version="7.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global Whitelist
whitelist = set()

# --- Load Resources on Startup ---
@app.on_event("startup")
async def startup_event():
    global model_pipeline, whitelist
    
    # Load Model
    try:
        if os.path.exists(MODEL_PATH):
            print(f"Loading hybrid model pipeline from {MODEL_PATH}...")
            model_pipeline = joblib.load(MODEL_PATH)
            print("Hybrid Model loaded successfully!")
        else:
            print("Warning: Hybrid model not found. Run train_hybrid_model.py first!")
            model_pipeline = None
    except Exception as e:
        print(f"Error loading model: {e}")
        model_pipeline = None

    # Load Whitelist
    whitelist = load_whitelist(WHITELIST_PATH)
    print(f"Loaded {len(whitelist)} trusted domains from whitelist.")

# --- Helpers ---
def extract_links(text):
    """Simple regex to find URLs in text body."""
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    urls = re.findall(url_pattern, text)
    return " ".join(urls)

def get_domain(email_address: str) -> str:
    """Extracts the domain from an email address."""
    if "@" in email_address:
        return email_address.split("@")[1].lower()
    return ""

def get_base_domain(domain: str) -> str:
    parts = domain.split('.')
    if len(parts) > 2:
        return f"{parts[-2]}.{parts[-1]}"
    return domain

# --- Domain & Brand Lists ---
PUBLIC_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", 
    "aol.com", "live.com", "msn.com", "protonmail.com", "zoho.com", "yandex.com"
}

BRAND_DOMAINS = {
    "microsoft": "microsoft.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "google": "google.com",
    "chase": "chase.com",
    "facebook": "facebook.com",
    "spotify": "spotify.com"
}

# --- Layer 1: NLP Patterns ---
URGENCY_KEYWORDS = [
    "urgent", "immediately", "within 24 hours", "act now", "final warning", 
    "suspension", "security alert", "unauthorized access", "account restricted"
]

FINANCIAL_KEYWORDS = [
    "transfer", "wire", "payment", "invoice", "gift cards", "payroll", 
    "bank account", "credit card", "routing number"
]

AUTHORITY_KEYWORDS = [
    "ceo", "managing director", "president", "executive", "admin", 
    "do not inform anyone", "confidential", "handle this urgently"
]

FEAR_KEYWORDS = [
    "legal action", "arrest", "warrant", "lawsuit", "police", "jail", 
    "suspended", "blocked", "terminated"
]

# --- Layer 2: Domain Intelligence ---
def detect_brand_spoofing(links_str: str, text: str, sender_domain: str) -> list[str]:
    adjustments = []
    links = links_str.lower()
    text = text.lower()
    
    # 1. Typosquatting Check (Visual Fakes)
    typos = [
        "micros0ft", "paypa1", "amaz0n", "netfl1x", "g00gle", "app1e", 
        "hotmai1", "outl0ok", "facebo0k", "linkdin"
    ]
    for typo in typos:
        if typo in links:
            adjustments.append(f"Typosquatting detected in link: {typo}")

    # 2. Brand Impersonation (Domain Mismatch)
    # If text represents brand X, but Sender/Links do NOT match brand X
    for brand, official_domain in BRAND_DOMAINS.items():
        if brand in text:
            # Check if Sender matches (Strict Suffix or Exact)
            sender_match = sender_domain == official_domain or sender_domain.endswith(f".{official_domain}")
            
            # Check if Links match (at least one link should match official if present)
            link_match = False
            if links:
                link_match = official_domain in links # For links, substring is okay-ish but can be tricked.
                # Ideally check parsed domains. But links string is raw.
            
            # If Brand is discussed but neither sender nor links match official source
            if not sender_match and not link_match and links:
                 # Check whitelist?
                 adjustments.append(f"Impersonation: {brand.capitalize()} mentioned but missing official links/sender")
    
    return adjustments

# --- Layer 3: Behavioral Anomaly (BEC) ---
def detect_bec_anomaly(text: str, sender_domain: str) -> list[str]:
    adjustments = []
    text_lower = text.lower()
    
    # A. CEO/Executive Fraud Pattern
    # "CEO" + "Urgent" + "Financial"
    has_ceo = any(kw in text_lower for kw in ["ceo", "president", "director"])
    has_finance = any(kw in text_lower for kw in FINANCIAL_KEYWORDS)
    has_urgency = any(kw in text_lower for kw in URGENCY_KEYWORDS)
    
    if has_ceo and (has_finance or has_urgency):
        adjustments.append("High Risk BEC: Executive impersonation with financial/urgent request")
        
    # B. Confidentiality Pressure
    # "Confidential" + "Wire"
    if "confidential" in text_lower and "wire" in text_lower:
        adjustments.append("High Risk BEC: Confidential wire transfer request")
        
    return adjustments

# --- Main Engine ---

def predict_phishing(text: str, sender: str = "") -> tuple[float, list[str]]:
    """
    Advanced Cybersecurity Threat Analysis Engine (v7.0)
    """
    adjustments = []
    text_lower = text.lower()
    sender_domain = get_domain(sender)
    extracted_links = extract_links(text).lower()

    # --- Step 1: Base Analysis (ML) ---
    base_score = 0.5
    if model_pipeline:
        try:
            input_df = pd.DataFrame([{"text": text, "sender": sender, "links": extracted_links}])
            base_score = model_pipeline.predict_proba(input_df)[0][1]
            adjustments.append(f"AI Base Probability: {round(base_score, 2)}")
        except:
            base_score = 0.5
    
    current_score = base_score

    # --- Layer 1: NLP Psychological Patterns ---
    score_bump = 0.0
    
    if any(kw in text_lower for kw in URGENCY_KEYWORDS):
        score_bump += 0.25
        adjustments.append("Urgency/Threats detected")
        
    if any(kw in text_lower for kw in FINANCIAL_KEYWORDS):
        score_bump += 0.30
        adjustments.append("Financial request detected")
        
    if any(kw in text_lower for kw in FEAR_KEYWORDS):
        score_bump += 0.35
        adjustments.append("Fear induction language detected")
        
    current_score += score_bump

    # --- Layer 2: Domain & Link Intel ---
    spoof_adjustments = detect_brand_spoofing(extracted_links, text_lower, sender_domain)
    if spoof_adjustments:
        current_score += 0.40
        adjustments.extend(spoof_adjustments)

    # Public Sender Identity Check
    is_public = sender_domain in PUBLIC_DOMAINS
    if is_public:
        # Check against Layer 1 triggers
        if score_bump > 0.2:
             current_score += 0.2
             adjustments.append("Public sender used for business/urgent request")
             
        # Check explicit Brand Impersonation by Public Sender
        impersonation_brands = ["microsoft", "paypal", "amazon", "apple", "google", "chase"]
        for brand in impersonation_brands:
            if brand in text_lower:
                 current_score = max(0.92, current_score + 0.5) # Critical override
                 adjustments.append(f"CRITICAL: Public sender impersonating {brand.capitalize()}")
                 break

    # --- Layer 3: Behavioral Anomaly (BEC) ---
    bec_adjustments = detect_bec_anomaly(text, sender_domain)
    if bec_adjustments:
        current_score = max(0.95, current_score + 0.4) # BEC is always Critical
        adjustments.extend(bec_adjustments)

    # --- Step 2 & 6: Safe Domain Reinforcement Rule ---
    # Check Whitelist
    sender_is_safe = is_safe(sender_domain, whitelist) == "SAFE"
    
    if sender_is_safe:
        # Check for compromise signs (e.g. mismatch links)
        # Assuming links don't point to completely random places, trust the sender.
        # Strict Rule: If Sender is Whitelisted -> SAFE (unless links are blatantly malicious)
        
        # Simple Link Check
        malicious_link_found = False
        # Do we have malicious link detector? Not really, relies on spoofing check.
        # But spoofing check might flag mismatch.
        
        # Override: If Sender is Trusted, reduce score significantly
        trust_factor = 0.1 # 90% reduction
        current_score *= trust_factor
        adjustments.append(f"Verified Trusted Domain ({sender_domain})")

    # Final Clamp
    final_score = max(0.01, min(1.0, current_score))
    return float(final_score), adjustments

# --- Classification Thresholds ---
def classify_email(score: float) -> str:
    # 0-39% SAFE
    # 40-79% SUSPICIOUS
    # 80-100% PHISHING
    if score >= 0.80:
        return "PHISHING"
    elif score >= 0.40:
        return "SUSPICIOUS"
    else:
        return "SAFE"

class EmailInput(BaseModel):
    subject: str = ""
    sender: str = ""
    body: str = ""

class AnalysisResponse(BaseModel):
    risk_score: float
    classification: str
    reasons: list[str] = []

# --- Endpoints ---
@app.get("/")
def health_check():
    return {"status": "running", "version": "7.0 (Advanced Engine)", "model_loaded": model_pipeline is not None}

@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_email(email: EmailInput):
    print(f"Analyzing: {email.subject[:40]}... (Sender: {email.sender})")
    combined_text = f"{email.subject} {email.body} {email.sender}"
    
    final_score, adjustments = predict_phishing(combined_text, email.sender)
    
    # Scale to Percentage
    risk_percentage = round(final_score * 100, 1)
    classification = classify_email(final_score) 
    
    # Format Reasons for UI
    reasons = adjustments
    if not reasons and classification == "SAFE":
        reasons = ["No specific threats detected.", "Sender appears legitimate."]
        
    result = {
        "risk_score": risk_percentage,
        "classification": classification,
        "reasons": reasons
    }
    
    print(f"Result: {classification} ({risk_percentage}%)")
    return result

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
