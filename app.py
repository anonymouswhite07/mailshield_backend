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

# Configuration
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "hybrid_model.pkl")

# --- Initialize App ---
app = FastAPI(
    title="MailShield AI Backend (Hybrid Architecture)",
    description="Multi-feature Phishing Detection (Text + Metadata)",
    version="3.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Load Hybrid Model ---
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

# --- Helpers ---
def extract_links(text):
    """Simple regex to find URLs in text body."""
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    urls = re.findall(url_pattern, text)
    return " ".join(urls)  # Return space-separated string of links

def get_domain(email_address: str) -> str:
    """Extracts the domain from an email address."""
    if "@" in email_address:
        return email_address.split("@")[1].lower()
    return ""

# --- Trusted Domains Whitelist (Official Infrastructure Only) ---
# Removed public providers (gmail, yahoo, etc.) to prevent false negatives
TRUSTED_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", 
    "amazon.com", "netflix.com", "spotify.com", "linkedin.com",
    "paypal.com", "chase.com", "bankofamerica.com", "dropbox.com",
    "slack.com", "zoom.us", "uber.com", "adobe.com", "github.com",
    "stripe.com", "discord.com", "nytimes.com", "facebook.com", "instagram.com",
    "atlassian.com", "trello.com", "salesforce.com", "intuit.com"
}

# --- Public Email Providers (No Trust Bonus) ---
PUBLIC_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", 
    "aol.com", "live.com", "msn.com", "protonmail.com", "zoho.com"
}

# --- Suspicious Keywords (Heuristic Fallback) ---
SUSPICIOUS_KEYWORDS = {
    "urgent": 0.15, "verify": 0.15, "account suspended": 0.25, 
    "password": 0.1, "bank": 0.15, "confirm": 0.1, 
    "security alert": 0.20, "immediate action": 0.15, "click here": 0.05
}

# --- Brand Impersonation Logic ---
BRAND_DOMAINS = {
    "microsoft": "microsoft.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "google": "google.com",
    "chase": "chase.com",
    "facebook": "facebook.com"
}

def detect_brand_spoofing(links_str: str, sender: str) -> list[str]:
    """
    Checks if links contain brand names but don't match the official domain.
    Returns a list of reasons/adjustments.
    """
    adjustments = []
    links = links_str.lower()
    
    if not links:
        return adjustments

    for brand, official_domain in BRAND_DOMAINS.items():
        # Heuristic 1: Brand name in link, but not official domain
        # If "paypal" is in the link string, but "paypal.com" is NOT in the link.
        if brand in links and official_domain not in links:
             adjustments.append(f"Potential {brand.capitalize()} impersonation in link.")
    
    # Heuristic 2: Typosquatting (Simple visual check)
    typos = ["paypa1", "micros0ft", "amaz0n", "netfl1x", "g00gle", "app1e"]
    for typo in typos:
        if typo in links:
            adjustments.append(f"Detected typosquatting in link: {typo}")

    return adjustments

def predict_phishing(text: str, sender: str = "") -> tuple[float, list[str]]:
    """
    Full Hybrid Scoring Engine:
    Score = Base ML + Brand Spoof + Keywords - Trust Bonus - Link Match
    """
    adjustments = []
    
    # 0. Pre-process text
    text_lower = text.lower()
    
    # 1. Base ML Prediction
    if model_pipeline:
        try:
            # Reconstruct DataFrame for pipeline
            links_extracted = extract_links(text)
            input_df = pd.DataFrame([{"text": text, "sender": sender, "links": links_extracted}])
            probability = model_pipeline.predict_proba(input_df)[0][1]
        except Exception as e:
            print(f"Prediction error: {e}")
            probability = 0.5 
    else:
        probability = 0.5
        
    base_score = probability
    
    # Init modifiers
    trust_bonus = 0.0
    link_match_bonus = 0.0
    spoof_malus = 0.0
    keyword_malus = 0.0
    
    sender_domain = get_domain(sender)
    extracted_links = extract_links(text).lower()

    # 2. Trust Bonus (Sender Whitelist) - Strict Check
    # Public domains (gmail, yahoo) NEVER get trust bonus
    if sender_domain in PUBLIC_DOMAINS:
        # Check for impersonation in body if public sender
        if "microsoft" in text_lower or "paypal" in text_lower or "amazon" in text_lower:
             keyword_malus += 0.2
             adjustments.append(f"Public sender referencing high-value brand (risk increased)")
    
    elif sender_domain in TRUSTED_DOMAINS:
        trust_bonus = 0.50 
        adjustments.append(f"Official infrastructure verified ({sender_domain})")

    # 3. Link Match Bonus (Sender Domain is in the links)
    if sender_domain and sender_domain not in PUBLIC_DOMAINS:
         domain_parts = sender_domain.split('.')
         base_domain = domain_parts[-2] if len(domain_parts) > 1 else sender_domain
         
         if base_domain in extracted_links:
             link_match_bonus = 0.20
             if base_score > 0.1:
                adjustments.append(f"Links match sender domain (trust bonus)")

    # 4. Brand Spoof Malus (High Priority)
    spoof_adjustments = detect_brand_spoofing(extracted_links, sender)
    if spoof_adjustments:
        spoof_malus = 0.50 # Severe penalty
        adjustments.extend(spoof_adjustments)
        trust_bonus = 0.0 
        link_match_bonus = 0.0
        
    # 5. External Link Anomaly (New Layer)
    suspicious_externals = ["t.me", "bit.ly", "tinyurl.com"] 
    if sender_domain in TRUSTED_DOMAINS:
        for ext in suspicious_externals:
            if ext in extracted_links:
                keyword_malus += 0.15
                adjustments.append(f"Unusual external link detected ({ext})")

    # 6. Keyword Malus
    text_lower = text.lower()
    kw_score = 0.0
    found_kws = []
    for kw, weight in SUSPICIOUS_KEYWORDS.items():
        if kw in text_lower:
            kw_score += weight
            found_kws.append(kw)
    
    kw_impact = min(0.3, kw_score)
    keyword_malus += kw_impact
    
    # If Trust Bonus is active, dampen keyword noise significantly
    if trust_bonus > 0:
        keyword_malus = keyword_malus * 0.3 

    if keyword_malus > 0.05 and not trust_bonus:
         if found_kws:
             adjustments.append(f"Risk keywords detected: {', '.join(found_kws[:3])}")

    # --- FINAL SCORE CALCULATION ---
    final_score = base_score + spoof_malus + keyword_malus - trust_bonus - link_match_bonus
    
    # Enforce Floor for Uncertainty
    min_floor = 0.01 
    final_score = max(min_floor, min(1.0, final_score))
    
    return float(final_score), adjustments

# --- Business Logic ---
def classify_risk(risk_score: float) -> str:
    # Hybrid model is more confident, so thresholds can be stricter
    if risk_score > 80:
        return "phishing"
    elif risk_score >= 50:
        return "suspicious"
    else:
        return "safe"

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
    return {"status": "running", "version": "3.0 (Hybrid)", "model_loaded": model_pipeline is not None}

@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_email(email: EmailInput):
    print(f"Analyzing: {email.subject[:40]}... (Sender: {email.sender})")
    
    combined_text = f"{email.subject} {email.body} {email.sender}"
    
    # 2. Get Score from Hybrid Engine
    probability, adjustments = predict_phishing(combined_text, email.sender)
    
    # 3. Calculate Risk Score (0-100)
    risk_score = round(probability * 100, 1)
    
    # 4. Determine Classification
    classification = classify_risk(risk_score)
    
    # 5. Generate Reasons
    reasons = []
    
    if risk_score > 80:
        reasons.append("High probability of phishing.")
    elif risk_score > 50:
         reasons.append("Suspicious patterns detected.")
    
    if adjustments:
        reasons.extend(adjustments)

    if not reasons and risk_score < 50:
        reasons.append("Content appears safe.")

    result = {
        "risk_score": risk_score,
        "classification": classification,
        "reasons": reasons
    }
    
    print(f"Result: {classification} ({risk_score}%)")
    return result

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
