import joblib
import pandas as pd
import numpy as np
import os
import re
import uvicorn
from datetime import datetime, timedelta
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Body, Depends, status, Query
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from sklearn.base import BaseEstimator, TransformerMixin

# Local Imports
from model_utils import TextSelector, MetadataExtractor
from domain_utils import load_whitelist, is_safe
from database import engine, get_db, Base
from models import User, EmailLog, UserSettings, TrustedDomain
from auth import (
    get_current_user, create_access_token, verify_password, get_password_hash,
    ACCESS_TOKEN_EXPIRE_MINUTES, oauth2_scheme
)

# Configuration
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "hybrid_model.pkl")
WHITELIST_PATH = "trusted_domains.txt"

# --- Initialize App ---
app = FastAPI(
    title="MailShield AI Backend (SaaS Edition)",
    description="Phishing Detection v9.0 (Full SaaS Dashboard API)",
    version="9.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global Whitelist
global_whitelist = set()
model_pipeline = None

# --- Load Resources on Startup ---
@app.on_event("startup")
async def startup_event():
    global model_pipeline, global_whitelist
    
    # Create Tables
    Base.metadata.create_all(bind=engine)
    print("Database tables created.")
    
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
    global_whitelist = load_whitelist(WHITELIST_PATH)
    print(f"Loaded {len(global_whitelist)} trusted domains from whitelist.")

# --- Pydantic Models ---

class UserCreate(BaseModel):
    email: str
    password: str
    name: str = None

class Token(BaseModel):
    access_token: str
    token_type: str

class EmailInput(BaseModel):
    subject: str = ""
    sender: str = ""
    display_sender: str = ""
    body: str = ""

class AnalysisResponse(BaseModel):
    risk_score: float
    classification: str
    reasons: list[str] = []
    is_authenticated: bool = False
    spoofed_domains: list[str] = []
    suspicious_terms: list[str] = []
    highlight_metadata: dict[str, str] = {}

class TrustedDomainCreate(BaseModel):
    domain: str

class TrustedDomainResponse(BaseModel):
    id: int
    domain: str
    added_at: datetime
    class Config:
        orm_mode = True

class UserSettingsUpdate(BaseModel):
    sensitivity_level: str
    sensitivity_threshold: float
    domain_trust_enabled: bool
    notifications_enabled: bool
    autoblock_enabled: bool
    link_interception_enabled: bool
    bec_strict_mode: bool
    urgency_weight: float
    financial_weight: float
    authority_weight: float
    domain_mismatch_weight: float

class LogOverride(BaseModel):
    override_status: str # "SAFE" or "PHISHING"

class AnalyticsSummary(BaseModel):
    total_scanned: int
    high_risk: int
    suspicious: int
    safe: int
    manual_overrides: int
    recent_trend: list[dict]

class EmailLogResponse(BaseModel):
    id: int
    sender: str
    subject: str
    risk_score: float
    classification: str
    timestamp: datetime
    class Config:
        orm_mode = True

# --- V7.0 Logic Helpers ---
def extract_links(text):
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    urls = re.findall(url_pattern, text)
    return " ".join(urls)

def get_clean_email(raw_input: str) -> str:
    # Extracts 'user@domain.com' from 'Name <user@domain.com>'
    if not raw_input: return ""
    match = re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", raw_input)
    if match:
        return match.group(0).lower()
    return raw_input.lower().replace("<","").replace(">","").strip()

def get_domain(email_address: str) -> str:
    clean = get_clean_email(email_address)
    if "@" in clean:
        return clean.split("@")[-1]
    return ""

PUBLIC_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", 
    "aol.com", "live.com", "msn.com", "protonmail.com", "zoho.com", "yandex.com"
}

BRAND_DOMAINS = {
    "microsoft": "microsoft.com", "paypal": "paypal.com", "netflix": "netflix.com",
    "amazon": "amazon.com", "apple": "apple.com", "google": "google.com",
    "chase": "chase.com", "facebook": "facebook.com", "spotify": "spotify.com"
}

URGENCY_KEYWORDS = ["urgent", "immediately", "within 24 hours", "act now", "final warning", 
    "suspension", "security alert", "unauthorized access", "account restricted"]

FINANCIAL_KEYWORDS = ["transfer", "wire", "payment", "invoice", "gift cards", "payroll", 
    "bank account", "credit card", "routing number"]

FEAR_KEYWORDS = ["legal action", "arrest", "warrant", "lawsuit", "police", "jail", 
    "suspended", "blocked", "terminated"]

def detect_brand_spoofing(links_str: str, text: str, sender_domain: str) -> tuple[list[str], list[str]]:
    adjustments = []
    spoofed_domains = []
    
    links = links_str.lower()
    text = text.lower()
    
    # 1. Typosquatting (Sender Domain & Links)
    typos = ["micros0ft", "paypa1", "amaz0n", "netfl1x", "g00gle", "app1e"]
    for typo in typos:
        # Check Sender Domain
        if typo in sender_domain:
            spoofed_domains.append(sender_domain) # Highlight the full malicious domain
            adjustments.append(f"Typosquatting Sender: {sender_domain}")
        
        # Check Links
        if typo in links:
             # Find full domain in links string? Hard without regex.
             # Assume user wants the TYPO string itself highlighted if inside a long url?
             # User example: "http://micr0soft-verification-secure.com/..." -> Highlight "micr0soft-verification-secure.com"
             # I need to extract domain from link.
             # Simple regex for domain containing typo?
             params = links.split() # Links extracted are space separated string in extract_links
             for url in params:
                 if typo in url:
                     # proper extraction of domain
                     try:
                         from urllib.parse import urlparse
                         parsed = urlparse(url)
                         if typo in parsed.netloc:
                             spoofed_domains.append(parsed.netloc)
                             adjustments.append(f"Typosquatting Link: {parsed.netloc}")
                     except: pass

    # 2. Impersonation (Mentioning Brand but wrong domain)
    for brand, official_domain in BRAND_DOMAINS.items():
        if brand in text:
            sender_match = sender_domain == official_domain or sender_domain.endswith(f".{official_domain}")
            if not sender_match:
                # If brand mentioned, check if sender is trying to look like it?
                # E.g. "microsoft-support.com"
                if brand in sender_domain and sender_domain != official_domain:
                    spoofed_domains.append(sender_domain)
                    adjustments.append(f"Brand Impersonation Domain: {sender_domain}")

    return adjustments, list(set(spoofed_domains))


def detect_bec_anomaly(text: str, sender_domain: str) -> list[str]:
    adjustments = []
    text_lower = text.lower()
    if any(kw in text_lower for kw in ["ceo", "president", "director"]) and \
       (any(kw in text_lower for kw in FINANCIAL_KEYWORDS) or any(kw in text_lower for kw in URGENCY_KEYWORDS)):
        adjustments.append("High Risk BEC: Executive impersonation with financial/urgent request")
    if "confidential" in text_lower and "wire" in text_lower:
        adjustments.append("High Risk BEC: Confidential wire transfer request")
    return adjustments

# --- Highlight Logic ---
HIGHLIGHT_PATTERNS = {
    # Urgency & Fear (Orange)
    "urgent": "Urgency pressure language",
    "immediately": "Artificial deadline",
    "within 24 hours": "Artificial deadline",
    "act now": "Urgency pressure language",
    "final warning": "Threatening language",
    "account suspended": "Fear tactic",
    "unauthorized access": "Fear tactic",
    "account restricted": "Fear tactic",
    "legal action": "Threatening language",
    
    # Credential Harvesting (Red)
    "verify your identity": "Credential harvesting attempt",
    "click here": "Suspicious call to action",
    "login to": "Credential harvesting attempt",
    "update your password": "Credential harvesting attempt",
    "confirm your account": "Credential harvesting attempt",
    "verify your account": "Credential harvesting attempt",

    # Financial (Purple)
    "wire transfer": "Financial request",
    "gift card": "Common scam vector",
    "bitcoin": "Cryptocurrency demand",
    "wallet address": "Cryptocurrency demand",
    "invoice attached": "Potentially malicious attachment",
    "payment overdue": "Financial pressure"
}

def extract_highlights(text: str) -> tuple[list[str], dict[str, str]]:
    terms = []
    metadata = {}
    text_lower = text.lower()
    
    # Sort keys by length descending to match longest phrases first
    sorted_patterns = sorted(HIGHLIGHT_PATTERNS.keys(), key=len, reverse=True)
    
    for pattern in sorted_patterns:
        if pattern in text_lower:
            terms.append(pattern)
            metadata[pattern] = HIGHLIGHT_PATTERNS[pattern]
            
    return terms, metadata

def predict_phishing(text: str, sender: str = "", user_whitelist: set = None, settings: UserSettings = None, display_sender: str = "") -> tuple[float, list[str], list[str]]:
    adjustments = []
    text_lower = text.lower()
    sender_domain = get_domain(sender)
    extracted_links = extract_links(text).lower()

    # Dynamic Weights (Default if no settings provided)
    w_urgency = settings.urgency_weight if settings else 0.25
    w_financial = settings.financial_weight if settings else 0.30
    w_authority = settings.authority_weight if settings else 0.35
    w_mismatch = settings.domain_mismatch_weight if settings else 0.40

    base_score = 0.5
    if model_pipeline:
        try:
            input_df = pd.DataFrame([{"text": text, "sender": sender, "links": extracted_links}])
            base_score = model_pipeline.predict_proba(input_df)[0][1]
            adjustments.append(f"AI Base Probability: {round(base_score, 2)}")
        except:
            base_score = 0.5
    
    current_score = base_score
    score_bump = 0.0
    
    if any(kw in text_lower for kw in URGENCY_KEYWORDS): score_bump += w_urgency; adjustments.append("Urgency/Threats detected")
    if any(kw in text_lower for kw in FINANCIAL_KEYWORDS): score_bump += w_financial; adjustments.append("Financial request detected")
    if any(kw in text_lower for kw in FEAR_KEYWORDS): score_bump += w_authority; adjustments.append("Authority/Fear language detected")
    current_score += score_bump

    spoof_adjustments, discovered_spoofs = detect_brand_spoofing(extracted_links, text_lower, sender_domain)
    if spoof_adjustments: current_score += w_mismatch; adjustments.extend(spoof_adjustments)

    if sender_domain in PUBLIC_DOMAINS:
        if score_bump > 0.2: current_score += 0.2; adjustments.append("Public sender used for business/urgent request")
        for brand in ["microsoft", "paypal", "amazon", "apple", "google", "chase"]:
            if brand in text_lower:
                 current_score = max(0.92, current_score + 0.5); adjustments.append(f"CRITICAL: Public sender impersonating {brand.capitalize()}"); break

    bec_adjustments = detect_bec_anomaly(text, sender_domain)
    if bec_adjustments: 
        current_score = max(0.95, current_score + 0.4); adjustments.extend(bec_adjustments)
        if settings and settings.bec_strict_mode:
             current_score = 1.0; adjustments.append("BEC Strict Mode: Max Risk Applied")

    # Check Global Whitelist
    # Check Global Whitelist
    sender_is_safe = is_safe(sender_domain, global_whitelist) == "SAFE"
    if sender_is_safe:
         adjustments = [f"Verified Global Trusted Domain ({sender_domain})"]
         return 0.00, adjustments, []
    
    # Check User Whitelist (Domain OR Full Email OR Display Sender)
    clean_sender = get_clean_email(sender)
    clean_display = get_clean_email(display_sender)
    
    if user_whitelist:
        if sender_domain in user_whitelist or clean_sender in user_whitelist or clean_display in user_whitelist:
            sender_is_safe = True
            # STRICT OVERRIDE: If user explicitly adds to trust manager, force safe.
            matched = clean_display if clean_display in user_whitelist else clean_sender
            adjustments = [f"Verified Trusted Sender ({matched})"] 
            return 0.00, adjustments, []
 
    
    if sender_is_safe:
        # Domain Trust Logic
        trust_factor = 0.1
        if settings and not settings.domain_trust_enabled:
             trust_factor = 0.5 # Less trust reduction if scaling disabled
             adjustments.append("Trusted Domain (Scaling Reduced)")
        else:
             adjustments.append(f"Verified Trusted Domain ({sender_domain})")
        
        current_score *= trust_factor

    final_score = max(0.01, min(1.0, current_score))
    return float(final_score), adjustments, discovered_spoofs

def classify_email(score: float) -> str:
    if score >= 0.80: return "PHISHING"
    elif score >= 0.40: return "SUSPICIOUS"
    else: return "SAFE"

# --- AUTH ENDPOINTS ---

@app.post("/register", response_model=Token)
def register(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.email == user.email).first()
    if db_user: raise HTTPException(status_code=400, detail="Email already registered")
    hashed_password = get_password_hash(user.password)
    new_user = User(email=user.email, hashed_password=hashed_password, name=user.name)
    db.add(new_user); db.commit(); db.refresh(new_user)
    try:
        db.add(UserSettings(user_id=new_user.id))
        db.commit()
    except: pass
    access_token = create_access_token(data={"sub": new_user.email})
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect username or password", headers={"WWW-Authenticate": "Bearer"})
    access_token = create_access_token(data={"sub": user.email})
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/user/me")
def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

# Helper for optional auth
async def get_optional_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try: return get_current_user(token, db)
    except: return None

# --- CORE ENDPOINTS ---

@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_email_endpoint(
    email: EmailInput,
    token: Optional[str] = Depends(oauth2_scheme), # Attempt to extract token explicitly
    db: Session = Depends(get_db)
):
    # Try to identify user for custom logic
    current_user = None
    if token:
        try: current_user = get_current_user(token, db)
        except: pass

    print(f"Analyzing: {email.subject[:40]}... (User: {current_user.email if current_user else 'Anonymous'})")
    
    # Load User Whitelist if available
    user_whitelist = set()
    if current_user:
        for td in current_user.trusted_domains:
            user_whitelist.add(td.domain)
        print(f"DEBUG: User Whitelist: {user_whitelist}")
        print(f"DEBUG: Analyzing Sender: '{email.sender}' -> Clean: '{get_clean_email(email.sender)}'")

    settings = current_user.settings if current_user else None

    combined_text = f"{email.subject} {email.body} {email.sender}"
    final_score, adjustments, discovered_spoofs = predict_phishing(combined_text, email.sender, user_whitelist, settings, email.display_sender)
    
    risk_percentage = round(final_score * 100, 1)
    
    # Use Dynamic Threshold from Settings
    threshold = settings.sensitivity_threshold if settings else 0.70
    classification = "SAFE"
    if final_score >= threshold: classification = "PHISHING"
    elif final_score >= (threshold * 0.6): classification = "SUSPICIOUS" # Scale suspicious logic relative to threshold

    reasons = adjustments if adjustments else (["No specific threats detected."] if classification == "SAFE" else [])

    # Highlight Logic
    # 1. Spoofed Domains (Always if detected)
    spoofed_domains = discovered_spoofs
    
    # 2. Suspicious Words (Only if High Risk / PHISHING)
    suspicious_terms = []
    highlight_metadata = {}

    if classification == "PHISHING":
        terms, metadata = extract_highlights(combined_text)
        # Filter: Only return terms that actually appear
        for t in terms:
            if t in combined_text.lower():
                suspicious_terms.append(t)
                highlight_metadata[t] = metadata[t]
        
        # Deduplicate terms
        suspicious_terms = list(dict.fromkeys(suspicious_terms))

    # Log to Database
    try:
        log_entry = EmailLog(
            user_id=current_user.id if current_user else None,
            sender=email.sender,
            subject=email.subject,
            risk_score=risk_percentage,
            classification=classification
        )
        db.add(log_entry)
        db.commit()
    except Exception as e:
        print(f"Failed to log email: {e}")
    
    return {
        "risk_score": risk_percentage, 
        "classification": classification, 
        "reasons": reasons,
        "is_authenticated": bool(current_user),
        "spoofed_domains": spoofed_domains,
        "suspicious_terms": suspicious_terms,
        "highlight_metadata": highlight_metadata
    }

# --- SAAS ENDPOINTS ---

@app.get("/analytics/summary", response_model=AnalyticsSummary)
def get_analytics_summary(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    logs = current_user.logs
    total = len(logs)
    high = sum(1 for log in logs if log.classification == "PHISHING")
    suspicious = sum(1 for log in logs if log.classification == "SUSPICIOUS")
    safe = sum(1 for log in logs if log.classification == "SAFE")
    overrides = 0 # Future: count where override was applied (requires DB change or heuristic)
    
    # Calculate simple trend (last 7 entries for now)
    trend = [{"date": log.timestamp.strftime("%Y-%m-%d"), "count": 1} for log in logs[-7:]]
    
    return {
        "total_scanned": total, "high_risk": high, "suspicious": suspicious, "safe": safe,
        "manual_overrides": overrides, "recent_trend": trend
    }

@app.get("/emails", response_model=List[EmailLogResponse])
def get_emails(limit: int = 50, current_user: User = Depends(get_current_user)):
    return current_user.logs[-limit:][::-1] # Last 50 reversed

@app.put("/emails/{id}/override")
def override_log(id: int, override: LogOverride, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    log = db.query(EmailLog).filter(EmailLog.id == id, EmailLog.user_id == current_user.id).first()
    if not log: raise HTTPException(status_code=404, detail="Log not found")
    
    log.classification = override.override_status
    db.commit()
    return {"message": "Override applied"}

@app.get("/trusted-domains", response_model=List[TrustedDomainResponse])
def get_trusted_domains(current_user: User = Depends(get_current_user)):
    return current_user.trusted_domains

@app.post("/trusted-domains", response_model=TrustedDomainResponse)
def add_trusted_domain(domain_data: TrustedDomainCreate, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    clean_domain = domain_data.domain.lower().strip()
    exists = db.query(TrustedDomain).filter(TrustedDomain.user_id == current_user.id, TrustedDomain.domain == clean_domain).first()
    if exists: raise HTTPException(status_code=400, detail="Domain already trusted")
    
    new_td = TrustedDomain(user_id=current_user.id, domain=clean_domain)
    db.add(new_td); db.commit(); db.refresh(new_td)
    return new_td

@app.delete("/trusted-domains/{id}")
def remove_trusted_domain(id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    td = db.query(TrustedDomain).filter(TrustedDomain.id == id, TrustedDomain.user_id == current_user.id).first()
    if not td: raise HTTPException(status_code=404, detail="Domain not found")
    db.delete(td); db.commit()
    return {"message": "Domain removed"}

@app.get("/user/settings")
def get_settings(current_user: User = Depends(get_current_user)):
    return current_user.settings or {}

@app.put("/user/settings")
def update_settings(settings_data: UserSettingsUpdate, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    settings = current_user.settings
    if not settings:
        settings = UserSettings(user_id=current_user.id)
        db.add(settings)
    
    settings.sensitivity_level = settings_data.sensitivity_level
    settings.sensitivity_threshold = settings_data.sensitivity_threshold
    settings.domain_trust_enabled = settings_data.domain_trust_enabled
    settings.notifications_enabled = settings_data.notifications_enabled
    settings.autoblock_enabled = settings_data.autoblock_enabled
    settings.link_interception_enabled = settings_data.link_interception_enabled
    settings.bec_strict_mode = settings_data.bec_strict_mode
    settings.urgency_weight = settings_data.urgency_weight
    settings.financial_weight = settings_data.financial_weight
    settings.authority_weight = settings_data.authority_weight
    settings.domain_mismatch_weight = settings_data.domain_mismatch_weight
    settings.updated_at = datetime.utcnow()
    db.commit()
    return settings

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
