import pandas as pd
import numpy as np
import re
import joblib
import os
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

# Import Custom Transformers
from model_utils import TextSelector, MetadataExtractor

# --- Configuration ---
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "hybrid_model.pkl")

# --- 1. Enhanced Data Generation (Simulation for Demo) ---
def generate_enhanced_data():
    data = [
        # Phishing Examples
        {"text": "URGENT: Your connection was lost. Click here to login.", "sender": "support@paypa1-secure.com", "links": "http://paypa1-secure.com/login", "label": 1},
        {"text": "Your account has been suspended due to suspicious activity.", "sender": "security@amaz0n-verify.net", "links": "http://amaz0n-verify.net/unlock", "label": 1},
        {"text": "Verify your identity immediately to prevent closure.", "sender": "admin@gmai1-support.xyz", "links": "http://gmai1-support.xyz/verify", "label": 1},
        {"text": "You have won a generic lottery! Claim huge prize now.", "sender": "lottery-winner@trust-me.com", "links": "http://trust-me.com/claim", "label": 1},
        {"text": "HR: Please review the attached salary adjustment.", "sender": "hr-dept@company-internal-fake.com", "links": "http://malicious-site.ru/files", "label": 1},
        {"text": "Reset your password. It expires in 24 hours.", "sender": "service@micros0ft-update.com", "links": "http://micros0ft-update.com/reset", "label": 1},
        {"text": "Suspicious login attempt from Russia. Secure account.", "sender": "alerts@netflix-verify.co", "links": "http://netflix-verify.co/secure", "label": 1},
        {"text": "Final Notice regarding your unpaid invoice.", "sender": "billing@unknown-vendor123.com", "links": "http://unknown-vendor123.com/pay", "label": 1},
        {"text": "Click to update your payment details for subscription.", "sender": "support@hulu-billing-error.com", "links": "http://hulu-billing-error.com/update", "label": 1},
        {"text": "Exclusive offer: 90% off iPhone 15 Pro.", "sender": "promo@deals-4-u.shop", "links": "http://deals-4-u.shop/buy", "label": 1},
        # Legitimate Examples
        {"text": "Your weekly playlist is ready.", "sender": "no-reply@spotify.com", "links": "https://spotify.com/playlist/123", "label": 0},
        {"text": "Security alert: New sign-in to your Google Account.", "sender": "no-reply@accounts.google.com", "links": "https://accounts.google.com/activity", "label": 0},
        {"text": "Your Amazon order #12345 has shipped.", "sender": "shipment-tracking@amazon.com", "links": "https://amazon.com/orders", "label": 0},
        {"text": "Microsoft: Your subscription will renew tomorrow.", "sender": "billing@microsoft.com", "links": "https://account.microsoft.com/services", "label": 0},
        {"text": "Reset your LinkedIn password (requested).", "sender": "security@linkedin.com", "links": "https://linkedin.com/uas/request-password-reset", "label": 0},
        {"text": "Your statement is available.", "sender": "service@chase.com", "links": "https://chase.com/secure/login", "label": 0},
        {"text": "New login from Chrome on Windows.", "sender": "notification@slack.com", "links": "https://slack.com/archives", "label": 0},
        {"text": "Dropbox: You have a new file shared with you.", "sender": "no-reply@dropbox.com", "links": "https://dropbox.com/s/1234", "label": 0},
        {"text": "Zoom: Invitation to meeting 'Weekly Sync'.", "sender": "invites@zoom.us", "links": "https://zoom.us/j/998877", "label": 0},
        {"text": "Uber: Your ride is arriving now.", "sender": "receipts@uber.com", "links": "https://uber.com/trip/123", "label": 0},
    ]
    return pd.DataFrame(data * 15)

# --- 3. Training Pipeline ---
def train_hybrid_model():
    print("Generating enhanced hybrid dataset...")
    df = generate_enhanced_data()
    
    X = df[['text', 'sender', 'links']]
    y = df['label']

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    print("Building Hybrid Feature Pipeline...")
    
    # A. Text Pipeline
    text_pipe = Pipeline([
        ('selector', TextSelector()),
        ('tfidf', TfidfVectorizer(max_features=5000, stop_words='english', ngram_range=(1,2)))
    ])
    
    # B. Metadata Pipeline
    meta_pipe = Pipeline([
        ('metadata', MetadataExtractor())
    ])
    
    # C. Combine
    preprocessor = FeatureUnion([
        ('text_features', text_pipe),
        ('meta_features', meta_pipe)
    ])
    
    # D. Full Model
    model_pipeline = Pipeline([
        ('features', preprocessor),
        ('classifier', RandomForestClassifier(n_estimators=100, class_weight='balanced', random_state=42))
    ])

    print("Training Hybrid Random Forest Model...")
    model_pipeline.fit(X_train, y_train)

    print("Evaluating...")
    y_pred = model_pipeline.predict(X_test)
    print(classification_report(y_test, y_pred))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))

    # Save
    if not os.path.exists(MODEL_DIR): os.makedirs(MODEL_DIR)
    joblib.dump(model_pipeline, MODEL_PATH)
    print(f"Hybrid Model saved to {MODEL_PATH}")

if __name__ == "__main__":
    train_hybrid_model()
