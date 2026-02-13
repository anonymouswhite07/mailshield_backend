import pandas as pd
import numpy as np
import os
import joblib
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.preprocessing import StandardScaler
from model_utils import MetadataExtractor

# --- Configuration ---
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "hybrid_model.pkl")

# --- Data Loading ---
def load_data():
    csv_path = "enhanced_dataset.csv" # PRIORITIZE NEW DATASET
    if not os.path.exists(csv_path):
        print("enhanced_dataset.csv not found, falling back to phishing_data.csv")
        csv_path = "phishing_data.csv"
        
    if os.path.exists(csv_path):
        try:
            df = pd.read_csv(csv_path)
            for col in ['sender', 'links', 'text']:
                if col not in df.columns: df[col] = ""
            df = df.fillna("")
            df['label'] = df['label'].astype(int)
            return df
        except Exception as e:
            print(f"Error: {e}")
            return pd.DataFrame(columns=['text','sender','links','label'])
    return pd.DataFrame(columns=['text','sender','links','label'])

def train_hybrid_model():
    print("--- MailShield AI Training Pipeline v2.0 ---")
    print("Loading optimized dataset...")
    df = load_data()
    print(f"Loaded {len(df)} samples.")
    
    if len(df) < 50:
        print("ERROR: Not enough data to train (need >50). Run generate_enhanced_dataset.py first!")
        return

    X = df[['text', 'sender', 'links']]
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Define ColumnTransformer
    # 1. Text -> TF-IDF (Enhanced)
    # 2. Metadata -> Custom + Scaling
    
    preprocessor = ColumnTransformer(
        transformers=[
            ('text', TfidfVectorizer(
                max_features=15000, 
                ngram_range=(1, 2), # Bigrams!
                stop_words='english', 
                min_df=2
            ), 'text'),
            ('meta', Pipeline([
                ('extractor', MetadataExtractor()),
                ('scaler', StandardScaler()) # Scale metadata for SVM
            ]), ['text', 'sender', 'links'])
        ]
    )
    
    # Use Calibrated LinearSVC for probability support
    classifier = CalibratedClassifierCV(
        LinearSVC(class_weight='balanced', max_iter=2000), 
        method='sigmoid', 
        cv=3
    )
    
    model = Pipeline([
        ('features', preprocessor),
        ('classifier', classifier)
    ])
    
    print("Training Hybrid Model (TF-IDF + Metadata + LinearSVC)...")
    model.fit(X_train, y_train)
    print("Training complete.")
    
    print("\n--- Evaluation Metrics ---")
    y_pred = model.predict(X_test)
    print(classification_report(y_test, y_pred, target_names=['Safe', 'Phishing']))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    if not os.path.exists(MODEL_DIR): os.makedirs(MODEL_DIR)
    joblib.dump(model, MODEL_PATH)
    print(f"\nModel saved successfully to {MODEL_PATH}")

if __name__ == "__main__":
    train_hybrid_model()
