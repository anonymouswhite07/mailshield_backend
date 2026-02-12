import pandas as pd
import numpy as np
import os
import joblib
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.base import BaseEstimator, TransformerMixin
from model_utils import MetadataExtractor

# --- Configuration ---
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "hybrid_model.pkl")

# --- Custom Metadata Transformer is now imported from model_utils ---
# This ensures pickle logic works correctly.

# --- Data Loading ---

# --- Data Loading ---
def load_data():
    csv_path = "phishing_data.csv"
    if os.path.exists(csv_path):
        try:
            df = pd.read_csv(csv_path)
            for col in ['sender', 'links', 'text']:
                if col not in df.columns: df[col] = ""
            df = df.fillna("")
            # Ensure label is int
            df['label'] = df['label'].astype(int)
            return df
        except Exception as e:
            print(f"Error: {e}")
            return pd.DataFrame(columns=['text','sender','links','label'])
    return pd.DataFrame(columns=['text','sender','links','label'])

def train_hybrid_model():
    print("Loading data...")
    df = load_data()
    print(f"Loaded {len(df)} samples.")
    
    if len(df) < 10:
        print("Not enough data to train.")
        return

    X = df[['text', 'sender', 'links']]
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # Define ColumnTransformer
    # 1. Text -> TF-IDF
    # 2. Metadata -> Custom
    preprocessor = ColumnTransformer(
        transformers=[
            ('text', TfidfVectorizer(max_features=5000), 'text'),
            ('meta', MetadataExtractor(), ['text', 'sender', 'links'])
        ]
    )
    
    model = Pipeline([
        ('features', preprocessor),
        ('classifier', RandomForestClassifier(n_estimators=100, class_weight='balanced'))
    ])
    
    print("Training...")
    model.fit(X_train, y_train)
    print("Training complete.")
    
    print("Evaluating...")
    y_pred = model.predict(X_test)
    print(classification_report(y_test, y_pred))
    
    if not os.path.exists(MODEL_DIR): os.makedirs(MODEL_DIR)
    joblib.dump(model, MODEL_PATH)
    print(f"Model saved to {MODEL_PATH}")

if __name__ == "__main__":
    train_hybrid_model()
