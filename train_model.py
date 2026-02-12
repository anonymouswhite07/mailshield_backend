import pandas as pd
import numpy as np
import re
import os
import joblib
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

# Configure output paths
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.pkl")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "vectorizer.pkl")
DATA_PATH = "phishing_data.csv"

def clean_text(text):
    """
    Basic text cleaning:
    - Lowercase
    - Remove URLs (optional but often good for generalization)
    - Remove special characters
    - Strip whitespace
    """
    if not isinstance(text, str):
        return ""
    
    text = text.lower()
    # Remove URLs (http/https)
    text = re.sub(r'http\S+|www\S+|https\S+', '', text, flags=re.MULTILINE)
    # Remove special chars (keep only alphanumeric and spaces)
    text = re.sub(r'[^a-z0-9\s]', '', text)
    # Remove extra spaces
    text = re.sub(r'\s+', ' ', text).strip()
    return text

def train_phishing_model():
    print("Starting MailShield AI Model Retraining (Enhanced)...")
    
    # Check if data exists
    if not os.path.exists(DATA_PATH):
        print(f"Error: Dataset not found at {DATA_PATH}")
        return

    # 1. Load Dataset
    print(f"Loading dataset from {DATA_PATH}...")
    try:
        # Try reading with different encodings if utf-8 fails
        try:
            df = pd.read_csv(DATA_PATH, encoding='utf-8')
        except UnicodeDecodeError:
            df = pd.read_csv(DATA_PATH, encoding='latin-1')
            
        print(f"Loaded {len(df)} samples.")
    except Exception as e:
        print(f"Error loading CSV: {e}")
        return

    # 2. Normalize Columns
    # Map varying column names to 'text' and 'label'
    df.columns = [c.lower().strip() for c in df.columns]
    
    # Rename commonly used column names
    rename_map = {
        'content': 'text', 'body': 'text', 'email_text': 'text', 'message': 'text',
        'class': 'label', 'phishing': 'label', 'spam': 'label', 'target': 'label'
    }
    df.rename(columns=rename_map, inplace=True)
    
    if 'text' not in df.columns or 'label' not in df.columns:
        print(f"Error: Dataset must contain 'text' and 'label' columns. Found: {df.columns.tolist()}")
        return

    # 3. Data Cleaning
    print("Cleaning text data...")
    df.dropna(subset=['text', 'label'], inplace=True)
    df['clean_text'] = df['text'].apply(clean_text)
    
    # Remove empty rows after cleaning
    df = df[df['clean_text'].str.len() > 0]
    
    print(f"Dataset size after cleaning: {len(df)} samples")

    # 4. Prepare Features (X) and Labels (y)
    X = df['clean_text']
    y = df['label']

    # 5. Feature Engineering: TF-IDF with N-grams
    print("Vectorizing text (TF-IDF, 10000 features, n-grams 1-2)...")
    vectorizer = TfidfVectorizer(
        max_features=10000,
        ngram_range=(1, 2),
        stop_words='english'
    )
    X_tfidf = vectorizer.fit_transform(X)

    # 6. Train/Test Split (Stratified)
    print("Splitting data (80/20 Stratified)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X_tfidf, y, test_size=0.2, random_state=42, stratify=y
    )

    # 7. Train Model (Logistic Regression Balanced)
    print("Training Logistic Regression model (Balanced)...")
    model = LogisticRegression(class_weight='balanced', max_iter=1000)
    model.fit(X_train, y_train)

    # 8. Evaluation
    print("Evaluating model performance...")
    y_pred = model.predict(X_test)
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    conf_matrix = confusion_matrix(y_test, y_pred)
    
    print("\n--- Enhanced Model Metrics ---")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1-Score:  {f1:.4f}")
    print("\nConfusion Matrix:")
    print(conf_matrix)
    print("\nClassification Report:\n", classification_report(y_test, y_pred, zero_division=0))

    # 9. Save Model and Vectorizer
    if not os.path.exists(MODEL_DIR):
        os.makedirs(MODEL_DIR)
        
    print(f"Saving artifacts to {MODEL_DIR}...")
    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    
    print("Retraining Complete! Enhanced model is ready.")

if __name__ == "__main__":
    train_phishing_model()
