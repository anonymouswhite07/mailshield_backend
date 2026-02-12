from sklearn.base import BaseEstimator, TransformerMixin
import numpy as np
import pandas as pd

# --- Custom Transformers ---
class TextSelector(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self
    def transform(self, X):
        return X['text'].astype(str) # Ensure string

class MetadataExtractor(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None):
        return self
        
    def transform(self, X):
        # X is a DataFrame or Numpy array depending on ColumnTransformer
        # If ColumnTransformer passes DataFrame, it's easier.
        features = []
        
        # Check input type
        if hasattr(X, 'values'):
            X_arr = X.values
        else:
            X_arr = X
            
        for row in X_arr:
            # Assuming order: text, sender, links (based on ColumnTransformer input)
            # Row might be [text, sender, links]
            try:
                text = str(row[0]).lower()
                sender = str(row[1]).lower()
                links = str(row[2]).lower()
            except:
                text, sender, links = "", "", ""

            # Feature 1: Suspicious TLD
            try:
                sender_domain = sender.split('@')[1]
            except:
                sender_domain = ""
            
            suspicious_tlds = ['.xyz', '.top', '.ru', '.cn', '.shop', '.info', '.net']
            has_suspicious_tld = 1 if any(sender_domain.endswith(tld) for tld in suspicious_tlds) else 0
            
            # Feature 2: Digits in Domain
            has_digits_domain = 1 if any(c.isdigit() for c in sender_domain) else 0
            
            # Feature 3: Mismatched Links
            domain_match = 1
            if sender_domain:
                base_domain = sender_domain.split('.')[-2] if '.' in sender_domain else sender_domain
                if links and base_domain not in links:
                    domain_match = 0
            
            # Feature 4: Urgency
            urgent_words = ['urgent', 'verify', 'suspend', 'immediately', '24 hours']
            has_urgency = 1 if any(w in text for w in urgent_words) else 0

            features.append([has_suspicious_tld, has_digits_domain, 1 - domain_match, has_urgency])
            
        return np.array(features)
