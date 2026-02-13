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
            
            # Feature 4: Urgency Intensity (Score instead of Binary)
            urgent_words = [
                'urgent', 'verify', 'suspend', 'immediately', '24 hours', 'action required',
                'unauthorized', 'locked', 'restricted', 'confirm', 'secure', 'billing', 'update'
            ]
            urgency_score = sum(text.count(w) for w in urgent_words)

            # Feature 5: URL Count (Approximation)
            url_count = text.count("http") + text.count("www.")
            
            # Feature 6: Brand Impersonation / Keyword in Sender Local Part
            # e.g. "paypal-support@random.com"
            local_part = sender.split('@')[0] if '@' in sender else ""
            
            suspicious_keywords = ['support', 'admin', 'security', 'billing', 'service', 'paypal', 'amazon', 'apple']
            safe_domains = ['paypal.com', 'amazon.com', 'apple.com', 'google.com', 'microsoft.com']
            
            impersonation_score = 0
            if any(k in local_part for k in suspicious_keywords):
                # If keyword is in local part, but domain is NOT a Safe Domain -> High Risk
                is_safe_domain = any(d in sender_domain for d in safe_domains)
                if not is_safe_domain:
                    impersonation_score = 1

            features.append([
                has_suspicious_tld, 
                has_digits_domain, 
                1 - domain_match, 
                urgency_score, # Changed from binary to score
                url_count,
                impersonation_score
            ])
            
        return np.array(features)
