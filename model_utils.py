from sklearn.base import BaseEstimator, TransformerMixin
import numpy as np

# --- 2. Feature Extraction Classes ---
class TextSelector(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None): return self
    def transform(self, X): return X['text']

class MetadataExtractor(BaseEstimator, TransformerMixin):
    def fit(self, X, y=None): return self
    def transform(self, X):
        features = []
        for i, row in X.iterrows():
            sender = str(row.get('sender', '')).lower()
            links = str(row.get('links', '')).lower() # Simplified for now
            text = str(row.get('text', '')).lower()
            
            # --- Domain Analysis ---
            try:
                sender_domain = sender.split('@')[1]
            except:
                sender_domain = ""
            
            # Feature 1: Suspicious TLD
            suspicious_tlds = ['.xyz', '.top', '.ru', '.cn', '.shop', '.info', '.net']
            has_suspicious_tld = 1 if any(sender_domain.endswith(tld) for tld in suspicious_tlds) else 0
            
            # Feature 2: Digits in Domain (e.g. paypa1, amaz0n)
            has_digits_domain = 1 if any(c.isdigit() for c in sender_domain) else 0
            
            # Feature 3: Mismatched Links (Heuristic)
            # Check if links contain the sender base domain
            # E.g. sender=google.com, link=google.com/login -> Match (Safe)
            # E.g. sender=google.com, link=evil.com -> Mismatch (Risky)
            if not sender_domain:
               domain_match = 0 # No sender domain to match against
            else:
               base_domain = sender_domain.split('.')[-2] if '.' in sender_domain else sender_domain
               domain_match = 1 if base_domain in links else 0
            
            # Feature 4: Urgency Keywords
            urgent_words = ['urgent', 'verify', 'suspend', 'immediately', '24 hours']
            has_urgency = 1 if any(w in text for w in urgent_words) else 0

            features.append([has_suspicious_tld, has_digits_domain, 1 - domain_match, has_urgency])
            
        return np.array(features)
