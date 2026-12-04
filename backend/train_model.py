import pandas as pd
import re
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import joblib
import urllib.parse
import os

def is_ipv4(domain):
    parts = domain.split('.')
    if len(parts) != 4:
        return 0
    for part in parts:
        if not part.isdigit():
            return 0
        if not (0 <= int(part) <= 255):
            return 0
    return 1

def extract_features(url):
    features = {}
    features['url_length'] = len(url)
    features['num_digits'] = sum(c.isdigit() for c in url)
    features['num_special_chars'] = sum(not c.isalnum() for c in url)
    
    # Handle URLs without protocol
    if not url.startswith('http'):
        url_for_parse = 'http://' + url
    else:
        url_for_parse = url
        
    parsed = urllib.parse.urlparse(url_for_parse)
    domain = parsed.hostname or ""
    
    features['num_dots'] = domain.count('.')
    features['is_ip'] = is_ipv4(domain)
    
    # Return as list or dict; here we just return a pandas Series
    return pd.Series(features)

def main():
    print("Loading data...")
    data_path = os.path.join(os.path.dirname(__file__), "..", "data", "malicious_phish.csv")
    df = pd.read_csv(data_path)
    
    print("Applying labels...")
    # 'benign' -> 0, others (phishing, malware, defacement) -> 1
    df['label'] = df['type'].apply(lambda x: 0 if x == 'benign' else 1)
    
    print("Extracting features. This may take a moment...")
    # Sub-sampling to 50k for quick training in this local setup. 
    # Remove this sample() call to train on the full ~600k dataset.
    df_sample = df.sample(n=min(50000, len(df)), random_state=42)
    
    X = df_sample['url'].apply(extract_features)
    y = df_sample['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("Training Random Forest model...")
    clf = RandomForestClassifier(n_estimators=50, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)
    
    y_pred = clf.predict(X_test)
    print(f"Validation Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    
    model_path = os.path.join(os.path.dirname(__file__), "model.pkl")
    joblib.dump(clf, model_path)
    print(f"Model saved to {model_path}")

if __name__ == "__main__":
    main()
