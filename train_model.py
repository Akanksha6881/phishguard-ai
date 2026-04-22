"""
train_model.py — Phishing Email Detector
Train multiple classifiers, evaluate, and save the best model.

Dataset: Use Kaggle Phishing Email dataset OR synthetic data for demo.
Place your CSV at: backend/data/emails.csv
Columns: text (email body), label (1=phishing, 0=safe)
"""

import os
import re
import joblib
import pandas as pd
import numpy as np
import nltk
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import LinearSVC
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, confusion_matrix, classification_report
)
from sklearn.pipeline import Pipeline
import warnings
warnings.filterwarnings("ignore")

# ─── NLTK Setup ───────────────────────────────────────────────────────────────
nltk.download("stopwords", quiet=True)
nltk.download("punkt", quiet=True)

STOPWORDS = set(stopwords.words("english"))
stemmer = PorterStemmer()

# ─── PHISHING SIGNALS (used as synthetic features + explanation engine) ───────
PHISHING_KEYWORDS = [
    "urgent", "immediately", "verify", "account suspended", "click here",
    "limited time", "act now", "confirm your", "update your", "password reset",
    "unusual activity", "security alert", "you have won", "congratulations",
    "claim your prize", "bank account", "wire transfer", "ssn", "social security",
    "credit card", "login", "sign in", "suspended", "unauthorized",
    "access blocked", "validate", "submit your", "provide your", "dear customer",
    "valued member", "important notice", "final warning", "last chance",
    "expires soon", "24 hours", "48 hours", "risk free", "guarantee",
    "no obligation", "free gift", "click below", "click the link",
    "bit.ly", "tinyurl", "goo.gl", "ow.ly", "t.co",
]

SAFE_INDICATORS = [
    "unsubscribe", "privacy policy", "terms of service",
    "sent from", "forwarded message", "wrote:", "regards",
    "sincerely", "best wishes", "thank you for your order",
]

# ─── TEXT CLEANING ─────────────────────────────────────────────────────────────
def clean_text(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r"http\S+|www\S+", " urltoken ", text)
    text = re.sub(r"\S+@\S+", " emailtoken ", text)
    text = re.sub(r"[^a-z\s]", " ", text)
    tokens = text.split()
    tokens = [stemmer.stem(t) for t in tokens if t not in STOPWORDS and len(t) > 2]
    return " ".join(tokens)


# ─── SYNTHETIC DATASET (for demo when real dataset unavailable) ────────────────
def generate_synthetic_dataset(n_samples: int = 2000) -> pd.DataFrame:
    """Generate a balanced synthetic phishing/safe email dataset."""
    rng = np.random.default_rng(42)

    phishing_templates = [
        "URGENT: Your account has been suspended. Click here immediately to verify your identity and restore access within 24 hours.",
        "Dear Customer, unusual activity detected on your bank account. Submit your password and SSN to confirm your identity now.",
        "Congratulations! You have won a $500 gift card. Claim your prize now by clicking the link below. Limited time offer!",
        "Security Alert: Your email password will expire in 24 hours. Click here to update your credentials immediately.",
        "Final Warning: Your account will be deleted unless you verify your information now. Act immediately to avoid suspension.",
        "Your PayPal account has been limited. Please provide your credit card details to restore access. Urgent action required.",
        "You have received a wire transfer of $10,000. Login now to confirm and claim your funds before they expire.",
        "IMPORTANT NOTICE: Unauthorized login detected. Verify your account now or risk permanent suspension.",
        "Dear valued member, your subscription expires today. Update your billing information immediately to avoid interruption.",
        "FREE GIFT: You have been selected for a risk-free trial. No obligation. Click immediately to claim your reward.",
    ]

    safe_templates = [
        "Hi John, please find attached the meeting notes from our discussion yesterday. Let me know if you have any questions. Best regards, Sarah.",
        "Thank you for your order #12345. Your package will be delivered by Friday. You can track your shipment at our website.",
        "The quarterly report is ready for review. Please check the shared drive and provide your feedback by end of week. Thanks.",
        "Hi team, a reminder that our standup meeting is at 10 AM tomorrow. Please come prepared with your weekly updates.",
        "Your receipt for the subscription renewal is attached. For questions, contact support@company.com. Thank you for your business.",
        "Just following up on our last conversation. I've updated the document as discussed. Let me know if this works for you.",
        "Monthly newsletter: Check out our latest blog posts and product updates. Unsubscribe at any time via the link below.",
        "Invitation to the annual tech conference. Register before March 1st for early bird pricing. See the privacy policy below.",
        "Your appointment has been confirmed for next Tuesday at 2 PM. Please arrive 10 minutes early. Terms of service apply.",
        "Hello, I wanted to share this article I found interesting. Hope you're doing well! Sent from my iPhone.",
    ]

    rows = []
    for _ in range(n_samples // 2):
        tmpl = rng.choice(phishing_templates)
        # add noise variation
        noise_words = ["please", "now", "your", "account", "click", "verify"]
        extra = " ".join(rng.choice(noise_words, size=rng.integers(2, 6), replace=True))
        rows.append({"text": tmpl + " " + extra, "label": 1})

    for _ in range(n_samples // 2):
        tmpl = rng.choice(safe_templates)
        extra = ["meeting", "update", "attached", "regards", "sincerely"]
        word = rng.choice(extra)
        rows.append({"text": tmpl + " " + word, "label": 0})

    df = pd.DataFrame(rows).sample(frac=1, random_state=42).reset_index(drop=True)
    return df


# ─── LOAD OR GENERATE DATASET ─────────────────────────────────────────────────
DATA_PATH = os.path.join(os.path.dirname(__file__), "backend", "data", "emails.csv")

if os.path.exists(DATA_PATH):
    print(f"[INFO] Loading dataset from {DATA_PATH}")
    df = pd.read_csv(DATA_PATH)
    # Normalise column names
    df.columns = [c.lower().strip() for c in df.columns]
    if "label" not in df.columns:
        # Try common names
        for col in ["class", "category", "phishing", "spam"]:
            if col in df.columns:
                df = df.rename(columns={col: "label"})
                break
    df["label"] = df["label"].astype(int)
else:
    print("[INFO] No dataset found. Generating synthetic demo dataset …")
    df = generate_synthetic_dataset(n_samples=3000)
    os.makedirs(os.path.dirname(DATA_PATH), exist_ok=True)
    df.to_csv(DATA_PATH, index=False)
    print(f"[INFO] Synthetic dataset saved to {DATA_PATH}")

print(f"[INFO] Dataset shape: {df.shape}")
print(f"[INFO] Label distribution:\n{df['label'].value_counts()}\n")


# ─── FEATURE ENGINEERING ──────────────────────────────────────────────────────
df["cleaned"] = df["text"].apply(clean_text)

# Extra hand-crafted features (appended as "magic tokens" to cleaned text)
def add_signal_tokens(text: str) -> str:
    t = text.lower()
    tokens = []
    for kw in PHISHING_KEYWORDS:
        if kw in t:
            tokens.append("PHISH_SIGNAL")
    url_count = len(re.findall(r"http\S+|www\S+|bit\.ly|tinyurl", t))
    if url_count > 2:
        tokens.append("MANY_URLS")
    if re.search(r"\d{1,3}[hH]ours?|\d{1,2}[dD]ays?", t):
        tokens.append("TIME_PRESSURE")
    if re.search(r"(free|win|prize|reward|gift)", t):
        tokens.append("BAIT_LANGUAGE")
    if re.search(r"(password|ssn|credit card|bank|account number)", t):
        tokens.append("SENSITIVE_REQUEST")
    return text + " " + " ".join(tokens)

df["features"] = df["cleaned"].apply(add_signal_tokens)

X = df["features"]
y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# ─── MODELS ───────────────────────────────────────────────────────────────────
vectorizer = TfidfVectorizer(
    ngram_range=(1, 2),
    max_features=15000,
    sublinear_tf=True,
    min_df=2,
)

MODELS = {
    "Logistic Regression": LogisticRegression(C=1.0, max_iter=1000, random_state=42),
    "Naive Bayes": MultinomialNB(alpha=0.1),
    "Random Forest": RandomForestClassifier(n_estimators=200, max_depth=20, random_state=42, n_jobs=-1),
    "Linear SVM": LinearSVC(C=1.0, max_iter=2000, random_state=42),
}

# ─── TRAIN & EVALUATE ─────────────────────────────────────────────────────────
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)

results = []
trained_models = {}

for name, clf in MODELS.items():
    clf.fit(X_train_vec, y_train)
    y_pred = clf.predict(X_test_vec)

    # ROC AUC — use decision_function or predict_proba
    if hasattr(clf, "predict_proba"):
        y_score = clf.predict_proba(X_test_vec)[:, 1]
    elif hasattr(clf, "decision_function"):
        y_score = clf.decision_function(X_test_vec)
    else:
        y_score = y_pred

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    try:
        auc = roc_auc_score(y_test, y_score)
    except Exception:
        auc = 0.0

    results.append({"Model": name, "Accuracy": acc, "Precision": prec,
                    "Recall": rec, "F1": f1, "AUC": auc})
    trained_models[name] = clf

    print(f"\n{'='*50}")
    print(f"  {name}")
    print(f"{'='*50}")
    print(f"  Accuracy : {acc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall   : {rec:.4f}")
    print(f"  F1 Score : {f1:.4f}")
    print(f"  AUC      : {auc:.4f}")
    print("\n  Classification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe", "Phishing"]))

# ─── SELECT BEST MODEL ────────────────────────────────────────────────────────
results_df = pd.DataFrame(results).sort_values("F1", ascending=False)
print("\n\n" + "="*60)
print("  MODEL COMPARISON (sorted by F1)")
print("="*60)
print(results_df.to_string(index=False))

best_name = results_df.iloc[0]["Model"]
best_model = trained_models[best_name]
print(f"\n[INFO] Best model: {best_name} (F1={results_df.iloc[0]['F1']:.4f})")

# ─── SAVE ARTIFACTS ───────────────────────────────────────────────────────────
SAVE_DIR = os.path.join(os.path.dirname(__file__), "backend", "models")
os.makedirs(SAVE_DIR, exist_ok=True)

joblib.dump(vectorizer, os.path.join(SAVE_DIR, "vectorizer.pkl"))
joblib.dump(best_model, os.path.join(SAVE_DIR, "classifier.pkl"))
joblib.dump({"best_model": best_name, "results": results_df.to_dict()},
            os.path.join(SAVE_DIR, "metadata.pkl"))

print(f"\n[✓] Vectorizer saved   → backend/models/vectorizer.pkl")
print(f"[✓] Classifier saved   → backend/models/classifier.pkl")
print(f"[✓] Metadata saved     → backend/models/metadata.pkl")
print("\n[✓] Training complete! Run 'python backend/app.py' to start the server.")
