"""
backend/utils/add_signal_tokens.py
Expose add_signal_tokens and clean_text at module level for app.py imports.
These are also defined inline in train_model.py.
"""

import re
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer
import nltk
nltk.download("stopwords", quiet=True)

STOPWORDS = set(stopwords.words("english"))
stemmer = PorterStemmer()

PHISHING_KEYWORDS = [
    "urgent", "immediately", "verify now", "click immediately", "password reset",
    "account suspended", "confirm your", "update your", "limited time",
    "act now", "unusual activity", "security alert", "you have won",
    "congratulations", "claim your", "bank account", "wire transfer",
    "social security", "credit card", "login", "sign in", "suspended",
    "unauthorized", "access blocked", "validate", "submit your",
    "provide your", "dear customer", "valued member", "final warning",
    "last chance", "24 hours", "bit.ly", "tinyurl",
]


def clean_text(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r"http\S+|www\S+", " urltoken ", text)
    text = re.sub(r"\S+@\S+", " emailtoken ", text)
    text = re.sub(r"[^a-z\s]", " ", text)
    tokens = text.split()
    tokens = [stemmer.stem(t) for t in tokens if t not in STOPWORDS and len(t) > 2]
    return " ".join(tokens)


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
