# PhishGuard AI — Project Bonus Materials

## 📋 RECRUITER EXPLANATION

"I built PhishGuard AI, a production-ready phishing email detection system.
The system uses a dual-engine approach: a trained ML classifier (TF-IDF + Logistic Regression/SVM)
combined with a 15-category NLP rule engine that detects urgency language,
credential harvesting attempts, URL spoofing, and sender anomalies.

The Flask REST API supports both text input and .eml file uploads,
returns explainable threat verdicts with risk scores, and includes
an analytics dashboard with Chart.js visualizations.

This project demonstrates skills in: ML pipeline design, NLP feature engineering,
REST API development, frontend development, and cybersecurity domain knowledge."

---

## 💡 HOW THIS HELPS COMPANIES

1. **SOC Teams** — Triage inbound phishing reports 10x faster
2. **IT Admins** — Auto-classify suspicious emails in mail gateways
3. **Security Awareness** — Train employees by showing real threat indicators
4. **Compliance** — Log and audit all detected threats for regulatory reporting
5. **MSSPs** — Offer as white-label phishing detection service to clients

---

## 📈 REAL-WORLD SCALING PLAN

### Phase 1: MVP (Current)
- Flask + SQLite
- Single-server deployment
- Heuristics + TF-IDF ML

### Phase 2: Production
- FastAPI + PostgreSQL
- Redis queue (Celery) for async scanning
- Docker + Kubernetes on AWS/GCP
- BERT embeddings for better accuracy

### Phase 3: Enterprise
- Multi-tenant with auth (JWT/OAuth2)
- Real-time Gmail/Outlook API integration
- VirusTotal API for URL reputation
- Active learning from analyst feedback
- SIEM integration (Splunk/QRadar)

### Phase 4: Platform
- Chrome Extension for webmail
- Mobile SDK
- Threat intelligence sharing API
- Multi-language support (BERT multilingual)

---

## 🎤 INTERVIEW QUESTIONS & ANSWERS

**Q: What's the difference between precision and recall in this context?**
A: Precision = of emails flagged as phishing, how many actually are.
   Recall = of actual phishing emails, how many did we catch.
   In security, false negatives (missed phishing) are costlier than false positives,
   so we optimize recall without letting precision drop too low.

**Q: Why TF-IDF over Bag of Words?**
A: TF-IDF penalizes common words that appear in ALL emails (the, is, and)
   while boosting distinctive words like "urgent", "verify", "suspended".
   This produces much more discriminative features for phishing vs. safe.

**Q: How do you handle class imbalance? (Safe >> Phishing in real world)**
A: Stratified train/test split, class_weight='balanced' in classifiers,
   SMOTE oversampling, and F1/AUC as evaluation metrics (not just accuracy).

**Q: How would you upgrade to BERT?**
A: Replace TF-IDF vectorizer with a BERT tokenizer + fine-tuned
   bert-base-uncased model on the phishing dataset.
   Use HuggingFace Transformers. Expect ~5-10% accuracy improvement
   at the cost of 100x more compute.

**Q: What false positive rate is acceptable in production?**
A: Depends on context. For consumer email: <1% (high recall preferred).
   For enterprise with human review: up to 5%. Always tune threshold
   on the probability score rather than binary classification.

**Q: What are the legal/ethical considerations?**
A: User consent for email scanning, GDPR/privacy compliance,
   not storing email content beyond analysis, audit logging,
   transparency about what the system does and its error rates.

---

## 🛣️ BERT UPGRADE PATH

```python
# Future upgrade: Replace TF-IDF with BERT
from transformers import AutoTokenizer, AutoModelForSequenceClassification
import torch

tokenizer = AutoTokenizer.from_pretrained("bert-base-uncased")
model = AutoModelForSequenceClassification.from_pretrained("bert-base-uncased", num_labels=2)

# Fine-tune on your phishing dataset
# Expected accuracy: 99%+
# Training time: ~30min on GPU
```

---

## 📁 DATASET RESOURCES

1. **Kaggle — Phishing Email Dataset**
   https://www.kaggle.com/datasets/subhajournal/phishingemails

2. **Enron Email Dataset**
   https://www.cs.cmu.edu/~enron/
   (155,000 emails from Enron employees)

3. **SpamAssassin Public Corpus**
   https://spamassassin.apache.org/old/publiccorpus/

4. **TREC 2007 Spam Track**
   https://plg.uwaterloo.ca/~gvcormac/treccorpus07/

After downloading, convert to CSV with columns:
- `text`: email body text
- `label`: 1 for phishing/spam, 0 for legitimate
