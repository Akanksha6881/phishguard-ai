"""
backend/app.py — Phishing Email Detector API
Flask REST backend combining ML classifier + heuristic NLP engine.
"""

import os, re, json, datetime, io
import joblib
import nltk
from flask import Flask, request, jsonify, render_template, send_file
from flask_cors import CORS

nltk.download("stopwords", quiet=True)
nltk.download("punkt", quiet=True)

from utils.analyzer import analyze_email
from utils.feature_utils import clean_text, add_signal_tokens

# ─── APP INIT ─────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(__file__)
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "..", "frontend", "templates"),
    static_folder=os.path.join(BASE_DIR, "..", "frontend", "static"),
)
CORS(app)

# ─── LOAD MODEL ───────────────────────────────────────────────────────────────
MODEL_DIR = os.path.join(BASE_DIR, "models")
vectorizer = None
classifier = None
model_loaded = False

def load_model():
    global vectorizer, classifier, model_loaded
    try:
        vectorizer = joblib.load(os.path.join(MODEL_DIR, "vectorizer.pkl"))
        classifier = joblib.load(os.path.join(MODEL_DIR, "classifier.pkl"))
        model_loaded = True
        print("[✓] ML model loaded successfully.")
    except FileNotFoundError:
        print("[⚠]  ML model not found. Run train_model.py first. Using heuristics only.")
        model_loaded = False

load_model()

# ─── IN-MEMORY SCAN HISTORY (replace with SQLite/Mongo in production) ─────────
scan_history = []

# ─── HELPERS ──────────────────────────────────────────────────────────────────
def ml_predict(text: str):
    """Return (probability_phishing, confidence) using ML model."""
    if not model_loaded:
        return None, None
    try:
        cleaned = add_signal_tokens(clean_text(text))
        vec = vectorizer.transform([cleaned])
        if hasattr(classifier, "predict_proba"):
            proba = classifier.predict_proba(vec)[0]
            return float(proba[1]), float(max(proba))
        else:
            decision = classifier.decision_function(vec)[0]
            # Sigmoid normalise
            prob = 1 / (1 + pow(2.718, -decision))
            return float(prob), float(abs(decision) / (abs(decision) + 1))
    except Exception as e:
        print(f"[ML Error] {e}")
        return None, None


def combined_score(heuristic_score: int, ml_prob):
    """Blend heuristic + ML scores (60/40 weighting)."""
    if ml_prob is None:
        return heuristic_score
    ml_score = int(ml_prob * 100)
    return int(0.6 * heuristic_score + 0.4 * ml_score)


def parse_eml_text(raw: str) -> tuple:
    """Very lightweight .eml parser — extract body text, sender, subject."""
    sender, subject, body_lines = "", "", []
    in_body = False
    for line in raw.splitlines():
        if not in_body:
            if line.lower().startswith("from:"):
                sender = line[5:].strip()
            elif line.lower().startswith("subject:"):
                subject = line[8:].strip()
            elif line.strip() == "":
                in_body = True
        else:
            body_lines.append(line)
    body = "\n".join(body_lines)
    # Strip quoted-printable soft newlines
    body = re.sub(r"=\r?\n", "", body)
    body = re.sub(r"=[0-9A-F]{2}", lambda m: chr(int(m.group()[1:], 16)), body)
    return body, sender, subject


# ─── ROUTES ───────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan")
def scan_page():
    return render_template("scan.html")

@app.route("/history")
def history_page():
    return render_template("history.html")

@app.route("/analytics")
def analytics_page():
    return render_template("analytics.html")


# ─── API: SCAN EMAIL ──────────────────────────────────────────────────────────
@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    email_text = data.get("text", "").strip()
    sender = data.get("sender", "").strip()
    subject = data.get("subject", "").strip()

    if not email_text:
        return jsonify({"error": "No email text provided"}), 400

    # Heuristic analysis
    analysis = analyze_email(email_text, sender=sender, subject=subject)

    # ML prediction
    ml_prob, ml_conf = ml_predict(f"{subject} {email_text}")

    # Combined final score
    final_score = combined_score(analysis["score"], ml_prob)
    analysis["score"] = final_score
    analysis["ml_probability"] = round(ml_prob * 100, 1) if ml_prob is not None else None
    analysis["ml_confidence"] = round(ml_conf * 100, 1) if ml_conf is not None else None
    analysis["model_used"] = "ML + Heuristics" if model_loaded else "Heuristics Only"

    # Recompute verdict with final score
    if final_score >= 65:
        analysis["verdict"] = "PHISHING"
        analysis["threat_level"] = "HIGH"
        analysis["color"] = "red"
    elif final_score >= 35:
        analysis["verdict"] = "SUSPICIOUS"
        analysis["threat_level"] = "MEDIUM"
        analysis["color"] = "orange"
    else:
        analysis["verdict"] = "SAFE"
        analysis["threat_level"] = "LOW"
        analysis["color"] = "green"

    # Save to history
    record = {
        "id": len(scan_history) + 1,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "sender": sender or "unknown",
        "subject": subject or "(no subject)",
        "snippet": email_text[:120] + ("…" if len(email_text) > 120 else ""),
        "verdict": analysis["verdict"],
        "score": final_score,
        "threat_level": analysis["threat_level"],
    }
    scan_history.append(record)

    return jsonify(analysis)


# ─── API: SCAN FILE UPLOAD ────────────────────────────────────────────────────
@app.route("/api/scan/file", methods=["POST"])
def api_scan_file():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files["file"]
    if f.filename == "":
        return jsonify({"error": "Empty filename"}), 400

    raw = f.read().decode("utf-8", errors="replace")
    filename = f.filename.lower()

    if filename.endswith(".eml"):
        email_text, sender, subject = parse_eml_text(raw)
    else:
        email_text = raw
        sender, subject = "", ""

    if not email_text.strip():
        return jsonify({"error": "Could not extract text from file"}), 400

    # Reuse scan logic
    return api_scan_internal(email_text, sender, subject)


def api_scan_internal(email_text, sender, subject):
    """Shared scan logic, returns Flask response."""
    analysis = analyze_email(email_text, sender=sender, subject=subject)
    ml_prob, ml_conf = ml_predict(f"{subject} {email_text}")
    final_score = combined_score(analysis["score"], ml_prob)
    analysis["score"] = final_score
    analysis["ml_probability"] = round(ml_prob * 100, 1) if ml_prob is not None else None
    analysis["ml_confidence"] = round(ml_conf * 100, 1) if ml_conf is not None else None
    analysis["model_used"] = "ML + Heuristics" if model_loaded else "Heuristics Only"

    if final_score >= 65:
        analysis["verdict"] = "PHISHING"
        analysis["threat_level"] = "HIGH"
        analysis["color"] = "red"
    elif final_score >= 35:
        analysis["verdict"] = "SUSPICIOUS"
        analysis["threat_level"] = "MEDIUM"
        analysis["color"] = "orange"
    else:
        analysis["verdict"] = "SAFE"
        analysis["threat_level"] = "LOW"
        analysis["color"] = "green"

    record = {
        "id": len(scan_history) + 1,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "sender": sender or "unknown",
        "subject": subject or "(no subject)",
        "snippet": email_text[:120],
        "verdict": analysis["verdict"],
        "score": final_score,
        "threat_level": analysis["threat_level"],
    }
    scan_history.append(record)
    return jsonify(analysis)


# ─── API: HISTORY ─────────────────────────────────────────────────────────────
@app.route("/api/history", methods=["GET"])
def api_history():
    return jsonify(list(reversed(scan_history)))


# ─── API: ANALYTICS ───────────────────────────────────────────────────────────
@app.route("/api/analytics", methods=["GET"])
def api_analytics():
    total = len(scan_history)
    if total == 0:
        return jsonify({
            "total": 0, "phishing": 0, "suspicious": 0, "safe": 0,
            "phishing_pct": 0, "suspicious_pct": 0, "safe_pct": 0,
            "avg_score": 0, "timeline": [], "score_distribution": [],
        })

    phishing = sum(1 for s in scan_history if s["verdict"] == "PHISHING")
    suspicious = sum(1 for s in scan_history if s["verdict"] == "SUSPICIOUS")
    safe = sum(1 for s in scan_history if s["verdict"] == "SAFE")
    avg_score = sum(s["score"] for s in scan_history) / total

    # Last 10 scans for timeline chart
    timeline = [
        {"id": s["id"], "score": s["score"], "verdict": s["verdict"],
         "timestamp": s["timestamp"]}
        for s in scan_history[-10:]
    ]

    # Score buckets for histogram
    buckets = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
    for s in scan_history:
        sc = s["score"]
        if sc <= 20: buckets["0-20"] += 1
        elif sc <= 40: buckets["21-40"] += 1
        elif sc <= 60: buckets["41-60"] += 1
        elif sc <= 80: buckets["61-80"] += 1
        else: buckets["81-100"] += 1

    return jsonify({
        "total": total,
        "phishing": phishing,
        "suspicious": suspicious,
        "safe": safe,
        "phishing_pct": round(phishing / total * 100, 1),
        "suspicious_pct": round(suspicious / total * 100, 1),
        "safe_pct": round(safe / total * 100, 1),
        "avg_score": round(avg_score, 1),
        "timeline": timeline,
        "score_distribution": [
            {"range": k, "count": v} for k, v in buckets.items()
        ],
    })


# ─── API: MODEL INFO ──────────────────────────────────────────────────────────
@app.route("/api/model/info", methods=["GET"])
def api_model_info():
    try:
        meta = joblib.load(os.path.join(MODEL_DIR, "metadata.pkl"))
        return jsonify({"status": "loaded", "metadata": meta})
    except Exception:
        return jsonify({"status": "not_trained", "message": "Run train_model.py to train the model."})


# ─── API: REPORT DOWNLOAD ─────────────────────────────────────────────────────
@app.route("/api/report", methods=["POST"])
def api_report():
    """Generate a plain-text threat report (PDF requires reportlab - see PDF version below)."""
    data = request.get_json(silent=True) or {}
    result = data.get("result", {})

    lines = [
        "=" * 60,
        "   PHISHING THREAT REPORT",
        f"   Generated: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
        "=" * 60,
        f"\nVERDICT     : {result.get('verdict', 'UNKNOWN')}",
        f"THREAT LEVEL: {result.get('threat_level', 'UNKNOWN')}",
        f"RISK SCORE  : {result.get('score', 0)}/100",
        f"MODEL USED  : {result.get('model_used', 'N/A')}",
        "\n--- THREAT INDICATORS ---",
    ]
    for r in result.get("reasons", []):
        lines.append(f"  {r.get('icon','')} [{r.get('severity','')}] {r.get('category','')}: {r.get('detail','')}")

    lines.append("\n--- SUSPICIOUS URLS ---")
    for u in result.get("suspicious_urls", []):
        lines.append(f"  • {u.get('url', '')} (Risk: {u.get('risk_score', 0)}/100)")

    lines.append("\n--- RECOMMENDATIONS ---")
    for rec in result.get("recommendations", []):
        lines.append(f"  {rec}")

    lines.append("\n" + "=" * 60)
    lines.append("PhishGuard AI — Phishing Email Detector")
    lines.append("=" * 60)

    report_text = "\n".join(lines)
    buf = io.BytesIO(report_text.encode("utf-8"))
    buf.seek(0)
    return send_file(buf, as_attachment=True, download_name="phishing_report.txt",
                     mimetype="text/plain")


# ─── RUN ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
