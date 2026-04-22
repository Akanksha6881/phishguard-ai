"""
backend/utils/analyzer.py
Core NLP + heuristic analysis engine for phishing detection.
"""

import re
import math
from urllib.parse import urlparse
from typing import Dict, List, Tuple

# ─── PHISHING SIGNALS ─────────────────────────────────────────────────────────
URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\bact now\b", r"\bright now\b",
    r"\bexpires?\b", r"\bexpiring\b", r"\blimited time\b", r"\b24 hours?\b",
    r"\b48 hours?\b", r"\bfinal warning\b", r"\blast chance\b", r"\bdeadline\b",
    r"\btoday only\b", r"\bdon\'?t delay\b", r"\btime sensitive\b",
]

CREDENTIAL_PATTERNS = [
    r"\bpassword\b", r"\bpassphrase\b", r"\bsocial security\b", r"\bssn\b",
    r"\bcredit card\b", r"\bdebit card\b", r"\bcard number\b", r"\bcvv\b",
    r"\bpin\b", r"\baccount number\b", r"\bbilling\b", r"\bbank account\b",
    r"\bverify your\b", r"\bconfirm your\b", r"\bvalidate your\b",
    r"\bupdate your\b", r"\bsubmit your\b", r"\bprovide your\b",
]

THREAT_PATTERNS = [
    r"\bsuspended\b", r"\bsuspension\b", r"\bblocked\b", r"\bdeactivated\b",
    r"\bterminated\b", r"\bclosed\b", r"\bunauthorized\b", r"\bbreach\b",
    r"\bhacked\b", r"\bcompromised\b", r"\bunusual activity\b",
    r"\bsecurity alert\b", r"\bwarning\b", r"\bnotice\b",
]

BAIT_PATTERNS = [
    r"\bfree\b", r"\bwon\b", r"\bwinner\b", r"\bprize\b", r"\breward\b",
    r"\bcongratulations?\b", r"\bclaim\b", r"\bgift\b", r"\bcash\b",
    r"\blottery\b", r"\bselected\b", r"\bchosen\b", r"\blucky\b",
]

IMPERSONATION_PATTERNS = [
    r"\bdear customer\b", r"\bdear user\b", r"\bdear member\b",
    r"\bdear account holder\b", r"\bvalued customer\b", r"\bvalued member\b",
    r"\bdear sir\b", r"\bdear madam\b",
]

SHORTENED_URL_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "buff.ly",
    "adf.ly", "rb.gy", "cutt.ly", "is.gd", "v.gd", "shorte.st",
    "clck.ru", "qr.ae", "bc.vc",
}

TRUSTED_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", "amazon.com", "paypal.com",
    "facebook.com", "twitter.com", "linkedin.com", "github.com", "stackoverflow.com",
    "youtube.com", "wikipedia.org", "reddit.com",
}

# ─── URL EXTRACTOR ────────────────────────────────────────────────────────────
URL_REGEX = re.compile(
    r"https?://[^\s\<\>\"\'\)\(]+|www\.[^\s\<\>\"\'\)\(]+",
    re.IGNORECASE,
)

def extract_urls(text: str) -> List[str]:
    return URL_REGEX.findall(text)

def analyze_url(url: str) -> Dict:
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        hostname = parsed.hostname or ""
        path = parsed.path or ""
        result = {
            "url": url,
            "hostname": hostname,
            "is_shortened": any(sd in hostname for sd in SHORTENED_URL_DOMAINS),
            "is_ip_address": bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname)),
            "has_suspicious_tld": hostname.endswith((".tk", ".ml", ".cf", ".ga", ".gq", ".xyz", ".top")),
            "has_excessive_subdomains": hostname.count(".") > 3,
            "has_login_path": bool(re.search(r"login|signin|verify|secure|account|update", path, re.I)),
            "mimics_trusted": any(
                td.split(".")[0] in hostname and td not in hostname
                for td in TRUSTED_DOMAINS
            ),
            "risk_score": 0,
        }
        # Compute per-URL risk
        risk = 0
        if result["is_shortened"]: risk += 30
        if result["is_ip_address"]: risk += 40
        if result["has_suspicious_tld"]: risk += 25
        if result["has_excessive_subdomains"]: risk += 15
        if result["has_login_path"]: risk += 20
        if result["mimics_trusted"]: risk += 35
        result["risk_score"] = min(risk, 100)
        return result
    except Exception:
        return {"url": url, "risk_score": 50, "error": "parse_failed"}


# ─── MAIN ANALYSIS ENGINE ─────────────────────────────────────────────────────
def analyze_email(text: str, sender: str = "", subject: str = "") -> Dict:
    """
    Full heuristic + NLP analysis of email text.
    Returns a structured threat report.
    """
    full_text = f"{subject} {text}".strip()
    lower = full_text.lower()

    # ── Pattern matching ──────────────────────────────────────────────────────
    def find_matches(patterns: List[str], txt: str) -> List[str]:
        found = []
        for p in patterns:
            matches = re.findall(p, txt, re.IGNORECASE)
            found.extend(matches)
        return list(set(found))

    urgency_hits = find_matches(URGENCY_PATTERNS, lower)
    credential_hits = find_matches(CREDENTIAL_PATTERNS, lower)
    threat_hits = find_matches(THREAT_PATTERNS, lower)
    bait_hits = find_matches(BAIT_PATTERNS, lower)
    impersonation_hits = find_matches(IMPERSONATION_PATTERNS, lower)

    # ── URL analysis ──────────────────────────────────────────────────────────
    urls = extract_urls(full_text)
    url_analyses = [analyze_url(u) for u in urls[:10]]  # cap at 10 URLs
    suspicious_urls = [u for u in url_analyses if u.get("risk_score", 0) >= 30]

    # ── Sender analysis ───────────────────────────────────────────────────────
    sender_risk = 0
    sender_flags = []
    if sender:
        sender_lower = sender.lower()
        # Free email domains used to impersonate banks etc.
        if re.search(r"@(gmail|yahoo|hotmail|outlook|aol|protonmail)\.", sender_lower):
            # Only risky if subject/text claims to be official
            if any(w in lower for w in ["bank", "paypal", "apple", "microsoft", "amazon", "security"]):
                sender_risk += 30
                sender_flags.append("Free email domain impersonating official service")
        # Mismatched display name vs domain
        if re.search(r"[0-9]{3,}", sender_lower):
            sender_risk += 10
            sender_flags.append("Numeric sequences in sender address")
        # Suspicious TLDs
        if re.search(r"@.*\.(tk|ml|cf|ga|gq|xyz|top)\s*$", sender_lower):
            sender_risk += 35
            sender_flags.append("Suspicious TLD in sender domain")

    # ── Grammar / readability anomalies ──────────────────────────────────────
    grammar_flags = []
    # Excessive caps
    caps_ratio = sum(1 for c in text if c.isupper()) / max(len(text), 1)
    if caps_ratio > 0.25:
        grammar_flags.append("Excessive use of CAPITALS")
    # Multiple exclamation marks
    if text.count("!") > 3:
        grammar_flags.append(f"Excessive exclamation marks ({text.count('!')})")
    # Very short body with link
    if len(text.split()) < 20 and urls:
        grammar_flags.append("Very short message body with embedded link")

    # ── Score computation ────────────────────────────────────────────────────
    score = 0
    score += min(len(urgency_hits) * 12, 30)
    score += min(len(credential_hits) * 15, 35)
    score += min(len(threat_hits) * 10, 25)
    score += min(len(bait_hits) * 8, 20)
    score += min(len(impersonation_hits) * 10, 20)
    score += min(len(suspicious_urls) * 15, 30)
    score += sender_risk
    score += min(len(grammar_flags) * 5, 15)

    # URL-level max risk bonus
    if url_analyses:
        max_url_risk = max(u.get("risk_score", 0) for u in url_analyses)
        score += int(max_url_risk * 0.3)

    score = min(score, 100)

    # ── Classification ────────────────────────────────────────────────────────
    if score >= 65:
        verdict = "PHISHING"
        threat_level = "HIGH"
        color = "red"
    elif score >= 35:
        verdict = "SUSPICIOUS"
        threat_level = "MEDIUM"
        color = "orange"
    else:
        verdict = "SAFE"
        threat_level = "LOW"
        color = "green"

    # ── Build reasons list ────────────────────────────────────────────────────
    reasons = []
    if urgency_hits:
        reasons.append({
            "category": "Urgency / Pressure",
            "icon": "⚡",
            "severity": "HIGH",
            "detail": f"Detected urgency language: {', '.join(urgency_hits[:4])}",
        })
    if credential_hits:
        reasons.append({
            "category": "Credential Harvesting",
            "icon": "🔑",
            "severity": "CRITICAL",
            "detail": f"Requesting sensitive info: {', '.join(credential_hits[:4])}",
        })
    if threat_hits:
        reasons.append({
            "category": "Fear / Threat Language",
            "icon": "⚠️",
            "severity": "HIGH",
            "detail": f"Threat indicators found: {', '.join(threat_hits[:4])}",
        })
    if bait_hits:
        reasons.append({
            "category": "Bait / Reward Scam",
            "icon": "🎣",
            "severity": "MEDIUM",
            "detail": f"Lure language detected: {', '.join(bait_hits[:4])}",
        })
    if impersonation_hits:
        reasons.append({
            "category": "Impersonation",
            "icon": "🎭",
            "severity": "HIGH",
            "detail": f"Generic impersonation greeting: {', '.join(impersonation_hits[:3])}",
        })
    if suspicious_urls:
        for su in suspicious_urls[:3]:
            reasons.append({
                "category": "Suspicious URL",
                "icon": "🔗",
                "severity": "HIGH",
                "detail": f"{su['url'][:80]} — risk factors: " + ", ".join(
                    k.replace("_", " ") for k, v in su.items()
                    if v is True
                ),
            })
    for f in sender_flags:
        reasons.append({"category": "Sender Anomaly", "icon": "📧", "severity": "HIGH", "detail": f})
    for f in grammar_flags:
        reasons.append({"category": "Content Anomaly", "icon": "📝", "severity": "LOW", "detail": f})

    # ── Build highlighted text ────────────────────────────────────────────────
    all_highlight_terms = (
        urgency_hits + credential_hits + threat_hits + bait_hits + impersonation_hits
    )

    # ── Recommendations ───────────────────────────────────────────────────────
    recommendations = build_recommendations(verdict, reasons)

    return {
        "verdict": verdict,
        "threat_level": threat_level,
        "color": color,
        "score": score,
        "reasons": reasons,
        "urls": url_analyses,
        "suspicious_urls": suspicious_urls,
        "highlight_terms": list(set(all_highlight_terms)),
        "stats": {
            "urgency_hits": len(urgency_hits),
            "credential_hits": len(credential_hits),
            "threat_hits": len(threat_hits),
            "bait_hits": len(bait_hits),
            "total_urls": len(urls),
            "suspicious_url_count": len(suspicious_urls),
        },
        "recommendations": recommendations,
        "sender_flags": sender_flags,
        "grammar_flags": grammar_flags,
    }


def build_recommendations(verdict: str, reasons: List[Dict]) -> List[str]:
    recs = []
    categories = [r["category"] for r in reasons]

    if verdict == "PHISHING":
        recs.append("🚫 Do NOT click any links in this email.")
        recs.append("🗑️ Delete this email immediately and report it as phishing.")
        recs.append("🔒 If you already clicked a link, change your passwords immediately.")
        recs.append("🏦 Contact your bank if any financial information was shared.")
    elif verdict == "SUSPICIOUS":
        recs.append("⚠️ Exercise extreme caution before taking any action.")
        recs.append("🔍 Verify the sender's identity through official channels (phone/website).")
        recs.append("🔗 Do not click links — navigate directly to official websites instead.")
    else:
        recs.append("✅ This email appears safe, but always stay vigilant.")

    if "Credential Harvesting" in categories:
        recs.append("🔑 Legitimate organizations NEVER ask for passwords via email.")
    if "Suspicious URL" in categories:
        recs.append("🌐 Hover over links to preview URLs before clicking.")
    if "Impersonation" in categories:
        recs.append("📧 Verify sender domain — e.g., support@paypal.com vs support@paypal.fraudsite.com.")

    return recs
