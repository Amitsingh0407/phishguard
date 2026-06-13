from flask import Flask, request, jsonify, send_from_directory
import re

app = Flask(__name__, static_folder="static")

# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

PHISHING_PHRASES = [
    "verify your account", "confirm your identity", "update your payment",
    "your account has been suspended", "unusual login activity", "unauthorized access",
    "account will be closed", "click here to restore", "validate your information",
    "your password has expired", "we detected suspicious activity",
    "dear customer", "dear user", "dear account holder",
    "claim your prize", "you have won", "congratulations you have been selected",
    "free gift waiting", "limited time offer", "you are a winner",
    "kindly verify", "kindly confirm", "kindly update",
    "failure to verify", "failure to respond", "immediate action required",
    "security breach", "account compromised",
]

URGENCY_PHRASES = [
    "urgent", "immediately", "right now", "act now", "act fast",
    "expires today", "within 24 hours", "within 48 hours", "last chance",
    "final notice", "final warning", "respond immediately",
    "do not ignore", "do not delay", "time sensitive",
    "your account will be deleted", "expires soon",
]

SUSPICIOUS_LINK_PATTERNS = [
    r"bit\.ly\/", r"tinyurl\.com\/", r"goo\.gl\/", r"ow\.ly\/",
    r"cutt\.ly\/", r"rb\.gy\/", r"shorturl\.at\/",
    r"http:\/\/(?!www\.)[\w\-]+\.\w+",
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
    r"\.xyz[\/\s\"]", r"\.top[\/\s\"]", r"\.click[\/\s\"]",
    r"\.loan[\/\s\"]", r"\.work[\/\s\"]", r"\.tk[\/\s\"]",
]

IMPERSONATION_BRANDS = [
    "paypal", "amazon", "netflix", "apple", "microsoft", "google",
    "facebook", "instagram", "twitter", "bank of america", "wells fargo",
    "chase bank", "citibank", "irs", "income tax", "government of india",
    "sbi", "hdfc", "icici", "your bank",
]

# ---------------------------------------------------------------------------
# Scoring engine
# ---------------------------------------------------------------------------

def analyze_email(text: str) -> dict:
    lower = text.lower()
    signals = []
    score   = 0

    # 1. Phishing phrases
    matched = [p for p in PHISHING_PHRASES if p in lower]
    if matched:
        signals.append({
            "category": "Deceptive Language",
            "detail": f"Phrases detected: {', '.join(f'\"{m}\"' for m in matched[:3])}",
            "severity": "high",
        })
        score += len(matched) * 2

    # 2. Urgency
    urg = [u for u in URGENCY_PHRASES if u in lower]
    if urg:
        signals.append({
            "category": "Urgency Tactics",
            "detail": f"Pressure words found: {', '.join(urg[:4])}",
            "severity": "medium",
        })
        score += len(urg)

    # 3. Suspicious links
    link_hits = [p for p in SUSPICIOUS_LINK_PATTERNS if re.search(p, lower)]
    if link_hits:
        signals.append({
            "category": "Suspicious URL",
            "detail": "Shortened, obfuscated, or raw-IP link detected",
            "severity": "high",
        })
        score += 4

    # 4. Brand impersonation
    brands = [b for b in IMPERSONATION_BRANDS if b in lower]
    if brands:
        signals.append({
            "category": "Brand Impersonation",
            "detail": f"Possible impersonation of: {', '.join(brands[:3]).title()}",
            "severity": "high",
        })
        score += len(brands) * 2

    # 5. Punctuation abuse
    excl = text.count("!")
    if excl >= 3:
        signals.append({
            "category": "Punctuation Abuse",
            "detail": f"{excl} exclamation marks — common in spam",
            "severity": "low",
        })
        score += 1

    # 6. ALL CAPS words
    caps = [w for w in text.split() if w.isupper() and len(w) > 3]
    if len(caps) >= 2:
        signals.append({
            "category": "Aggressive Formatting",
            "detail": f"All-caps words: {', '.join(caps[:4])}",
            "severity": "low",
        })
        score += 1

    # 7. Mismatched greetings (generic salutation)
    if re.search(r"dear (customer|user|member|account holder|sir|madam)", lower):
        signals.append({
            "category": "Generic Salutation",
            "detail": "No personalisation — legitimate services use your real name",
            "severity": "medium",
        })
        score += 2

    # Verdict
    if score >= 5:
        verdict   = "Phishing Email"
        risk      = "High Risk"
        risk_pct  = min(95, 60 + score * 2)
    elif score >= 2:
        verdict   = "Suspicious Email"
        risk      = "Medium Risk"
        risk_pct  = min(59, 30 + score * 4)
    else:
        verdict   = "Legitimate Email"
        risk      = "Low Risk"
        risk_pct  = max(5, score * 5)

    return {
        "verdict":    verdict,
        "risk":       risk,
        "risk_score": risk_pct,
        "signals":    signals,
        "score":      score,
    }

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return send_from_directory("static", "index.html")

@app.route("/static/<path:filename>")
def serve_static(filename):
    return send_from_directory("static", filename)

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True)
    if not data or not data.get("email_text", "").strip():
        return jsonify({"error": "No email text provided."}), 400
    result = analyze_email(data["email_text"])
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True, port=5000)
