"""
PhishGuard - combined phishing detection application.
URL scans use the supplied Random Forest + Gradient Boosting model.
Email scans use explainable content heuristics. Scan records are stored in SQLite.
"""
import os, re, logging
from urllib.parse import urlparse
from flask import Flask, jsonify, render_template, request
import database as db
from train_url_model import predict_url
from email_ml import predict_email

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("phishguard")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
app.config["JSON_SORT_KEYS"] = False
db.init_db()

SUSPICIOUS_WORDS = [
    "login", "verify", "verification", "bank", "update", "account",
    "password", "urgent", "suspend", "confirm", "secure", "winner",
    "prize", "credential", "wallet", "payment", "refund"
]

def email_analysis(text):
    """Explainable, multi-signal email phishing analysis (no links are opened)."""
    from urllib.parse import urlparse, unquote
    import ipaddress

    original = str(text or "")
    t = original.lower()
    flags = []
    score = 0
    seen = set()

    def add(rule, severity, description, points):
        nonlocal score
        if rule in seen:
            return
        seen.add(rule)
        flags.append({"rule": rule, "severity": severity, "description": description})
        score += points

    # Parse email addresses and links without making any network requests.
    email_addresses = re.findall(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.test", original, re.I)
    sender_domains = [a.rsplit("@", 1)[-1].lower().strip(".") for a in email_addresses]
    raw_urls = re.findall(r"(?:https?://|www\.)[^\s<>\"']+", original, re.I)
    urls = [u.rstrip(".,;:!?)]}") for u in raw_urls]
    hosts = []
    parsed_urls = []
    for raw in urls:
        candidate = raw if raw.lower().startswith(("http://", "https://")) else "http://" + raw
        try:
            parsed = urlparse(candidate)
            host = (parsed.hostname or "").lower().rstrip(".")
            if host:
                hosts.append(host)
                parsed_urls.append((raw, parsed, host))
        except ValueError:
            continue

    # Urgency and threats: require meaningful contextual language.
    urgency = bool(re.search(
        r"\b(urgent|immediately|act now|within\s+\d+\s+(?:hours?|minutes?)|asap|final warning|expires? today|today only|limited time|last chance)\b",
        t, re.I))
    account_threat = bool(re.search(
        r"\b(password|account|mailbox|access|subscription)\b.{0,55}\b(expir(?:e|es|ed|ing)|suspend(?:ed)?|lock(?:ed)?|deactivat(?:e|ed|ion)|terminat(?:e|ed|ion))\b|"
        r"\b(expir(?:e|es|ed|ing)|suspend(?:ed)?|lock(?:ed)?|deactivat(?:e|ed|ion)|terminat(?:e|ed|ion))\b.{0,55}\b(password|account|mailbox|access)\b", t, re.I))
    if urgency or account_threat:
        add("Urgency or account-threat language", "high",
            "The message pressures the recipient with a deadline or threatens account/password access.", 18 if urgency and account_threat else 12)

    # Sensitive data requests are stronger than merely mentioning a password.
    sensitive = r"(?:password|passcode|one[- ]time code|otp|pin|cvv|card number|bank details|seed phrase|private key|recovery phrase)"
    request_action = r"(?:enter|submit|provide|send|share|confirm|verify|update|reset|keep|retain|restore|log\s*in|sign\s*in)"
    # Exclude explicit safety disclaimers (e.g. "we will never ask you to share your password")
    # so legitimate security notices are not mistaken for credential requests.
    request_context = re.sub(r"\b(?:we|our staff|our team)\s+(?:will\s+)?never\s+(?:ask|request)[^.!?\n]{0,180}", " ", t, flags=re.I)
    request_context = re.sub(r"\b(?:never|do not|don't)\s+(?:share|send|provide|reply with)\s+(?:your\s+)?(?:password|passcode|otp|pin|verification code)[^.!?\n]*", " ", request_context, flags=re.I)
    asks_sensitive = bool(re.search(r"\b" + request_action + r"\b.{0,65}\b" + sensitive + r"\b|\b" + sensitive + r"\b.{0,65}\b" + request_action + r"\b", request_context, re.I))
    if asks_sensitive:
        add("Request for credentials or sensitive data", "high",
            "The email appears to ask the recipient to enter, confirm, share, or retain credentials or sensitive information.", 30)
    elif re.search(r"\b" + sensitive + r"\b", t, re.I):
        add("Sensitive information mentioned", "low",
            "The message mentions credentials or sensitive information; this alone does not prove phishing.", 3)

    if urls:
        add("Contains clickable link", "low",
            "The message contains a link. Treat unexpected sign-in or password-reset links cautiously.", 5)

    # Common social-engineering lures.
    if re.search(r"\b(verify your account|account suspended|account locked|restore access|unusual sign[- ]in|security alert|mailbox full|payment failed)\b", t, re.I):
        add("Account-security pretext", "medium",
            "The message uses a common account-security, access-restoration, or payment-failure pretext.", 10)
    if re.search(r"\b(gift cards?|wire transfer|bitcoin|cryptocurrency|send (?:the )?money|payment immediately|bank transfer)\b", t, re.I):
        add("Unusual payment request", "high",
            "The message requests money or an unusual payment method often abused in scams.", 22)
    if re.search(r"\b(you have won|lottery|claim your prize|unclaimed refund|free reward|exclusive reward)\b", t, re.I):
        add("Prize or refund lure", "medium",
            "The message uses an unexpected prize, reward, or refund to entice action.", 12)
    if re.search(r"\b(do not ignore|don't ignore|last chance|final notice|no exceptions|act immediately)\b", t, re.I):
        add("Pressure or compliance language", "medium",
            "The wording discourages verification or pressures the recipient to comply quickly.", 7)

    # Sender and destination domain checks.
    if any(d.endswith(".test") for d in sender_domains + hosts):
        add("Reserved .test domain", "high",
            "A sender or destination uses the reserved .test domain, not a normal public production domain.", 25)

    def registrable_domain(host):
        labels = host.lower().split(".")
        if len(labels) <= 2:
            return host.lower()
        # Small common multi-label suffix list; intentionally conservative.
        if ".".join(labels[-2:]) in {"co.uk", "com.au", "co.nz", "com.pk", "co.jp", "com.br"}:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])

    if sender_domains and hosts:
        sender_roots = {registrable_domain(d) for d in sender_domains}
        link_roots = {registrable_domain(h) for h in hosts}
        if sender_roots.isdisjoint(link_roots):
            add("Sender and destination domain mismatch", "medium",
                "The sender's domain and the linked website have different registered-domain names. This can be legitimate, but should be independently verified.", 14)

    if re.search(r"\b(reply[- ]to|return[- ]path)\s*:", t, re.I):
        header_domains = re.findall(r"(?:reply[- ]to|return[- ]path)\s*:\s*[^\n<]*?@([A-Z0-9.-]+\.[A-Z]{2,})", original, re.I)
        if header_domains and sender_domains and registrable_domain(header_domains[0].lower()) != registrable_domain(sender_domains[0]):
            add("Reply-To and sender mismatch", "high",
                "The reply destination differs from the visible sender domain. Replies may go to a different party.", 18)

    shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
    if any(h in shorteners for h in hosts):
        add("URL shortener detected", "medium",
            "A shortened link hides the final destination, making it harder to verify where it leads.", 12)

    for host in hosts:
        try:
            ipaddress.ip_address(host)
            add("Link uses raw IP address", "high",
                "A website link uses a numeric IP address instead of a recognizable domain name.", 18)
            break
        except ValueError:
            pass
    if any("xn--" in h for h in hosts):
        add("Punycode domain detected", "medium",
            "A link contains an internationalized punycode domain that can sometimes imitate familiar names.", 12)
    if any(re.search(r"%[0-9a-f]{2}|\\x[0-9a-f]{2}", u, re.I) for u in urls):
        add("Encoded URL characters", "low",
            "The link contains encoded characters. This is not inherently malicious but can obscure its visible form.", 5)

    # Lookalike brand domains: flag only when a known brand is present as a near-match,
    # not when the brand is simply mentioned in ordinary prose.
    known_brands = ("microsoft", "google", "apple", "paypal", "amazon", "facebook", "instagram", "netflix", "outlook", "yahoo")
    for host in hosts:
        labels = host.split(".")
        if any(any(b in label and label != b for b in known_brands) for label in labels[:-1]):
            add("Possible brand-lookalike domain", "high",
                "A link hostname contains a brand-like name embedded in a different label; verify the exact official domain.", 16)
            break

    # Strong combinations matter more than isolated words.
    if asks_sensitive and urls:
        add("Credential request paired with link", "high",
            "The email combines a request involving credentials with a clickable link, a common credential-phishing pattern.", 18)
    if (urgency or account_threat) and asks_sensitive and urls:
        add("Urgency + credentials + link combination", "high",
            "Time pressure, a sensitive-information action, and a link occur together — a strong phishing pattern.", 22)

    # Keep the score bounded and make the output deterministic.
    return min(100, max(0, score)), flags

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/health")
def health():
    return jsonify({"status":"ok", "application":"PhishGuard", "url_model":"loaded", "email_ml_model":"loaded" if predict_email("health check").get("available") else "unavailable"})

@app.post("/api/scan/url")
def scan_url():
    data = request.get_json(silent=True) or request.form
    url = str(data.get("url", "")).strip()
    if not url:
        return jsonify({"error":"Please provide a URL to scan."}), 400
    if len(url) > 2048:
        return jsonify({"error":"URL is too long (maximum 2048 characters)."}), 400
    try:
        result = predict_url(url, model_path=os.path.join(BASE_DIR, "models", "url_model.pkl"))
        temp = url if url.startswith(("http://", "https://")) else "http://" + url
        hostname = urlparse(temp).hostname or "unknown"
        scan_id = db.save_scan("URL", url, result["risk_score"], result["risk_level"],
                               result.get("flags", []), result)
        return jsonify({"scan_id":scan_id, "risk_score":result["risk_score"],
                        "risk_level":result["risk_level"], "flags":result.get("flags", []),
                        "features":result.get("features", {}), "engine":"Random Forest + Gradient Boosting + heuristic rules",
                        "hostname":hostname})
    except Exception:
        logger.exception("URL analysis failed")
        return jsonify({"error":"URL analysis failed. Check that the model dependencies are installed."}), 500

@app.post("/api/scan/email")
def scan_email():
    data = request.get_json(silent=True) or request.form
    text = str(data.get("text", "")).strip()
    if not text:
        return jsonify({"error":"Please provide email content to scan."}), 400
    if len(text) > 10000:
        return jsonify({"error":"Email content is too long (maximum 10000 characters)."}), 400
    rule_score, flags = email_analysis(text)
    ml_result = predict_email(text)
    ml_probability = ml_result.get("phishing_probability")

    # Hybrid score: retain explainable rules as the stronger signal while
    # adding the learned text classifier as a second, independent signal.
    if ml_probability is not None:
        ml_score = round(ml_probability * 100)
        score = round((0.65 * rule_score) + (0.35 * ml_score))
        if ml_probability >= 0.65:
            flags.append({
                "rule": "ML model detected phishing-like language",
                "severity": "high" if ml_probability >= 0.85 else "medium",
                "description": f"The trained TF-IDF + Logistic Regression model estimates a {ml_score}% phishing probability from the email text."
            })
        elif ml_probability <= 0.20:
            flags.append({
                "rule": "ML model leans legitimate",
                "severity": "low",
                "description": f"The trained text model estimates a {100 - ml_score}% legitimate probability. This does not override suspicious forensic indicators."
            })
    else:
        score = rule_score

    score = max(0, min(100, score))
    level = "High Risk" if score >= 65 else "Suspicious" if score >= 35 else "Safe"
    engine = "Hybrid Email Engine: TF-IDF + Logistic Regression + forensic rules" if ml_result.get("available") else "Rule-based Email Engine (ML model unavailable)"
    details = {"flags": flags, "rule_score": rule_score,
               "ml_probability": ml_probability,
               "ml_prediction": ml_result.get("prediction"),
               "ml_model_available": ml_result.get("available", False)}
    scan_id = db.save_scan("Email", text[:3000], score, level, flags, details)
    return jsonify({"scan_id":scan_id, "risk_score":score, "risk_level":level,
                    "flags":flags, "rule_score":rule_score,
                    "ml_probability":ml_probability,
                    "ml_prediction":ml_result.get("prediction"),
                    "ml_model_available":ml_result.get("available", False),
                    "engine":engine})

@app.get("/api/stats")
def stats():
    return jsonify(db.get_stats())

@app.get("/api/history")
def history():
    limit = request.args.get("limit", 100, type=int)
    return jsonify({"scans":db.get_history(limit)})

@app.get("/api/history/<int:scan_id>")
def history_detail(scan_id):
    item = db.get_scan(scan_id)
    if not item:
        return jsonify({"error":"Scan record not found."}), 404
    return jsonify(item)

@app.errorhandler(413)
def too_large(_):
    return jsonify({"error":"Request is too large."}), 413

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
