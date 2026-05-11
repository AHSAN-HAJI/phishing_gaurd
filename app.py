from flask import Flask, render_template, request, jsonify, redirect
import requests
import csv
import datetime
import os
import re
import math
import pickle
import json

app = Flask(__name__)

# --- COHERE CONFIG ---
COHERE_API_KEY = "YrmbQ1ez4cJ5vlGlxP5s8kKcTVTncSgA9D6rzlhK"
COHERE_URL     = "https://api.cohere.ai/v1/generate"

# ML fallback
ml_model = None
try:
    ml_model = pickle.load(open("model_old_backup.pkl", "rb"))
    print("✅ ML model loaded")
except:
    print("⚠️  ML model nahi mila")

SUSPICIOUS_WORDS = ["login","verify","secure","bank","free","win","urgent","update",
                    "suspended","account","confirm","click","prize","password","billing",
                    "paypal","amazon","apple","microsoft","netflix","ebay"]

TRUSTED_DOMAINS = ["google.com","github.com","microsoft.com","apple.com",
                   "amazon.com","youtube.com","facebook.com","instagram.com",
                   "twitter.com","linkedin.com","wikipedia.org","stackoverflow.com"]

TRUSTED_EMAIL_DOMAINS = ["gmail.com","yahoo.com","hotmail.com","outlook.com",
                          "icloud.com","protonmail.com","live.com","msn.com"]

def get_entropy(text):
    if not text: return 0
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)

def is_valid_email(text):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, text.strip()) is not None

def analyze_with_cohere(text: str) -> dict:
    prompt = f"""You are a cybersecurity expert. Analyze this for phishing: "{text}"

Respond ONLY with a JSON object. No markdown, no extra text:
{{"result": "Safe or Suspicious or Phishing", "confidence": 0-100, "message": "short advice", "explanation": "1-2 sentence reason"}}"""

    resp = requests.post(
        COHERE_URL,
        headers={
            "Authorization": f"Bearer {COHERE_API_KEY}",
            "Content-Type":  "application/json"
        },
        json={
            "model":      "command",
            "prompt":     prompt,
            "max_tokens": 150,
            "temperature": 0.1,
        },
        timeout=15
    )

    if resp.status_code != 200:
        raise Exception(f"Cohere HTTP {resp.status_code}: {resp.text[:100]}")

    raw = resp.json().get("generations", [{}])[0].get("text", "").strip()
    print(f"DEBUG Cohere: {raw[:200]}")

    # JSON clean
    if "```" in raw:
        raw = raw.split("```")[1].replace("json","").strip()

    # Extract JSON
    try:
        data = json.loads(raw)
    except:
        match = re.search(r'\{.*?\}', raw, re.DOTALL)
        if match:
            data = json.loads(match.group())
        else:
            raise Exception(f"No JSON found: {raw[:100]}")

    if data.get("result") not in {"Safe","Suspicious","Phishing"}:
        r = str(data.get("result","")).lower()
        if "phish"  in r: data["result"] = "Phishing"
        elif "suspi" in r: data["result"] = "Suspicious"
        else:              data["result"] = "Safe"

    data["confidence"] = float(data.get("confidence", 50))
    return data

def analyze_email(text: str) -> dict:
    if not is_valid_email(text):
        return {
            "result":      "Phishing",
            "confidence":  95,
            "message":     "🚨 Invalid email format!",
            "explanation": f"'{text}' is not a valid email. Special characters like #, *, numbers in domain are red flags."
        }
    domain = text.lower().split("@")[1]
    if domain in TRUSTED_EMAIL_DOMAINS:
        return {
            "result":      "Safe",
            "confidence":  90,
            "message":     "✅ Legitimate email domain",
            "explanation": f"'{domain}' is a well-known trusted email provider."
        }
    suspicious_domain = (
        any(x in domain for x in [".ru",".tk",".click",".xyz",".top",".gq"]) or
        bool(re.search(r'\d{3,}', domain)) or
        domain.count("-") >= 2
    )
    if suspicious_domain:
        return {
            "result":      "Suspicious",
            "confidence":  78,
            "message":     "⚠️ Suspicious email domain",
            "explanation": f"The domain '{domain}' has unusual patterns."
        }
    return {
        "result":      "Safe",
        "confidence":  72,
        "message":     "✅ Email format looks valid",
        "explanation": f"Valid email with domain '{domain}'. Verify sender before trusting."
    }

def rule_based_analyze(text: str) -> dict:
    t = text.lower().strip()

    for domain in TRUSTED_DOMAINS:
        if domain in t and "http" in t:
            return {"result":"Safe","confidence":97,"message":"✅ Verified official domain","explanation":f"Well-known trusted domain ({domain})."}

    has_at    = "@" in text
    has_http  = "http://" in t
    has_https = "https://" in t
    has_dash  = "-" in t
    dot_count = t.count(".")
    susp_count= sum(w in t for w in SUSPICIOUS_WORDS)
    entropy   = get_entropy(text)
    length    = len(text)

    phishing_signals = [
        has_at and "http" in t,
        any(x in t for x in [".ru",".tk",".click",".xyz",".top",".gq",".cf"]),
        has_http and any(w in t for w in ["bank","paypal","verify","secure","login","account"]),
        bool(re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', t)),
        susp_count >= 4,
        has_dash and dot_count >= 3 and "http" in t,
        length > 80 and has_http and susp_count >= 2,
    ]
    suspicious_signals = [
        has_http and not has_https,
        susp_count >= 2,
        dot_count >= 4,
        entropy > 4.2 and length > 40,
        any(x in t for x in ["free","prize","winner","congratulations","claim"]),
    ]

    pc = sum(phishing_signals)
    sc = sum(suspicious_signals)

    if pc >= 2:
        return {"result":"Phishing",   "confidence":round(min(95,80+pc*3),1), "message":"🚨 Do NOT click!",             "explanation":f"{pc} phishing indicators detected."}
    elif pc == 1 or sc >= 2:
        return {"result":"Suspicious", "confidence":round(min(80,55+sc*4),1), "message":"⚠️ Verify before clicking",    "explanation":f"{sc} warning signs found."}
    else:
        return {"result":"Safe",       "confidence":85,                        "message":"✅ Appears legitimate",         "explanation":"No significant phishing indicators found."}

def analyze_with_ai(text: str) -> dict:
    t = text.lower().strip()

    # Email check
    if "@" in text and "http" not in t and " " not in text.strip():
        return analyze_email(text)

    # Cohere API try karo
    try:
        return analyze_with_cohere(text)
    except requests.exceptions.ConnectionError:
        print("⚠️  No internet — rule-based fallback")
    except Exception as e:
        print(f"⚠️  Cohere error: {e} — rule-based fallback")

    # Fallback
    result = rule_based_analyze(text)
    result["explanation"] += " (offline mode)"
    return result


@app.route("/")
def home():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    try:
        data       = request.get_json()
        user_input = data.get("input", "").strip()
        if not user_input:
            return jsonify({"error": "No input provided"}), 400

        analysis = analyze_with_ai(user_input)

        with open("history.csv", "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow([
                user_input,
                analysis.get("result"),
                analysis.get("confidence"),
                analysis.get("explanation"),
                datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ])

        return jsonify(analysis)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/history")
def history():
    rows = []
    if os.path.exists("history.csv"):
        with open("history.csv", encoding="utf-8") as f:
            rows = list(csv.reader(f))
    return render_template("history.html", rows=rows)

@app.route("/clear_history")
def clear_history():
    open("history.csv", "w").close()
    return redirect("/history")

@app.route("/about")
def about():
    return render_template("about.html")

if __name__ == "__main__":
    app.run(debug=True)
