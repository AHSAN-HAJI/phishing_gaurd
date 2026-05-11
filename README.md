# 🛡️ PhishGuard AI — Setup Guide

## Project Structure
```
phishing_app/
├── app.py              ← Main Flask app (Gemini AI integrated)
├── train_model.py      ← API test script
├── requirements.txt    ← Dependencies
├── history.csv         ← Auto-created on first scan
└── templates/
    ├── index.html      ← Main page
    ├── history.html    ← Scan history
    └── about.html      ← About page
```

## ⚡ Quick Setup (2 steps)

### Step 1 — Install dependencies
```bash
pip install -r requirements.txt
```

### Step 2 — Run karein
```bash
python app.py
```
Browser mein kholein: **http://localhost:5000**

> API key already app.py mein hai (Gemini free hai ✅)

---

## 🔍 Test URLs
```
http://secure-login-verify.ru/bank/update   → Phishing
https://www.google.com                       → Safe
http://free-win-prize.click/now             → Phishing
urgent verify your account click here now   → Suspicious
```
