import google.generativeai as genai
import json
import os

# API Setup
API_KEY = "AIzaSyByl5bEQIaAXPv9YlzS1fb7r6D4roZEEG4"
genai.configure(api_key=API_KEY)
model = genai.GenerativeModel('gemini-2.0-flash')

TEST_SAMPLES = [
    ("https://www.google.com", "Safe"),
    ("http://login-paypal-security.com/verify", "Phishing")
]

print("🚀 Gemini API Test Chal Raha Hai...\n")

for text, expected in TEST_SAMPLES:
    prompt = f"Analyze if this is phishing: {text}. Respond in JSON with 'result' field."
    try:
        response = model.generate_content(prompt)
        print(f"Input: {text}")
        print(f"AI Result: {response.text.strip()}\n")
    except Exception as e:
        print(f"❌ Error: {e}")

print("✅ Agar upar result sahi dikh raha hai, toh 'python app.py' chalayein.")