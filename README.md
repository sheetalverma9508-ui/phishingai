# PhishGuard AI – AI-Based Phishing & QR Threat Detector

**Tagline:** *Detect Threats. Protect Your Digital World.*

PhishGuard AI is a full-stack cybersecurity web application that combines a **trained Random Forest Machine Learning classifier** (`scikit-learn`), **offline QR code decoding** (`OpenCV` + `Pillow`), and the **official Google Gemini API** (`google-genai`) to inspect suspicious URLs and QR codes before users visit them — **without ever opening or fetching the target URL**.

---

## 1. Key Features

- **Smart URL Scanner:** Validates inputs safely, extracts **31 lexical, structural, and domain features** (`feature_extraction.py`), and predicts risk via the trained Random Forest model.
- **QR Code Scanner:** Upload PNG/JPG/WEBP/BMP/GIF QR code images (`qr_scanner.py`) to decode embedded URLs offline and run them through the full ML + Gemini pipeline without auto-opening links.
- **Official Google Gemini API Integration (`gemini_service.py`):**
  - Translates real ML predictions and extracted URL indicators into plain-English explanations.
  - Generates tailored cybersecurity recommendations and personalized safety tips.
  - Powers the interactive **AI Cybersecurity Assistant** chatbot.
  - Grounded strictly in the ML model's actual output and extracted features (never invents detection verdicts or exposes `GEMINI_API_KEY` to the frontend).
- **Risk Analysis Dashboard:** Shows **Low / Medium / High** risk level, estimated risk score gauge, ML prediction, detected URL characteristics, Gemini AI Security Brief, and live SQLite analytics charts.
- **Cybersecurity Awareness Hub:** Covers how phishing works, how to spot fake websites, common scams (quishing, fake KYC/OTP, parcel traps), and safe browsing practices.
- **Scan History (SQLite):** Persists URL & QR scan records with timestamps, risk levels, and stored Gemini explanations; supports search, filtering, and one-click clearing without storing private user data.

> **Important Security Note:** PhishGuard AI predictions are estimated ML and AI risk assessments based on URL patterns — never absolute guarantees. Even Low-risk URLs should be verified before entering sensitive credentials.

---

## 2. Folder Structure

```text
PhishGuard/
├── app.py                      # Flask server & REST API (/api/scan, /api/scan-qr, /api/chat, /api/history, /api/dashboard, /api/health)
├── feature_extraction.py       # Safe URL validation & 31 structural/lexical/domain features
├── gemini_service.py           # Official google-genai integration (explanations + cybersecurity assistant)
├── qr_scanner.py               # Offline OpenCV + Pillow QR code decoder
├── train_model.py              # Dataset cleaning, 80/20 split, Random Forest training & evaluation
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template (GEMINI_API_KEY, GEMINI_MODEL, PORT)
├── Procfile / render.yaml      # Cloud deployment configuration (Gunicorn)
├── Dockerfile                  # Containerized deployment configuration
├── HACKATHON_PRESENTATION.md   # Complete pitch/presentation notes aligned to judging criteria
├── database/
│   ├── db.py                   # SQLite helpers & automatic schema migration
│   └── phishguard.db           # Local SQLite database
├── dataset/
│   ├── PhiUSIIL_Phishing_URL_Dataset.csv
│   └── phishing_site_urls.csv
├── model/
│   ├── phishguard_rf_model.joblib
│   └── metrics.json
├── templates/
│   └── index.html
└── static/
    ├── css/style.css
    └── js/app.js
```

---

## 3. Machine Learning Model Metrics (Held-Out 20% Test Split)

Evaluated on `23,968` unseen test URLs from `119,838` deduplicated public URLs (`model/metrics.json`):
- **Algorithm:** `RandomForestClassifier` (`n_estimators=200`, `max_depth=22`, `31` features)
- **Test Accuracy:** `86.67%`
- **Precision:** `90.13%`
- **Recall:** `82.33%`
- **F1-Score:** `86.05%`
- **ROC-AUC:** `0.9271`

Risk Level Mapping:
- **Low Risk** (`Legitimate Website`): estimated phishing probability `< 38%`
- **Medium Risk** (`Suspicious Website`): estimated phishing probability `38% – 69.9%`
- **High Risk** (`Phishing Website`): estimated phishing probability `>= 70%`

---

## 4. Local Installation & Setup (Windows PowerShell)

1. **Navigate to the project folder:**
   ```powershell
   cd C:\Users\sheetal\.gemini\antigravity\scratch\PhishGuard
   ```
2. **Create and activate virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
4. **Configure your Google Gemini API key securely:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Open `.env` and set your real key from Google AI Studio:
   ```env
   GEMINI_API_KEY=your_actual_gemini_api_key
   GEMINI_MODEL=gemini-2.5-flash
   ```
   *(Never put your API key in JavaScript or commit `.env` to Git.)*
5. **(Optional) Retrain the ML model:**
   ```powershell
   python train_model.py
   ```
6. **Run locally:**
   ```powershell
   python app.py
   ```
   Visit `http://127.0.0.1:5000`.

---

## 5. Deployment Guide (Render / Docker / Railway)

PhishGuard AI includes production deployment configuration (`Procfile`, `render.yaml`, `Dockerfile`, and `gunicorn`):

### Option A: Deploy on Render
1. Push the repository to GitHub (excluding `.env` and `.venv/` via `.gitignore`).
2. Create a **New Web Service** on Render pointing to the repo (`render.yaml` is auto-detected).
3. In Render **Environment Variables**, add `GEMINI_API_KEY` with your Google Gemini key.
4. Render builds with `pip install -r requirements.txt` and starts via:
   `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120`

### Option B: Deploy with Docker
```bash
docker build -t phishguard-ai .
docker run -p 5000:5000 -e GEMINI_API_KEY=your_actual_key phishguard-ai
```

---

## 6. Sample Demo Test Cases

| Input | Expected Risk Level & Prediction | Notes |
|---|---|---|
| `https://www.google.com` | **Low Risk** (`Legitimate Website`) | Clean domain + HTTPS |
| `https://github.com/scikit-learn/scikit-learn` | **Low Risk** (`Legitimate Website`) | Legitimate repo path |
| `https://shop-deals-online.net/catalog` | **Medium Risk** (`Suspicious Website`) | Multiple hyphens in domain |
| `http://192.168.1.45/paypal/login.php` | **High Risk** (`Phishing Website`) | Raw IP + brand spoofing + no HTTPS |
| `https://paypal.com.secure-verify-account.tk/login` | **High Risk** (`Phishing Website`) | Subdomain `.com` spoof + `.tk` TLD |
| QR code image encoding `http://192.168.1.45/paypal/login.php` | **High Risk** (`Phishing Website`, Source: QR) | Decoded offline, never auto-opened |
| `javascript:alert(1)` or empty input | **Validation Error (400)** | Unsafe scheme / missing URL rejected |
