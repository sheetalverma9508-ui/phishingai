# PhishGuard AI — Hackathon Presentation Guide

**Tagline:** *Detect Threats. Protect Your Digital World.*

---

## 1. Project Overview
**PhishGuard AI** is an intelligent cybersecurity web application that protects everyday users from phishing websites and malicious QR codes ("quishing") **before** they click or visit a link. It combines a fast **Random Forest Machine Learning model** trained on `119,838` real public URLs, **offline QR image decoding**, and the **official Google Gemini API** for clear threat explanations and interactive digital-safety guidance.

---

## 2. Problem Statement
- Phishing remains the #1 initial attack vector for credential theft, fake banking/UPI portals, and social-engineering scams.
- Attackers now disguise links using HTTPS certificates, subdomain spoofing (`paypal.com.evil.tk`), URL shorteners, and **malicious QR codes** where users cannot even see the URL before scanning.
- Existing security tools either return opaque binary scores without explaining *why* a URL is dangerous, or expose users to risk by fetching/opening live links.

---

## 3. Proposed Solution
PhishGuard AI provides **zero-click, dual-layer defense**:
1. **ML Structural Analysis:** Validates the URL safely offline, normalizes cosmetic prefixes (`www.`), and extracts **31 lexical, structural, and domain features** for a 200-tree **Random Forest Classifier** (`86.67%` held-out test accuracy, `0.9271` ROC-AUC).
2. **Offline QR Threat Inspection:** Decodes QR code images locally via OpenCV/Pillow and routes the extracted URL through the same ML + Gemini pipeline without ever opening it.
3. **Google Gemini AI Analyst & Assistant:** Converts raw ML scores and URL features into plain-English explanations, tailored recommendations, and an interactive cybersecurity chatbot—without ever letting Gemini override or fabricate ML detections.

---

## 4. System Architecture

```text
[User Browser (URL / QR Image / Chat)]
          │
          ▼
[Flask REST API (app.py)]
   ├──► QR Upload ──► [qr_scanner.py (OpenCV + Pillow offline decode)]
   │                        │
   │                        ▼
   ├──► URL Input ──► [feature_extraction.py (31 features + validation)]
   │                        │
   │                        ▼
   │                  [Random Forest Model (.joblib)] ──► Low / Medium / High Risk
   │                        │
   │                        ▼
   ├──► Context ────► [gemini_service.py (google-genai SDK, GEMINI_API_KEY env)]
   │                        │
   │                        ▼
   └──► Persist ────► [database/db.py (SQLite scan_history & dashboard telemetry)]
```

---

## 5. Technology Stack
- **Frontend:** Responsive HTML5, CSS3 (Dark Navy SaaS UI, SVG Gauges & Charts), Vanilla JavaScript
- **Backend:** Python, Flask, Gunicorn, `python-dotenv`
- **Machine Learning:** `scikit-learn` (Random Forest), Pandas, NumPy, Joblib, `tldextract`
- **Generative AI:** Official Google Gemini API (`google-genai` SDK, `gemini-2.5-flash`)
- **QR Processing:** OpenCV (`opencv-python-headless`) + Pillow
- **Database:** SQLite (`phishguard.db`)
- **Deployment Ready:** `Procfile`, `render.yaml`, `Dockerfile`, `.env.example`

---

## 6. Google Gemini API Integration Explanation
- **Grounded Hybrid AI Architecture (ML + LLM):**
  - Instead of asking an LLM to "guess" if a URL is phishing, our trained **Random Forest** computes the objective risk probability from 31 features first.
  - Flask passes the **actual ML classification, risk score, and extracted indicators** as structured JSON context to `gemini-2.5-flash` via the official `google-genai` SDK using structured JSON schema output (`response_schema`).
  - Gemini generates: (1) a plain-English summary, (2) indicator breakdown, (3) tailored safety recommendations, and (4) a personalized safety tip.
  - The **AI Cybersecurity Assistant** (`/api/chat`) also receives sanitized context from the user's latest scan so users can ask follow-up questions like *"Why is subdomain spoofing dangerous here?"*
- **Security:** `GEMINI_API_KEY` is loaded exclusively on the server from environment variables and never sent to the browser.

---

## 7. Innovation & Real-World Impact
- **Zero-Click QR ("Quishing") Protection:** Bridges physical-world QR scams with ML + Gemini URL intelligence.
- **Explainable Cybersecurity for Everyone:** First-time internet users, students, and senior citizens get human-friendly explanations rather than cryptic security scores.
- **Honest Risk Assessment:** Explicitly avoids calling unverified links "completely safe," reinforcing real-world digital hygiene.
- **Built-in Awareness Hub & Assistant:** Turns every scan into a teachable security moment.

---

## 8. Future Scope
- **Browser Extension:** Instant right-click or hover pre-scan protection directly inside Chrome.
- **WHOIS / DNS & SSL Age Signals (Sandboxed):** Adding domain registration age and certificate issuer telemetry via asynchronous background workers.
- **Multilingual Gemini Explanations:** Allowing users to request safety explanations in Hindi, Tamil, Marathi, Spanish, and other regional languages.
- **Live Camera QR Capture:** WebRTC camera scanning on mobile devices in addition to image upload.
