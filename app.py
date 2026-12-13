"""
PhishGuard AI - AI-Based Phishing Website & QR Threat Detector (Flask Backend)
=============================================================================
Combines a trained Random Forest ML classifier with the official Google Gemini
API, offline QR code decoding, and SQLite scan analytics.
"""

from __future__ import annotations

import json
import os
from typing import Any

import joblib
import numpy as np
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

from database.db import (
    clear_scan_history,
    get_dashboard_stats,
    get_scan_history,
    init_db,
    save_scan,
)
from feature_extraction import extract_features, features_to_vector
from gemini_service import (
    DEFAULT_GEMINI_MODEL,
    chat_cyber_assistant,
    explain_url_scan,
    is_gemini_configured,
)
from qr_scanner import MAX_QR_FILE_BYTES, decode_qr_from_bytes

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model", "phishguard_rf_model.joblib")
METRICS_PATH = os.path.join(BASE_DIR, "model", "metrics.json")

DISCLAIMER_TEXT = (
    "Predictions are estimated ML and AI risk assessments based on URL structure and "
    "lexical patterns — never absolute guarantees. Even Low-risk URLs should be verified "
    "before entering passwords or financial data."
)

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = MAX_QR_FILE_BYTES + (256 * 1024)


def _ensure_model_file() -> None:
    """Reassemble model bundle from model/parts/* if full .joblib is absent (e.g. fresh deploy)."""
    if os.path.exists(MODEL_PATH):
        return
    parts_dir = os.path.join(BASE_DIR, "model", "parts")
    if not os.path.isdir(parts_dir):
        return
    part_files = sorted(
        f for f in os.listdir(parts_dir) if f.startswith("model.part")
    )
    if not part_files:
        return
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    tmp_path = f"{MODEL_PATH}.{os.getpid()}.tmp"
    with open(tmp_path, "wb") as out_fp:
        for name in part_files:
            with open(os.path.join(parts_dir, name), "rb") as part_fp:
                out_fp.write(part_fp.read())
    os.replace(tmp_path, MODEL_PATH)


def load_model_bundle() -> dict[str, Any]:
    """Load the trained Random Forest model bundle from disk."""
    _ensure_model_file()
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"Trained model not found at '{MODEL_PATH}'. Run 'python train_model.py' first."
        )
    return joblib.load(MODEL_PATH)


init_db()
MODEL_BUNDLE = load_model_bundle()
RF_MODEL = MODEL_BUNDLE["model"]
THRESHOLDS = MODEL_BUNDLE.get("thresholds", {"suspicious_min": 0.38, "phishing_min": 0.70})


def _load_metrics() -> dict[str, Any]:
    """Load persisted model evaluation metrics."""
    if os.path.exists(METRICS_PATH):
        with open(METRICS_PATH, "r", encoding="utf-8") as fp:
            return json.load(fp)
    return MODEL_BUNDLE.get("metrics", {})


def _classify_probability(prob_phishing: float) -> dict[str, str]:
    """Map Random Forest phishing probability into 3 risk levels and classifications."""
    phishing_min = float(THRESHOLDS.get("phishing_min", 0.70))
    suspicious_min = float(THRESHOLDS.get("suspicious_min", 0.38))

    if prob_phishing >= phishing_min:
        return {
            "classification": "Phishing Website",
            "risk_level": "High",
            "status": "High Risk — Likely Phishing",
            "badge_color": "red",
            "recommendation": (
                "Do NOT open this link, scan/pay through it, or enter passwords or banking "
                "details. Close it immediately and navigate manually to the official website."
            ),
        }
    if prob_phishing >= suspicious_min:
        return {
            "classification": "Suspicious Website",
            "risk_level": "Medium",
            "status": "Medium Risk — Suspicious / Uncertain",
            "badge_color": "yellow",
            "recommendation": (
                "Treat this URL with caution. Inspect the exact domain spelling, confirm valid "
                "HTTPS, and verify the sender through a trusted channel before proceeding."
            ),
        }
    return {
        "classification": "Legitimate Website",
        "risk_level": "Low",
        "status": "Low Risk — No Obvious URL Phishing Patterns",
        "badge_color": "green",
        "recommendation": (
            "No strong phishing indicators were found in the URL structure. Because URL checks "
            "cannot guarantee site safety, still verify HTTPS and domain spelling before signing in."
        ),
    }


def _analyze_and_persist_url(raw_url: str, source_type: str = "url") -> dict[str, Any]:
    """Run feature extraction, Random Forest inference, Gemini explanation, and SQLite save."""
    features, details = extract_features(raw_url)
    vector = np.array([features_to_vector(features)], dtype=np.float32)
    prob_phishing = float(RF_MODEL.predict_proba(vector)[0][1])
    risk_score = round(prob_phishing * 100.0, 1)
    verdict = _classify_probability(prob_phishing)

    scan_context = {
        "source_type": source_type,
        "url": details["display_url"],
        "hostname": details["hostname"],
        "registered_domain": details["registered_domain"],
        "classification": verdict["classification"],
        "risk_level": verdict["risk_level"],
        "risk_score": risk_score,
        "ml_probability": round(prob_phishing, 4),
        "uses_https": details["uses_https"],
        "feature_summary": details["feature_summary"],
        "reasons": details["reasons"],
    }
    gemini_analysis = explain_url_scan(scan_context)

    saved_record = save_scan(
        url=details["display_url"],
        classification=verdict["classification"],
        risk_level=verdict["risk_level"],
        risk_score=risk_score,
        ml_probability=prob_phishing,
        uses_https=details["uses_https"],
        source_type=source_type,
        reasons=details["reasons"],
        feature_summary=details["feature_summary"],
        gemini_analysis=gemini_analysis,
    )

    stats = get_dashboard_stats()

    return {
        "scan": {
            **saved_record,
            "raw_url": details["raw_url"],
            "hostname": details["hostname"],
            "registered_domain": details["registered_domain"],
            "explicit_scheme": details["explicit_scheme"],
            "url_parts": {
                "scheme": details["explicit_scheme"] if details["explicit_scheme"] != "none" else "unspecified",
                "subdomain": details["subdomain"] or "",
                "registered_domain": details["registered_domain"],
                "path_and_query": (
                    details["path"] + (f"?{details['query']}" if details["query"] else "")
                )
                or "/",
                "has_ip": bool(details["feature_summary"]["has_ip_address"]),
                "brand_impersonation": bool(details["feature_summary"]["brand_impersonation"]),
            },
            "status": verdict["status"],
            "badge_color": verdict["badge_color"],
            "recommendation": verdict["recommendation"],
            "disclaimer": DISCLAIMER_TEXT,
            "model_confidence_note": (
                f"Estimated by Random Forest model ({MODEL_BUNDLE.get('metrics', {}).get('n_estimators', 200)} trees) "
                f"using {len(features)} lexical and domain features."
            ),
        },
        "dashboard": stats,
    }


@app.route("/")
def index() -> str:
    """Render the main PhishGuard AI SaaS application."""
    metrics = _load_metrics()
    return render_template(
        "index.html",
        metrics=metrics,
        disclaimer=DISCLAIMER_TEXT,
        gemini_configured=is_gemini_configured(),
        gemini_model=DEFAULT_GEMINI_MODEL,
    )


@app.route("/manifest.webmanifest")
def manifest():
    """Serve Web App Manifest so PhishGuard AI can be installed in Chrome."""
    return (
        jsonify(
            {
                "name": "PhishGuard AI – Phishing & QR Threat Detector",
                "short_name": "PhishGuard AI",
                "description": "Detect Threats. Protect Your Digital World.",
                "start_url": "/",
                "display": "standalone",
                "background_color": "#050814",
                "theme_color": "#050814",
            }
        ),
        200,
        {"Content-Type": "application/manifest+json"},
    )


@app.route("/api/health", methods=["GET"])
def api_health():
    """Health check endpoint for local and cloud deployment monitoring."""
    return jsonify(
        {
            "status": "healthy",
            "service": "PhishGuard AI",
            "ml_model_loaded": RF_MODEL is not None,
            "gemini_configured": is_gemini_configured(),
            "gemini_model": DEFAULT_GEMINI_MODEL,
        }
    )


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Analyze a submitted URL using the Random Forest classifier and Gemini AI."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or "url" not in payload:
        return jsonify({"error": "Request body must be JSON containing a 'url' field."}), 400

    try:
        result = _analyze_and_persist_url(payload.get("url"), source_type="url")
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(result)


@app.route("/api/scan-qr", methods=["POST"])
def api_scan_qr():
    """Decode an uploaded QR code image offline and analyze its embedded URL."""
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Please select a QR code image file to upload."}), 400

    try:
        image_bytes = uploaded.read()
        decoded_payload = decode_qr_from_bytes(image_bytes, filename=uploaded.filename)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    try:
        result = _analyze_and_persist_url(decoded_payload, source_type="qr")
    except ValueError as exc:
        return (
            jsonify(
                {
                    "error": f"QR code decoded, but it does not contain a valid HTTP/HTTPS website URL ({exc})",
                    "decoded_preview": decoded_payload[:220],
                }
            ),
            400,
        )

    result["decoded_qr_payload"] = decoded_payload
    return jsonify(result)


@app.route("/api/chat", methods=["POST"])
def api_chat():
    """Interactive Gemini-powered AI Cybersecurity Assistant endpoint."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or "message" not in payload:
        return jsonify({"error": "Request body must be JSON containing a 'message' field."}), 400

    try:
        reply_payload = chat_cyber_assistant(
            user_message=str(payload.get("message", "")),
            history=payload.get("history") if isinstance(payload.get("history"), list) else None,
            latest_scan=payload.get("latest_scan")
            if isinstance(payload.get("latest_scan"), dict)
            else None,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(reply_payload)


@app.route("/api/history", methods=["GET"])
def api_get_history():
    """Return persisted scan history from SQLite."""
    classification = request.args.get("classification", default="All", type=str)
    raw_limit = request.args.get("limit", default=100, type=int)
    limit = max(1, min(raw_limit if raw_limit is not None else 100, 500))
    history = get_scan_history(limit=limit, classification_filter=classification)
    return jsonify({"history": history, "count": len(history)})


@app.route("/api/history", methods=["DELETE"])
def api_clear_history():
    """Clear all saved scan history records from SQLite."""
    deleted_count = clear_scan_history()
    stats = get_dashboard_stats()
    return jsonify(
        {
            "message": f"Cleared {deleted_count} scan record(s) from history.",
            "deleted_count": deleted_count,
            "dashboard": stats,
        }
    )


@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    """Return live scan statistics for the dashboard."""
    return jsonify({"dashboard": get_dashboard_stats()})


@app.route("/api/model-info", methods=["GET"])
def api_model_info():
    """Return evaluated ML model metrics and feature importances."""
    return jsonify(
        {
            "metrics": _load_metrics(),
            "disclaimer": DISCLAIMER_TEXT,
            "gemini_configured": is_gemini_configured(),
            "gemini_model": DEFAULT_GEMINI_MODEL,
        }
    )


@app.errorhandler(404)
def handle_not_found(error):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Requested API endpoint was not found."}), 404
    return (
        render_template(
            "index.html",
            metrics=_load_metrics(),
            disclaimer=DISCLAIMER_TEXT,
            gemini_configured=is_gemini_configured(),
            gemini_model=DEFAULT_GEMINI_MODEL,
        ),
        404,
    )


@app.errorhandler(405)
def handle_method_not_allowed(error):
    if request.path.startswith("/api/"):
        return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405
    return jsonify({"error": "Method not allowed."}), 405


@app.errorhandler(413)
def handle_payload_too_large(error):
    return jsonify({"error": "Uploaded QR image exceeds the 5 MB size limit."}), 413


@app.errorhandler(500)
def handle_internal_error(error):
    if request.path.startswith("/api/"):
        return jsonify({"error": "An unexpected internal server error occurred."}), 500
    return "Internal Server Error", 500


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug)
