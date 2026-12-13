"""
PhishGuard AI - Official Google Gemini Integration Service
=========================================================
Uses the official `google-genai` SDK to:
1. Explain ML phishing/suspicious/legitimate predictions and extracted URL
   indicators in clear, beginner-friendly English.
2. Provide tailored cybersecurity recommendations and safety tips.
3. Power the interactive AI Cybersecurity Assistant chatbot.

Security & Integrity Rules:
- Reads GEMINI_API_KEY strictly from environment variables (never hardcoded or
  exposed to the frontend).
- Grounds all explanations strictly in the Random Forest model's actual output
  and extracted URL features (never invents detection results).
- Never describes an unverified website as "completely safe".
"""

from __future__ import annotations

import json
import os
from typing import Any

from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()

DEFAULT_GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"

URL_EXPLANATION_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "plain_english_summary": {"type": "STRING"},
        "indicator_breakdown": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "cybersecurity_recommendations": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "personalized_safety_tip": {"type": "STRING"},
    },
    "required": [
        "plain_english_summary",
        "indicator_breakdown",
        "cybersecurity_recommendations",
        "personalized_safety_tip",
    ],
}

URL_ANALYST_SYSTEM_PROMPT = (
    "You are PhishGuard AI's cybersecurity analyst. Your job is to translate the "
    "real output of our Random Forest phishing classifier and extracted URL lexical "
    "features into clear, accurate, easy-to-understand English for everyday users.\n\n"
    "STRICT RULES:\n"
    "1. NEVER invent, alter, or override the ML prediction, risk score, or risk level.\n"
    "2. Base every claim ONLY on the provided URL features, domain observations, and "
    "ML output. Remember PhishGuard does NOT open or crawl live web pages.\n"
    "3. NEVER call any unverified website 'completely safe', '100% safe', or 'guaranteed safe'. "
    "Even for Low risk URLs, remind users that URL analysis is a risk assessment and "
    "they should still verify HTTPS and domain spelling.\n"
    "4. Keep explanations concise, practical, and free of unnecessary jargon."
)

CHAT_ASSISTANT_SYSTEM_PROMPT = (
    "You are PhishGuard AI Assistant, a friendly, expert cybersecurity advisor built into "
    "PhishGuard AI ('Detect Threats. Protect Your Digital World.').\n\n"
    "You help users understand:\n"
    "- Phishing websites, fake login pages, lookalike domains, and brand impersonation\n"
    "- QR code phishing ('quishing') and suspicious shortened links\n"
    "- Online scams (fake delivery alerts, urgent banking/OTP/UPI scams, prize traps)\n"
    "- Password hygiene, multi-factor authentication (MFA), and safe browsing habits\n\n"
    "RULES:\n"
    "1. If recent PhishGuard scan context is provided, reference ONLY the actual ML results "
    "and extracted indicators shown in that context—never invent hidden page facts.\n"
    "2. Never guarantee that an unverified website is completely safe.\n"
    "3. Give clear, actionable steps in well-structured short paragraphs or bullet points."
)


def is_gemini_configured() -> bool:
    """Return True if a non-placeholder GEMINI_API_KEY is available in the environment."""
    key = os.getenv("GEMINI_API_KEY", "").strip()
    return bool(key) and key != "your_google_gemini_api_key_here"


def _get_client() -> genai.Client:
    """Instantiate an official Google GenAI client using GEMINI_API_KEY."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_google_gemini_api_key_here":
        raise RuntimeError("GEMINI_API_KEY is not configured.")
    return genai.Client(api_key=api_key)


def _format_scan_prompt(scan_context: dict[str, Any]) -> str:
    """Serialize real ML & feature extraction telemetry as clean prompt context."""
    compact_context = {
        "source_type": scan_context.get("source_type", "url"),
        "inspected_url": scan_context.get("url"),
        "hostname": scan_context.get("hostname"),
        "registered_domain": scan_context.get("registered_domain"),
        "ml_prediction": scan_context.get("classification"),
        "risk_level": scan_context.get("risk_level"),
        "estimated_risk_score_percent": scan_context.get("risk_score"),
        "ml_phishing_probability": scan_context.get("ml_probability"),
        "uses_https": scan_context.get("uses_https"),
        "feature_summary": scan_context.get("feature_summary", {}),
        "detected_reasons": scan_context.get("reasons", []),
    }
    return (
        "Analyze this real PhishGuard Random Forest scan output and provide a structured "
        "explanation, indicator breakdown, actionable recommendations, and one personalized "
        "safety tip.\n\n"
        f"SCAN_CONTEXT_JSON:\n{json.dumps(compact_context, indent=2)}"
    )


def explain_url_scan(scan_context: dict[str, Any]) -> dict[str, Any]:
    """
    Generate a Gemini explanation grounded in the actual ML output and URL features.
    Returns a structured dictionary with status ('ok', 'unconfigured', or 'error').
    """
    if not is_gemini_configured():
        return {
            "status": "unconfigured",
            "configured": False,
            "model": DEFAULT_GEMINI_MODEL,
            "message": (
                "Google Gemini API key is not configured yet. Add GEMINI_API_KEY to your "
                ".env file or environment variables to enable live AI threat explanations."
            ),
        }

    try:
        client = _get_client()
        response = client.models.generate_content(
            model=DEFAULT_GEMINI_MODEL,
            contents=_format_scan_prompt(scan_context),
            config=types.GenerateContentConfig(
                system_instruction=URL_ANALYST_SYSTEM_PROMPT,
                temperature=0.3,
                max_output_tokens=650,
                response_mime_type="application/json",
                response_schema=URL_EXPLANATION_SCHEMA,
            ),
        )
        raw_text = (response.text or "").strip()
        parsed = json.loads(raw_text)
        return {
            "status": "ok",
            "configured": True,
            "model": DEFAULT_GEMINI_MODEL,
            "plain_english_summary": str(parsed.get("plain_english_summary", "")).strip(),
            "indicator_breakdown": [
                str(item).strip() for item in parsed.get("indicator_breakdown", []) if str(item).strip()
            ][:5],
            "cybersecurity_recommendations": [
                str(item).strip()
                for item in parsed.get("cybersecurity_recommendations", [])
                if str(item).strip()
            ][:5],
            "personalized_safety_tip": str(parsed.get("personalized_safety_tip", "")).strip(),
        }
    except Exception as exc:
        err_name = type(exc).__name__
        return {
            "status": "error",
            "configured": True,
            "model": DEFAULT_GEMINI_MODEL,
            "message": (
                f"Unable to reach Google Gemini API ({err_name}). Check that GEMINI_API_KEY is "
                "valid and has active quota. The Random Forest ML prediction above remains valid."
            ),
        }


def chat_cyber_assistant(
    user_message: str,
    history: list[dict[str, str]] | None = None,
    latest_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Send a user cybersecurity question to the official Google Gemini API.
    Optionally includes sanitized latest scan context so the assistant can answer
    questions about a just-scanned URL or QR code.
    """
    cleaned_msg = (user_message or "").strip()
    if not cleaned_msg:
        raise ValueError("Please enter a question for the AI Cybersecurity Assistant.")
    if len(cleaned_msg) > 1500:
        raise ValueError("Message is too long (maximum 1500 characters).")

    if not is_gemini_configured():
        return {
            "status": "unconfigured",
            "configured": False,
            "model": DEFAULT_GEMINI_MODEL,
            "message": (
                "Google Gemini API key is not configured yet. Set GEMINI_API_KEY in .env or "
                "your hosting environment variables to chat with the AI Cybersecurity Assistant."
            ),
        }

    contents: list[types.Content] = []

    if isinstance(latest_scan, dict) and latest_scan.get("url"):
        safe_scan_context = {
            "url": latest_scan.get("url"),
            "classification": latest_scan.get("classification"),
            "risk_level": latest_scan.get("risk_level"),
            "risk_score": latest_scan.get("risk_score"),
            "source_type": latest_scan.get("source_type", "url"),
            "uses_https": latest_scan.get("uses_https"),
            "reasons": [
                {"title": r.get("title"), "detail": r.get("detail")}
                for r in (latest_scan.get("reasons") or [])[:6]
                if isinstance(r, dict)
            ],
        }
        contents.append(
            types.Content(
                role="user",
                parts=[
                    types.Part.from_text(
                        text=(
                            "Context from my latest PhishGuard AI scan (do not invent other facts):\n"
                            f"{json.dumps(safe_scan_context)}"
                        )
                    )
                ],
            )
        )
        contents.append(
            types.Content(
                role="model",
                parts=[
                    types.Part.from_text(
                        text="Understood. I will keep your latest PhishGuard AI scan context in mind."
                    )
                ],
            )
        )

    for turn in (history or [])[-10:]:
        if not isinstance(turn, dict):
            continue
        role = "model" if turn.get("role") == "assistant" else "user"
        text = str(turn.get("content", "")).strip()
        if text:
            contents.append(
                types.Content(role=role, parts=[types.Part.from_text(text=text[:1500])])
            )

    contents.append(
        types.Content(role="user", parts=[types.Part.from_text(text=cleaned_msg)])
    )

    try:
        client = _get_client()
        response = client.models.generate_content(
            model=DEFAULT_GEMINI_MODEL,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=CHAT_ASSISTANT_SYSTEM_PROMPT,
                temperature=0.45,
                max_output_tokens=700,
            ),
        )
        reply = (response.text or "").strip()
        if not reply:
            reply = "I could not generate a response right now. Please rephrase your cybersecurity question."
        return {
            "status": "ok",
            "configured": True,
            "model": DEFAULT_GEMINI_MODEL,
            "reply": reply,
        }
    except Exception as exc:
        err_name = type(exc).__name__
        return {
            "status": "error",
            "configured": True,
            "model": DEFAULT_GEMINI_MODEL,
            "message": (
                f"Google Gemini API request failed ({err_name}). Verify your GEMINI_API_KEY "
                "and network connectivity."
            ),
        }
