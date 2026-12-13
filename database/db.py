"""
PhishGuard AI - SQLite Scan History & Analytics Database Module
==============================================================
Manages scan persistence (URL & QR scans), risk levels, Gemini AI analysis,
dashboard statistics, and history clearing without storing private user data.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "phishguard.db")


@contextmanager
def get_connection(db_path: str = DB_PATH) -> Iterator[sqlite3.Connection]:
    """Create a SQLite connection with Row factory enabled and close it on exit."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: str = DB_PATH) -> None:
    """Initialize and migrate the scan_history table if needed."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                classification TEXT NOT NULL,
                risk_level TEXT NOT NULL DEFAULT 'Low',
                risk_score REAL NOT NULL,
                ml_probability REAL NOT NULL,
                uses_https INTEGER NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'url',
                reasons_json TEXT NOT NULL,
                features_json TEXT NOT NULL,
                gemini_json TEXT NOT NULL DEFAULT '{}',
                scanned_at TEXT NOT NULL
            )
            """
        )

        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scan_history)").fetchall()
        }
        migrations = {
            "risk_level": "ALTER TABLE scan_history ADD COLUMN risk_level TEXT NOT NULL DEFAULT 'Low'",
            "source_type": "ALTER TABLE scan_history ADD COLUMN source_type TEXT NOT NULL DEFAULT 'url'",
            "gemini_json": "ALTER TABLE scan_history ADD COLUMN gemini_json TEXT NOT NULL DEFAULT '{}'",
        }
        for col, ddl in migrations.items():
            if col not in existing_cols:
                conn.execute(ddl)

        conn.commit()


def _infer_risk_level(classification: str) -> str:
    if classification == "Phishing Website":
        return "High"
    if classification == "Suspicious Website":
        return "Medium"
    return "Low"


def save_scan(
    url: str,
    classification: str,
    risk_score: float,
    ml_probability: float,
    uses_https: bool,
    reasons: list[dict[str, str]],
    feature_summary: dict[str, Any],
    risk_level: str = "Low",
    source_type: str = "url",
    gemini_analysis: dict[str, Any] | None = None,
    db_path: str = DB_PATH,
) -> dict[str, Any]:
    """Persist a completed URL or QR scan result and return the stored record."""
    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    reasons_json = json.dumps(reasons)
    features_json = json.dumps(feature_summary)
    gemini_payload = gemini_analysis or {}
    gemini_json = json.dumps(gemini_payload)
    norm_source = "qr" if source_type == "qr" else "url"
    norm_risk = risk_level if risk_level in {"Low", "Medium", "High"} else _infer_risk_level(classification)

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                url, classification, risk_level, risk_score, ml_probability,
                uses_https, source_type, reasons_json, features_json, gemini_json, scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                url,
                classification,
                norm_risk,
                round(float(risk_score), 1),
                round(float(ml_probability), 4),
                1 if uses_https else 0,
                norm_source,
                reasons_json,
                features_json,
                gemini_json,
                scanned_at,
            ),
        )
        conn.commit()
        row_id = cursor.lastrowid

    return {
        "id": row_id,
        "url": url,
        "classification": classification,
        "risk_level": norm_risk,
        "risk_score": round(float(risk_score), 1),
        "ml_probability": round(float(ml_probability), 4),
        "uses_https": bool(uses_https),
        "source_type": norm_source,
        "reasons": reasons,
        "feature_summary": feature_summary,
        "gemini_analysis": gemini_payload,
        "scanned_at": scanned_at,
    }


def _safe_json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def get_scan_history(
    limit: int = 100,
    classification_filter: str | None = None,
    db_path: str = DB_PATH,
) -> list[dict[str, Any]]:
    """Fetch scan history ordered from newest to oldest."""
    query = (
        "SELECT id, url, classification, risk_level, risk_score, ml_probability, "
        "uses_https, source_type, reasons_json, features_json, gemini_json, scanned_at "
        "FROM scan_history"
    )
    params: list[Any] = []

    if classification_filter and classification_filter != "All":
        query += " WHERE classification = ?"
        params.append(classification_filter)

    query += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    results = []
    for row in rows:
        risk_level = row["risk_level"] or _infer_risk_level(row["classification"])
        results.append(
            {
                "id": row["id"],
                "url": row["url"],
                "classification": row["classification"],
                "risk_level": risk_level,
                "risk_score": row["risk_score"],
                "ml_probability": row["ml_probability"],
                "uses_https": bool(row["uses_https"]),
                "source_type": row["source_type"] or "url",
                "reasons": _safe_json_loads(row["reasons_json"], []),
                "feature_summary": _safe_json_loads(row["features_json"], {}),
                "gemini_analysis": _safe_json_loads(row["gemini_json"], {}),
                "scanned_at": row["scanned_at"],
            }
        )
    return results


def get_dashboard_stats(db_path: str = DB_PATH) -> dict[str, Any]:
    """Compute aggregated scan statistics for the dashboard."""
    with get_connection(db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN classification = 'Legitimate Website' THEN 1 ELSE 0 END) AS legitimate_count,
                SUM(CASE WHEN classification = 'Phishing Website' THEN 1 ELSE 0 END) AS phishing_count,
                SUM(CASE WHEN classification = 'Suspicious Website' THEN 1 ELSE 0 END) AS suspicious_count,
                SUM(CASE WHEN uses_https = 1 THEN 1 ELSE 0 END) AS https_count,
                SUM(CASE WHEN source_type = 'qr' THEN 1 ELSE 0 END) AS qr_scan_count,
                AVG(risk_score) AS avg_risk_score
            FROM scan_history
            """
        ).fetchone()

        recent_scores = conn.execute(
            """
            SELECT id, url, classification, risk_level, source_type, risk_score, scanned_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT 12
            """
        ).fetchall()

    total_scans = int(totals["total_scans"] or 0)
    legitimate_count = int(totals["legitimate_count"] or 0)
    phishing_count = int(totals["phishing_count"] or 0)
    suspicious_count = int(totals["suspicious_count"] or 0)
    https_count = int(totals["https_count"] or 0)
    qr_scan_count = int(totals["qr_scan_count"] or 0)
    avg_risk_score = round(float(totals["avg_risk_score"] or 0.0), 1)

    recent_series = [
        {
            "id": r["id"],
            "url": r["url"],
            "classification": r["classification"],
            "risk_level": r["risk_level"] or _infer_risk_level(r["classification"]),
            "source_type": r["source_type"] or "url",
            "risk_score": r["risk_score"],
            "scanned_at": r["scanned_at"],
        }
        for r in reversed(recent_scores)
    ]

    return {
        "total_scans": total_scans,
        "legitimate_count": legitimate_count,
        "phishing_count": phishing_count,
        "suspicious_count": suspicious_count,
        "low_risk_count": legitimate_count,
        "medium_risk_count": suspicious_count,
        "high_risk_count": phishing_count,
        "https_count": https_count,
        "non_https_count": total_scans - https_count,
        "qr_scan_count": qr_scan_count,
        "avg_risk_score": avg_risk_score,
        "recent_series": recent_series,
    }


def clear_scan_history(db_path: str = DB_PATH) -> int:
    """Delete all saved scan history records and return number removed."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scan_history")
        conn.commit()
        return int(cursor.rowcount or 0)
