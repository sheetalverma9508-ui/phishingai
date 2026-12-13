"""
PhishGuard - Machine Learning Model Training Pipeline
===================================================
Loads public phishing URL datasets, cleans and deduplicates records,
extracts 31 structural/lexical URL features, trains a Random Forest Classifier,
evaluates real performance metrics on a held-out 20% test split, and exports
the trained model bundle via Joblib.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from feature_extraction import FEATURE_NAMES, extract_features, features_to_vector

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
MODEL_DIR = os.path.join(BASE_DIR, "model")
MODEL_PATH = os.path.join(MODEL_DIR, "phishguard_rf_model.joblib")
METRICS_PATH = os.path.join(MODEL_DIR, "metrics.json")

RANDOM_STATE = 42
SAMPLES_PER_CLASS_PER_SOURCE = 30000  # 120,000 total balanced samples across both datasets


def _is_clean_ascii_url(url: str) -> bool:
    """Quick pre-filter for corrupted/non-printable rows before full URL parsing."""
    if not isinstance(url, str):
        return False
    u = url.strip()
    if len(u) < 4 or len(u) > 2048:
        return False
    if not u.isascii() or " " in u or "." not in u:
        return False
    return not any(ord(ch) < 32 for ch in u)


def load_and_prepare_datasets() -> tuple[pd.DataFrame, dict]:
    """Load, clean, balance, and merge the two public phishing URL datasets."""
    frames = []
    source_stats = {}

    phiusiil_path = os.path.join(DATASET_DIR, "PhiUSIIL_Phishing_URL_Dataset.csv")
    if os.path.exists(phiusiil_path):
        print(f"Loading {phiusiil_path}...")
        df_phi = pd.read_csv(phiusiil_path, usecols=["URL", "label"])
        df_phi = df_phi.dropna().drop_duplicates(subset=["URL"])
        df_phi = df_phi[df_phi["URL"].apply(_is_clean_ascii_url)].copy()
        # In PhiUSIIL: label 1 = legitimate, label 0 = phishing -> map to 0=legit, 1=phishing
        df_phi["target"] = df_phi["label"].map({1: 0, 0: 1})
        df_phi = df_phi.dropna(subset=["target"])
        df_phi["target"] = df_phi["target"].astype(int)
        df_phi["source"] = "UCI PhiUSIIL (Dataset #967)"

        legit_phi = df_phi[df_phi["target"] == 0].sample(
            n=min(SAMPLES_PER_CLASS_PER_SOURCE, (df_phi["target"] == 0).sum()),
            random_state=RANDOM_STATE,
        )
        phish_phi = df_phi[df_phi["target"] == 1].sample(
            n=min(SAMPLES_PER_CLASS_PER_SOURCE, (df_phi["target"] == 1).sum()),
            random_state=RANDOM_STATE,
        )
        combined_phi = pd.concat([legit_phi, phish_phi], ignore_index=True)
        frames.append(combined_phi[["URL", "target", "source"]])
        source_stats["uci_phiusiil"] = {
            "raw_clean_rows": int(len(df_phi)),
            "sampled_legitimate": int(len(legit_phi)),
            "sampled_phishing": int(len(phish_phi)),
        }

    sites_path = os.path.join(DATASET_DIR, "phishing_site_urls.csv")
    if os.path.exists(sites_path):
        print(f"Loading {sites_path}...")
        df_sites = pd.read_csv(sites_path)
        df_sites = df_sites.dropna().drop_duplicates(subset=["URL"])
        df_sites = df_sites[df_sites["URL"].apply(_is_clean_ascii_url)].copy()
        df_sites["target"] = df_sites["Label"].map({"good": 0, "bad": 1})
        df_sites = df_sites.dropna(subset=["target"])
        df_sites["target"] = df_sites["target"].astype(int)
        df_sites["source"] = "Phishing Site URLs Corpus"

        legit_sites = df_sites[df_sites["target"] == 0].sample(
            n=min(SAMPLES_PER_CLASS_PER_SOURCE, (df_sites["target"] == 0).sum()),
            random_state=RANDOM_STATE,
        )
        phish_sites = df_sites[df_sites["target"] == 1].sample(
            n=min(SAMPLES_PER_CLASS_PER_SOURCE, (df_sites["target"] == 1).sum()),
            random_state=RANDOM_STATE,
        )
        combined_sites = pd.concat([legit_sites, phish_sites], ignore_index=True)
        frames.append(combined_sites[["URL", "target", "source"]])
        source_stats["phishing_site_urls"] = {
            "raw_clean_rows": int(len(df_sites)),
            "sampled_legitimate": int(len(legit_sites)),
            "sampled_phishing": int(len(phish_sites)),
        }

    if not frames:
        raise FileNotFoundError(
            "No dataset CSV files found in 'dataset/'. Please ensure dataset files are present."
        )

    merged = pd.concat(frames, ignore_index=True)
    # Normalize scheme prefix for deduplication across sources
    merged["dedup_key"] = (
        merged["URL"]
        .str.strip()
        .str.lower()
        .str.replace(r"^https?://", "", regex=True)
    )
    merged = merged.drop_duplicates(subset=["dedup_key"]).reset_index(drop=True)
    return merged, source_stats


def build_feature_matrix(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray, int]:
    """Extract feature vectors for all valid URLs in the DataFrame."""
    vectors = []
    targets = []
    skipped = 0

    total = len(df)
    start_t = time.time()
    for idx, row in enumerate(df.itertuples(index=False), start=1):
        try:
            feats, _ = extract_features(row.URL)
            vectors.append(features_to_vector(feats))
            targets.append(int(row.target))
        except ValueError:
            skipped += 1

        if idx % 20000 == 0:
            elapsed = time.time() - start_t
            print(f"  Extracted features for {idx}/{total} URLs ({elapsed:.1f}s)...")

    X = np.array(vectors, dtype=np.float32)
    y = np.array(targets, dtype=np.int32)
    return X, y, skipped


def train_and_evaluate() -> None:
    """Run end-to-end preprocessing, training, evaluation, and model export."""
    os.makedirs(MODEL_DIR, exist_ok=True)
    overall_start = time.time()

    df, source_stats = load_and_prepare_datasets()
    print(
        f"Prepared {len(df)} deduplicated URLs "
        f"(Legitimate: {(df['target'] == 0).sum()}, Phishing: {(df['target'] == 1).sum()})."
    )

    print("Extracting 31 URL features...")
    X, y, skipped = build_feature_matrix(df)
    print(f"Feature extraction complete. Valid samples: {len(y)}, Skipped invalid: {skipped}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=RANDOM_STATE, stratify=y
    )
    print(f"Train samples: {len(y_train)} | Test samples: {len(y_test)}")

    print("Training Random Forest Classifier...")
    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        min_samples_split=10,
        min_samples_leaf=6,
        max_features="sqrt",
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )
    clf.fit(X_train, y_train)

    print("Evaluating on held-out test set...")
    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, 1]

    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred))
    rec = float(recall_score(y_test, y_pred))
    f1 = float(f1_score(y_test, y_pred))
    roc_auc = float(roc_auc_score(y_test, y_proba))
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]

    print("\n=== Test Set Evaluation ===")
    print(f"Accuracy : {acc:.4f} ({acc * 100:.2f}%)")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print(f"F1-Score : {f1:.4f}")
    print(f"ROC-AUC  : {roc_auc:.4f}")
    print(f"Confusion Matrix:\n  TN (Legitimate -> Legitimate): {tn}\n  FP (Legitimate -> Phishing)  : {fp}\n  FN (Phishing -> Legitimate)  : {fn}\n  TP (Phishing -> Phishing)    : {tp}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

    importances = sorted(
        zip(FEATURE_NAMES, [float(v) for v in clf.feature_importances_]),
        key=lambda item: item[1],
        reverse=True,
    )
    print("Top 10 Most Important Features:")
    for name, imp in importances[:10]:
        print(f"  {name:28s}: {imp:.4f}")

    # Probability thresholds for 3-class risk mapping:
    # < 0.38 -> Legitimate, [0.38, 0.70) -> Suspicious, >= 0.70 -> Phishing
    thresholds = {
        "suspicious_min": 0.38,
        "phishing_min": 0.70,
    }

    metrics_payload = {
        "model_type": "RandomForestClassifier",
        "n_estimators": 100,
        "max_depth": 15,
        "feature_count": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "train_samples": int(len(y_train)),
        "test_samples": int(len(y_test)),
        "total_valid_samples": int(len(y)),
        "skipped_invalid_samples": int(skipped),
        "legitimate_samples": int((y == 0).sum()),
        "phishing_samples": int((y == 1).sum()),
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4),
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "matrix": [[tn, fp], [fn, tp]],
        },
        "top_features": [
            {"name": name, "importance": round(imp, 4)} for name, imp in importances[:12]
        ],
        "thresholds": thresholds,
        "datasets": source_stats,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_seconds": round(time.time() - overall_start, 2),
    }

    bundle = {
        "model": clf,
        "feature_names": FEATURE_NAMES,
        "thresholds": thresholds,
        "metrics": metrics_payload,
    }

    joblib.dump(bundle, MODEL_PATH, compress=("lzma", 6))
    with open(METRICS_PATH, "w", encoding="utf-8") as fp_json:
        json.dump(metrics_payload, fp_json, indent=2)

    print(f"\nSaved trained model bundle to: {MODEL_PATH}")
    print(f"Saved evaluation metrics to  : {METRICS_PATH}")

    # Quick sanity check on diverse representative URLs
    sample_urls = [
        "https://www.google.com",
        "https://github.com/scikit-learn/scikit-learn",
        "https://en.wikipedia.org/wiki/Phishing",
        "http://192.168.1.45/paypal/login.php",
        "https://paypal.com.secure-verify-account.tk/login",
        "http://appleid-support-unlock.xyz/verify?token=89234",
        "http://bit.ly/3xAccountVerify",
    ]
    print("\nSample Predictions (Real Model Output):")
    for test_url in sample_urls:
        feats, _ = extract_features(test_url)
        vec = np.array([features_to_vector(feats)], dtype=np.float32)
        prob = float(clf.predict_proba(vec)[0][1])
        label = (
            "Phishing"
            if prob >= thresholds["phishing_min"]
            else ("Suspicious" if prob >= thresholds["suspicious_min"] else "Legitimate")
        )
        print(f"  {test_url:58s} -> p={prob:.3f} ({label})")


if __name__ == "__main__":
    train_and_evaluate()
