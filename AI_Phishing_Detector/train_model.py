"""
Machine Learning training pipeline for AI-Based Phishing URL Detection System.
Trains a Random Forest Classifier on a verified labelled URL dataset (dataset/phishing_urls.csv),
or runs in explicit DEMONSTRATION MODE (--demo) when no external dataset CSV is available.

Usage:
    python train_model.py            # Train on dataset/phishing_urls.csv
    python train_model.py --demo     # Explicit experimental Demonstration Mode
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from config import Config, DATASET_PATH, MODEL_DIR, MODEL_METADATA_PATH, MODEL_PATH
from feature_extraction import FEATURE_NAMES, extract_url_features, validate_url


URL_COLUMN_CANDIDATES = ("url", "domain", "link", "website", "uri")
LABEL_COLUMN_CANDIDATES = ("label", "status", "type", "class", "result", "target")

PHISHING_LABELS = {"1", "phishing", "bad", "malicious", "suspicious", "true", "yes", "phish"}
LEGITIMATE_LABELS = {"0", "legitimate", "good", "benign", "safe", "clean", "false", "no", "normal"}


# Small, clearly non-live structural pattern examples used ONLY in explicit Demonstration Mode
# to demonstrate the Scikit-learn Random Forest pipeline without fabricating real-world accuracy.
DEMO_URL_PATTERNS: List[Tuple[str, int]] = [
    ("https://example.com/", 0),
    ("https://www.wikipedia.org/wiki/Main_Page", 0),
    ("https://docs.python.org/3/library/sqlite3.html", 0),
    ("https://developer.mozilla.org/en-US/docs/Web", 0),
    ("https://www.w3.org/Standards/webdesign/", 0),
    ("https://university.edu/admissions/calendar", 0),
    ("https://library.org/catalog/books", 0),
    ("https://news.example.org/technology/report", 0),
    ("https://portal.research-institute.edu/papers", 0),
    ("https://open-source-project.org/releases/v1", 0),
    ("http://192.0.2.45/login/verify-account/secure-update.html", 1),
    ("http://secure-login-verify-banking.example-phish-test.invalid/auth", 1),
    ("https://paypal.com.account-verify-urgent.example-test.invalid/webscr", 1),
    ("http://198.51.100.12:8080/update/password/confirm?id=99182736", 1),
    ("http://bit.ly/3xDemoPhishTestLink", 1),
    ("https://example.org@203.0.113.55/signin/credential-check", 1),
    ("http://xn--pple-43d.example-test.invalid/unlock/billing/invoice", 1),
    ("http://verify-wallet-support-urgent.example-test.invalid/login//redirect", 1),
    ("http://203.0.113.99/download/security_patch.exe", 1),
    ("https://login.microsoft.security-check-alert.example-test.invalid/auth?user=1&pass=2&token=3&ref=4", 1),
]


def _detect_column(columns: List[str], candidates: Tuple[str, ...]) -> Optional[str]:
    lowered_map = {col.strip().lower(): col for col in columns}
    for cand in candidates:
        if cand in lowered_map:
            return lowered_map[cand]
    return None


def _normalize_label(raw_val: Any) -> Optional[int]:
    if raw_val is None or (isinstance(raw_val, float) and np.isnan(raw_val)):
        return None
    text = str(raw_val).strip().lower()
    if text in PHISHING_LABELS:
        return 1
    if text in LEGITIMATE_LABELS:
        return 0
    return None


def _prepare_url_for_dataset(raw_url: Any) -> Optional[str]:
    if raw_url is None or (isinstance(raw_url, float) and np.isnan(raw_url)):
        return None
    url = str(raw_url).strip()
    if not url:
        return None
    if "://" not in url and not url.lower().startswith(("javascript:", "data:", "vbscript:")):
        url = f"http://{url}"
    is_valid, _, parsed = validate_url(url)
    if not is_valid or parsed is None:
        return None
    return parsed["normalized_url"]


def load_real_dataset(csv_path: str) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Load, clean, normalize, and deduplicate an authentic labelled URL CSV dataset."""
    df = pd.read_csv(csv_path)
    initial_rows = len(df)

    url_col = _detect_column(list(df.columns), URL_COLUMN_CANDIDATES)
    label_col = _detect_column(list(df.columns), LABEL_COLUMN_CANDIDATES)
    if not url_col or not label_col:
        raise ValueError(
            f"Could not detect URL and Label columns in {csv_path}. "
            f"Found columns: {list(df.columns)}"
        )

    cleaned = df[[url_col, label_col]].dropna().copy()
    after_dropna = len(cleaned)

    cleaned["normalized_url"] = cleaned[url_col].apply(_prepare_url_for_dataset)
    cleaned["target"] = cleaned[label_col].apply(_normalize_label)
    cleaned = cleaned.dropna(subset=["normalized_url", "target"]).copy()
    cleaned["target"] = cleaned["target"].astype(int)

    cleaned = cleaned.drop_duplicates(subset=["normalized_url"]).reset_index(drop=True)
    final_rows = len(cleaned)

    if final_rows < 20:
        raise ValueError(
            f"Dataset has too few valid unique rows ({final_rows}) after cleaning."
        )

    preprocessing_summary = {
        "initial_rows": int(initial_rows),
        "rows_after_missing_removal": int(after_dropna),
        "rows_after_dedup_and_validation": int(final_rows),
        "duplicates_or_invalid_removed": int(after_dropna - final_rows),
        "url_column": url_col,
        "label_column": label_col,
    }
    return cleaned[["normalized_url", "target"]], preprocessing_summary


def train_pipeline(dataset_path: str = DATASET_PATH, demo_mode: bool = False) -> Dict[str, Any]:
    """Run feature extraction, stratified split, Random Forest training, evaluation, and serialization."""
    os.makedirs(MODEL_DIR, exist_ok=True)

    is_demo = False
    if os.path.exists(dataset_path) and not demo_mode:
        print(f"[INFO] Loading labelled dataset from: {dataset_path}")
        df, prep_summary = load_real_dataset(dataset_path)
        dataset_source = f"Local Verified Labelled CSV ({os.path.basename(dataset_path)})"
        dataset_description = (
            "Labelled phishing and legitimate URL dataset loaded from dataset/phishing_urls.csv, "
            "cleaned for missing values, duplicate URLs, and invalid syntax."
        )
    elif demo_mode:
        is_demo = True
        print("[WARNING] Running in DEMONSTRATION MODE.")
        print("[WARNING] Predictions are experimental. Real-world accuracy metrics are NOT claimed.")
        df = pd.DataFrame(DEMO_URL_PATTERNS, columns=["normalized_url", "target"])
        prep_summary = {
            "initial_rows": len(df),
            "rows_after_missing_removal": len(df),
            "rows_after_dedup_and_validation": len(df),
            "duplicates_or_invalid_removed": 0,
            "url_column": "normalized_url",
            "label_column": "target",
        }
        dataset_source = "DEMONSTRATION MODE (Experimental Educational URL Patterns)"
        dataset_description = (
            "Experimental demonstration dataset containing 20 structural URL examples. "
            "Used solely to demonstrate the Random Forest pipeline when no external dataset CSV is loaded. "
            "Not validated for real-world accuracy."
        )
    else:
        raise FileNotFoundError(
            f"Dataset file not found at '{dataset_path}'.\n"
            "Please download a verified labelled phishing URL dataset CSV and save it to "
            "'dataset/phishing_urls.csv' (see dataset/README.md), or run:\n"
            "    python train_model.py --demo\n"
            "to build an experimental Demonstration Mode model."
        )

    # Extract 20 features using the exact shared feature_extraction module
    feature_rows: List[List[float]] = []
    valid_labels: List[int] = []
    for url_str, label in zip(df["normalized_url"], df["target"]):
        try:
            extracted = extract_url_features(url_str)
            feature_rows.append(extracted["feature_vector"])
            valid_labels.append(int(label))
        except ValueError:
            continue

    X = np.array(feature_rows, dtype=np.float64)
    y = np.array(valid_labels, dtype=np.int64)

    class_counts = {
        "Potentially Phishing (1)": int(np.sum(y == 1)),
        "Lower Risk (0)": int(np.sum(y == 0)),
    }

    # Stratified split when each class has >= 2 samples in both train and test
    min_class_count = min(class_counts.values())
    use_stratify = y if min_class_count >= 5 else None
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=use_stratify,
    )

    classifier = RandomForestClassifier(
        n_estimators=200,
        max_depth=16,
        min_samples_split=2 if is_demo else 4,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    classifier.fit(X_train, y_train)

    y_pred = classifier.predict(X_test)
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])

    model_name = (
        "Random Forest Classifier (Demonstration Mode)"
        if is_demo
        else "Random Forest Classifier"
    )

    # In Demonstration Mode, do NOT claim or report validated real-world accuracy metrics
    if is_demo:
        metrics_block: Dict[str, Any] = {
            "metrics_available": False,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1_score": None,
            "confusion_matrix": None,
            "disclaimer": (
                "DEMONSTRATION MODE: Model trained on experimental demonstration patterns. "
                "Predictions are experimental and real-world accuracy metrics are intentionally omitted."
            ),
        }
    else:
        metrics_block = {
            "metrics_available": True,
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "confusion_matrix": {
                "labels": ["Lower Risk (0)", "Potentially Phishing (1)"],
                "matrix": cm.tolist(),
                "tn": int(cm[0][0]),
                "fp": int(cm[0][1]),
                "fn": int(cm[1][0]),
                "tp": int(cm[1][1]),
            },
            "disclaimer": None,
        }

    metadata: Dict[str, Any] = {
        "trained": True,
        "demonstration_mode": is_demo,
        "model_name": model_name,
        "model_version": Config.MODEL_VERSION,
        "algorithm": "RandomForestClassifier (Scikit-learn)",
        "dataset_source": dataset_source,
        "dataset_description": dataset_description,
        "dataset_size": int(len(y)),
        "class_distribution": class_counts,
        "preprocessing": prep_summary,
        "num_features": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "training_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "split_ratio": "80% Training / 20% Testing"
        + (" (Stratified)" if use_stratify is not None else ""),
        "train_samples": int(len(y_train)),
        "test_samples": int(len(y_test)),
        "metrics": metrics_block,
        "limitations": [
            "Analyzes static URL lexical and structural features only; does not inspect webpage HTML, JavaScript, or live DNS/WHOIS records.",
            "Cannot guarantee that a Lower Risk URL is safe; compromised legitimate domains can still host phishing pages.",
            "HTTPS presence never proves website legitimacy.",
            "Model probability is an uncalibrated classifier confidence score, not a verified real-world threat probability.",
        ],
    }

    artifact = {
        "model": classifier,
        "feature_names": FEATURE_NAMES,
        "model_name": model_name,
        "model_version": Config.MODEL_VERSION,
        "demonstration_mode": is_demo,
    }

    joblib.dump(artifact, MODEL_PATH)
    with open(MODEL_METADATA_PATH, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    # Also export portable decision trees JSON so Node runtime can evaluate trained Random Forest directly
    trees_path = os.path.join(MODEL_DIR, "phishing_model_trees.json")
    classes_list = list(getattr(classifier, "classes_", [0, 1]))
    phish_col = classes_list.index(1) if 1 in classes_list else 1
    exported_trees = []
    for estimator in classifier.estimators_:
        tree = estimator.tree_
        nodes = []
        for idx in range(tree.node_count):
            counts = tree.value[idx][0]
            total = float(sum(counts)) or 1.0
            prob_1 = round(float(counts[phish_col]) / total, 6)
            nodes.append(
                {
                    "feature_index": int(tree.feature[idx]),
                    "threshold": float(tree.threshold[idx]),
                    "left": int(tree.children_left[idx]),
                    "right": int(tree.children_right[idx]),
                    "prob_phishing": prob_1,
                }
            )
        exported_trees.append(nodes)

    with open(trees_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "feature_names": FEATURE_NAMES,
                "model_name": model_name,
                "model_version": Config.MODEL_VERSION,
                "demonstration_mode": is_demo,
                "trees": exported_trees,
            },
            f,
        )

    print(f"[OK] Saved trained model to: {MODEL_PATH}")
    print(f"[OK] Saved portable trees to: {trees_path}")
    print(f"[OK] Saved model metadata to: {MODEL_METADATA_PATH}")
    if not is_demo:
        print(
            f"[METRICS] Accuracy={metrics_block['accuracy']} | "
            f"Precision={metrics_block['precision']} | "
            f"Recall={metrics_block['recall']} | "
            f"F1={metrics_block['f1_score']}"
        )
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Train the Random Forest phishing URL classifier."
    )
    parser.add_argument(
        "--dataset",
        default=DATASET_PATH,
        help="Path to labelled phishing URL CSV dataset (default: dataset/phishing_urls.csv)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in explicit Demonstration Mode when no external dataset CSV is provided.",
    )
    args = parser.parse_args()

    try:
        train_pipeline(dataset_path=args.dataset, demo_mode=args.demo)
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"[ERROR] Training failed: {exc}", file=sys.stderr)
        sys.exit(1)
