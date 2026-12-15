"""
Configuration module for AI-Based Phishing URL Detection System.
Centralizes paths, security limits, and runtime settings without hardcoding secrets.
"""

import os
import secrets


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_DIR = os.path.join(BASE_DIR, "database")
DATABASE_PATH = os.environ.get(
    "PHISHING_DB_PATH",
    os.path.join(DATABASE_DIR, "phishing_detector.db"),
)

MODEL_DIR = os.path.join(BASE_DIR, "model")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.joblib")
MODEL_METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")

DATASET_DIR = os.path.join(BASE_DIR, "dataset")
DATASET_PATH = os.path.join(DATASET_DIR, "phishing_urls.csv")


class Config:
    """Flask application configuration."""

    # Reads secret key from environment or generates a cryptographically secure runtime key
    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Input validation constraints
    MAX_URL_LENGTH = 2048
    ALLOWED_SCHEMES = ("http", "https")

    # Project display metadata
    PROJECT_NAME = "AI-Based Phishing URL Detection System"
    MODEL_VERSION = "1.0.0"

    # Risk threshold boundaries (0 - 100 scale)
    PHISHING_THRESHOLD = 50.0
