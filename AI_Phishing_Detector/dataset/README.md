# Dataset Preparation Guide

This folder stores the labelled phishing and legitimate URL dataset used by `train_model.py`.

## Recommended Public Research Datasets

You can download any verified, publicly available labelled URL dataset such as:

1. **Mendeley Phishing URL Dataset / PhiUSIIL Phishing URL Dataset**
   - Contains labelled legitimate and phishing URLs collected from verified security feeds.
2. **UCI / Kaggle Phishing Site URLs Dataset**
   - CSV files containing a `URL` (or `url`) column and a `Label` (or `status` / `type`) column.
3. **ISCX-URL-2016 (UNB Canadian Institute for Cybersecurity)**
   - Benign and phishing URL datasets curated for academic cybersecurity research.

## Expected File Path and Format

Save the dataset CSV file inside this directory as:

```text
dataset/phishing_urls.csv
```

Supported column names (case-insensitive):
- **URL column**: `url`, `URL`, `domain`, `link`
- **Label column**: `label`, `Label`, `status`, `type`, `class`, `Result`, `target`

Supported label values (normalized automatically by `train_model.py`):
- **Phishing (1)**: `1`, `phishing`, `bad`, `malicious`, `suspicious`, `true`, `yes`
- **Legitimate / Lower Risk (0)**: `0`, `legitimate`, `good`, `benign`, `safe`, `clean`, `false`, `no`

## Demonstration Mode (When No Dataset File Is Present)

If `dataset/phishing_urls.csv` is not present and you run `python train_model.py --demo`, the script runs in **DEMONSTRATION MODE** using a small, transparent educational URL pattern sample solely to demonstrate the Scikit-learn Random Forest pipeline. In Demonstration Mode, no real-world accuracy claims are made and the model is clearly marked as demonstration-only.
