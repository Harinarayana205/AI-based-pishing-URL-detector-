# B.Tech PPT Outline, Demonstration Script & Viva Q&A

---

## Part 1: B.Tech Project Presentation (PPT Outline — 12 Slides)

1. **Slide 1 — Title Slide**: Project Title (*AI-Based Phishing URL Detection System*), Student Name, Roll Number, Department of CSE, Guide Name, Academic Year.
2. **Slide 2 — Introduction & Motivation**: Rise of phishing attacks; why static URL inspection avoids malware risks compared to visiting links.
3. **Slide 3 — Problem Statement & Objectives**: Limitations of blocklists; goal of classifying URLs into *Potentially Phishing*, *Lower Risk*, or *Invalid URL* using ML + SQLite.
4. **Slide 4 — Existing vs. Proposed System**: Comparison table (Blocklists vs. Active Crawlers vs. Static Lexical ML + Audit Dashboard).
5. **Slide 5 — System Architecture**: 4-tier diagram (Frontend UI -> Flask Backend -> 20-Feature Extractor & Random Forest -> SQLite).
6. **Slide 6 — 20 URL Features Extracted**: Grouped into Length/Counts, Protocol/Host Signals, and Deception Patterns (`@`, IP, shorteners, keywords, punycode).
7. **Slide 7 — Machine Learning Pipeline**: Dataset cleaning, deduplication, stratified 80/20 split, Random Forest Classifier, Joblib persistence.
8. **Slide 8 — Security & Data Integrity Design**: Static-only analysis (never fetches URLs), parameterized SQL, CSRF tokens, strict empty-state DB policy.
9. **Slide 9 — Live Application Modules**: Dashboard, URL Scanner, Detailed Result Breakdown, Scan History, Analytics, Model Information.
10. **Slide 10 — Testing & Verification**: Strict Data Tests A–G and validation/error handling results.
11. **Slide 11 — Limitations & Security Disclaimer**: Cannot guarantee website safety; HTTPS does not imply legitimacy; uncalibrated probability disclaimer.
12. **Slide 12 — Conclusion & Future Scope**: Summary of achievements and planned enhancements.

---

## Part 2: Live Demonstration Script (5-Minute Walkthrough)

1. **Start Clean (Empty State)**: Open Dashboard (`/`). Point out all four counters are `0` and the empty state message is shown—proving zero dummy or hardcoded data.
2. **Verify Model Status**: Open **Model Information** to show real saved metadata (or untrained state before running `train_model.py`).
3. **Test Invalid Input**: Open **URL Scanner**, enter `javascript:alert(1)` or `not-a-url`, click **Analyze URL**, and show the validation error + verify Dashboard count stays `0`.
4. **Scan Lower-Risk URL**: Enter `https://example.com/` -> click **Analyze URL** -> walk through the 20 extracted features, HTTPS informational note, and security disclaimer.
5. **Scan Potentially Phishing Pattern**: Enter `http://192.0.2.45/login/verify-account/secure-update` -> click **Analyze URL** -> show RED classification, triggered YELLOW indicators (IP address, no HTTPS, suspicious keywords), and tailored recommendations.
6. **Verify Persistence & Charts**: Return to **Dashboard** and **Analytics** to show live SQLite-calculated Chart.js charts updating immediately.
7. **Verify Deletion**: Open **Scan History**, search/filter, delete one scan, and confirm Dashboard & Analytics counts decrement accordingly.

---

## Part 3: Important Viva Questions & Answers

**Q1. Does your system visit or download the submitted website to check if it is phishing?**
No. For security reasons, the system analyzes only the URL text statically using `urllib.parse.urlsplit` and regex rules. It never opens, fetches, or executes target URLs.

**Q2. If a URL uses HTTPS, does your system mark it as safe?**
No. HTTPS only encrypts traffic in transit; phishing attackers routinely use valid SSL/TLS certificates. Additionally, our system never guarantees any URL is safe—it classifies lower-risk URLs strictly as having fewer suspicious lexical characteristics.

**Q3. Why did you choose Random Forest Classifier?**
Random Forest handles non-linear interactions across mixed numerical/binary URL features (lengths, ratios, keyword counts, binary flags), resists overfitting better than a single decision tree, and supports class probability output (`predict_proba`).

**Q4. How do you prevent SQL Injection and CSRF attacks in Flask?**
All SQLite queries in `database.py` use parameterized `?` placeholders rather than string concatenation. State-changing `POST` routes (`/scan`, `/delete/<id>`) validate a session-bound CSRF token via form field or `X-CSRF-Token` header.

**Q5. How do you ensure the same features are used during training and prediction?**
Both `train_model.py` and `app.py` call the exact same `extract_url_features()` function and `FEATURE_NAMES` list in `feature_extraction.py`, and `app.py` verifies `bundle["feature_names"] == FEATURE_NAMES` when loading the Joblib model.

**Q6. What happens if no external CSV dataset is available during setup?**
`train_model.py` refuses to fabricate real-world accuracy. If run with `--demo`, it enters an explicitly labelled Demonstration Mode that marks predictions as experimental and omits validated accuracy metrics.
