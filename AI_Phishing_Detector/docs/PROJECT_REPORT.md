# B.Tech Mini Project Documentation
## AI-Based Phishing URL Detection System

---

### 1. Abstract
Phishing remains one of the most prevalent social-engineering attack vectors on the web, deceiving users into revealing passwords, financial credentials, and sensitive identity data through spoofed URLs. Traditional blocklist-based approaches struggle against newly registered or short-lived phishing domains. This project presents an **AI-Based Phishing URL Detection System** built with Python, Flask, Scikit-learn (Random Forest Classifier), SQLite, and Chart.js. Rather than visiting or fetching untrusted webpages—which introduces malware and SSRF risks—the system analyzes URL text locally across 20 lexical and structural features, stores user-initiated scan records in SQLite, and presents clear risk indicators, feature breakdowns, scan history, and analytics inside a cybersecurity dashboard.

---

### 2. Introduction
Modern phishing campaigns frequently disguise malicious destinations using deep subdomain hierarchies, numeric IP hosts, `@` authority obfuscation, URL shorteners, punycode (`xn--`), and urgent security keywords such as `login`, `verify`, and `banking`. Even HTTPS encryption cannot be treated as proof of legitimacy, because attackers routinely obtain automated TLS certificates. This project provides an educational and practical cybersecurity monitoring dashboard capable of evaluating static URL characteristics via Machine Learning while enforcing transparent security disclaimers.

---

### 3. Problem Statement
End users and students often cannot visually distinguish deceptive URLs from legitimate domains, while automated tools that fetch suspicious webpages risk exposing the client or server to drive-by downloads and malicious redirects. There is a need for a safe, local-first web application that inspects URL text strictly statically, classifies structural phishing risk using a reproducible Machine Learning pipeline, and maintains an accurate audit log without fabricated metrics or unverified safety guarantees.

---

### 4. Objectives
1. Design and implement a static URL validation and 20-feature extraction engine (`feature_extraction.py`) that never fetches or visits submitted URLs.
2. Build a reproducible Scikit-learn Random Forest training and evaluation pipeline (`train_model.py`) with stratified splitting, confusion matrix, accuracy, precision, recall, F1-score, and an explicit Demonstration Mode fallback.
3. Persist every user-submitted scan in a parameterized SQLite database (`database.py`) with zero dummy or pre-populated records.
4. Deliver a responsive cybersecurity dashboard (`app.py`, HTML/CSS/Bootstrap/Chart.js) featuring Dashboard KPIs, URL Scanner, Detailed Result Analysis, Scan History, Analytics, Model Information, and About Project views.

---

### 5. Existing System
- **Manual Inspection**: Error-prone for non-technical users when domains use subtle homoglyphs, subdomains, or URL shorteners.
- **Static Blocklists**: Effective only for previously reported domains; ineffective against zero-hour phishing links.
- **Active Page Crawlers**: Fetching unknown URLs consumes bandwidth and introduces security hazards if the target server hosts exploits.

---

### 6. Proposed System
The proposed system evaluates URLs **strictly from lexical and structural text attributes** using a trained Random Forest Classifier paired with transparent heuristic feature explanations:
- Classifies valid URLs as **Potentially Phishing** or **Lower Risk**, and rejects malformed/dangerous schemes as **Invalid URL**.
- Displays per-feature explanations and triggered security indicators.
- Records only explicitly submitted scans in SQLite and derives all dashboard KPIs and Chart.js analytics directly from database records.

---

### 7. Literature Survey
1. **Sahingoz et al. (2019)** demonstrated that NLP and lexical URL features paired with Random Forest achieve strong phishing classification without relying on third-party page downloads.
2. **Marchal et al. (2014)** analyzed intra-URL relatedness and structural anomalies such as subdomain brand impersonation and excessive query punctuation.
3. **Verma & Das (2017)** highlighted the speed and safety advantages of static lexical feature extraction over dynamic webpage rendering for real-time URL screening.

---

### 8. System Requirements
- **Hardware**: Standard PC/laptop (4 GB+ RAM, 500 MB free disk space).
- **Software**:
  - Operating System: Windows 10/11, Linux, or macOS
  - Language: Python 3.11+
  - IDE: Visual Studio Code
  - Libraries: Flask, Flask-WTF, Scikit-learn, Pandas, NumPy, Joblib, Bootstrap 5, Chart.js
  - Database: SQLite (`sqlite3`)

---

### 9. System Architecture
The application follows a clean 4-layer modular architecture:
1. **Presentation Layer (`templates/`, `static/`)**: Dark navy sidebar navigation, responsive Bootstrap 5 layout, Chart.js analytics, and CSRF-protected forms.
2. **Application Controller (`app.py`, `config.py`)**: Routes (`GET /`, `/scanner`, `POST /scan`, `GET /history`, `GET /scan/<id>`, `POST /delete/<id>`, `/analytics`, `/model-info`, `/api/*`), server-side validation, and CSRF checks.
3. **Feature & ML Layer (`feature_extraction.py`, `train_model.py`, `model/`)**: Extracts 20 consistent features and runs Random Forest inference using Joblib-serialized model artifacts.
4. **Data Layer (`database.py`, `database/phishing_detector.db`)**: Parameterized SQLite CRUD and aggregation queries.

---

### 10. Data Flow Diagram (DFD)
```text
Level 0 / Level 1 Flow:
[User] --(1. Submits URL)--> [Flask Route POST /scan]
       --(2. Validates URL)--> [feature_extraction.py]
       --(3. 20-Feature Vector)--> [Random Forest Model / Risk Calculator]
       --(4. Scan Record JSON)--> [database.py -> SQLite scan_history]
       --(5. Redirect /scan/<id>)--> [Detailed Result Page]
```

---

### 11. Use Case Diagram
- **Actor**: End User / Security Reviewer
- **Use Cases**:
  - View Live Dashboard KPIs & Charts
  - Submit URL for Phishing Analysis
  - View Detailed 20-Feature & Indicator Breakdown
  - Print Detection Report
  - Search, Filter, Sort, and Delete Scan History
  - Inspect Model Metadata & Evaluation Metrics

---

### 12. Activity Diagram
```text
Start -> Open URL Scanner -> Enter URL -> Click "Analyze URL"
  -> Server Validates URL
     |-- [Invalid] -> Return 400 Validation Error (Not Saved) -> End
     |-- [Valid]   -> Extract 20 URL Features -> Predict via Model
                   -> Calculate UI Risk Indicator -> Save to SQLite
                   -> Display Detailed Result Page -> End
```

---

### 13. Sequence Diagram
```text
Browser -> Flask (POST /scan) : { url, csrf_token }
Flask -> feature_extraction : validate_url(url)
feature_extraction --> Flask : valid + parsed_info
Flask -> feature_extraction : extract_url_features(url)
feature_extraction --> Flask : 20-feature vector + indicators
Flask -> ML Model : predict_proba([vector])
ML Model --> Flask : class probability
Flask -> database : insert_scan(...)
database --> Flask : scan_id
Flask --> Browser : 201 / Redirect to /scan/<scan_id>
```

---

### 14. Database Design
Table: `scan_history`
- `id` (`INTEGER PRIMARY KEY AUTOINCREMENT`)
- `submitted_url` (`TEXT NOT NULL`)
- `domain` (`TEXT`)
- `hostname` (`TEXT`)
- `prediction` (`TEXT NOT NULL`)
- `risk_score` (`REAL`)
- `model_probability` (`REAL`)
- `extracted_features` (`TEXT` — JSON array of 20 feature objects)
- `suspicious_indicators` (`TEXT` — JSON array of triggered indicator objects)
- `model_name` (`TEXT`)
- `scan_timestamp` (`TEXT NOT NULL`)

---

### 15. Module Descriptions
- **`config.py`**: Paths, runtime CSRF secret generation, input length limits, and risk threshold constants.
- **`database.py`**: SQLite initialization, parameterized insertion, filtered retrieval, deletion, dashboard KPIs, and daily/cumulative analytics aggregation.
- **`feature_extraction.py`**: Static URL syntax validator (`http`/`https` only, blocking `javascript:`, `data:`, spaces, invalid ports) and 20-feature extractor.
- **`train_model.py`**: CSV dataset cleaner, deduplicator, stratified splitter, Random Forest trainer, evaluator, and Joblib/JSON exporter.
- **`app.py`**: Flask routes, CSRF validation, security headers, model loader, and JSON API endpoints.

---

### 16. Dataset Description
The pipeline expects a publicly available labelled phishing/legitimate CSV dataset saved at `dataset/phishing_urls.csv` (see `dataset/README.md`). Preprocessing removes missing rows, normalizes label tokens (`1`/`phishing` vs `0`/`legitimate`), validates URL syntax, removes duplicate URLs, and applies an 80/20 stratified train/test split. When no dataset CSV is supplied, `--demo` activates an explicit Demonstration Mode without claiming validated real-world accuracy.

---

### 17. Feature Extraction Explanation
The 20 extracted features capture lexical complexity and deception patterns:
1. `url_length`, 2. `hostname_length`, 3. `num_dots`, 4. `num_hyphens`, 5. `num_underscores`, 6. `num_slashes`, 7. `num_question_marks`, 8. `num_equals`, 9. `num_special_chars`, 10. `has_https`, 11. `uses_ip_address`, 12. `num_subdomains`, 13. `path_length`, 14. `suspicious_keyword_count`, 15. `is_shortened_url`, 16. `has_at_symbol`, 17. `has_port_number`, 18. `digit_count`, 19. `digit_ratio`, 20. `unusual_pattern_count`.

---

### 18. Random Forest Algorithm Explanation
Random Forest is an ensemble learning algorithm that constructs multiple decision trees during training using bootstrap sampling (bagging) and random feature subsets at each split. Final predictions aggregate votes/probabilities across all trees (`class_weight="balanced"`), reducing overfitting on noisy lexical URL features and providing probability estimates via `predict_proba()`.

---

### 19. Implementation
Implemented across Python 3.11 (`app.py`, `train_model.py`, `feature_extraction.py`, `database.py`, `config.py`), Jinja2 templates (`templates/`), static CSS/JS (`static/`), and an automated `unittest` suite (`tests/test_suite.py`).

---

### 20. Screenshots (Guide for Report Submission)
After launching the application locally (`python app.py` at `http://127.0.0.1:5000/`), capture screenshots of your actual running session for:
1. Empty Dashboard State (0 scans)
2. URL Scanner Input & Validation Error State
3. Detailed Scan Result Page (Potentially Phishing & Lower Risk examples)
4. Populated Dashboard & Analytics Charts
5. Scan History with Search/Filter
6. Model Information Page (trained with your chosen dataset)

---

### 21. Testing
Unit and strict data-integrity tests in `tests/test_suite.py` validate:
- Empty/invalid/dangerous URL rejection (`javascript:`, missing scheme, whitespace)
- 20-feature extraction consistency
- Strict Data Tests A through G (empty DB = 0, +1 scan = 1, refresh = 1, +4 scans = 5, delete 1 = 4, open analytics = 4, invalid URL = 4)

---

### 22. Results and Discussion
In real-world use, model metrics (Accuracy, Precision, Recall, F1-Score, Confusion Matrix) are computed strictly on the held-out 20% stratified test split of the user's prepared `dataset/phishing_urls.csv` and persisted to `model/model_metadata.json`. No fabricated metrics are reported prior to training.

---

### 23. Conclusion
The AI-Based Phishing URL Detection System demonstrates how static lexical feature engineering, Random Forest classification, and secure SQLite persistence combine to form a practical cybersecurity screening tool without exposing users or servers to live untrusted URLs.

---

### 24. Future Scope
- Offline WHOIS/registrar age enrichment in controlled sandbox pipelines
- Visual homoglyph / internationalized domain similarity analysis
- Browser extension integration consuming the local Flask `/api` endpoints

---

### 25. References
1. Scikit-learn Documentation — `RandomForestClassifier`: https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html
2. Flask Documentation — Application Security & CSRF: https://flask.palletsprojects.com/
3. OWASP Phishing & URL Validation Best Practices: https://owasp.org/
4. Sahingoz, O. K., Buber, E., Demir, O., & Diri, B. (2019). *Machine learning based phishing detection from URLs*. Expert Systems with Applications.
