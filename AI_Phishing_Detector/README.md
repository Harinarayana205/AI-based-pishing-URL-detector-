# AI-Based Phishing URL Detection System

A B.Tech Computer Science mini project combining static URL lexical feature extraction, Scikit-learn Random Forest classification, SQLite persistence, and a cybersecurity monitoring dashboard built with Flask and Chart.js.

## Key Capabilities & Security Guarantees

- **Static URL Analysis Only**: Extracts 20 lexical and structural features from URL text without ever visiting, opening, fetching, or executing the submitted URL.
- **No False Guarantees**: A *Lower Risk* classification indicates fewer suspicious URL patterns detected—it never guarantees a website is safe.
- **Strict User-Submitted History**: The SQLite database initializes completely empty. Only URLs explicitly submitted via the **Analyze URL** button are analyzed and saved.
- **Defense-in-Depth**: Server-side input validation, parameterized SQLite queries, HTML auto-escaping, and CSRF protection on state-changing routes.

---

## Windows Visual Studio Code Setup & Execution Guide

### Step 1: Install Python 3.11 (or Compatible Python 3.11+)
1. Download Python 3.11+ from https://www.python.org/downloads/windows/.
2. Run the installer and **check the box "Add Python to PATH"** before clicking *Install Now*.
3. Verify in Command Prompt or PowerShell:
   ```powershell
   python --version
   ```

### Step 2: Install Visual Studio Code
1. Download VS Code from https://code.visualstudio.com/.
2. Install the official **Python** extension by Microsoft inside VS Code.

### Step 3: Create / Locate the Project Folder
Ensure the `AI_Phishing_Detector` folder contains `app.py`, `train_model.py`, `feature_extraction.py`, `database.py`, `config.py`, `requirements.txt`, `templates/`, and `static/`.

### Step 4: Open the Folder in VS Code
1. Open VS Code -> **File -> Open Folder...** -> select `AI_Phishing_Detector`.
2. Open the integrated terminal (`Ctrl + ~`).

### Step 5: Create a Python Virtual Environment
```powershell
python -m venv venv
```

### Step 6: Activate the Virtual Environment
- **Windows PowerShell**:
  ```powershell
  venv\Scripts\Activate.ps1
  ```
- **Windows Command Prompt (CMD)**:
  ```cmd
  venv\Scripts\activate.bat
  ```

### Step 7: Install Dependencies
```powershell
pip install -r requirements.txt
```

### Step 8: Obtain and Prepare the Labelled Dataset
Download a verified public phishing/legitimate URL dataset CSV (see `dataset/README.md`) and save it as:
```text
dataset/phishing_urls.csv
```

### Step 9: Train the Random Forest Model
- With a verified CSV dataset at `dataset/phishing_urls.csv`:
  ```powershell
  python train_model.py
  ```
- Or, to test the pipeline in **Demonstration Mode** (experimental only, no real-world accuracy claims):
  ```powershell
  python train_model.py --demo
  ```

### Step 10: Initialize the SQLite Database
```powershell
python -c "from database import init_db; init_db()"
```

### Step 11: Run the Flask Application
```powershell
python app.py
```

### Step 12: Open in Browser
Navigate to:
```text
http://127.0.0.1:5000/
```

---

## Common Installation Errors & Solutions

| Error | Cause | Solution |
| --- | --- | --- |
| `'python' is not recognized` | Python was not added to Windows `PATH` | Re-run Python installer -> Modify -> check *Add Python to environment variables*, or use `py -3.11`. |
| `running scripts is disabled on this system` in PowerShell | Windows PowerShell execution policy restricts `.ps1` scripts | Run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` once in PowerShell, or activate using CMD (`venv\Scripts\activate.bat`). |
| `No module named flask` / `sklearn` | Virtual environment not activated before running `pip` or `python` | Ensure `(venv)` appears in terminal prompt; re-run `venv\Scripts\Activate.ps1` and `pip install -r requirements.txt`. |
| `Dataset file not found` during `train_model.py` | `dataset/phishing_urls.csv` has not been placed yet | Download a labelled CSV per `dataset/README.md`, or run `python train_model.py --demo` for experimental Demonstration Mode. |
| Port 5000 already in use | Another local service is bound to port 5000 | Stop the conflicting service or run Flask on a different port. |
