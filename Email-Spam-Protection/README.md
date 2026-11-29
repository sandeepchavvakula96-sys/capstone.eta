# MailGuard AI — Email Spam Protection Capstone

Advanced beginner-friendly capstone built with **Python Flask, scikit-learn, TF-IDF, SQLite, Flask-Login and ReportLab**.

## Features
- User registration and login with password hashing
- Spam / legitimate email classification using Multinomial Naive Bayes
- Basic suspicious-URL heuristics (not a live reputation or malware scanner)
- Personal dashboard, scan history and PDF report
- Admin dashboard with user and scan totals
- Responsive HTML/CSS interface

## 1. Requirements
- Python 3.10 or newer
- VS Code
- Internet connection for installing Python packages (Google Fonts are optional at runtime)

## 2. Open in VS Code
1. Extract `Email-Spam-Protection.zip`.
2. VS Code → File → Open Folder → select `Email-Spam-Protection`.
3. Open Terminal → New Terminal.

## 3. Create and activate a virtual environment

Windows PowerShell:
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```
If PowerShell blocks activation, use Command Prompt:
```bat
.venv\Scripts\activate.bat
```

macOS/Linux:
```bash
python3 -m venv .venv
source .venv/bin/activate
```

## 4. Install packages
```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 5. Dataset and model training
A small sample dataset is included at `dataset/spam.csv` so the project runs immediately. It is intended for demonstration, not production-grade accuracy.

Train the model:
```bash
python train_model.py
```
This creates `models/spam_model.joblib` and `models/vectorizer.joblib`.

### Use a larger dataset
For stronger evaluation, download a properly licensed email spam dataset from Kaggle or the UCI repository. Prepare a CSV with exactly these columns:
```csv
label,text
ham,"A normal email message"
spam,"An unwanted promotional or fraudulent email"
```
Labels must be `ham` or `spam`. Save it as `dataset/spam.csv`, then run `python train_model.py` again. Keep a held-out test set and report precision, recall, F1-score and confusion matrix in your capstone report. Do not claim high accuracy from the small included sample.

## 6. Run the application
```bash
python app.py
```
Open the local address printed in the terminal, usually:
`http://127.0.0.1:5000`

The model is trained automatically if model files do not exist.

## 7. Demo accounts
Default admin:
- Username: `admin`
- Password: `Admin@123`

Change the default password before sharing or deploying the project. You can set an environment variable before running:
PowerShell:
```powershell
$env:ADMIN_PASSWORD="Use-A-Strong-Unique-Password"
$env:SECRET_KEY="replace-with-a-long-random-secret"
python app.py
```
Command Prompt:
```bat
set ADMIN_PASSWORD=Use-A-Strong-Unique-Password
set SECRET_KEY=replace-with-a-long-random-secret
python app.py
```
The default admin is created only the first time the database is initialized. If you already ran the app, changing `ADMIN_PASSWORD` will not change the existing admin password; update it in the database or recreate the demo database.

## 8. Main project structure
```text
Email-Spam-Protection/
├── app.py
├── train_model.py
├── requirements.txt
├── README.md
├── dataset/spam.csv
├── models/                 # generated model files
├── database/               # generated SQLite database
├── templates/              # Flask HTML templates
└── static/css, static/js/
```

## 9. How it works
1. User pastes email content.
2. TF-IDF transforms the words and word pairs into numerical features.
3. Multinomial Naive Bayes predicts `spam` or `ham`.
4. A separate heuristic checks URLs for suspicious characteristics.
5. The result is saved to SQLite and shown in the dashboard/history.
6. The user can export their scan history as a PDF.

## 10. Important limitations and safe use
- This is a capstone prototype. It does not connect to Gmail or automatically quarantine messages.
- URL checks are heuristic only. They do not visit URLs, check domain reputation, or scan downloads.
- The classifier can make false positives and false negatives. A “ham” result does not prove a message is safe.
- Do not paste real passwords, personal data, confidential messages, or sensitive company information.
- Before public deployment, use HTTPS, a strong secret key, CSRF protection, rate limiting, secure cookie settings, database backups, and a managed production database. Disable Flask debug mode.

## 11. Upload to GitHub
This is a **Flask application**, not a static-only website. Upload the complete `Email-Spam-Protection` folder to a GitHub repository so the source code, templates, dataset, and setup instructions are available. The main homepage template is:

`templates/index.html`

Its design stylesheet is:

`static/css/style.css`

Quick Git commands (run from inside the project folder):
```bash
git init
git add .
git commit -m "Add MailGuard AI email protection project"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
git push -u origin main
```
Replace the remote URL with your own GitHub repository URL. Do not upload your `.venv`, real user database, passwords, or secret keys. The `.gitignore` excludes the local virtual environment and SQLite database.

**Hosting note:** GitHub Pages cannot run the Python Flask backend, login system, SQLite database, or machine-learning inference. To make the complete application usable online, deploy the Flask app to a Python-compatible hosting service and configure its environment variables and persistent database storage.
