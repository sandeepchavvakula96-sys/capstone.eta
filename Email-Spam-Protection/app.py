import os, re, sqlite3, secrets
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlparse

import joblib
import pandas as pd
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, abort
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "spam_history.db")
MODEL_PATH = os.path.join(BASE_DIR, "models", "spam_model.joblib")
VECTORIZER_PATH = os.path.join(BASE_DIR, "models", "vectorizer.joblib")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-secret-key-before-deployment")
login_manager = LoginManager(app)
login_manager.login_view = "login"

def db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            subject TEXT, content TEXT NOT NULL, prediction TEXT NOT NULL,
            confidence REAL NOT NULL, suspicious_urls TEXT, risk_level TEXT NOT NULL,
            created_at TEXT NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id))""")
        admin = con.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
        if not admin:
            con.execute("INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                        ("admin", "admin@example.com",
                         generate_password_hash(os.environ.get("ADMIN_PASSWORD", "Admin@123")),
                         "admin", datetime.now().isoformat(timespec="seconds")))

class User(UserMixin):
    def __init__(self, row):
        self.id = str(row["id"])
        self.username = row["username"]
        self.email = row["email"]
        self.role = row["role"]

@login_manager.user_loader
def load_user(user_id):
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return User(row) if row else None

def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if current_user.role != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

def ensure_model():
    if os.path.exists(MODEL_PATH) and os.path.exists(VECTORIZER_PATH):
        return
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    from train_model import train
    train()

def url_risk_check(text):
    urls = re.findall(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', text, flags=re.I)
    suspicious = []
    reasons = []
    shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly"}
    for raw in urls:
        candidate = raw.rstrip(".,!?;:)")
        parsed = urlparse(candidate if candidate.startswith(("http://", "https://")) else "http://" + candidate)
        host = (parsed.hostname or "").lower()
        score = 0
        if not host:
            continue
        if host in shorteners:
            score += 2
        if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host):
            score += 3
        if "xn--" in host:
            score += 3
        if len(host) > 35:
            score += 1
        if host.count("-") >= 3:
            score += 1
        if any(word in parsed.path.lower() for word in ["login", "verify", "account", "secure", "update", "password"]):
            score += 1
        if score >= 2:
            suspicious.append(candidate)
            reasons.append(f"{host}: unusual URL characteristics")
    return list(dict.fromkeys(suspicious)), reasons

def classify_email(content):
    ensure_model()
    model = joblib.load(MODEL_PATH)
    vectorizer = joblib.load(VECTORIZER_PATH)
    matrix = vectorizer.transform([content])
    prediction = model.predict(matrix)[0]
    probabilities = model.predict_proba(matrix)[0]
    classes = list(model.classes_)
    confidence = float(max(probabilities)) * 100
    suspicious, reasons = url_risk_check(content)
    # URL signals add a warning; they do not silently override the ML prediction.
    if suspicious:
        risk = "High"
    elif prediction == "spam":
        risk = "Medium"
    else:
        risk = "Low"
    return prediction, confidence, suspicious, reasons, risk

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8 or "@" not in email:
            flash("Enter a username (3+ characters), valid email, and password (8+ characters).", "error")
            return render_template("register.html")
        try:
            with db() as con:
                con.execute("INSERT INTO users(username,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                            (username, email, generate_password_hash(password), "user",
                             datetime.now().isoformat(timespec="seconds")))
            flash("Account created. Please sign in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That username or email is already registered.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip().lower()
        password = request.form.get("password", "")
        with db() as con:
            row = con.execute("SELECT * FROM users WHERE lower(username)=? OR lower(email)=?",
                              (identity, identity)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            login_user(User(row))
            return redirect(url_for("admin_dashboard" if row["role"] == "admin" else "dashboard"))
        flash("Incorrect username/email or password.", "error")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "success")
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    with db() as con:
        rows = con.execute("SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 8",
                           (current_user.id,)).fetchall()
        stats = con.execute("""SELECT COUNT(*) total,
            SUM(CASE WHEN prediction='spam' THEN 1 ELSE 0 END) spam,
            SUM(CASE WHEN prediction='ham' THEN 1 ELSE 0 END) safe
            FROM scans WHERE user_id=?""", (current_user.id,)).fetchone()
        trend = con.execute("""SELECT substr(created_at,1,10) day, COUNT(*) count
            FROM scans WHERE user_id=? GROUP BY day ORDER BY day DESC LIMIT 7""",
                            (current_user.id,)).fetchall()
    return render_template("dashboard.html", rows=rows, stats=stats, trend=list(reversed(trend)))

@app.route("/detect", methods=["GET", "POST"])
@login_required
def detect():
    result = None
    if request.method == "POST":
        subject = request.form.get("subject", "").strip()[:200]
        content = request.form.get("content", "").strip()
        if not content:
            flash("Please enter the email message to analyze.", "error")
        elif len(content) > 20000:
            flash("Please keep the message under 20,000 characters.", "error")
        else:
            prediction, confidence, suspicious, reasons, risk = classify_email(content)
            with db() as con:
                con.execute("""INSERT INTO scans(user_id,subject,content,prediction,confidence,
                    suspicious_urls,risk_level,created_at) VALUES(?,?,?,?,?,?,?,?)""",
                    (current_user.id, subject, content, prediction, confidence,
                     "\n".join(suspicious), risk, datetime.now().isoformat(timespec="seconds")))
            result = {"prediction": prediction, "confidence": round(confidence, 1),
                      "suspicious": suspicious, "reasons": reasons, "risk": risk}
    return render_template("detect.html", result=result)

@app.route("/history")
@login_required
def history():
    with db() as con:
        rows = con.execute("SELECT * FROM scans WHERE user_id=? ORDER BY id DESC",
                           (current_user.id,)).fetchall()
    return render_template("history.html", rows=rows)

@app.route("/report.pdf")
@login_required
def report_pdf():
    with db() as con:
        rows = con.execute("SELECT * FROM scans WHERE user_id=? ORDER BY id DESC",
                           (current_user.id,)).fetchall()
    buff = BytesIO()
    pdf = canvas.Canvas(buff, pagesize=A4)
    width, height = A4
    y = height - 55
    pdf.setTitle("Email Security Scan Report")
    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(45, y, "Email Spam Protection - Scan Report")
    y -= 28
    pdf.setFont("Helvetica", 9)
    pdf.drawString(45, y, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    y -= 30
    for row in rows:
        line = f"#{row['id']} | {row['created_at'][:16]} | {row['prediction'].upper()} | {row['risk_level']} risk | {row['confidence']:.1f}%"
        if y < 65:
            pdf.showPage()
            y = height - 55
        pdf.drawString(45, y, line[:115])
        y -= 16
        subject = (row["subject"] or "No subject").replace("\n", " ")
        pdf.drawString(55, y, ("Subject: " + subject)[:110])
        y -= 22
    if not rows:
        pdf.drawString(45, y, "No scans have been recorded yet.")
    pdf.save()
    buff.seek(0)
    return send_file(buff, mimetype="application/pdf", as_attachment=True,
                     download_name="email-security-report.pdf")

@app.route("/admin")
@admin_required
def admin_dashboard():
    with db() as con:
        user_count = con.execute("SELECT COUNT(*) n FROM users WHERE role='user'").fetchone()["n"]
        scan_count = con.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]
        spam_count = con.execute("SELECT COUNT(*) n FROM scans WHERE prediction='spam'").fetchone()["n"]
        users = con.execute("""SELECT u.id,u.username,u.email,u.created_at,COUNT(s.id) scans
            FROM users u LEFT JOIN scans s ON u.id=s.user_id
            WHERE u.role='user' GROUP BY u.id ORDER BY u.id DESC LIMIT 20""").fetchall()
        recent = con.execute("""SELECT s.*,u.username FROM scans s JOIN users u ON u.id=s.user_id
            ORDER BY s.id DESC LIMIT 12""").fetchall()
    return render_template("admin.html", user_count=user_count, scan_count=scan_count,
                           spam_count=spam_count, users=users, recent=recent)

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="Admin access is required."), 403

@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="The page you requested was not found."), 404

init_db()

if __name__ == "__main__":
    ensure_model()
    app.run(debug=True)
