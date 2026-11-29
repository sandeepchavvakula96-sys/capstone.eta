
import os
import re
import sqlite3
from io import BytesIO
from datetime import datetime
from functools import wraps
from urllib.parse import urlparse

import joblib

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, make_response, abort
)

from flask_login import (
    LoginManager, UserMixin, login_user,
    login_required, logout_user, current_user
)

from werkzeug.security import (
    generate_password_hash, check_password_hash
)


# ==================================================
# CONFIGURATION
# ==================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_DIR = os.path.join(BASE_DIR, "database")
MODEL_DIR = os.path.join(BASE_DIR, "models")

os.makedirs(DB_DIR, exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)

DB_PATH = os.path.join(DB_DIR, "spam_history.db")
MODEL_PATH = os.path.join(MODEL_DIR, "spam_model.joblib")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "vectorizer.joblib")

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "change-this-development-secret"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(
    os.environ.get("RENDER")
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Please sign in to continue."


# ==================================================
# DATABASE
# ==================================================

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db():

    with db() as con:

        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                subject TEXT,
                content TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                suspicious_urls TEXT,
                risk_level TEXT NOT NULL,
                created_at TEXT NOT NULL,
                sender_email TEXT,
                email_link TEXT,
                category TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        # Database migration
        columns = {
            row["name"]
            for row in con.execute(
                "PRAGMA table_info(scans)"
            ).fetchall()
        }

        additions = {
            "sender_email": "TEXT",
            "email_link": "TEXT",
            "category": "TEXT"
        }

        for name, definition in additions.items():

            if name not in columns:
                con.execute(
                    f"ALTER TABLE scans ADD COLUMN {name} {definition}"
                )

        # Create admin if missing
        admin = con.execute(
            "SELECT id FROM users WHERE username = ?",
            ("admin",)
        ).fetchone()

        if admin is None:

            admin_password = os.environ.get(
                "ADMIN_PASSWORD",
                "Admin@123"
            )

            con.execute("""
                INSERT INTO users
                (username, email, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                "admin",
                "admin@example.com",
                generate_password_hash(admin_password),
                "admin",
                datetime.now().isoformat(timespec="seconds")
            ))


# ==================================================
# USER MODEL
# ==================================================

class User(UserMixin):

    def __init__(self, user_id, username, email, role):

        self.id = user_id
        self.username = username
        self.email = email
        self.role = role
        self.is_admin = role == "admin"


@login_manager.user_loader
def load_user(user_id):

    with db() as con:

        row = con.execute(
            "SELECT * FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()

    if row:

        return User(
            row["id"],
            row["username"],
            row["email"],
            row["role"]
        )

    return None


# ==================================================
# MACHINE LEARNING MODEL
# ==================================================

model = None
vectorizer = None


def ensure_model():

    global model, vectorizer

    if (
        os.path.exists(MODEL_PATH)
        and os.path.exists(VECTORIZER_PATH)
    ):

        try:
            model = joblib.load(MODEL_PATH)
            vectorizer = joblib.load(VECTORIZER_PATH)
            return

        except Exception:
            app.logger.exception("Model loading failed.")

    try:

        from train_model import train

        train()

        model = joblib.load(MODEL_PATH)
        vectorizer = joblib.load(VECTORIZER_PATH)

    except Exception as error:

        app.logger.exception("Model training failed.")

        raise RuntimeError(
            "Model unavailable. Check train_model.py and dataset/spam.csv."
        ) from error


# ==================================================
# URL ANALYSIS
# ==================================================

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
    re.IGNORECASE
)


def url_risk_check(text):

    found_urls = URL_PATTERN.findall(text or "")

    suspicious = []
    reasons = []

    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "cutt.ly"
    }

    risky_words = [
        "login",
        "verify",
        "account",
        "secure",
        "password",
        "bank",
        "wallet",
        "update",
        "payment",
        "confirm"
    ]

    for raw_url in found_urls:

        clean_url = raw_url.rstrip(".,;:!?)]}")

        candidate = clean_url

        if candidate.lower().startswith("www."):
            candidate = "https://" + candidate

        try:
            parsed = urlparse(candidate)
            host = (parsed.hostname or "").lower()
        except ValueError:
            continue

        flags = []

        if not host:
            continue

        if host in shorteners:
            flags.append(
                "URL uses a known link-shortening service."
            )

        if "xn--" in host:
            flags.append(
                "URL uses an internationalized domain."
            )

        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            flags.append(
                "URL uses an IP address instead of a domain."
            )

        if host.count("-") >= 3:
            flags.append(
                "URL domain contains several hyphens."
            )

        if len(host) > 45:
            flags.append(
                "URL has an unusually long domain."
            )

        if any(
            word in parsed.path.lower()
            for word in risky_words
        ):
            flags.append(
                "URL path contains a sensitive account-related word."
            )

        if flags:

            suspicious.append(clean_url)
            reasons.extend(flags)

    return (
        list(dict.fromkeys(suspicious)),
        list(dict.fromkeys(reasons))
    )


# ==================================================
# SENDER ANALYSIS
# ==================================================

def check_sender(sender):

    warnings = []

    sender = (sender or "").strip().lower()

    if not sender:
        return warnings

    pattern = (
        r"[A-Za-z0-9._%+-]+@"
        r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    )

    if not re.fullmatch(pattern, sender):

        warnings.append(
            "Sender email address has an invalid format."
        )

        return warnings

    domain = sender.split("@")[-1]

    if "xn--" in domain:
        warnings.append(
            "Sender uses an internationalized domain."
        )

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", domain):
        warnings.append(
            "Sender uses an IP address as its domain."
        )

    if domain.count("-") >= 3:
        warnings.append(
            "Sender domain contains several hyphens."
        )

    return warnings


# ==================================================
# EMAIL CLASSIFICATION
# ==================================================

def classify_email(text):

    global model, vectorizer

    if model is None or vectorizer is None:
        ensure_model()

    transformed = vectorizer.transform([text])

    prediction = str(
        model.predict(transformed)[0]
    ).lower()

    confidence = 0.0

    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(transformed)[0]

        confidence = float(
            max(probabilities)
        ) * 100

    suspicious, reasons = url_risk_check(text)

    if suspicious:
        risk = "High"

    elif prediction == "spam":
        risk = "Medium"

    else:
        risk = "Low"

    return (
        prediction,
        confidence,
        suspicious,
        reasons,
        risk
    )


# ==================================================
# CATEGORY CLASSIFICATION
# ==================================================

def classify_category(
    prediction,
    warnings,
    suspicious_urls,
    text
):

    lower_text = (text or "").lower()

    phishing_words = [
        "verify your account",
        "confirm your password",
        "share your otp",
        "account suspended",
        "login immediately",
        "update your banking details",
        "click here to verify"
    ]

    scam_words = [
        "you won a prize",
        "claim your reward",
        "lottery winner",
        "pay processing fee",
        "guaranteed money",
        "free gift"
    ]

    if any(word in lower_text for word in phishing_words):
        return "Phishing"

    if any(word in lower_text for word in scam_words):
        return "Scam"

    if suspicious_urls or warnings:
        return "Suspicious"

    if prediction == "spam":
        return "Spam"

    return "Safe"


# ==================================================
# ADMIN ACCESS
# ==================================================

def admin_required(function):

    @wraps(function)
    @login_required
    def wrapper(*args, **kwargs):

        if current_user.role != "admin":
            abort(403)

        return function(*args, **kwargs)

    return wrapper


# ==================================================
# HOME
# ==================================================

@app.route("/")
def home():

    return render_template("index.html")


# ==================================================
# REGISTER
# ==================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not username or not email or not password or not confirm_password:

            flash(
                "Please complete all fields.",
                "error"
            )

        elif not re.fullmatch(
            r"[A-Za-z0-9_.-]{3,30}",
            username
        ):

            flash(
                "Username must be 3-30 characters and use letters, numbers, dots, underscores or hyphens.",
                "error"
            )

        elif not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+",
            email
        ):

            flash(
                "Please enter a valid email address.",
                "error"
            )

        elif password != confirm_password:

            flash(
                "Passwords do not match.",
                "error"
            )

        elif len(password) < 8:

            flash(
                "Password must contain at least 8 characters.",
                "error"
            )

        else:

            try:

                with db() as con:

                    con.execute("""
                        INSERT INTO users
                        (username, email, password_hash, role, created_at)
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        username,
                        email,
                        generate_password_hash(password),
                        "user",
                        datetime.now().isoformat(timespec="seconds")
                    ))

                flash(
                    "Account created successfully. Please sign in.",
                    "success"
                )

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:

                flash(
                    "Username or email already exists.",
                    "error"
                )

    return render_template("register.html")


# ==================================================
# LOGIN
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        identity = request.form.get(
            "identity", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        with db() as con:

            user = con.execute("""
                SELECT *
                FROM users
                WHERE username = ? OR email = ?
            """, (
                identity,
                identity.lower()
            )).fetchone()

        if user and check_password_hash(
            user["password_hash"],
            password
        ):

            login_user(
                User(
                    user["id"],
                    user["username"],
                    user["email"],
                    user["role"]
                )
            )

            return redirect(url_for("dashboard"))

        flash(
            "Invalid username/email or password.",
            "error"
        )

    return render_template("login.html")


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout", methods=["GET", "POST"])
@login_required
def logout():

    logout_user()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(url_for("login"))


# ==================================================
# DASHBOARD
# ==================================================

@app.route("/dashboard")
@login_required
def dashboard():

    with db() as con:

        stats = con.execute("""
            SELECT
                COUNT(*) AS total,

                SUM(
                    CASE
                        WHEN category = 'Spam'
                        OR (
                            category IS NULL
                            AND prediction = 'spam'
                        )
                        THEN 1 ELSE 0
                    END
                ) AS spam,

                SUM(
                    CASE
                        WHEN category = 'Safe'
                        OR (
                            category IS NULL
                            AND prediction = 'ham'
                        )
                        THEN 1 ELSE 0
                    END
                ) AS safe

            FROM scans
            WHERE user_id = ?
        """, (
            current_user.id,
        )).fetchone()

        rows = con.execute("""
            SELECT *
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 10
        """, (
            current_user.id,
        )).fetchall()

    return render_template(
        "dashboard.html",
        stats=stats,
        rows=rows
    )


# ==================================================
# EMAIL SCANNER
# ==================================================

@app.route("/detect", methods=["GET", "POST"])
@login_required
def detect():

    result = None

    sender_email = ""
    subject = ""
    email_content = ""
    email_link = ""

    if request.method == "POST":

        sender_email = request.form.get(
            "sender_email", ""
        ).strip()[:254]

        subject = request.form.get(
            "subject", ""
        ).strip()[:200]

        email_content = request.form.get(
            "content", ""
        ).strip()

        email_link = request.form.get(
            "email_link", ""
        ).strip()[:2000]

        if not email_content:

            flash(
                "Please enter the email message.",
                "error"
            )

        elif len(email_content) > 20000:

            flash(
                "Email message must be under 20,000 characters.",
                "error"
            )

        else:

            try:

                sender_warnings = check_sender(sender_email)

                full_text = (
                    "Sender: " + sender_email +
                    "\nSubject: " + subject +
                    "\nMessage: " + email_content +
                    "\nLink: " + email_link
                )

                (
                    prediction,
                    confidence,
                    suspicious,
                    reasons,
                    risk
                ) = classify_email(full_text)

                extra_urls, extra_reasons = url_risk_check(
                    email_link
                )

                suspicious = list(dict.fromkeys(
                    suspicious + extra_urls
                ))

                warnings = list(dict.fromkeys(
                    sender_warnings +
                    reasons +
                    extra_reasons
                ))

                category = classify_category(
                    prediction,
                    warnings,
                    suspicious,
                    full_text
                )

                if category in (
                    "Phishing",
                    "Scam",
                    "Suspicious"
                ):

                    risk = "High"

                elif category == "Spam" and risk == "Low":

                    risk = "Medium"

                with db() as con:

                    con.execute("""
                        INSERT INTO scans (
                            user_id,
                            subject,
                            content,
                            prediction,
                            confidence,
                            suspicious_urls,
                            risk_level,
                            created_at,
                            sender_email,
                            email_link,
                            category
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        current_user.id,
                        subject,
                        email_content,
                        prediction,
                        confidence,
                        "\n".join(suspicious),
                        risk,
                        datetime.now().isoformat(timespec="seconds"),
                        sender_email,
                        email_link,
                        category
                    ))

                result = {
                    "prediction": prediction,
                    "category": category,
                    "confidence": round(confidence, 1),
                    "suspicious": suspicious,
                    "warnings": warnings,
                    "risk": risk
                }

            except Exception:

                app.logger.exception(
                    "Email detection failed."
                )

                flash(
                    "Analysis failed. Check your model and dataset.",
                    "error"
                )

    return render_template(
        "detect.html",
        result=result,
        sender_email=sender_email,
        subject=subject,
        email_content=email_content,
        email_link=email_link
    )


# ==================================================
# HISTORY
# ==================================================

@app.route("/history")
@login_required
def history():

    with db() as con:

        rows = con.execute("""
            SELECT *
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
        """, (
            current_user.id,
        )).fetchall()

    return render_template(
        "history.html",
        rows=rows
    )


# ==================================================
# PDF REPORT
# ==================================================

@app.route("/report.pdf")
@login_required
def report_pdf():

    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    with db() as con:

        rows = con.execute("""
            SELECT *
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
        """, (
            current_user.id,
        )).fetchall()

    buffer = BytesIO()

    pdf = canvas.Canvas(
        buffer,
        pagesize=A4
    )

    width, height = A4

    y = height - 50

    pdf.setTitle("MailGuard AI Scan Report")

    pdf.setFont("Helvetica-Bold", 18)

    pdf.drawString(
        40,
        y,
        "MailGuard AI - Scan Report"
    )

    y -= 35

    pdf.setFont("Helvetica", 9)

    if not rows:

        pdf.drawString(
            40,
            y,
            "No scan records available."
        )

    for scan in rows:

        lines = [
            "Scan ID: " + str(scan["id"]),
            "Sender: " + str(scan["sender_email"] or "Not provided"),
            "Subject: " + str(scan["subject"] or "No subject"),
            "Category: " + str(scan["category"] or scan["prediction"]),
            "Prediction: " + str(scan["prediction"]),
            "Confidence: " + str(round(scan["confidence"], 1)) + "%",
            "Risk: " + str(scan["risk_level"]),
            "Date: " + str(scan["created_at"]),
            "Message: " + str(scan["content"])[:300],
            "-" * 70
        ]

        for line in lines:

            if y < 55:

                pdf.showPage()

                pdf.setFont("Helvetica", 9)

                y = height - 50

            safe_line = line.encode(
                "latin-1",
                "replace"
            ).decode("latin-1")

            pdf.drawString(
                40,
                y,
                safe_line[:110]
            )

            y -= 15

    pdf.save()

    buffer.seek(0)

    response = make_response(
        buffer.getvalue()
    )

    response.headers["Content-Type"] = "application/pdf"

    response.headers["Content-Disposition"] = (
        "attachment; filename=mailguard-report.pdf"
    )

    return response


# ==================================================
# ADMIN DASHBOARD
# ==================================================

@app.route("/admin")
@admin_required
def admin():

    with db() as con:

        user_count = con.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        scan_count = con.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]

        spam_count = con.execute("""
            SELECT COUNT(*)
            FROM scans
            WHERE prediction = 'spam'
        """).fetchone()[0]

        users = con.execute("""
            SELECT
                users.id,
                users.username,
                users.email,
                users.role,
                users.created_at,
                COUNT(scans.id) AS scans

            FROM users

            LEFT JOIN scans
            ON users.id = scans.user_id

            GROUP BY users.id

            ORDER BY users.id DESC
        """).fetchall()

        recent = con.execute("""
            SELECT
                scans.*,
                users.username

            FROM scans

            JOIN users
            ON users.id = scans.user_id

            ORDER BY scans.id DESC

            LIMIT 20
        """).fetchall()

    return render_template(
        "admin.html",
        user_count=user_count,
        scan_count=scan_count,
        spam_count=spam_count,
        users=users,
        recent=recent
    )


# ==================================================
# ERROR HANDLERS
# ==================================================

@app.errorhandler(403)
def forbidden(error):

    return render_template(
        "error.html",
        error_code=403,
        error_title="Access Denied",
        error_message="You do not have permission to access this page."
    ), 403


@app.errorhandler(404)
def not_found(error):

    return render_template(
        "error.html",
        error_code=404,
        error_title="Page Not Found",
        error_message="The page you requested was not found."
    ), 404


@app.errorhandler(500)
def server_error(error):

    app.logger.exception(
        "Internal server error."
    )

    return render_template(
        "error.html",
        error_code=500,
        error_title="Server Error",
        error_message="Something went wrong. Please try again."
    ), 500


# ==================================================
# INITIALIZE APPLICATION
# ==================================================

init_db()


# ==================================================
# RUN APPLICATION
# ==================================================

if __name__ == "__main__":

    port = int(
        os.environ.get("PORT", 5000)
    )

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )
