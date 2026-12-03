import os
import re
import sqlite3
import textwrap

from io import BytesIO
from datetime import datetime
from functools import wraps
from contextlib import contextmanager
from urllib.parse import urlparse

import joblib

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, make_response
)

from flask_login import (
    LoginManager, UserMixin, login_user,
    login_required, logout_user, current_user
)

from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.security import generate_password_hash, check_password_hash

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


# ==================================================
# 1. PROJECT PATHS
# ==================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_DIR = os.path.join(BASE_DIR, "database")
MODEL_DIR = os.path.join(BASE_DIR, "models")

os.makedirs(DB_DIR, exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)

# SQLite database file
DATABASE_PATH = os.path.join(DB_DIR, "mailguard.db")

MODEL_PATH = os.path.join(
    MODEL_DIR, "spam_model.joblib"
)

VECTORIZER_PATH = os.path.join(
    MODEL_DIR, "vectorizer.joblib"
)


# ==================================================
# 2. FLASK CONFIGURATION
# ==================================================

app = Flask(__name__)

SECRET_KEY = os.environ.get("SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY is missing. Configure it in Render Environment."
    )

IS_RENDER = os.environ.get("RENDER", "").lower() == "true"

app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_NAME="mailguard_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_RENDER,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_PATH="/",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    WTF_CSRF_ENABLED=True,
    WTF_CSRF_TIME_LIMIT=3600,
    WTF_CSRF_CHECK_DEFAULT=True
)

csrf = CSRFProtect()
csrf.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)

login_manager.login_view = "login"
login_manager.login_message = "Please sign in to continue."
login_manager.login_message_category = "error"


# ==================================================
# 3. SQLITE DATABASE CONNECTION
# ==================================================

@contextmanager
def get_db():
    """
    Opens a SQLite connection and automatically commits
    successful operations or rolls back failed operations.
    """

    connection = None

    try:
        connection = sqlite3.connect(
            DATABASE_PATH,
            timeout=30
        )

        # Return rows that can be accessed by column name
        connection.row_factory = sqlite3.Row

        # Enable foreign key checks for this connection
        connection.execute("PRAGMA foreign_keys = ON")

        yield connection

        connection.commit()

    except Exception:
        if connection:
            connection.rollback()
        raise

    finally:
        if connection:
            connection.close()


# ==================================================
# 4. DATABASE INITIALIZATION
# ==================================================

def init_db():

    with get_db() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                sender_email TEXT,
                subject TEXT,
                email_content TEXT NOT NULL DEFAULT '',
                email_link TEXT,
                result TEXT NOT NULL DEFAULT '',
                confidence REAL DEFAULT 0,
                category TEXT,
                scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_user_id
            ON scans(user_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
            ON scans(scanned_at)
        """)

    app.logger.info(
        "SQLite database initialized successfully: %s",
        DATABASE_PATH
    )


# ==================================================
# 5. ADMIN ACCOUNT SETUP
# ==================================================

def create_admin_if_configured():

    username = os.environ.get("ADMIN_USERNAME")
    email = os.environ.get("ADMIN_EMAIL")
    password = os.environ.get("ADMIN_PASSWORD")

    if not username or not email or not password:
        app.logger.info("Admin account is not configured.")
        return

    if len(password) < 8:
        app.logger.warning(
            "Admin password must contain at least 8 characters."
        )
        return

    with get_db() as conn:

        existing = conn.execute(
            """
            SELECT id
            FROM users
            WHERE email = ? OR username = ?
            """,
            (email.lower(), username)
        ).fetchone()

        if existing:

            conn.execute(
                """
                UPDATE users
                SET role = 'admin'
                WHERE id = ?
                """,
                (existing["id"],)
            )

        else:

            conn.execute(
                """
                INSERT INTO users (
                    username,
                    email,
                    password_hash,
                    role,
                    created_at
                )
                VALUES (?, ?, ?, 'admin', ?)
                """,
                (
                    username,
                    email.lower(),
                    generate_password_hash(password),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                )
            )

    app.logger.info("Admin account is ready.")


# ==================================================
# 6. USER MODEL
# ==================================================

class User(UserMixin):

    def __init__(self, user_id, username, email, role):

        self.id = str(user_id)
        self.username = username
        self.email = email
        self.role = role or "user"
        self.is_admin = self.role == "admin"


@login_manager.user_loader
def load_user(user_id):

    try:

        with get_db() as conn:

            row = conn.execute(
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

    except sqlite3.Error:

        app.logger.exception("Could not load user.")

    return None


# ==================================================
# 7. ADMIN ACCESS
# ==================================================

def admin_required(func):

    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):

        if not current_user.is_admin:

            flash(
                "Administrator access required.",
                "error"
            )

            return redirect(url_for("dashboard"))

        return func(*args, **kwargs)

    return wrapper


# ==================================================
# 8. MACHINE LEARNING MODEL
# ==================================================

model = None
vectorizer = None


def load_model():

    global model, vectorizer

    if not os.path.isfile(MODEL_PATH):
        raise FileNotFoundError(
            "spam_model.joblib is missing. "
            "Run python train_model.py."
        )

    if not os.path.isfile(VECTORIZER_PATH):
        raise FileNotFoundError(
            "vectorizer.joblib is missing. "
            "Run python train_model.py."
        )

    loaded_model = joblib.load(MODEL_PATH)
    loaded_vectorizer = joblib.load(VECTORIZER_PATH)

    if not hasattr(loaded_model, "predict"):
        raise ValueError("Invalid spam model file.")

    if not hasattr(loaded_vectorizer, "transform"):
        raise ValueError("Invalid vectorizer file.")

    model = loaded_model
    vectorizer = loaded_vectorizer

    app.logger.info(
        "Machine learning model loaded successfully."
    )


def classify_email(message):

    if model is None or vectorizer is None:
        raise RuntimeError(
            "Machine learning model is not loaded."
        )

    transformed = vectorizer.transform([message])

    prediction = str(
        model.predict(transformed)[0]
    ).strip().lower()

    confidence = 0.0

    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(
            transformed
        )[0]

        confidence = round(
            float(max(probabilities)) * 100,
            2
        )

    if prediction == "spam":

        return {
            "result": "Spam / Suspicious",
            "category": "Spam",
            "confidence": confidence
        }

    return {
        "result": "Not Classified as Spam",
        "category": "Ham",
        "confidence": confidence
    }


# ==================================================
# 9. SENDER EMAIL ANALYSIS
# ==================================================

def analyze_sender(sender):

    reasons = []

    if not sender:
        return reasons

    if not re.match(
        r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
        sender
    ):

        reasons.append(
            "Sender email format appears invalid."
        )

        return reasons

    domain = sender.split("@")[-1].lower()

    temporary_domains = {
        "tempmail.com",
        "mailinator.com",
        "guerrillamail.com"
    }

    if domain in temporary_domains:

        reasons.append(
            "Sender uses a temporary email domain."
        )

    return reasons


# ==================================================
# 10. LINK ANALYSIS
# ==================================================

def analyze_link(link):

    reasons = []

    if not link:
        return reasons

    try:

        parsed = urlparse(link)

        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or not parsed.hostname
        ):

            return [
                "The supplied link has an invalid URL format."
            ]

        if parsed.scheme != "https":

            reasons.append(
                "The supplied link does not use HTTPS."
            )

        hostname = parsed.hostname.lower()

        if re.match(
            r"^\d{1,3}(\.\d{1,3}){3}$",
            hostname
        ):

            reasons.append(
                "The link uses an IP address instead of a domain name."
            )

        suspicious_terms = [
            "verify-account",
            "free-prize",
            "claim-reward",
            "login-secure",
            "account-suspended"
        ]

        for term in suspicious_terms:

            if term in link.lower():

                reasons.append(
                    "Suspicious keyword found in link: " + term
                )

    except ValueError:

        reasons.append(
            "The supplied link could not be analyzed."
        )

    return reasons


# ==================================================
# 11. HOME PAGE
# ==================================================

@app.route("/")
def home():

    return render_template("index.html")


# ==================================================
# 12. REGISTER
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

        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username or not email or not password:

            flash(
                "Please fill in all required fields.",
                "error"
            )

            return redirect(url_for("register"))

        if len(username) < 3:

            flash(
                "Username must contain at least 3 characters.",
                "error"
            )

            return redirect(url_for("register"))

        if len(username) > 50 or len(email) > 254:

            flash(
                "Username or email is too long.",
                "error"
            )

            return redirect(url_for("register"))

        if not re.match(
            r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
            email
        ):

            flash(
                "Enter a valid email address.",
                "error"
            )

            return redirect(url_for("register"))

        if len(password) < 8:

            flash(
                "Password must contain at least 8 characters.",
                "error"
            )

            return redirect(url_for("register"))

        if password != confirm:

            flash(
                "Passwords do not match.",
                "error"
            )

            return redirect(url_for("register"))

        try:

            with get_db() as conn:

                conn.execute(
                    """
                    INSERT INTO users (
                        username,
                        email,
                        password_hash,
                        role,
                        created_at
                    )
                    VALUES (?, ?, ?, 'user', ?)
                    """,
                    (
                        username,
                        email,
                        generate_password_hash(password),
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    )
                )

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

        except sqlite3.Error:

            app.logger.exception(
                "Registration database error."
            )

            flash(
                "Registration failed. Please try again.",
                "error"
            )

    return render_template("register.html")


# ==================================================
# 13. LOGIN
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        identity = request.form.get(
            "identity", ""
        ).strip()

        password = request.form.get("password", "")

        try:

            with get_db() as conn:

                user = conn.execute(
                    """
                    SELECT *
                    FROM users
                    WHERE username = ? OR email = ?
                    """,
                    (
                        identity,
                        identity.lower()
                    )
                ).fetchone()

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

                flash(
                    "Welcome back!",
                    "success"
                )

                return redirect(url_for("dashboard"))

            flash(
                "Invalid username/email or password.",
                "error"
            )

        except sqlite3.Error:

            app.logger.exception(
                "Login database error."
            )

            flash(
                "Login failed. Please try again.",
                "error"
            )

    return render_template("login.html")


# ==================================================
# 14. LOGOUT
# ==================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    logout_user()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(url_for("login"))


# ==================================================
# 15. USER DASHBOARD
# ==================================================

@app.route("/dashboard")
@login_required
def dashboard():

    with get_db() as conn:

        scans = conn.execute(
            """
            SELECT *
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (current_user.id,)
        ).fetchall()

    total = len(scans)

    spam = sum(
        1 for item in scans
        if item["category"] == "Spam"
    )

    return render_template(
        "dashboard.html",
        scans=scans[:5],
        total=total,
        spam=spam,
        safe=total - spam
    )


# ==================================================
# 16. EMAIL DETECTION
# ==================================================

@app.route("/detect", methods=["GET", "POST"])
@login_required
def detect():

    if request.method == "POST":

        sender = request.form.get(
            "sender_email", ""
        ).strip()

        subject = request.form.get(
            "subject", ""
        ).strip()

        content = request.form.get(
            "email_content", ""
        ).strip()

        link = request.form.get(
            "email_link", ""
        ).strip()

        if not content:

            flash(
                "Please enter the email message.",
                "error"
            )

            return redirect(url_for("detect"))

        if len(content) > 50000:

            flash(
                "Email message is too long.",
                "error"
            )

            return redirect(url_for("detect"))

        if (
            len(sender) > 254
            or len(subject) > 500
            or len(link) > 2048
        ):

            flash(
                "One or more fields are too long.",
                "error"
            )

            return redirect(url_for("detect"))

        try:

            analysis = classify_email(content)

            reasons = (
                analyze_sender(sender)
                + analyze_link(link)
            )

            with get_db() as conn:

                cursor = conn.execute(
                    """
                    INSERT INTO scans (
                        user_id,
                        sender_email,
                        subject,
                        email_content,
                        email_link,
                        result,
                        confidence,
                        category,
                        scanned_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        current_user.id,
                        sender,
                        subject,
                        content,
                        link,
                        analysis["result"],
                        analysis["confidence"],
                        analysis["category"],
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    )
                )

                # SQLite provides the new row ID here
                scan_id = cursor.lastrowid

            scan = {
                "id": scan_id,
                "sender_email": sender,
                "subject": subject,
                "email_content": content,
                "email_link": link,
                **analysis,
                "reasons": reasons
            }

            return render_template(
                "detect.html",
                scan=scan
            )

        except Exception:

            app.logger.exception(
                "Email scanning failed."
            )

            flash(
                "Email analysis failed. Check the application logs.",
                "error"
            )

            return redirect(url_for("detect"))

    return render_template("detect.html")


# ==================================================
# 17. SCAN HISTORY
# ==================================================

@app.route("/history")
@login_required
def history():

    with get_db() as conn:

        scans = conn.execute(
            """
            SELECT *
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (current_user.id,)
        ).fetchall()

    return render_template(
        "history.html",
        scans=scans
    )


# ==================================================
# 18. PDF REPORT
# ==================================================

@app.route("/report/<int:scan_id>")
@login_required
def report_pdf(scan_id):

    with get_db() as conn:

        scan = conn.execute(
            """
            SELECT *
            FROM scans
            WHERE id = ? AND user_id = ?
            """,
            (
                scan_id,
                current_user.id
            )
        ).fetchone()

    if not scan:

        flash(
            "Report not found.",
            "error"
        )

        return redirect(url_for("history"))

    buffer = BytesIO()

    pdf = canvas.Canvas(
        buffer,
        pagesize=A4
    )

    width, height = A4
    y = height - 60

    pdf.setTitle(
        "MailGuard AI Security Report"
    )

    pdf.setFont(
        "Helvetica-Bold",
        20
    )

    pdf.drawString(
        50,
        y,
        "MailGuard AI Security Report"
    )

    y -= 45

    pdf.setFont(
        "Helvetica",
        11
    )

    details = [
        ("Report ID", scan["id"]),
        ("Sender", scan["sender_email"] or "Not provided"),
        ("Subject", scan["subject"] or "Not provided"),
        ("Result", scan["result"]),
        ("Category", scan["category"] or "Unknown"),
        ("Confidence", str(scan["confidence"]) + "%"),
        ("Date", scan["scanned_at"])
    ]

    def safe_pdf_text(value):

        return str(value).encode(
            "latin-1",
            "replace"
        ).decode("latin-1")

    for label, value in details:

        if y < 60:

            pdf.showPage()
            y = height - 60

            pdf.setFont(
                "Helvetica",
                11
            )

        pdf.drawString(
            50,
            y,
            safe_pdf_text(f"{label}: {value}")
        )

        y -= 25

    y -= 10

    pdf.setFont(
        "Helvetica-Bold",
        11
    )

    pdf.drawString(
        50,
        y,
        "Email message:"
    )

    y -= 25

    pdf.setFont(
        "Helvetica",
        9
    )

    message = safe_pdf_text(
        scan["email_content"] or ""
    )

    for paragraph in message.splitlines():

        lines = textwrap.wrap(
            paragraph,
            width=95
        ) or [""]

        for line in lines:

            if y < 50:

                pdf.showPage()
                y = height - 50

                pdf.setFont(
                    "Helvetica",
                    9
                )

            pdf.drawString(
                50,
                y,
                line
            )

            y -= 14

    pdf.save()

    buffer.seek(0)

    response = make_response(
        buffer.getvalue()
    )

    response.headers["Content-Type"] = "application/pdf"

    response.headers["Content-Disposition"] = (
        f"attachment; filename=mailguard-report-{scan_id}.pdf"
    )

    return response


# ==================================================
# 19. ADMIN DASHBOARD
# ==================================================

@app.route("/admin")
@admin_required
def admin():

    with get_db() as conn:

        total_users = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        total_scans = conn.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]

        spam_scans = conn.execute(
            """
            SELECT COUNT(*)
            FROM scans
            WHERE category = 'Spam'
            """
        ).fetchone()[0]

        users = conn.execute(
            """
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
            """
        ).fetchall()

        recent_scans = conn.execute(
            """
            SELECT
                scans.*,
                users.username,
                scans.category AS prediction,
                CASE
                    WHEN scans.category = 'Spam' THEN 'High'
                    WHEN scans.category = 'Ham' THEN 'Low'
                    ELSE 'Unknown'
                END AS risk_level,
                scans.scanned_at AS created_at
            FROM scans
            JOIN users
                ON scans.user_id = users.id
            ORDER BY scans.id DESC
            LIMIT 20
            """
        ).fetchall()

    return render_template(
        "admin.html",
        user_count=total_users,
        scan_count=total_scans,
        spam_count=spam_scans,
        users=users,
        recent=recent_scans,
        total_users=total_users,
        total_scans=total_scans,
        spam_scans=spam_scans,
        recent_scans=recent_scans
    )


# ==================================================
# 20. CSRF ERROR HANDLER
# ==================================================

@app.errorhandler(CSRFError)
def handle_csrf_error(error):

    token_present = bool(
        request.form.get("csrf_token")
        or request.headers.get("X-CSRFToken")
        or request.headers.get("X-CSRF-Token")
    )

    cookie_present = bool(
        request.cookies.get(
            app.config["SESSION_COOKIE_NAME"]
        )
    )

    app.logger.warning(
        "CSRF validation failed: %s | Method: %s | "
        "Path: %s | Form token present: %s | "
        "Session cookie present: %s",
        error.description,
        request.method,
        request.path,
        token_present,
        cookie_present
    )

    diagnostic = (
        f"Reason: {error.description}. "
        f"Form token present: {token_present}. "
        f"Session cookie present: {cookie_present}."
    )

    return render_template(
        "error.html",
        error=diagnostic
    ), 400


# ==================================================
# 21. OTHER ERROR HANDLERS
# ==================================================

@app.errorhandler(403)
def forbidden(error):

    return render_template(
        "error.html",
        error="Access denied."
    ), 403


@app.errorhandler(404)
def not_found(error):

    return render_template(
        "error.html",
        error="Page not found."
    ), 404


@app.errorhandler(500)
def server_error(error):

    app.logger.error(
        "Internal server error: %s",
        error
    )

    return render_template(
        "error.html",
        error="An internal server error occurred."
    ), 500


# ==================================================
# 22. APPLICATION STARTUP
# ==================================================

try:

    init_db()
    create_admin_if_configured()

except Exception:

    app.logger.exception(
        "SQLite database startup failed."
    )

    raise


try:

    load_model()

except Exception:

    model = None
    vectorizer = None

    app.logger.exception(
        "Machine learning model could not be loaded. "
        "Check that both model files exist."
    )


# ==================================================
# 23. RUN APPLICATION
# ==================================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
