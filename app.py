import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_mail import Mail, Message  # ### NEW: Import Mail logic
from werkzeug.security import generate_password_hash, check_password_hash
import random, time

app = Flask(__name__)
app.secret_key = "secret123"
OTP_EXPIRY = 60
DB_NAME = "users.db"

# --- ### NEW: EMAIL CONFIGURATION ---
# IMPORTANT: You must replace these with your actual details
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'aditya.bhatt.036@gmail.com'  # <--- PUT YOUR EMAIL HERE
app.config['MAIL_PASSWORD'] = 'rfri luxd hsvp ilpt'     # <--- PUT YOUR APP PASSWORD HERE (NOT your normal password)
app.config['MAIL_DEFAULT_SENDER'] = 'aditya.bhatt.036@gmail.com'

mail = Mail(app) # ### NEW: Initialize Mail
# ------------------------------------

def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                mfa_enabled BOOLEAN NOT NULL DEFAULT 0
            )
        ''')
        conn.commit()

init_db()

@app.route("/")
def home():
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form["email"].lower().strip()
        password = request.form["password"]
        
        try:
            with sqlite3.connect(DB_NAME) as conn:
                cursor = conn.cursor()
                cursor.execute("INSERT INTO users (email, password_hash, mfa_enabled) VALUES (?, ?, ?)",
                               (email, generate_password_hash(password), False))
                conn.commit()
            print(f"REGISTERED: {email}")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            return "Email already exists!"

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].lower().strip()
        password = request.form["password"]

        with sqlite3.connect(DB_NAME) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
            user = cursor.fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            return "Invalid credentials"

        if user["mfa_enabled"]:
            otp = str(random.randint(100000, 999999))
            session["otp"] = otp
            session["otp_time"] = time.time()
            session["pre_auth_email"] = email
            
            # --- ### NEW: SEND EMAIL INSTEAD OF FLASH ---
            try:
                msg = Message("Your OTP Code", recipients=[email])
                msg.body = f"Your login verification code is: {otp}"
                mail.send(msg)
                print(f"Email sent to {email}")
            except Exception as e:
                print(f"Error sending email: {e}")
                return "Failed to send email. Check console for errors."
            # --------------------------------------------

            return redirect(url_for("mfa"))

        session["user"] = email
        return redirect(url_for("dashboard"))

    return render_template("login.html")

@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    if "pre_auth_email" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        if request.form["otp"] == session["otp"]:
            session["user"] = session.pop("pre_auth_email")
            return redirect(url_for("dashboard"))

    return render_template("mfa.html")

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", email=session["user"])

@app.route("/enable_mfa")
def enable_mfa():
    if "user" not in session:
        return redirect(url_for("login"))

    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET mfa_enabled = 1 WHERE email = ?", (session["user"],))
        conn.commit()

    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)