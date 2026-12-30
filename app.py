
from flask import Flask, render_template, request
import sqlite3
import os
import joblib
from datetime import datetime

from utils.url_features import extract_features
from utils.email_scanner import scan_email
from utils.qr_scanner import generate_qr
from utils.pdf_report import create_report


app = Flask(__name__)

DB = "database/history.db"
MODEL_PATH = "model/phishing_model.pkl"


# ---------- Database ----------
def init_db():

    os.makedirs("database", exist_ok=True)

    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            result TEXT,
            score INTEGER,
            time TEXT
        )
    """)

    conn.commit()
    conn.close()


# ---------- Load ML Model ----------
model = None

if os.path.exists(MODEL_PATH):

    try:
        model = joblib.load(MODEL_PATH)
        print("ML Model loaded successfully!")

    except Exception as e:
        print("Warning: ML Model could not be loaded.")
        print("Reason:", e)
        print("Using fallback URL detection.")
        model = None

else:
    print("ML Model file not found.")
    print("Using fallback URL detection.")


# ---------- Prediction ----------
def predict_url(url):

    if not url or not url.strip():
        return "Invalid", 0

    try:
        features = [extract_features(url)]

        if model is not None:

            pred = model.predict(features)[0]

            if hasattr(model, "predict_proba"):
                prob = model.predict_proba(features)[0][1]
                score = int(prob * 100)
            else:
                score = 70 if pred else 20

        else:
            # Basic fallback detection.
            # This is NOT a trained AI prediction.
            suspicious_words = [
                "login",
                "verify",
                "account",
                "password",
                "secure",
                "update",
                "bank",
                "free",
                "confirm"
            ]

            url_lower = url.lower()

            risk = sum(
                word in url_lower
                for word in suspicious_words
            )

            if len(url) > 60:
                risk += 1

            if risk >= 2:
                pred = 1
                score = min(70 + risk * 5, 95)

            elif risk == 1:
                pred = 1
                score = 60

            else:
                pred = 0
                score = 20

        result = "Phishing" if pred else "Safe"

        return result, score

    except Exception as e:

        print("URL prediction error:", e)

        return "Unable to Scan", 0


# ---------- Home Route ----------
@app.route("/")
def home():

    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    # Recent scans
    cur.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT 5"
    )

    history = cur.fetchall()

    # Total scans
    cur.execute("SELECT COUNT(*) FROM scans")
    total = cur.fetchone()[0]

    # Safe count
    cur.execute(
        "SELECT COUNT(*) FROM scans WHERE result='Safe'"
    )

    safe = cur.fetchone()[0]

    # Phishing count
    cur.execute(
        "SELECT COUNT(*) FROM scans WHERE result='Phishing'"
    )

    phishing = cur.fetchone()[0]

    conn.close()

    return render_template(
        "index.html",
        history=history,
        total=total,
        safe=safe,
        phishing=phishing
    )


# ---------- URL Scan Route ----------
@app.route("/scan", methods=["POST"])
def scan():

    url = request.form.get("url", "").strip()

    if not url:
        return "Please enter a URL.", 400

    result, score = predict_url(url)

    if result == "Invalid" or result == "Unable to Scan":
        return "URL scanning failed. Please check the input and try again.", 400

    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    cur.execute(
        """
        INSERT INTO scans(url, result, score, time)
        VALUES (?, ?, ?, ?)
        """,
        (
            url,
            result,
            score,
            datetime.now().strftime("%d-%m-%Y %H:%M")
        )
    )

    conn.commit()
    conn.close()

    # Generate PDF report
    pdf = create_report(url, result, score)

    return render_template(
        "result.html",
        url=url,
        result=result,
        score=score,
        pdf=pdf
    )


# ---------- Email Scan Route ----------
@app.route("/email_scan", methods=["POST"])
def email_scan():

    email = request.form.get("email", "").strip()

    if not email:
        return "Please enter email content.", 400

    result, score, reasons = scan_email(email)

    return render_template(
        "email_result.html",
        email=email,
        result=result,
        score=score,
        reasons=reasons
    )


# ---------- QR Code Generation Route ----------
@app.route("/qr_generate", methods=["POST"])
def qr_generate():

    url = request.form.get("qr_url", "").strip()

    if not url:
        return "Please enter a URL for QR generation.", 400

    qr_path = generate_qr(url)

    return render_template(
        "qr_result.html",
        url=url,
        qr_image=qr_path
    )


# ---------- Analytics Route ----------
@app.route("/analytics")
def analytics():

    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM scans")
    total = cur.fetchone()[0]

    cur.execute(
        "SELECT COUNT(*) FROM scans WHERE result='Safe'"
    )

    safe = cur.fetchone()[0]

    cur.execute(
        "SELECT COUNT(*) FROM scans WHERE result='Phishing'"
    )

    phishing = cur.fetchone()[0]

    conn.close()

    return render_template(
        "analytics.html",
        total=total,
        safe=safe,
        phishing=phishing
    )


# ---------- Run Application ----------
if __name__ == "__main__":

    init_db()

    print("\n===================================")
    print("       PHISHSHIELD AI")
    print("===================================")

    if model is not None:
        print("Machine Learning: Enabled")
    else:
        print("Machine Learning: Unavailable")
        print("Fallback detection: Enabled")

    print("Starting Flask server...")

    app.run(debug=True)
