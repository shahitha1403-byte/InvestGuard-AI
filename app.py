from flask import Flask, render_template, request, jsonify, Response
from database import (
    init_db,
    save_scan,
    get_scans,
    get_summary
)

import re
import json
import csv
import io
from urllib.parse import urlparse

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

init_db()


# -----------------------------
# URL DETECTION
# -----------------------------

def detect_urls(message):

    warnings = []

    urls = re.findall(
        r'https?://[^\s]+|www\.[^\s]+',
        message,
        re.IGNORECASE
    )

    for url in urls:

        if url.lower().startswith("www."):
            url = "http://" + url

        try:
            parsed = urlparse(url)
            host = parsed.hostname or ""

            if parsed.scheme == "http":
                warnings.append("Insecure HTTP Link")

            shorteners = [
                "bit.ly",
                "tinyurl.com",
                "t.co",
                "cutt.ly"
            ]

            if host.lower() in shorteners:
                warnings.append("URL Shortener Detected")

            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
                warnings.append("IP-Based URL Detected")

        except ValueError:
            warnings.append("Unusual URL Format")

    if urls:
        warnings.append("External Link Present")

    return warnings


# -----------------------------
# INVESTMENT RISK ANALYSIS
# -----------------------------

def analyze(message):

    score = 0
    warnings = []

    text = message.lower()

    # Guaranteed profit
    if "guaranteed" in text and (
        "profit" in text or "return" in text
    ):
        score += 25
        warnings.append("Guaranteed Returns")

    # Unrealistic profit
    profit_words = [
        "double your money",
        "30% profit",
        "50% return",
        "high returns",
        "huge profit"
    ]

    if any(word in text for word in profit_words):
        score += 20
        warnings.append("Unrealistic Profit Claims")

    # Urgency
    urgency_words = [
        "hurry",
        "limited time",
        "act now",
        "last chance",
        "immediately"
    ]

    if any(word in text for word in urgency_words):
        score += 15
        warnings.append("Urgency Pressure")

    # Personal information
    credential_words = [
        "otp",
        "password",
        "share your pin",
        "bank details",
        "share pin"
    ]

    if any(word in text for word in credential_words):
        score += 30
        warnings.append("Sensitive Information Request")

    # Payment requests
    payment_words = [
        "send money",
        "transfer immediately",
        "transfer money immediately",
        "personal account",
        "upi payment"
    ]

    if any(word in text for word in payment_words):
        score += 20
        warnings.append("Direct Payment Request")

    # Private groups
    group_words = [
        "telegram group",
        "whatsapp group",
        "private investment group"
    ]

    if any(word in text for word in group_words):
        score += 10
        warnings.append("Private Group Solicitation")

    # URL warnings
    url_warnings = detect_urls(message)

    for warning in url_warnings:

        if warning not in warnings:

            warnings.append(warning)

            if warning == "IP-Based URL Detected":
                score += 20

            elif warning == "URL Shortener Detected":
                score += 15

            elif warning == "Insecure HTTP Link":
                score += 10

    score = min(score, 100)

    # Risk classification
    if score >= 50:

        risk = "HIGH"

        recommendation = (
            "High risk detected. Avoid transferring money. "
            "Never share OTP, passwords or banking details. "
            "Verify the offer independently."
        )

    elif score >= 20:

        risk = "MEDIUM"

        recommendation = (
            "Exercise caution. Verify the company, "
            "registration details and investment conditions."
        )

    else:

        risk = "LOW"

        recommendation = (
            "No configured warning patterns were detected. "
            "This does not guarantee that the investment is safe."
        )

    if not warnings:
        warnings.append(
            "No configured warning patterns detected."
        )

    return score, risk, warnings, recommendation


# -----------------------------
# SECURITY HEADERS
# -----------------------------

@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    return response


# -----------------------------
# HOME
# -----------------------------

@app.route("/")
def home():

    return render_template("index.html")


# -----------------------------
# SCAN
# -----------------------------

@app.route("/scan", methods=["POST"])
def scan():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):

        return jsonify({
            "error": "Invalid request format."
        }), 400

    message = data.get("message", "")

    if not isinstance(message, str):

        return jsonify({
            "error": "Message must be text."
        }), 400

    message = message.strip()

    if not message:

        return jsonify({
            "error": "Please enter an investment message."
        }), 400

    if len(message) > 10000:

        return jsonify({
            "error": "Maximum 10,000 characters allowed."
        }), 400

    score, risk, warnings, recommendation = analyze(message)

    save_scan(
        message,
        score,
        risk,
        warnings,
        recommendation
    )

    return jsonify({

        "score": score,
        "risk": risk,
        "warnings": warnings,
        "recommendation": recommendation,

        "disclaimer": (
            "This is a rule-based preliminary risk assessment. "
            "It does not guarantee scam detection."
        )

    })


# -----------------------------
# HISTORY
# -----------------------------

@app.route("/history")
def history():

    records = get_scans()

    for record in records:

        try:

            record["warnings"] = json.loads(
                record.get("warnings") or "[]"
            )

        except (ValueError, TypeError):

            record["warnings"] = []

    return jsonify(records)


# -----------------------------
# SUMMARY
# -----------------------------

@app.route("/summary")
def summary():

    return jsonify(get_summary())


# -----------------------------
# CSV DOWNLOAD
# -----------------------------

@app.route("/download-report")
def download_report():

    records = get_scans()

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "ID",
        "Investment Message",
        "Risk Score",
        "Risk Level",
        "Warnings",
        "Recommendation",
        "Date"
    ])

    for record in records:

        writer.writerow([
            record["id"],
            record["message"],
            record["score"],
            record["risk"],
            record["warnings"],
            record["recommendation"],
            record["created_at"]
        ])

    csv_data = "\ufeff" + output.getvalue()

    return Response(
        csv_data,
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition":
            "attachment; filename=InvestGuard_Report.csv"
        }
    )


# -----------------------------
# ERROR HANDLING
# -----------------------------

@app.errorhandler(413)
def request_too_large(error):

    return jsonify({
        "error": "Request too large."
    }), 413


# -----------------------------
# RUN
# -----------------------------

if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )