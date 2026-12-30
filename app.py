import os
import re
from collections import Counter

from flask import Flask, redirect, render_template, request, url_for
from psycopg2.extras import RealDictCursor, execute_values

from ai_explainer import explain_alert
from db import get_connection
from detector import detect
from log_parser import parse_log
from recommendations import recommend

app = Flask(__name__, static_folder="public/static")
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 * 1024


def is_new_alert(cur, alert):
    """True agar ye alert history mein pehle se nahi hai."""
    cur.execute(
        """
        SELECT 1 FROM alerts
        WHERE alert_type = %s AND source_ip = %s AND description = %s
        LIMIT 1
        """,
        (alert["alert_type"], alert["source_ip"], alert["description"]),
    )
    return cur.fetchone() is None


def save_upload(filename, rows, alerts):
    """Upload, entries aur alerts ek hi transaction mein save karta hai."""
    conn = get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO uploads (filename) VALUES (%s) RETURNING id",
                (filename,),
            )
            upload_id = cur.fetchone()[0]
            execute_values(
                cur,
                """
                INSERT INTO log_entries (upload_id, log_time, source_ip,
                    destination_ip, destination_port, event_type,
                    status, username)
                VALUES %s
                """,
                [(upload_id, *row) for row in rows],
            )
            new_alerts = [a for a in alerts if is_new_alert(cur, a)]
            if new_alerts:
                execute_values(
                    cur,
                    """
                    INSERT INTO alerts (upload_id, alert_type, source_ip,
                        severity, description, recommendation)
                    VALUES %s
                    """,
                    [
                        (upload_id, a["alert_type"], a["source_ip"],
                         a["severity"], a["description"],
                         recommend(a["alert_type"]))
                        for a in new_alerts
                    ],
                )
        return upload_id
    finally:
        conn.close()


def load_dashboard(upload_id=None):
    """Alert history aur (agar ho) taza upload ka summary deta hai."""
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT a.id, a.alert_type, host(a.source_ip) AS source_ip,
                       a.severity, a.description, a.recommendation,
                       a.ai_explanation,
                       a.created_at AT TIME ZONE 'Asia/Karachi' AS detected_at,
                       u.filename
                FROM alerts a
                JOIN uploads u ON u.id = a.upload_id
                ORDER BY a.created_at DESC,
                         CASE a.severity WHEN 'High' THEN 1
                              WHEN 'Medium' THEN 2 ELSE 3 END
                """
            )
            alerts = cur.fetchall()

            upload = None
            if upload_id:
                cur.execute(
                    """
                    SELECT u.filename,
                        (SELECT COUNT(*) FROM log_entries
                         WHERE upload_id = u.id) AS entries,
                        (SELECT COUNT(*) FROM alerts
                         WHERE upload_id = u.id) AS alerts
                    FROM uploads u
                    WHERE u.id = %s
                    """,
                    (upload_id,),
                )
                upload = cur.fetchone()
    finally:
        conn.close()

    for alert in alerts:
        parts = re.split(r"\s*\d\.\s+", alert["recommendation"])
        alert["steps"] = [part for part in parts if part]
    return alerts, upload


def get_alert(alert_id):
    """Ek alert database se laata hai."""
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """
                SELECT alert_type, host(source_ip) AS source_ip,
                       severity, description, ai_explanation
                FROM alerts
                WHERE id = %s
                """,
                (alert_id,),
            )
            return cur.fetchone()
    finally:
        conn.close()


def save_explanation(alert_id, text):
    """AI explanation ko alert ke saath save karta hai."""
    conn = get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE alerts SET ai_explanation = %s WHERE id = %s",
                (text, alert_id),
            )
    finally:
        conn.close()


def render_page(upload_id=None, error=None, code=200):
    alerts, upload = load_dashboard(upload_id)
    counts = Counter(alert["severity"] for alert in alerts)
    return render_template(
        "index.html", alerts=alerts, counts=counts,
        upload=upload, error=error,
    ), code


@app.route("/")
def home():
    return render_page(request.args.get("uploaded", type=int))


@app.route("/upload", methods=["POST"])
def upload_file():
    file = request.files.get("log_file")
    if not file or not file.filename:
        return render_page(error="Pehle file select karein", code=400)

    filename = os.path.basename(file.filename)
    if not filename.lower().endswith((".csv", ".txt")):
        return render_page(error="Sirf CSV ya TXT file upload karein",
                           code=400)

    try:
        rows = parse_log(file.read().decode("utf-8-sig"))
    except UnicodeDecodeError:
        return render_page(error="File UTF-8 text nahi hai", code=400)
    except ValueError as error:
        return render_page(error=str(error), code=400)

    upload_id = save_upload(filename, rows, detect(rows))
    return redirect(url_for("home", uploaded=upload_id))


@app.route("/explain/<int:alert_id>", methods=["POST"])
def explain(alert_id):
    alert = get_alert(alert_id)
    if not alert:
        return render_page(error="Alert nahi mila", code=404)

    if not alert["ai_explanation"]:
        try:
            text = explain_alert(
                alert["alert_type"], alert["source_ip"],
                alert["severity"], alert["description"],
            )
        except RuntimeError as error:
            return render_page(error=str(error), code=502)
        save_explanation(alert_id, text)

    return redirect(url_for("home", _anchor=f"alert-{alert_id}"))


@app.errorhandler(413)
def file_too_large(_error):
    return render_page(error="File 4 MB se bari hai", code=413)


if __name__ == "__main__":
    app.run(debug=True)