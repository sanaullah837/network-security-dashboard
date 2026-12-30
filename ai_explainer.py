import json
import os
import urllib.error
import urllib.request

from dotenv import load_dotenv

load_dotenv()

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
API_URL = "https://generativelanguage.googleapis.com/v1beta/models/"


def explain_alert(alert_type, source_ip, severity, description):
    """Gemini se poochta hai ke ye activity flag kyun hui."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY set nahi hai")

    prompt = (
        "You are a security analyst. In 3 to 4 short sentences of plain "
        "English, explain to a beginner why this activity was flagged as "
        "suspicious. Use only the facts given. Mention one possible harmless "
        "cause. Do not use markdown.\n"
        f"Alert type: {alert_type}\n"
        f"Source IP: {source_ip}\n"
        f"Severity: {severity}\n"
        f"Evidence: {description}"
    )
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]})
    request = urllib.request.Request(
        f"{API_URL}{MODEL}:generateContent",
        data=body.encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.load(response)
        parts = data["candidates"][0]["content"]["parts"]
        text = "".join(
            p.get("text", "") for p in parts if not p.get("thought")
        ).strip()
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Gemini error {error.code}") from error
    except (OSError, ValueError, KeyError, IndexError) as error:
        raise RuntimeError("Gemini se jawab nahi mila") from error

    if not text:
        raise RuntimeError("Gemini ne khali jawab diya")
    return text


if __name__ == "__main__":
    print(explain_alert(
        "Port scan", "198.51.100.23", "High",
        "10 different ports contacted within 9 seconds",
    ))