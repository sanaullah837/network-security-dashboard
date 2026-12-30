import csv
import io
import ipaddress
from datetime import datetime

COLUMNS = [
    "timestamp", "source_ip", "destination_ip", "destination_port",
    "event_type", "status", "username",
]


def parse_row(row):
    """Ek row check karke database ke liye tayar karta hai."""
    values = {key: (row[key] or "").strip() for key in COLUMNS}

    if not values["event_type"] or not values["status"]:
        raise ValueError("event_type aur status zaroori hain")

    log_time = datetime.strptime(values["timestamp"], "%Y-%m-%d %H:%M:%S")
    source_ip = str(ipaddress.ip_address(values["source_ip"]))

    destination_ip = None
    if values["destination_ip"]:
        destination_ip = str(ipaddress.ip_address(values["destination_ip"]))

    port = None
    if values["destination_port"]:
        port = int(values["destination_port"])
        if not 0 <= port <= 65535:
            raise ValueError("port 0 se 65535 ke darmiyan hona chahiye")

    return (
        log_time, source_ip, destination_ip, port,
        values["event_type"].upper(), values["status"].upper(),
        values["username"] or None,
    )


def parse_log(text):
    """Poori CSV/TXT file parh kar rows ki list deta hai."""
    reader = csv.DictReader(io.StringIO(text))
    missing = set(COLUMNS) - set(reader.fieldnames or [])
    if missing:
        raise ValueError("Ye columns nahi mile: " + ", ".join(sorted(missing)))

    rows = []
    for row in reader:
        try:
            rows.append(parse_row(row))
        except ValueError as error:
            raise ValueError(f"Line {reader.line_num}: {error}")

    if not rows:
        raise ValueError("File mein koi log entry nahi hai")
    return rows