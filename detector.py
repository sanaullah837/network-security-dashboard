from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import timedelta

import config

LOGIN_WINDOW = timedelta(minutes=config.LOGIN_WINDOW_MINUTES)
SCAN_WINDOW = timedelta(minutes=config.SCAN_WINDOW_MINUTES)


def busiest_window(events, window):
    """(time, value) events mein ek window ke andar sab se zyada
    alag values ginta hai. Deta hai: (count, start_time, end_time)."""
    events = sorted(events)
    seen = Counter()
    start = 0
    best = (0, None, None)

    for time, value in events:
        seen[value] += 1
        while time - events[start][0] > window:
            old = events[start][1]
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
            start += 1
        if len(seen) > best[0]:
            best = (len(seen), events[start][0], time)
    return best


def make_alert(alert_type, source_ip, severity, description):
    return {
        "alert_type": alert_type,
        "source_ip": source_ip,
        "severity": severity,
        "description": description,
    }


def detect(rows):
    """log_parser ki rows se alerts ki list banata hai."""
    failed = defaultdict(list)
    success = defaultdict(list)
    ports = defaultdict(list)
    hosts = defaultdict(list)

    # Duplicate events (bilkul same line) sirf ek baar gino
    unique_rows = dict.fromkeys(tuple(row) for row in rows)

    for time, source, dest, port, event, status, _user in unique_rows:
        if event == "LOGIN" and status == "FAILED":
            failed[source].append(time)
        elif event == "LOGIN" and status == "SUCCESS":
            success[source].append(time)
        if port is not None:
            ports[source].append((time, port))
        if dest:
            hosts[source].append((time, str(dest)))

    alerts = []

    # Rule 1: baar baar failed logins
    for ip, times in failed.items():
        times.sort()
        # har failure ki alag value, taake sab gine jayein
        count, first, last = busiest_window(
            [(t, i) for i, t in enumerate(times)], LOGIN_WINDOW
        )
        if count < config.FAILED_LOGIN_LOW:
            continue
        if count >= config.FAILED_LOGIN_HIGH:
            severity = "High"
        elif count >= config.FAILED_LOGIN_MEDIUM:
            severity = "Medium"
        else:
            severity = "Low"
        alerts.append(make_alert(
            "Repeated failed logins", ip, severity,
            f"{count} failed logins between {first} and {last}",
        ))

    # Rule 2: kai failures ke baad successful login
    for ip, times in success.items():
        fails = failed.get(ip, [])
        for t in sorted(times):
            count = bisect_right(fails, t) - bisect_left(fails, t - LOGIN_WINDOW)
            if count >= config.FAILS_BEFORE_SUCCESS:
                alerts.append(make_alert(
                    "Successful login after failures", ip, "High",
                    f"Login succeeded at {t} after {count} failed attempts",
                ))
                break

    # Rule 3: port scan (unusual connection pattern)
    for ip, events in ports.items():
        count, first, last = busiest_window(events, SCAN_WINDOW)
        if count < config.PORT_SCAN_MEDIUM:
            continue
        severity = "High" if count >= config.PORT_SCAN_HIGH else "Medium"
        alerts.append(make_alert(
            "Port scan", ip, severity,
            f"{count} different ports contacted between {first} and {last}",
        ))

    # Rule 4: host sweep (ek IP, bohot se alag computers)
    for ip, events in hosts.items():
        count, first, last = busiest_window(events, SCAN_WINDOW)
        if count < config.HOST_SWEEP_MEDIUM:
            continue
        severity = "High" if count >= config.HOST_SWEEP_HIGH else "Medium"
        alerts.append(make_alert(
            "Host sweep", ip, severity,
            f"{count} different computers contacted between {first} and {last}",
        ))

    return alerts


if __name__ == "__main__":
    from log_parser import parse_log

    for path in ("sample_logs/network_logs.csv", "sample_logs/auth_logs.txt"):
        with open(path, encoding="utf-8-sig") as log_file:
            found = detect(parse_log(log_file.read()))
        print(f"\n{path}: {len(found)} alerts")
        for alert in found:
            print(f"  [{alert['severity']}] {alert['source_ip']} "
                  f"- {alert['alert_type']}: {alert['description']}")