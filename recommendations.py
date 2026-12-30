RECOMMENDATIONS = {
    "Repeated failed logins": (
        "1. Check which usernames were targeted from this IP. "
        "2. Block the IP if it is not a known user. "
        "3. Turn on account lockout or rate limiting."
    ),
    "Successful login after failures": (
        "1. Treat the account as possibly compromised. "
        "2. Reset its password and end active sessions. "
        "3. Review what was done after the login and enable MFA."
    ),
    "Port scan": (
        "1. Confirm whether this IP is an authorized scanner. "
        "2. If not, block it on the firewall. "
        "3. Close unused ports and check the ports that allowed it."
    ),
    "Host sweep": (
        "1. Confirm whether this IP is an authorized monitoring tool. "
        "2. If not, isolate or block it. "
        "3. Check the contacted computers for unauthorized access."
    ),
}


def recommend(alert_type):
    return RECOMMENDATIONS[alert_type]