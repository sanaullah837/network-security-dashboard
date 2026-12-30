"""Detection rules ki settings. Thresholds yahan se badle ja sakte hain."""

# Time windows (minutes mein)
LOGIN_WINDOW_MINUTES = 5
SCAN_WINDOW_MINUTES = 1

# Baar baar failed logins
FAILED_LOGIN_LOW = 3
FAILED_LOGIN_MEDIUM = 5
FAILED_LOGIN_HIGH = 10

# Itne failures ke baad kamyab login = High
FAILS_BEFORE_SUCCESS = 5

# Port scan (alag ports)
PORT_SCAN_MEDIUM = 5
PORT_SCAN_HIGH = 10

# Host sweep (alag computers)
HOST_SWEEP_MEDIUM = 5
HOST_SWEEP_HIGH = 10