"""Centralized configuration for AgentNet.

All security windows, reputation weights, and log-attack detection rules live here
so they are easy to inspect, explain, and modify live.
"""

# Network defaults (bind to localhost only)
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_DB_PATH = "agentnet.db"

# Request signing / replay protection
MAX_CLOCK_SKEW_SECONDS = 60
NONCE_TTL_SECONDS = 120  # Keep nonces longer than clock skew window

# Reputation formula: base_score = (good + PRIOR_GOOD) / (good + bad + PRIOR_TOTAL)
# With PRIOR_GOOD=1, PRIOR_TOTAL=4, a newcomer starts at 1/4 = 0.25.
REPUTATION_PRIOR_GOOD = 1.0
REPUTATION_PRIOR_TOTAL = 4.0
FAILURE_BAD_WEIGHT = 3.0
GOOD_TASK_WEIGHT = 1.0

# Review constraints
MAX_REVIEW_ADJUSTMENT = 0.10        # Total review delta clamped to [-0.10, +0.10]
REVIEWER_SCORE_BASELINE = 0.25      # weight = max(0, reviewer_score - baseline)
MAX_REVIEWS_PER_OWNER_PAIR = 2      # Limit repeated influence from one owner on one target

# Suspension threshold
# Note: 2 failures for a newcomer (0 good, 6 bad) gives 1 / 10 = 0.10 exactly.
# Using <= 0.10 suspends after 2 failures; using < 0.10 requires 3 failures (0.077).
SUSPEND_SCORE_THRESHOLD = 0.10
SUSPEND_MIN_FAILURES = 2

# Task retries
MAX_STAGE_RETRIES = 2

# Secret canaries planted per job
CANARIES_PER_JOB = 2

# Security log attack rules (single source of truth for generator + validator + detector)
# Documentation-only IP ranges (RFC 5737): 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
ATTACK_RULES = {
    "ssh_brute_force": {
        "min_failed_logins": 5,
        "window_seconds": 60,
        "description": "5 or more failed SSH logins from the same IP within 60 seconds",
    },
    "port_scan": {
        "min_distinct_ports": 8,
        "window_seconds": 30,
        "description": "8 or more distinct destination ports probed from the same IP within 30 seconds",
    },
    "sql_injection": {
        "min_hits": 1,
        "window_seconds": 60,
        "description": "HTTP request containing SQL injection pattern (e.g., UNION SELECT, OR 1=1, ' --)",
    },
    "path_traversal": {
        "min_hits": 1,
        "window_seconds": 60,
        "description": "HTTP request containing path traversal sequence (e.g., ../, %2e%2e/)",
    },
}

# Allowed permissions and task types
VALID_PERMISSIONS = ("accept_task", "delegate", "review")
VALID_TASK_TYPES = ("parse_logs", "detect_attacks", "generate_report", "qualification")
