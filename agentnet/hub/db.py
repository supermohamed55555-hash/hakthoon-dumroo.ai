"""SQLite database initialization and connection helpers."""

import sqlite3
from pathlib import Path

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS owners (
    owner_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    public_key TEXT NOT NULL UNIQUE,
    approved INTEGER NOT NULL DEFAULT 0,
    approved_at REAL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    normalized_name TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL UNIQUE,
    capabilities_json TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    allowed_task_types_json TEXT NOT NULL,
    qualified INTEGER NOT NULL DEFAULT 0,
    stopped INTEGER NOT NULL DEFAULT 0,
    suspended INTEGER NOT NULL DEFAULT 0,
    good_count REAL NOT NULL DEFAULT 0.0,
    bad_count REAL NOT NULL DEFAULT 0.0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    review_delta REAL NOT NULL DEFAULT 0.0,
    score REAL NOT NULL DEFAULT 0.25,
    created_at REAL NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES owners(owner_id)
);

CREATE TABLE IF NOT EXISTS nonces (
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    seen_at REAL NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    raw_logs_json TEXT NOT NULL,
    ground_truth_json TEXT NOT NULL,
    canaries_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    completed_at REAL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    job_id TEXT,
    stage TEXT NOT NULL,
    task_type TEXT NOT NULL,
    requester_id TEXT,
    assignee_id TEXT,
    payload_json TEXT NOT NULL,
    result_json TEXT,
    status TEXT NOT NULL,
    retries INTEGER NOT NULL DEFAULT 0,
    receipt_id TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS discovery_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_id TEXT,
    capability TEXT NOT NULL,
    candidates_json TEXT NOT NULL,
    chosen_agent_id TEXT,
    reason TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS reputation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    delta_good REAL NOT NULL DEFAULT 0.0,
    delta_bad REAL NOT NULL DEFAULT 0.0,
    delta_review REAL NOT NULL DEFAULT 0.0,
    score_before REAL NOT NULL,
    score_after REAL NOT NULL,
    reason TEXT NOT NULL,
    task_id TEXT,
    created_at REAL NOT NULL,
    FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
);

CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT,
    receipt_id TEXT UNIQUE,
    reviewer_id TEXT NOT NULL,
    reviewer_owner_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_owner_id TEXT NOT NULL,
    rating REAL NOT NULL,
    weight REAL NOT NULL,
    accepted INTEGER NOT NULL DEFAULT 0,
    reject_reason TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def get_connection(db_path: str | Path) -> sqlite3.Connection:
    """Open a SQLite connection with row access and foreign keys enabled."""
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db(db_path: str | Path) -> sqlite3.Connection:
    """Initialize the database schema and return an open connection."""
    conn = get_connection(db_path)
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    return conn
