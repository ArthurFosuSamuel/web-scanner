"""
db.py — SQLite persistence for remediation tracking.

Two tables:
  scans   — one row per scan run (summary counts, timestamp)
  issues  — one row per (target, finding_key), the *tracked* vulnerability.
            Re-running a scan updates existing issues instead of duplicating
            them, auto-resolves issues that no longer reproduce, and lets you
            manually mark something as ignored/accepted risk.
"""

import sqlite3
import datetime
from pathlib import Path

DB_PATH = Path(__file__).parent / "audit.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    high INTEGER DEFAULT 0,
    medium INTEGER DEFAULT 0,
    low INTEGER DEFAULT 0,
    info INTEGER DEFAULT 0,
    passed INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS issues (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail TEXT,
    remediation TEXT,
    status TEXT NOT NULL DEFAULT 'open',   -- open | resolved | ignored
    note TEXT DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    UNIQUE(target, finding_key)
);
"""


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_conn()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def now():
    return datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z"


def record_scan(target: str, findings):
    """
    Upsert findings into the issues table and record a scan summary.
    Returns dict with counts of new / reopened / resolved / unchanged issues.
    """
    conn = get_conn()
    ts = now()

    actionable = [f for f in findings if f.severity in ("high", "medium", "low")]
    actionable_keys = {f.id for f in actionable}

    counts = {"new": 0, "reopened": 0, "resolved": 0, "unchanged": 0, "ignored_seen": 0}

    # Currently-open issues for this target, before this scan
    open_before = {
        row["finding_key"]
        for row in conn.execute(
            "SELECT finding_key FROM issues WHERE target=? AND status='open'", (target,)
        )
    }

    for f in actionable:
        existing = conn.execute(
            "SELECT * FROM issues WHERE target=? AND finding_key=?", (target, f.id)
        ).fetchone()

        if existing is None:
            conn.execute(
                """INSERT INTO issues
                   (target, finding_key, title, severity, detail, remediation,
                    status, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)""",
                (target, f.id, f.title, f.severity, f.detail, f.remediation, ts, ts),
            )
            counts["new"] += 1
        elif existing["status"] == "resolved":
            conn.execute(
                """UPDATE issues SET title=?, severity=?, detail=?, remediation=?,
                   status='open', last_seen=?, resolved_at=NULL WHERE id=?""",
                (f.title, f.severity, f.detail, f.remediation, ts, existing["id"]),
            )
            counts["reopened"] += 1
        elif existing["status"] == "ignored":
            conn.execute(
                "UPDATE issues SET detail=?, severity=?, last_seen=? WHERE id=?",
                (f.detail, f.severity, ts, existing["id"]),
            )
            counts["ignored_seen"] += 1
        else:  # still open
            conn.execute(
                "UPDATE issues SET title=?, detail=?, severity=?, remediation=?, last_seen=? WHERE id=?",
                (f.title, f.detail, f.severity, f.remediation, ts, existing["id"]),
            )
            counts["unchanged"] += 1

    # Anything that WAS open but isn't reproducing anymore -> auto-resolve
    now_fixed = open_before - actionable_keys
    for key in now_fixed:
        conn.execute(
            "UPDATE issues SET status='resolved', resolved_at=?, last_seen=? WHERE target=? AND finding_key=? AND status='open'",
            (ts, ts, target, key),
        )
        counts["resolved"] += 1

    sev_counts = {"high": 0, "medium": 0, "low": 0, "info": 0, "pass": 0}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    conn.execute(
        """INSERT INTO scans (target, scanned_at, high, medium, low, info, passed)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (target, ts, sev_counts["high"], sev_counts["medium"], sev_counts["low"],
         sev_counts["info"], sev_counts["pass"]),
    )

    conn.commit()
    conn.close()
    return counts


def list_issues(target=None, status=None):
    conn = get_conn()
    query = "SELECT * FROM issues WHERE 1=1"
    params = []
    if target:
        query += " AND target=?"
        params.append(target)
    if status:
        query += " AND status=?"
        params.append(status)
    query += """ ORDER BY
        CASE status WHEN 'open' THEN 0 WHEN 'ignored' THEN 1 ELSE 2 END,
        CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
        last_seen DESC
    """
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return rows


def list_targets():
    conn = get_conn()
    rows = conn.execute("SELECT DISTINCT target FROM issues ORDER BY target").fetchall()
    conn.close()
    return [r["target"] for r in rows]


def list_scans(limit=25):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY scanned_at DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return rows


def get_issue(issue_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM issues WHERE id=?", (issue_id,)).fetchone()
    conn.close()
    return row


def set_issue_status(issue_id, status, note=None):
    assert status in ("open", "resolved", "ignored")
    conn = get_conn()
    ts = now()
    if status == "resolved":
        conn.execute(
            "UPDATE issues SET status=?, resolved_at=?, note=COALESCE(?, note) WHERE id=?",
            (status, ts, note, issue_id),
        )
    else:
        conn.execute(
            "UPDATE issues SET status=?, resolved_at=NULL, note=COALESCE(?, note) WHERE id=?",
            (status, note, issue_id),
        )
    conn.commit()
    conn.close()


def counts_by_target():
    conn = get_conn()
    rows = conn.execute(
        """SELECT target,
                  SUM(CASE WHEN status='open' AND severity='high' THEN 1 ELSE 0 END) AS open_high,
                  SUM(CASE WHEN status='open' AND severity='medium' THEN 1 ELSE 0 END) AS open_medium,
                  SUM(CASE WHEN status='open' AND severity='low' THEN 1 ELSE 0 END) AS open_low,
                  SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END) AS resolved,
                  SUM(CASE WHEN status='ignored' THEN 1 ELSE 0 END) AS ignored
           FROM issues GROUP BY target ORDER BY target"""
    ).fetchall()
    conn.close()
    return rows
