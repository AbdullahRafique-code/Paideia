"""Local Phase-I snapshots of scanner and FSM results."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3


DEFAULT_DB_PATH = Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "share") / "Paideia" / "paideia.sqlite3"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_record_id INTEGER PRIMARY KEY,
    scan_id TEXT,
    scan_timestamp TEXT,
    target_network TEXT,
    scan_json TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id INTEGER PRIMARY KEY,
    scan_record_id INTEGER REFERENCES scans(scan_record_id),
    saved_at TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('offline_sample', 'live')),
    source_label TEXT NOT NULL,
    exit_code INTEGER NOT NULL CHECK (exit_code IN (0, 1, 2)),
    analysis_status TEXT,
    analysis_json TEXT,
    error TEXT,
    diagnostics TEXT NOT NULL
);
"""


@contextmanager
def _connect(db_path):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=2)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(_SCHEMA)
        yield connection


def _text(value):
    return value if isinstance(value, str) and value.strip() else None


def _utc_timestamp(value):
    """Normalize a supplied timestamp for display, leaving missing values null."""
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is not None:
            return timestamp.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        pass
    return None


def _json_text(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def save_run(result, *, source, source_label, db_path=DEFAULT_DB_PATH):
    """Save one attempt and return its local run ID."""
    scan = result.get("scan")
    analysis = result.get("analysis")
    saved_at = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as connection, connection:
        scan_record_id = None
        if isinstance(scan, dict):
            scan_json = _json_text(scan)
            connection.execute(
                """INSERT INTO scans (scan_id, scan_timestamp, target_network, scan_json)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(scan_json) DO NOTHING""",
                (_text(scan.get("scan_id")), _utc_timestamp(scan.get("timestamp")),
                 _text(scan.get("target_network")), scan_json),
            )
            scan_record_id = connection.execute(
                "SELECT scan_record_id FROM scans WHERE scan_json = ?", (scan_json,),
            ).fetchone()["scan_record_id"]

        entry = connection.execute(
            """INSERT INTO analysis_runs
               (scan_record_id, saved_at, source, source_label, exit_code, analysis_status,
                analysis_json, error, diagnostics)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan_record_id, saved_at, source, source_label, result["exit_code"],
             _text(analysis.get("analysis_status")) if analysis is not None else None,
             _json_text(analysis) if analysis is not None else None,
             result.get("error"), result.get("diagnostics") or ""),
        )
        return entry.lastrowid


def list_runs(db_path=DEFAULT_DB_PATH):
    """Return lightweight summaries, newest first."""
    with _connect(db_path) as connection:
        rows = connection.execute(
            """SELECT r.run_id, r.saved_at, r.source, r.source_label, r.exit_code,
                      r.analysis_status, s.scan_id, s.scan_timestamp, s.target_network
               FROM analysis_runs AS r
               LEFT JOIN scans AS s ON s.scan_record_id = r.scan_record_id
               ORDER BY r.run_id DESC"""
        )
        return [dict(row) for row in rows]


def load_run(run_id, db_path=DEFAULT_DB_PATH):
    """Restore a saved run and its original orchestrator result."""
    with _connect(db_path) as connection:
        row = connection.execute(
            """SELECT r.*, s.scan_id, s.scan_timestamp, s.target_network, s.scan_json
               FROM analysis_runs AS r
               LEFT JOIN scans AS s ON s.scan_record_id = r.scan_record_id
               WHERE r.run_id = ?""",
            (run_id,),
        ).fetchone()
    if row is None:
        raise LookupError(f"Saved run {run_id} was not found.")

    saved = dict(row)
    scan_json = saved.pop("scan_json")
    analysis_json = saved.pop("analysis_json")
    scan = json.loads(scan_json) if scan_json is not None else None
    analysis = json.loads(analysis_json) if analysis_json is not None else None
    if ((scan_json is not None and not isinstance(scan, dict))
            or (analysis_json is not None and not isinstance(analysis, dict))):
        raise ValueError(f"Saved run {run_id} has invalid result data.")
    saved["result"] = {
        "scan": scan, "analysis": analysis, "exit_code": saved["exit_code"],
        "error": saved.pop("error"), "diagnostics": saved.pop("diagnostics"),
    }
    return saved
