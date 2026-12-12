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


def _has_text_fields(record, *fields):
    return isinstance(record, dict) and all(_text(record.get(field)) for field in fields)


def _has_counts(record, *fields):
    return isinstance(record, dict) and all(type(record.get(k)) is int and record[k] >= 0 for k in fields)


def _validate_saved_finding(finding, ports):
    if not _has_text_fields(finding, "title", "rule_id", "scope", "type", "remediation_status"):
        raise ValueError("A saved finding is incomplete.")
    evidence = finding.get("evidence")
    if (not _has_text_fields(evidence, "service") or type(evidence.get("port")) is not int
            or not 0 <= evidence["port"] <= 65535
            or not isinstance(evidence.get("cpe", []), list)
            or not all(isinstance(item, str) for item in evidence.get("cpe", []))):
        raise ValueError("A saved finding has missing or invalid evidence.")
    # Compare with one original observation for this IP, including any optional hints.
    if not any(all(key in port and port[key] == value for key, value in evidence.items()) for port in ports):
        raise ValueError("A saved finding's evidence does not match this host's observations.")


def _validate_saved_device(device, ports):
    if (device.get("identity") not in ("unknown", "cctv_candidate", "conflicting")
            or device.get("analysis_status") not in ("completed", "partial", "insufficient_evidence", "failed")
            or not _has_counts(device, "ports_observed", "ports_evaluated")
            or device["ports_evaluated"] > device["ports_observed"]
            or not isinstance(device.get("findings"), list)):
        raise ValueError("A saved device assessment is incomplete.")
    if device["analysis_status"] == "failed" and (device["findings"] or not _text(device.get("error"))):
        raise ValueError("A failed assessment has inconsistent saved results.")
    for finding in device["findings"]:
        _validate_saved_finding(finding, ports)

    # Older snapshots omit these sections. Validate them only when present.
    identity = device.get("identity_evidence", [])
    if not isinstance(identity, list) or not all(
            _has_text_fields(item, "field", "value") and type(item.get("port")) is int for item in identity):
        raise ValueError("Invalid saved device identification evidence.")
    if "coverage" in device or "rule_results" in device:
        rules = device.get("rule_results")
        coverage = device.get("coverage")
        if (not _has_counts(coverage, "rules_applicable", "rules_evaluated", "rules_matched",
                            "rules_insufficient_evidence")
                or not isinstance(rules, list) or len(rules) != coverage["rules_applicable"]
                or not all(_has_text_fields(rule, "rule_id", "outcome", "reason") for rule in rules)):
            raise ValueError("Invalid saved policy results.")
    if "cve_assessment" in device:
        review = device["cve_assessment"]
        if (not _has_text_fields(review, "status", "reason") or not _has_counts(review, "evaluated", "unresolved")
                or not isinstance(review.get("matches"), list)
                or not all(_has_text_fields(match, "cve_id", "source", "vendor", "model", "firmware_version")
                           for match in review["matches"])):
            raise ValueError("Invalid saved inventory review.")


def _validate_saved_analysis(scan, analysis):
    """Check the saved display contract without rerunning today's policies or catalogue."""
    if not isinstance(scan, dict) or not isinstance(scan.get("discovered_devices"), list):
        raise ValueError("The original scan is missing device records.")
    if "scan_id" in analysis and analysis["scan_id"] != scan.get("scan_id"):
        raise ValueError("The assessment belongs to a different scan.")
    if "device_status_counts" in analysis and not _has_counts(
            analysis["device_status_counts"], "completed", "partial", "insufficient_evidence", "failed"):
        raise ValueError("Invalid saved assessment counts.")
    if scan.get("status") == "failed":
        if (analysis.get("analysis_status") != "not_run" or scan["discovered_devices"]
                or analysis.get("devices", []) != [] or "catalogue" in analysis):
            raise ValueError("A failed scan has unexpected assessment results.")
        return
    if (analysis.get("analysis_status") not in ("completed", "partial")
            or not isinstance(analysis.get("devices"), list)):
        raise ValueError("The saved assessment is missing device results.")
    if "catalogue" in analysis:
        catalogue = analysis["catalogue"]
        if not _has_text_fields(catalogue, "status") or not _text(analysis.get("cve_status")):
            raise ValueError("Invalid saved catalogue status.")
        if catalogue["status"] == "ready":
            if not _has_counts(catalogue, "run_id") or "latest_nvd_feed" not in catalogue:
                raise ValueError("Incomplete saved catalogue information.")
        elif catalogue["status"] != "unavailable" or not _text(catalogue.get("error")):
            raise ValueError("Invalid saved catalogue error.")

    # Several separate scan records may share one IP. Each IP has one assessment.
    by_ip = {}
    for record in scan["discovered_devices"]:
        if (not _has_text_fields(record, "ip") or not isinstance(record.get("open_ports"), list)
                or not all(isinstance(port, dict) for port in record["open_ports"])):
            raise ValueError("Invalid saved host observations.")
        by_ip.setdefault(record["ip"], []).extend(record["open_ports"])
    for device in analysis["devices"]:
        if not _has_text_fields(device, "ip") or device["ip"] not in by_ip:
            raise ValueError("Unexpected or duplicate saved device assessment.")
        _validate_saved_device(device, by_ip.pop(device["ip"]))
    if by_ip:
        raise ValueError("A saved device assessment is missing.")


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
    try:
        scan = json.loads(scan_json) if scan_json is not None else None
        analysis = json.loads(analysis_json) if analysis_json is not None else None
    except (ValueError, TypeError, RecursionError) as error:
        raise ValueError(f"Saved run {run_id} contains unreadable JSON.") from error
    if ((scan_json is not None and not isinstance(scan, dict))
            or (analysis_json is not None and not isinstance(analysis, dict))):
        raise ValueError(f"Saved run {run_id} has invalid result data.")
    if analysis is not None:
        _validate_saved_analysis(scan, analysis)
    elif saved["analysis_status"] is not None:
        raise ValueError(f"Saved run {run_id} is missing its analysis.")
    saved["result"] = {
        "scan": scan, "analysis": analysis, "exit_code": saved["exit_code"],
        "error": saved.pop("error"), "diagnostics": saved.pop("diagnostics"),
    }
    return saved
