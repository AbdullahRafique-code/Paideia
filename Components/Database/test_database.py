"""Offline tests for the Phase-I SQLite schema."""

from contextlib import closing
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from Components.orchestrator import analyze_sample, analyze_scan_json
from .database import list_runs, load_run, save_run


ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "Components/FSM/SampleScan/sample_scan_result.json"
SYNTHETIC = ROOT / "Components/FSM/tests/synthetic_probed_telnet.json"
ENGINE = os.environ.get("PAIDEIA_FSM_ENGINE")
SCAN = json.loads(SAMPLE.read_text(encoding="utf-8"))
RESULT = {"scan": SCAN, "analysis": None, "exit_code": 2,
          "error": "FSM unavailable", "diagnostics": "offline fixture"}


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "history.sqlite3"

    def save(self, result=RESULT, source="offline_sample", label="O'Brien's saved scan"):
        return save_run(result, source=source, source_label=label, db_path=self.db)

    def row_count(self, table):
        with closing(sqlite3.connect(self.db)) as connection:
            counts = {
                "scans": "SELECT count(*) FROM scans",
                "runs": "SELECT count(*) FROM analysis_runs",
            }
            return connection.execute(counts[table]).fetchone()[0]

    def test_repeat_scan_creates_two_runs_and_one_snapshot(self):
        first = self.save()
        different_key_order = copy.deepcopy(RESULT)
        different_key_order["scan"] = dict(reversed(list(SCAN.items())))
        second = self.save(different_key_order)
        self.assertEqual(self.row_count("scans"), 1)
        self.assertEqual(self.row_count("runs"), 2)
        self.assertEqual([run["run_id"] for run in list_runs(self.db)], [second, first])
        self.assertEqual(load_run(first, self.db)["result"], RESULT)
        self.assertEqual(load_run(first, self.db)["source_label"], "O'Brien's saved scan")
        self.assertEqual(self.row_count("runs"), 2)

    def test_changed_payload_with_same_scan_id_keeps_both_versions(self):
        first = self.save()
        changed = copy.deepcopy(RESULT)
        changed["scan"]["discovered_devices"].append({
            "ip": "192.168.1.50", "mac": "02:00:00:00:00:02", "open_ports": [],
        })
        second = self.save(changed)
        self.assertEqual(self.row_count("scans"), 2)
        self.assertEqual(load_run(first, self.db)["result"], RESULT)
        self.assertEqual(load_run(second, self.db)["result"], changed)

    def test_source_and_timestamps(self):
        scan = dict(SCAN, timestamp="2026-08-18T15:15:30+05:00")
        run_id = self.save(dict(RESULT, scan=scan), source="live", label="Synthetic live metadata")
        row = load_run(run_id, self.db)
        self.assertEqual(row["source"], "live")
        self.assertEqual(row["scan_timestamp"], "2026-08-18T10:15:30+00:00")
        self.assertEqual(row["result"]["scan"]["timestamp"], scan["timestamp"])
        self.assertEqual(datetime.fromisoformat(row["saved_at"]).tzinfo, timezone.utc)

    def test_missing_or_malformed_scan_metadata_is_nullable(self):
        for scan in ({}, {"scan_id": 12, "timestamp": "invalid", "target_network": ["invalid"]},
                     {"timestamp": "2026-08-18T10:15:30"}, None):
            with self.subTest(scan=scan):
                run_id = self.save(dict(RESULT, scan=scan))
                row = load_run(run_id, self.db)
                self.assertEqual(row["result"]["scan"], scan)
                self.assertIsNone(row["scan_timestamp"])
                self.assertIsNone(row["scan_id"])
                self.assertIsNone(row["target_network"])
                if scan is None:
                    self.assertIsNone(row["scan_record_id"])

    def test_failed_scan_does_not_replace_a_successful_attempt(self):
        completed = dict(RESULT, exit_code=0, error=None)
        first = self.save(completed)
        failed = dict(RESULT, scan=dict(SCAN, status="failed", error="Synthetic failure", discovered_devices=[]),
                      exit_code=1, analysis={"analysis_status": "not_run", "error": "Synthetic failure"})
        second = self.save(failed)
        self.assertEqual(load_run(second, self.db)["result"], failed)
        self.assertEqual(load_run(first, self.db)["result"], completed)

    def test_failed_scan_cannot_contain_a_catalogue_review(self):
        failed = dict(RESULT, exit_code=1, scan=dict(SCAN, status="failed", error="Synthetic", discovered_devices=[]),
                      analysis={"analysis_status": "not_run", "error": "Synthetic", "catalogue": {"status": "ready"}})
        run_id = self.save(failed)
        with self.assertRaisesRegex(ValueError, "failed scan"):
            load_run(run_id, self.db)

    def test_foreign_key_rejects_a_missing_scan(self):
        run_id = self.save()
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute("PRAGMA foreign_keys = ON")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE analysis_runs SET scan_record_id = ? WHERE run_id = ?", (9999, run_id))
        self.assertIsNotNone(load_run(run_id, self.db)["scan_record_id"])

    def test_failed_write_rolls_back_the_new_scan_snapshot(self):
        existing = self.save()
        changed = dict(RESULT, scan=dict(SCAN, scan_id="rollback test"), exit_code=99)
        with self.assertRaises(sqlite3.IntegrityError):
            self.save(changed)
        self.assertEqual(self.row_count("scans"), 1)
        self.assertEqual(self.row_count("runs"), 1)
        self.assertEqual(load_run(existing, self.db)["result"], RESULT)

    def test_missing_run_bad_path_and_corrupt_analysis(self):
        with self.assertRaises(LookupError):
            load_run(99, self.db)
        self.db.with_suffix(".dir").mkdir()
        with self.assertRaises(sqlite3.Error):
            list_runs(self.db.with_suffix(".dir"))
        run_id = self.save()
        with closing(sqlite3.connect(self.db)) as connection, connection:
            connection.execute("UPDATE analysis_runs SET analysis_json = ? WHERE run_id = ?", ("{", run_id))
        with self.assertRaises(ValueError):
            load_run(run_id, self.db)


@unittest.skipUnless(ENGINE, "Set PAIDEIA_FSM_ENGINE for offline engine integration")
class DatabaseIntegrationTests(unittest.TestCase):
    def test_damaged_nested_records_are_rejected_before_display(self):
        with TemporaryDirectory() as folder:
            db = Path(folder) / "history.sqlite3"
            result = analyze_sample(SYNTHETIC, ENGINE)
            self.assertEqual(result["exit_code"], 0, result)
            run_id = save_run(result, source="offline_sample", source_label="Synthetic", db_path=db)
            # Change one path at a time. Each payload is still valid JSON.
            cases = [
                (("devices",), None),
                (("devices", 0), "invalid"),
                (("devices", 0, "ip"), "192.0.2.99"),
                (("devices", 0, "ports_evaluated"), True),
                (("devices", 0, "identity_evidence"), [{}]),
                (("devices", 0, "coverage"), {}),
                (("devices", 0, "rule_results", 0, "outcome"), None),
                (("devices", 0, "findings"), {}),
                (("devices", 0, "findings", 0), None),
                (("devices", 0, "findings", 0, "title"), ""),
                (("devices", 0, "findings", 0, "evidence"), []),
                (("devices", 0, "findings", 0, "evidence", "port"), 1234),
                (("devices", 0, "findings", 0, "evidence", "service"), "invented"),
                (("devices", 0, "cve_assessment", "matches"), [{}]),
                (("device_status_counts",), {"failed": 0}),
                (("catalogue",), {"status": "ready"}),
            ]
            for path, value in cases:
                with self.subTest(path=path):
                    analysis = copy.deepcopy(result["analysis"])
                    target = analysis
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = value
                    with closing(sqlite3.connect(db)) as connection, connection:
                        connection.execute("UPDATE analysis_runs SET analysis_json=? WHERE run_id=?",
                                           (json.dumps(analysis), run_id))
                    with self.assertRaises(ValueError):
                        load_run(run_id, db)

    def test_legacy_finding_without_new_analysis_sections_is_preserved(self):
        with TemporaryDirectory() as folder:
            db = Path(folder) / "history.sqlite3"
            result = analyze_sample(SYNTHETIC, ENGINE)
            analysis = result["analysis"]
            del analysis["device_status_counts"]
            for device in analysis["devices"]:
                for key in ("coverage", "rule_results", "device_type", "identity_reason", "cve_assessment"):
                    del device[key]
            run_id = save_run(result, source="offline_sample", source_label="Legacy", db_path=db)
            self.assertEqual(load_run(run_id, db)["result"], result)

    def test_real_offline_results_round_trip(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db = Path(temp.name) / "history.sqlite3"
        for sample in (SAMPLE, SYNTHETIC):
            result = analyze_sample(sample, ENGINE)
            self.assertEqual(result["exit_code"], 0, result["error"])
            run_id = save_run(result, source="offline_sample", source_label=sample.name, db_path=db)
            restored = load_run(run_id, db)["result"]
            self.assertEqual(restored, result)
            if sample == SYNTHETIC:
                self.assertEqual(restored["analysis"]["devices"][0]["findings"][0]["evidence"]["service"], "TELNET")

    def test_conflicting_records_and_reason_round_trip(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db = Path(temp.name) / "history.sqlite3"
        scan = copy.deepcopy(SCAN)
        scan["discovered_devices"].append(dict(scan["discovered_devices"][0], mac="02:00:00:00:00:02"))
        result = analyze_scan_json(json.dumps(scan), ENGINE)
        self.assertEqual(result["exit_code"], 0, result["error"])
        run_id = save_run(result, source="offline_sample", source_label="Synthetic conflict", db_path=db)
        restored = load_run(run_id, db)["result"]
        self.assertEqual(restored["scan"], scan)
        assessment = restored["analysis"]["devices"][0]
        self.assertEqual(assessment["analysis_status"], "failed")
        self.assertIn("Conflicting MAC", assessment["error"])
