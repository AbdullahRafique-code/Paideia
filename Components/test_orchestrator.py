"""Offline orchestrator tests, with optional integration against a compiled FSM."""

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from . import orchestrator


COMPONENTS = Path(__file__).resolve().parent
SAMPLE = COMPONENTS / "FSM/SampleScan/sample_scan_result.json"
SYNTHETIC = COMPONENTS / "FSM/tests/synthetic_probed_telnet.json"
ENGINE = os.environ.get("PAIDEIA_FSM_ENGINE")
SCAN_TEXT = SAMPLE.read_text(encoding="utf-8")
SCAN = json.loads(SCAN_TEXT)


class OrchestratorTests(unittest.TestCase):
    def test_calls_engine_without_shell_and_removes_input(self):
        temporary_path = None

        def run(args, **kwargs):
            nonlocal temporary_path
            self.assertEqual(args[:2], [str(Path("fsm_engine.exe").absolute()), "--analyze"])
            self.assertFalse(kwargs["shell"])
            self.assertTrue(kwargs["capture_output"])
            self.assertEqual(kwargs["timeout"], 5)
            temporary_path = Path(args[2])
            self.assertEqual(temporary_path.read_text(encoding="utf-8"), SCAN_TEXT)
            report = {
                "scan_id": SCAN["scan_id"], "scan_status": "completed",
                "analysis_status": "partial",
                "devices": [{"ip": "192.168.1.51", "analysis_status": "failed",
                             "error": "Conflicting MAC addresses", "findings": []}],
            }
            return subprocess.CompletedProcess(args, 0, json.dumps(report).encode(), b"device warning")

        with patch.object(orchestrator.subprocess, "run", side_effect=run):
            result = orchestrator.analyze_scan_json(SCAN_TEXT, "fsm_engine.exe", timeout=5)
        self.assertEqual(result["scan"], SCAN)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["analysis"]["devices"][0]["error"], "Conflicting MAC addresses")
        self.assertEqual(result["diagnostics"], "device warning")
        self.assertIsNone(result["error"])
        self.assertFalse(temporary_path.exists())
        self.assertFalse(temporary_path.parent.exists())

    def test_timeout_keeps_scan_and_removes_input(self):
        temporary_path = None

        def run(args, **kwargs):
            nonlocal temporary_path
            temporary_path = Path(args[2])
            self.assertTrue(temporary_path.is_file())
            raise subprocess.TimeoutExpired(args, kwargs["timeout"], stderr=b"working")

        with patch.object(orchestrator.subprocess, "run", side_effect=run):
            result = orchestrator.analyze_scan_json(SCAN_TEXT, "fsm_engine.exe", timeout=0.1)
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(result["scan"], SCAN)
        self.assertIsNone(result["analysis"])
        self.assertIn("timed out", result["error"])
        self.assertEqual(result["diagnostics"], "working")
        self.assertFalse(temporary_path.exists())
        self.assertFalse(temporary_path.parent.exists())

    def test_missing_executable_and_missing_sample(self):
        with TemporaryDirectory() as directory:
            missing = Path(directory) / "absent.exe"
            result = orchestrator.analyze_scan_json(SCAN_TEXT, missing)
            self.assertEqual(result["exit_code"], 2)
            self.assertIn("not found", result["error"])
            self.assertEqual(result["scan"], SCAN)
            self.assertIsNone(result["analysis"])

            result = orchestrator.analyze_sample(Path(directory) / "absent.json", missing)
            self.assertEqual(result["exit_code"], 2)
            self.assertIn("Could not read sample", result["error"])
            self.assertIsNone(result["scan"])

    def test_invalid_input_and_timeout_do_not_invoke_engine(self):
        with patch.object(orchestrator.subprocess, "run") as run:
            for scan_text in ("{", "[]", '{"scan_id": 1}', '{"scan_id": "x", "number": NaN}', b"{}"):
                with self.subTest(scan_text=scan_text):
                    result = orchestrator.analyze_scan_json(scan_text, "unused")
                    self.assertEqual(result["exit_code"], 2)
                    self.assertIsNone(result["scan"])
                    self.assertIn("Invalid scan JSON", result["error"])
            result = orchestrator.analyze_scan_json(SCAN_TEXT, "unused", timeout=0)
            self.assertIn("timeout", result["error"])
            run.assert_not_called()

    def test_invalid_output_is_rejected_but_original_observations_remain(self):
        matching = {"scan_id": SCAN["scan_id"], "scan_status": "completed",
                    "analysis_status": "completed", "devices": []}
        cases = [
            (b"{", 0, "Invalid analysis output"),
            (b"\xff", 0, "Invalid analysis output"),
            (b"[]", 0, "expected an analysis JSON object"),
            (json.dumps(dict(matching, scan_id="wrong")).encode(), 0, "scan ID"),
            (json.dumps(matching).encode(), 1, "status"),
            (json.dumps(dict(matching, devices=None)).encode(), 0, "device list"),
            (json.dumps(dict(matching, devices=[42])).encode(), 0, "device assessment"),
            (json.dumps(matching).encode(), 2, "code 2"),
            (b"", 9, "code 9"),
        ]
        for stdout, code, reason in cases:
            with self.subTest(stdout=stdout, code=code):
                process = subprocess.CompletedProcess([], code, stdout, b"engine diagnostic")
                with patch.object(orchestrator.subprocess, "run", return_value=process):
                    result = orchestrator.analyze_scan_json(SCAN_TEXT, "fsm_engine.exe")
                self.assertEqual(result["exit_code"], 2)
                self.assertIn(reason, result["error"])
                self.assertEqual(result["diagnostics"], "engine diagnostic")
                self.assertEqual(result["scan"], SCAN)
                self.assertIsNone(result["analysis"])

    def test_scanner_entry_point_delegates_to_existing_function(self):
        with patch.object(orchestrator, "run_network_scan", return_value=SCAN_TEXT) as scan, \
             patch.object(orchestrator, "analyze_scan_json") as analyze:
            result = orchestrator.scan_and_analyze("192.0.2.10", "engine", timeout=7)
        scan.assert_called_once_with("192.0.2.10")
        analyze.assert_called_once_with(SCAN_TEXT, "engine", timeout=7)
        self.assertIs(result, analyze.return_value)


@unittest.skipUnless(ENGINE, "Set PAIDEIA_FSM_ENGINE to run compiled-engine integration tests")
class EngineIntegrationTests(unittest.TestCase):
    def test_offline_cli_with_both_fixtures(self):
        for sample in (SAMPLE, SYNTHETIC):
            with self.subTest(sample=sample.name):
                process = subprocess.run(
                    [sys.executable, "-B", "-m", "Components.orchestrator", "--sample",
                     str(sample), "--engine", ENGINE],
                    cwd=COMPONENTS.parent, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(process.returncode, 0, process.stderr)
                self.assertEqual(process.stderr, "")
                result = json.loads(process.stdout)
                self.assertEqual(result["scan"], json.loads(sample.read_text(encoding="utf-8")))
                analysis = result["analysis"]
                self.assertEqual(analysis["scan_id"], result["scan"]["scan_id"])
                self.assertIsNone(result["error"])
                states = [device["analysis_status"] for device in analysis["devices"]]
                findings = [finding for device in analysis["devices"] for finding in device["findings"]]
                if sample == SAMPLE:
                    self.assertEqual(states, ["insufficient_evidence", "insufficient_evidence"])
                    self.assertEqual(findings, [])
                else:
                    self.assertEqual(states, ["partial"])
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0]["rule_id"], "POL-TELNET-01")
                    self.assertEqual(findings[0]["scope"], "network_service")
                    self.assertEqual(findings[0]["evidence"]["service_method"], "probed")

    def test_valid_failed_scan_keeps_analysis_and_reason(self):
        failed = dict(SCAN, status="failed", error="Synthetic scan failure", discovered_devices=[])
        result = orchestrator.analyze_scan_json(json.dumps(failed), ENGINE)
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(result["scan"], failed)
        self.assertIsNone(result["error"])
        self.assertEqual(result["analysis"]["analysis_status"], "not_run")
        self.assertEqual(result["analysis"]["error"], failed["error"])
        self.assertEqual(result["analysis"]["devices"], [])
        self.assertIn(failed["error"], result["diagnostics"])

    def test_conflicting_device_records_are_preserved(self):
        scan = copy.deepcopy(SCAN)
        duplicate = dict(scan["discovered_devices"][0], mac="02:00:00:00:00:02", vendor="Other vendor")
        scan["discovered_devices"].append(duplicate)
        result = orchestrator.analyze_scan_json(json.dumps(scan), ENGINE)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["scan"], scan)
        self.assertEqual(result["analysis"]["analysis_status"], "partial")
        conflicting, second = result["analysis"]["devices"]
        self.assertEqual(conflicting["analysis_status"], "failed")
        self.assertIn("Conflicting MAC", conflicting["error"])
        self.assertIn("Conflicting MAC", result["diagnostics"])
        self.assertEqual(second["analysis_status"], "insufficient_evidence")

    def test_engine_input_error_preserves_scan_object(self):
        invalid = {"scan_id": SCAN["scan_id"]}
        result = orchestrator.analyze_scan_json(json.dumps(invalid), ENGINE)
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(result["scan"], invalid)
        self.assertIsNone(result["analysis"])
        self.assertIn("code 2", result["error"])
        self.assertIn("Could not load scan JSON", result["diagnostics"])
