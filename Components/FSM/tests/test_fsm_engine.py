"""Offline Stage 3 tests. Set PAIDEIA_FSM_ENGINE to override the default Windows build."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENGINE = Path(os.environ.get("PAIDEIA_FSM_ENGINE", ROOT / "build/stage3/Release/fsm_engine.exe")).resolve()
ORIGINAL = HERE.parent / "SampleScan/sample_scan_result.json"
SYNTHETIC = HERE / "synthetic_probed_telnet.json"


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.input = Path(self.work.name) / "offline input.json"
        self.scan = json.loads(SYNTHETIC.read_text(encoding="utf-8"))
        self.host = self.scan["discovered_devices"][0]
        self.ports = self.host["open_ports"]

    def cli(self, *args):
        return subprocess.run([str(ENGINE), *args], cwd=self.work.name, capture_output=True,
                              text=True, encoding="utf-8", timeout=10)

    def analyze(self, path=None, code=0):
        if path is None:
            self.input.write_text(json.dumps(self.scan), encoding="utf-8")
            path = self.input
        run = self.cli("--analyze", path)
        self.assertEqual(run.returncode, code, run.stderr)
        return json.loads(run.stdout), run.stderr

    def device_result(self, status, evaluated, observed, findings):
        report, diagnostics = self.analyze()
        self.assertEqual(diagnostics, "")
        self.assertEqual(report["analysis_status"], "completed")
        device = report["devices"][0]
        self.assertEqual(device["analysis_status"], status)
        self.assertEqual((device["ports_evaluated"], device["ports_observed"]), (evaluated, observed))
        self.assertEqual(len(device["findings"]), findings)
        return device

    def test_original_sample(self):
        report, diagnostics = self.analyze(ORIGINAL)
        self.assertEqual(diagnostics, "")
        first, second = report["devices"]
        self.assertEqual((first["identity"], second["identity"]), ("cctv_candidate", "unknown"))
        self.assertEqual(first["identity_evidence"], [
            {"port": 80, "field": "cpe", "value": "cpe:/a:hikvision:ip_camera_firmware"}])
        self.assertEqual(second["identity_evidence"], [])
        for dev in (first, second):
            self.assertEqual((dev["ports_evaluated"], dev["ports_observed"]), (0, 2))
            self.assertEqual(dev["analysis_status"], "insufficient_evidence")
            self.assertEqual(dev["findings"], [])
        self.assertEqual(report["cve_status"], "not_evaluated")

    def test_synthetic_unknown_host_partial_positive(self):
        device = self.device_result("partial", 1, 2, 1)
        self.assertEqual(device["identity"], "unknown")
        self.assertEqual(device["findings"], [{
            "rule_id": "POL-TELNET-01", "type": "policy_observation", "scope": "network_service",
            "title": "Telnet service observed", "severity": None, "remediation_status": "not_evaluated",
            "evidence": self.ports[1],
        }])

    def test_port_or_table_name_alone(self):
        for method, service in [("table", "TELNET"), ("probed", "UNKNOWN"), ("probed", ""),
                                (None, "TELNET")]:
            with self.subTest(method=method, service=service):
                self.ports[1].update(service=service, service_method=method)
                self.device_result("insufficient_evidence", 0, 2, 0)

    def test_nonstandard_port_and_case(self):
        self.ports[1].update(port=8023, service="telnet")
        del self.ports[0]
        device = self.device_result("completed", 1, 1, 1)
        self.assertEqual(device["findings"][0]["evidence"]["port"], 8023)

    def test_ordinary_http(self):
        self.ports[1].update(service="HTTP", port=80, banner="Example web server")
        del self.ports[0]
        self.assertEqual(self.device_result("completed", 1, 1, 0)["identity"], "unknown")

    def test_candidate_still_only_has_a_service_observation(self):
        self.ports[1]["cpe"] = ["cpe:/a:hikvision:ip_camera_firmware"]
        result = self.device_result("partial", 1, 2, 1)
        self.assertEqual(result["identity"], "cctv_candidate")
        self.assertEqual(result["findings"][0]["scope"], "network_service")

    def test_identification_requires_exact_marker(self):
        self.ports[1]["cpe"] = ["cpe:/a:hikvision:ip_camera_firmware_extra"]
        self.assertEqual(self.device_result("partial", 1, 2, 1)["identity"], "unknown")

    def test_repeated_records_and_identical_runs(self):
        self.ports.append(copy.deepcopy(self.ports[1]))
        self.scan["discovered_devices"].append(copy.deepcopy(self.host))
        self.device_result("partial", 1, 2, 1)
        first, _ = self.analyze()
        self.assertEqual(len(first["devices"]), 1)
        self.assertEqual(self.cli("--analyze", self.input).stdout, self.cli("--analyze", self.input).stdout)

    def test_stronger_duplicate_wins_in_either_order(self):
        weak = dict(self.ports[1], service_method="table", service="HTTP")
        self.ports.insert(0, weak)
        original = self.device_result("partial", 1, 2, 1)
        self.ports.reverse()
        self.assertEqual(original, self.device_result("partial", 1, 2, 1))

    def test_contradictory_probe_labels(self):
        self.ports.append(dict(self.ports[1], service="HTTP"))
        self.device_result("insufficient_evidence", 0, 2, 0)

    def test_empty_ports_and_empty_scan(self):
        self.ports.clear()
        self.device_result("insufficient_evidence", 0, 0, 0)
        self.scan["discovered_devices"].clear()
        report, _ = self.analyze()
        self.assertEqual((report["analysis_status"], report["devices"]), ("completed", []))

    def test_failed_scan(self):
        self.scan.update(status="failed", error="Synthetic scan failure", discovered_devices=[])
        report, diagnostics = self.analyze(code=1)
        self.assertEqual((report["analysis_status"], report["devices"]), ("not_run", []))
        self.assertEqual(report["error"], self.scan["error"])
        self.assertIn(self.scan["error"], diagnostics)
        self.assertEqual(self.cli(self.input).returncode, 1)

    def test_failed_device_is_isolated(self):
        self.host["mac"] = "02:00:00:00:00:01"
        self.scan["discovered_devices"].extend([
            dict(self.host, mac="02:00:00:00:00:02"), dict(self.host, ip="192.168.1.52")])
        report, diagnostics = self.analyze()
        broken, next_host = report["devices"]
        self.assertEqual(report["analysis_status"], "partial")
        self.assertEqual((broken["analysis_status"], broken["ports_evaluated"], broken["findings"]),
                         ("failed", 0, []))
        self.assertIn("Conflicting MAC", broken["error"])
        self.assertIn(broken["ip"], diagnostics)
        self.assertEqual(len(next_host["findings"]), 1)

    def test_invalid_input_and_usage(self):
        for content in ("{", "{}", "[]"):
            self.input.write_text(content, encoding="utf-8")
            for args in ([self.input], ["--analyze", self.input]):
                with self.subTest(content=content, args=args):
                    result = self.cli(*args)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, "")
                    self.assertTrue(result.stderr)
        for args in ([], ["--analyze"], ["--analyze", ORIGINAL, ORIGINAL], ["--analyze", self.input.with_suffix(".absent")]):
            self.assertEqual(self.cli(*args).returncode, 2)

    def test_parser_check_mode(self):
        run = self.cli(ORIGINAL)
        self.assertEqual(run.returncode, 0)
        self.assertIn("Devices found: 2", run.stdout)
        self.assertEqual(run.stderr, "")


if __name__ == "__main__":
    unittest.main()
