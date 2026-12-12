"""Offline FSM tests. Set PAIDEIA_FSM_ENGINE to override the default Windows build."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENGINE = Path(os.environ.get("PAIDEIA_FSM_ENGINE", ROOT / "build/fsm/Release/fsm_engine.exe")).resolve()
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
        self.assertEqual((first["device_type"], second["device_type"]), ("ip_camera", "unknown"))
        self.assertEqual(report["device_status_counts"], {
            "completed": 0, "partial": 0, "insufficient_evidence": 2, "failed": 0})
        self.assertEqual(first["identity_evidence"], [
            {"port": 80, "field": "cpe", "value": "cpe:/a:hikvision:ip_camera_firmware"}])
        self.assertEqual(second["identity_evidence"], [])
        for dev in (first, second):
            self.assertEqual((dev["ports_evaluated"], dev["ports_observed"]), (0, 2))
            self.assertEqual(dev["analysis_status"], "insufficient_evidence")
            self.assertEqual(dev["findings"], [])
            self.assertEqual(dev["rule_results"][0]["outcome"], "insufficient_evidence")
            applicable = 4 if dev["identity"] == "cctv_candidate" else 2
            self.assertEqual(dev["coverage"]["rules_insufficient_evidence"], applicable)
            self.assertEqual(dev["coverage"]["rules_applicable"], applicable)
            self.assertEqual(dev["coverage"]["rules_evaluated"], 0)
        self.assertEqual(report["cve_status"], "not_evaluated")

    def test_synthetic_unknown_host_partial_positive(self):
        device = self.device_result("partial", 1, 2, 1)
        self.assertEqual(device["identity"], "unknown")
        self.assertEqual(device["rule_results"][0]["outcome"], "matched")
        self.assertEqual(device["coverage"], {
            "rules_applicable": 2, "rules_evaluated": 1, "rules_matched": 1, "rules_insufficient_evidence": 1})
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
        device = self.device_result("completed", 1, 1, 0)
        self.assertEqual(device["identity"], "unknown")
        self.assertEqual(device["rule_results"][0]["outcome"], "not_matched")
        self.assertEqual(device["coverage"]["rules_evaluated"], 2)
        self.assertEqual(device["coverage"]["rules_matched"], 0)

    def test_candidate_still_only_has_a_service_observation(self):
        self.ports[1]["cpe"] = ["cpe:/a:hikvision:ip_camera_firmware"]
        result = self.device_result("partial", 1, 2, 1)
        self.assertEqual(result["identity"], "cctv_candidate")
        self.assertEqual(result["findings"][0]["scope"], "network_service")

    def test_identification_requires_exact_marker(self):
        self.ports[1]["cpe"] = ["cpe:/a:hikvision:ip_camera_firmware_extra"]
        self.assertEqual(self.device_result("partial", 1, 2, 1)["identity"], "unknown")

    def test_synthetic_probed_roles_preserve_exact_evidence(self):
        for field, label, role in (("device_type_hint", " IP Camera ", "ip_camera"),
                                   ("device_type_hint", "nvr", "nvr"),
                                   ("product", "Digital Video Recorder", "dvr")):
            with self.subTest(role=role):
                self.ports[1][field] = label
                device = self.device_result("partial", 1, 2, 1)
                self.assertEqual(device["identity"], "cctv_candidate")
                self.assertEqual(device["device_type"], role)
                self.assertEqual(device["identity_evidence"], [{"port": 23, "field": field, "value": label}])
                self.assertEqual(device["findings"][0]["scope"], "network_service")
                del self.ports[1][field]

    def test_weak_hints_and_model_text_do_not_promote_identity(self):
        self.host.update(vendor="Example", model="IP Camera", mac_vendor="Example", firmware_version="1.0")
        self.ports[0].update(device_type_hint="NVR", service_method="table", product="DVR")
        self.ports[1].update(banner="Network video recorder", product="NVR client", service_version="2.0")
        device = self.device_result("partial", 1, 2, 1)
        self.assertEqual((device["identity"], device["device_type"]), ("unknown", "unknown"))
        self.assertTrue(device["identity_reason"])

    def test_synthetic_device_field_conflicts_only_fail_one_ip(self):
        for field in ("vendor", "model", "firmware_version"):
            with self.subTest(field=field):
                self.scan["discovered_devices"] = [dict(self.host, **{field: "A"}),
                    dict(self.host, **{field: "B"}), dict(self.host, ip="192.168.1.52")]
                report, _ = self.analyze()
                conflict, other = report["devices"]
                self.assertEqual(report["analysis_status"], "partial")
                self.assertEqual(report["device_status_counts"]["failed"], 1)
                self.assertEqual(conflict["identity"], "conflicting")
                self.assertIn(field.split("_")[0], conflict["error"])
                self.assertEqual(conflict["analysis_status"], "failed")
                self.assertEqual(conflict["rule_results"], [])
                self.assertEqual(conflict["coverage"]["rules_evaluated"], 0)
                self.assertEqual(conflict["findings"], [])
                self.assertEqual(len(other["findings"]), 1)

    def test_missing_or_equivalent_identifiers_are_not_conflicts(self):
        self.host.update(mac="02:00:00:00:aa:01", vendor=" Vendor ", model="UNKNOWN", firmware_version=None)
        self.scan["discovered_devices"].append(dict(self.host, mac="02-00-00-00-AA-01", vendor="vendor",
                                                   model="Model A", firmware_version="1.0"))
        self.device_result("partial", 1, 2, 1)

    def test_role_conflict_retains_sources_without_a_finding(self):
        self.ports[1]["cpe"] = ["cpe:/a:hikvision:ip_camera_firmware"]
        for role in ("DVR", "router"):
            self.ports[1]["device_type_hint"] = role
            report, _ = self.analyze()
            device = report["devices"][0]
            self.assertEqual((device["identity"], device["device_type"]), ("conflicting", "unknown"))
            self.assertEqual(len(device["identity_evidence"]), 2)
            self.assertIn("device roles", device["error"])
            self.assertEqual(device["findings"], [])

    def test_incomplete_negative_is_not_a_non_match(self):
        self.ports[1]["service"] = "HTTP"
        device = self.device_result("partial", 1, 2, 0)
        self.assertEqual(device["coverage"]["rules_evaluated"], 0)
        self.assertEqual(device["rule_results"][0]["outcome"], "insufficient_evidence")

    def test_multiple_endpoints_and_duplicate_evidence_count_one_policy(self):
        self.ports[1]["device_type_hint"] = "NVR"
        self.ports.append(copy.deepcopy(self.ports[1]))
        self.ports.append(dict(self.ports[1], port=8023))
        device = self.device_result("partial", 2, 3, 2)
        self.assertEqual(len(device["identity_evidence"]), 2)
        self.assertEqual(device["coverage"]["rules_matched"], 1)
        self.assertEqual(len(device["rule_results"]), 4)

    def test_all_service_reviews_and_independent_port_counts(self):
        probe = dict(self.ports[1], banner="Synthetic service", service_confidence=9)
        self.ports[:] = [dict(probe, service=label, port=number) for number, label in
                         enumerate(("TELNET", " ftp ", "HTTP", "RTSP", "HTTP"), 9000)]
        self.ports[0]["device_type_hint"] = "NVR"
        self.ports.append(copy.deepcopy(self.ports[-1]))
        device = self.device_result("completed", 5, 5, 5)
        self.assertEqual(device["coverage"], {"rules_applicable": 4, "rules_evaluated": 4,
                                              "rules_matched": 4, "rules_insufficient_evidence": 0})
        self.assertEqual([r["rule_id"] for r in device["rule_results"]],
                         ["POL-TELNET-01", "POL-FTP-01", "POL-HTTP-01", "POL-RTSP-01"])
        for finding in device["findings"]:
            self.assertEqual(finding["scope"], "network_service")
            self.assertIsNone(finding["severity"])
            self.assertEqual(finding["remediation_status"], "not_evaluated")
            self.assertEqual(finding["evidence"]["service_confidence"], 9)
        self.ports.reverse()
        self.assertEqual(self.device_result("completed", 5, 5, 5), device)

    def test_unknown_host_retains_only_general_policies(self):
        self.ports[:] = [dict(self.ports[1], port=n, service=s, banner="Synthetic service")
                         for n, s in enumerate(("FTP", "HTTP", "RTSP"), 9000)]
        device = self.device_result("completed", 3, 3, 1)
        self.assertEqual(device["identity"], "unknown")
        self.assertEqual(device["findings"][0]["rule_id"], "POL-FTP-01")
        self.assertEqual([r["outcome"] for r in device["rule_results"]], ["not_matched", "matched"])

    def test_candidates_with_reported_tunnels_and_distinct_labels(self):
        probe = dict(self.ports[1], device_type_hint="IP Camera", banner="Synthetic service")
        for service in ("TELNET", "HTTP", "FTP", "RTSP"):
            with self.subTest(service=service):
                self.ports[:] = [dict(probe, service=service, tunnel="ssl"),
                                 dict(probe, service=service, port=8080, tunnel="TLS")]
                device = self.device_result("completed", 2, 2, 0)
                self.assertTrue(all(r["outcome"] == "not_matched" for r in device["rule_results"]))
        self.ports[:] = [dict(probe, port=n, service=s, banner="FTP RTSP HTTP Telnet")
                         for n, s in enumerate(("FTPS", "HTTPS", "RTSPS", "HTTP-PROXY", "SFTP"), 9000)]
        self.device_result("completed", 5, 5, 0)

    def test_weak_or_conflicting_tunnel_evidence_cannot_support_decisions(self):
        probe = dict(self.ports[1], device_type_hint="DVR", service="RTSP")
        for changes in ({"service_method": "table"}, {"service": "tcpwrapped"},
                        {"tunnel": "other"}, {"service_confidence": 0}, {"service_confidence": 7}):
            with self.subTest(changes=changes):
                self.ports[:] = [dict(probe, **changes)]
                device = self.device_result("insufficient_evidence", 0, 1, 0)
                self.assertTrue(all(r["outcome"] == "insufficient_evidence" for r in device["rule_results"]))
        self.ports[:] = [probe, dict(probe, tunnel="ssl"), dict(probe, port=9001, service="FTP")]
        device = self.device_result("partial", 1, 2, 1)
        self.assertEqual(device["findings"][0]["rule_id"], "POL-FTP-01")
        self.assertEqual(device["coverage"]["rules_insufficient_evidence"], 3)

    def test_strongest_duplicate_probe_is_retained_and_low_score_cannot_be_hidden(self):
        probe = dict(self.ports[1], service="FTP", banner="Synthetic service")
        self.ports[:] = [probe, dict(probe, service_confidence=3)]
        self.device_result("insufficient_evidence", 0, 1, 0)
        self.ports.append(dict(probe, service_confidence=8))
        device = self.device_result("completed", 1, 1, 1)
        self.assertEqual(device["findings"][0]["evidence"]["service_confidence"], 8)
        self.ports.reverse()
        self.assertEqual(device, self.device_result("completed", 1, 1, 1))

    def test_incomplete_scan_does_not_support_negative_rules(self):
        self.scan.update(observation_status="incomplete", warnings=["Synthetic warning"])
        del self.ports[0]
        device = self.device_result("partial", 1, 1, 1)
        self.assertEqual([r["outcome"] for r in device["rule_results"]], ["matched", "insufficient_evidence"])
        self.ports[0]["service"] = "HTTPS"
        device = self.device_result("partial", 1, 1, 0)
        self.assertEqual(device["coverage"]["rules_evaluated"], 0)

    def test_invalid_policy_metadata_rejected(self):
        for change in ({"service_confidence": True}, {"service_confidence": -1},
                       {"service_confidence": 11}, {"service_confidence": 8.0}, {"tunnel": 1}):
            with self.subTest(change=change):
                self.ports[0] = dict(self.ports[1], **change)
                self.input.write_text(json.dumps(self.scan), encoding="utf-8")
                self.assertEqual(self.cli("--analyze", self.input).returncode, 2)
        self.ports.clear()
        self.scan["observation_status"] = "unavailable"
        self.input.write_text(json.dumps(self.scan), encoding="utf-8")
        self.assertEqual(self.cli("--analyze", self.input).returncode, 2)

    def test_invalid_hint_and_unsupported_transport_are_rejected(self):
        for field, value in (("product", 5), ("device_type_hint", []), ("protocol", "udp")):
            self.ports[1][field] = value
            self.input.write_text(json.dumps(self.scan), encoding="utf-8")
            self.assertEqual(self.cli("--analyze", self.input).returncode, 2)
            del self.ports[1][field]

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
        device = self.device_result("insufficient_evidence", 0, 2, 0)
        self.assertIn("Conflicting service", device["rule_results"][0]["reason"])
        self.ports.append(dict(self.ports[1], port=8023))
        device = self.device_result("partial", 1, 3, 1)
        self.assertEqual(device["findings"][0]["evidence"]["port"], 8023)

    def test_empty_ports_and_empty_scan(self):
        self.ports.clear()
        device = self.device_result("insufficient_evidence", 0, 0, 0)
        self.assertIn("No open port", device["rule_results"][0]["reason"])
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
