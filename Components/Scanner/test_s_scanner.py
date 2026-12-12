"""Offline scanner tests. Run with python -B Components/Scanner/test_s_scanner.py -v."""

import copy
import datetime
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch
import uuid
import xml.etree.ElementTree as ET

SCANNER_PATH = Path(__file__).resolve().with_name("s_scanner.py")
SAMPLE_PATH = SCANNER_PATH.parent.parent / "FSM" / "SampleScan" / "sample_scan_result.json"
SAMPLE = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
TARGET = SAMPLE["target_network"]
SPEC = importlib.util.spec_from_file_location("scanner_under_test", SCANNER_PATH)
scanner = importlib.util.module_from_spec(SPEC)

EXPECTED_FLAGS = [
    "nmap", "-n", "-sS", "-sV", "-T4", "--max-retries", "3",
    "--host-timeout", "2m", "-p", "21,22,23,80,443,554,161,8000,8080,8443,37777,35000",
    "-oX", "-",
]

def nmap_xml():
    root = ET.Element("nmaprun")
    stats = ET.SubElement(root, "runstats")
    ET.SubElement(stats, "finished", time="0", elapsed="0", exit="success")
    ET.SubElement(stats, "hosts", up="0", down="0", total="0")
    return root

def observed_host(root, ip, state="up"):
    host = ET.Element("host")
    root.insert(len(root) - 1, host)
    ET.SubElement(host, "status", state=state)
    ET.SubElement(host, "address", addrtype="ipv4", addr=ip)
    counts = root.find("runstats/hosts")
    counts.set("total", str(int(counts.get("total")) + 1))
    if state in ("up", "down"):
        counts.set(state, str(int(counts.get(state)) + 1))
    return host

def sample_observations():
    root = nmap_xml()
    for device in SAMPLE["discovered_devices"]:
        host = observed_host(root, device["ip"])
        if device["mac"] != "UNKNOWN":
            ET.SubElement(host, "address", addrtype="mac", addr=device["mac"])
        ports = ET.SubElement(host, "ports")
        for item in device["open_ports"]:
            port = ET.SubElement(ports, "port", portid=str(item["port"]), protocol="tcp")
            ET.SubElement(port, "state", state="open")
            if item["service"] == "UNKNOWN":
                continue
            service = ET.SubElement(port, "service", name=item["service"].lower())
            if item["port"] == 554:
                service.set("method", "table")
            else:
                service.set("product", item["banner"])
            if item["port"] == 80:
                service.set("method", "probed")
            for cpe in item["cpe"]:
                ET.SubElement(service, "cpe").text = cpe
    return root

def captured_nmap(xml=b"", code=0, diagnostic=b""):
    if isinstance(xml, ET.Element):
        xml = ET.tostring(xml)
    return subprocess.CompletedProcess([], code, stdout=xml, stderr=diagnostic)

class OfflineScannerTests(unittest.TestCase):
    def setUp(self):
        boundary = patch.dict(os.environ, {"PAIDEIA_AUTHORIZED_LAN": TARGET})
        boundary.start()
        self.addCleanup(boundary.stop)
        guard = patch.object(subprocess, "run", side_effect=AssertionError("Offline test tried to start a process"))
        guard.start()
        self.addCleanup(guard.stop)

    def run_mock_scan(self, result, target=TARGET):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(subprocess, "run", return_value=result) as nmap:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                output = scanner.run_network_scan(target)
        nmap.assert_called_once_with(
            EXPECTED_FLAGS + [target], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=scanner.SCAN_TIMEOUT_SECONDS,
        )
        self.assertIsInstance(output, str)
        self.assertEqual(stdout.getvalue(), "")
        return json.loads(output), stderr.getvalue()

    def assert_failed(self, result, message):
        self.assertEqual(set(result), set(SAMPLE) | {"warnings", "observation_status"})
        self.assertEqual(result["observation_status"], "unavailable")
        self.assertEqual(result["status"], "failed")
        self.assertIn(message, result["error"])
        self.assertEqual(result["discovered_devices"], [])

    def test_sample_port_shape_counts_and_evidence(self):
        result, stderr = self.run_mock_scan(captured_nmap(sample_observations()))
        expected = copy.deepcopy(SAMPLE["discovered_devices"])
        expected[0]["open_ports"][0]["service_method"] = "probed"
        expected[0]["open_ports"][1]["service_method"] = "table"
        expected[0]["open_ports"][1]["banner"] = "UNKNOWN"
        for device in expected:
            for port in device["open_ports"]:
                port["protocol"] = "tcp"
                if port["banner"] != "UNKNOWN":
                    port["product"] = port["banner"]
        self.assertEqual(set(result), set(SAMPLE) | {"warnings", "observation_status"})
        self.assertEqual(result["observation_status"], "reported")
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["target_network"], TARGET)
        self.assertEqual(result["status"], "completed")
        self.assertIsNone(result["error"])
        self.assertEqual(uuid.UUID(result["scan_id"]).version, 4)
        self.assertEqual(datetime.datetime.fromisoformat(result["timestamp"]).utcoffset(),
                         datetime.timedelta(0))
        self.assertEqual(result["discovered_devices"], expected)
        self.assertEqual([len(host["open_ports"]) for host in expected], [2, 2])
        self.assertIn("Running nmap", stderr)
        self.assertNotIn("Skipping", stderr)

    def test_parser_accepts_bytes_and_text(self):
        xml_output = ET.tostring(sample_observations())
        self.assertEqual(scanner.parse_nmap_xml(xml_output),
                         scanner.parse_nmap_xml(xml_output.decode()))

    def test_ordinary_http_is_just_a_service_observation(self):
        root = nmap_xml()
        host = observed_host(root, "192.168.1.60")
        port = ET.SubElement(ET.SubElement(host, "ports"), "port", protocol="tcp", portid="80")
        ET.SubElement(port, "state", state="open")
        ET.SubElement(port, "service", name="http", product="Example HTTP", version="1.2",
                      extrainfo="Linux", method="probed")
        result, _ = self.run_mock_scan(captured_nmap(root))
        self.assertEqual(result["discovered_devices"], [{
            "ip": "192.168.1.60", "mac": "UNKNOWN", "open_ports": [{
                "port": 80, "service": "HTTP", "banner": "Example HTTP 1.2 Linux",
                "protocol": "tcp", "product": "Example HTTP", "service_version": "1.2",
                "cpe": [], "service_method": "probed",
            }],
        }])

    def test_empty_success_has_null_error(self):
        result, stderr = self.run_mock_scan(captured_nmap(nmap_xml()))
        self.assertEqual((result["status"], result["error"], result["discovered_devices"]),
                         ("completed", None, []))
        self.assertNotIn("Skipping", stderr)

    def test_down_hosts_excluded_but_reachable_host_without_open_ports_retained(self):
        root = nmap_xml()
        observed_host(root, "192.168.1.60", state="down")
        host = observed_host(root, "192.168.1.61")
        ports = ET.SubElement(host, "ports")
        for port_id, state in enumerate(("closed", "filtered", "unfiltered", "open|filtered",
                                         "closed|filtered"), start=80):
            port = ET.SubElement(ports, "port", protocol="tcp", portid=str(port_id))
            ET.SubElement(port, "state", state=state)
        result, stderr = self.run_mock_scan(captured_nmap(root))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["discovered_devices"], [
            {"ip": "192.168.1.61", "mac": "UNKNOWN", "open_ports": []}
        ])
        self.assertEqual(result["warnings"], [])
        self.assertNotIn("Skipping", stderr)

    def test_malformed_records_are_logged_and_valid_records_survive(self):
        root = sample_observations()
        root.insert(0, ET.Element("host"))
        observed_host(root, "192.168.1.62", state="invalid")
        observed_host(root, "999.168.1.62")
        ports = root.findall("host/ports")[0]
        ET.SubElement(ports, "port", protocol="tcp", portid="443")
        for port_id, state in (("443", "invalid"), ("bad", "open"), ("65536", "open")):
            port = ET.SubElement(ports, "port", protocol="tcp", portid=port_id)
            ET.SubElement(port, "state", state=state)
        result, stderr = self.run_mock_scan(captured_nmap(root))
        self.assertEqual(result["status"], "completed")
        self.assertEqual([len(device["open_ports"]) for device in result["discovered_devices"]], [2, 2])
        self.assertEqual(stderr.count("Skipping Nmap"), 7)
        self.assertEqual(result["observation_status"], "incomplete")
        self.assertEqual(sum(w.startswith("Skipping Nmap") for w in result["warnings"]), 7)
        for message in ("invalid host state", "invalid IPv4 address",
                        "invalid port state", "invalid port number"):
            self.assertIn(message, stderr)

    def test_invalid_targets_do_not_start_nmap(self):
        for target in ("", "bad-host", "::1", "192.168.1.5/24", "192.168.1.0/255.255.255.0", None):
            with self.subTest(target=target), patch.object(subprocess, "run") as nmap:
                result = json.loads(scanner.run_network_scan(target))
                nmap.assert_not_called()
                self.assert_failed(result, "Provide an IPv4 address")

    def test_single_ipv4_address_keeps_original_target(self):
        result, _ = self.run_mock_scan(captured_nmap(nmap_xml()), target="192.168.1.50")
        self.assertEqual(result["target_network"], "192.168.1.50")

    def test_missing_or_invalid_boundary_never_starts_process(self):
        for boundary in (None, "", "192.168.1.1", "192.168.1.1/24", "192.168.1.0/255.255.255.0",
                         "0.0.0.0/0", "203.0.113.0/24", "127.0.0.0/8", "fc00::/7", "172.16.0.0/11"):
            with self.subTest(boundary=boundary), patch.dict(os.environ), patch.object(subprocess, "run") as run:
                if boundary is None:
                    os.environ.pop("PAIDEIA_AUTHORIZED_LAN")
                else:
                    os.environ["PAIDEIA_AUTHORIZED_LAN"] = boundary
                result = json.loads(scanner.run_network_scan(TARGET))
                run.assert_not_called()
                self.assert_failed(result, "PAIDEIA_AUTHORIZED_LAN")

    def test_boundary_must_contain_entire_target(self):
        for target in ("192.168.2.1", "192.168.0.0/23", "10.0.0.1", "203.0.113.1", "0.0.0.0/0"):
            with self.subTest(target=target), patch.object(subprocess, "run") as run:
                result = json.loads(scanner.run_network_scan(target))
                run.assert_not_called()
                self.assert_failed(result, "within the approved LAN")
        for target in ("192.168.1.128/25", "192.168.1.1/32", TARGET):
            self.run_mock_scan(captured_nmap(nmap_xml()), target)

    def test_overall_timeout_discards_unfinished_output_and_keeps_diagnostics(self):
        timeout = subprocess.TimeoutExpired("nmap", scanner.SCAN_TIMEOUT_SECONDS,
                                            output=b"<nmaprun", stderr=b"Stopped early")
        with patch.object(subprocess, "run", side_effect=timeout) as run, redirect_stderr(io.StringIO()):
            result = json.loads(scanner.run_network_scan(TARGET))
        self.assertEqual(run.call_args.kwargs["timeout"], 600)
        self.assert_failed(result, "timed out after 600 seconds")
        self.assertEqual(result["warnings"], ["Stopped early"])

    def test_empty_or_unknown_completion_is_not_success(self):
        for value in (None, "", "unknown", "interrupted"):
            root = sample_observations()
            finished = root.find("runstats/finished")
            if value is None:
                del finished.attrib["exit"]
            else:
                finished.set("exit", value)
            result, _ = self.run_mock_scan(captured_nmap(root))
            self.assert_failed(result, "completion status")

    def test_ambiguous_completion_records_fail(self):
        root = nmap_xml()
        ET.SubElement(root.find("runstats"), "finished", exit="error")
        result, _ = self.run_mock_scan(captured_nmap(root))
        self.assert_failed(result, "multiple scan completion records")

    def test_unreliable_host_summary_preserves_valid_hosts(self):
        for count in (None, "bad", "-1"):
            root = sample_observations()
            stats = root.find("runstats")
            if count is None:
                stats.remove(stats.find("hosts"))
            else:
                stats.find("hosts").set("up", count)
            result, _ = self.run_mock_scan(captured_nmap(root))
            self.assertEqual(result["observation_status"], "incomplete")
            self.assertEqual(len(result["discovered_devices"]), 2)
            self.assertTrue(result["warnings"])

    def test_filtered_host_count_does_not_invent_devices(self):
        root = nmap_xml()
        root.find("runstats/hosts").attrib.update(up="2", total="2")
        result, _ = self.run_mock_scan(captured_nmap(root))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["observation_status"], "incomplete")
        self.assertIn("2 hosts up", result["warnings"][0])
        self.assertEqual(result["discovered_devices"], [])

    def test_successful_process_warnings_reach_json(self):
        result, _ = self.run_mock_scan(captured_nmap(sample_observations(), diagnostic=b"Warning one\nWarning two\n"))
        self.assertEqual(result["warnings"], ["Warning one", "Warning two"])
        self.assertEqual(result["observation_status"], "incomplete")
        self.assertEqual(len(result["discovered_devices"]), 2)
        self.assertIsNone(result["error"])

    def test_unfinished_hosts_and_bad_ports_preserve_available_addresses(self):
        root = nmap_xml()
        observed_host(root, "192.168.1.50").set("timedout", "true")
        host = observed_host(root, "192.168.1.51")
        ET.SubElement(ET.SubElement(host, "ports"), "port", portid="80")
        observed_host(root, "192.168.1.52", state="skipped")
        observed_host(root, "192.168.1.53", state="unknown")
        result, _ = self.run_mock_scan(captured_nmap(root))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["observation_status"], "incomplete")
        self.assertEqual([d["open_ports"] for d in result["discovered_devices"]], [[], []])
        self.assertEqual(len(result["warnings"]), 4)
        self.assertIn("timed out", result["warnings"][0])

    def test_optional_evidence_never_becomes_device_identity(self):
        root = sample_observations()
        host = root.find("host")
        host.find("address[@addrtype='mac']").set("vendor", "Example NIC")
        service = host.find("ports/port/service")
        service.attrib.update(product="Example software", version="1.2", devicetype="example",
                              conf="10", tunnel="ssl")
        result, _ = self.run_mock_scan(captured_nmap(root))
        device = result["discovered_devices"][0]
        self.assertEqual(device["mac_vendor"], "Example NIC")
        for field in ("vendor", "model", "firmware_version"):
            self.assertNotIn(field, device)
        port = device["open_ports"][0]
        self.assertEqual(port["service_version"], "1.2")
        self.assertEqual(port["product"], "Example software")
        self.assertEqual(port["banner"], "Example software 1.2")
        self.assertEqual(port["protocol"], "tcp")
        self.assertEqual(port["service_confidence"], 10)
        self.assertEqual(port["device_type_hint"], "example")
        self.assertEqual(port["tunnel"], "ssl")
        self.assertNotIn("service_version", device["open_ports"][1])
        self.assertNotIn("mac_vendor", result["discovered_devices"][1])

    def test_invalid_service_metadata_keeps_the_port_and_warns(self):
        for conf in ("high", "-1", "11"):
            root = sample_observations()
            root.find("host/ports/port/service").attrib.update(conf=conf, method="other")
            result, _ = self.run_mock_scan(captured_nmap(root))
            port = result["discovered_devices"][0]["open_ports"][0]
            self.assertEqual(port["port"], 80)
            self.assertNotIn("service_confidence", port)
            self.assertNotIn("service_method", port)
            self.assertEqual(len(result["warnings"]), 2)
            self.assertEqual(result["observation_status"], "incomplete")

    def test_missing_nmap_returns_actionable_error(self):
        with patch.object(subprocess, "run", side_effect=FileNotFoundError), redirect_stderr(io.StringIO()):
            result = json.loads(scanner.run_network_scan(TARGET))
        self.assert_failed(result, "Nmap was not found")

    def test_os_error_is_reported(self):
        with patch.object(subprocess, "run", side_effect=PermissionError("access denied")), redirect_stderr(io.StringIO()):
            result = json.loads(scanner.run_network_scan(TARGET))
        self.assert_failed(result, "Could not run Nmap: access denied")

    def test_failed_exit_preserves_stderr_and_handles_non_utf8_bytes(self):
        result, _ = self.run_mock_scan(captured_nmap(code=2, diagnostic=b"Nmap error \xff"))
        self.assert_failed(result, "Nmap error \ufffd")

    def test_failed_exit_without_stderr_reports_exit_code(self):
        result, _ = self.run_mock_scan(captured_nmap(code=2))
        self.assert_failed(result, "Nmap exited with code 2")

    def test_privilege_error_has_clear_message(self):
        result, _ = self.run_mock_scan(captured_nmap(code=1, diagnostic=b"This requires root privileges"))
        self.assert_failed(result, "Nmap needs elevated privileges")

    def test_invalid_or_incomplete_xml_is_failure(self):
        cases = (
            (b"<nmaprun", "Could not parse Nmap XML"),
            (b"<other/>", "Expected an Nmap XML document"),
            (b"<nmaprun/>", "missing the scan completion record"),
        )
        for data, message in cases:
            with self.subTest(data=data):
                result, _ = self.run_mock_scan(captured_nmap(data))
                self.assert_failed(result, message)

    def test_nmap_reported_xml_failure_is_failure(self):
        root = nmap_xml()
        root.find("runstats/finished").attrib.update(exit="error", errormsg="Interrupted")
        result, _ = self.run_mock_scan(captured_nmap(root))
        self.assert_failed(result, "Interrupted")

    def test_cli_requires_target_and_authorization_before_nmap(self):
        for args, message in (([], "target_subnet"), ([TARGET], "--authorized is required")):
            with self.subTest(args=args):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with patch.object(sys, "argv", [str(SCANNER_PATH), *args]):
                    with patch.object(subprocess, "run") as nmap:
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            with self.assertRaises(SystemExit) as exit_info:
                                runpy.run_path(str(SCANNER_PATH), run_name="__main__")
                        nmap.assert_not_called()
                self.assertEqual(exit_info.exception.code, 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn(message, stderr.getvalue())

    def test_cli_writes_one_json_document_for_success_or_failure(self):
        cases = (
            (captured_nmap(sample_observations()), "completed", 0),
            (captured_nmap(code=2), "failed", 1),
        )
        for captured, expected_status, expected_code in cases:
            with self.subTest(status=expected_status):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with patch.object(sys, "argv", [str(SCANNER_PATH), TARGET, "--authorized"]):
                    with patch.object(subprocess, "run", return_value=captured) as nmap:
                        with redirect_stdout(stdout), redirect_stderr(stderr):
                            with self.assertRaises(SystemExit) as exit_info:
                                runpy.run_path(str(SCANNER_PATH), run_name="__main__")
                        nmap.assert_called_once()
                self.assertEqual(exit_info.exception.code, expected_code)
                self.assertEqual(json.loads(stdout.getvalue())["status"], expected_status)
                self.assertIn("Running nmap", stderr.getvalue())

with patch.object(subprocess, "run", side_effect=AssertionError("Import must not start a process")):
    SPEC.loader.exec_module(scanner)

if __name__ == "__main__":
    unittest.main()
