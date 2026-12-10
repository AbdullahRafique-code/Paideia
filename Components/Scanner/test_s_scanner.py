"""Offline scanner tests. Run with python -B Components/Scanner/test_s_scanner.py -v."""

import copy
import datetime
import importlib.util
import io
import json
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
    "nmap", "-n", "-sS", "-sV", "--open", "-T4", "--max-retries", "3",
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
            EXPECTED_FLAGS + [target], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        self.assertIsInstance(output, str)
        self.assertEqual(stdout.getvalue(), "")
        return json.loads(output), stderr.getvalue()

    def assert_failed(self, result, message):
        self.assertEqual(set(result), set(SAMPLE))
        self.assertEqual(result["status"], "failed")
        self.assertIn(message, result["error"])
        self.assertEqual(result["discovered_devices"], [])

    def test_sample_port_shape_counts_and_evidence(self):
        result, stderr = self.run_mock_scan(captured_nmap(sample_observations()))
        expected = copy.deepcopy(SAMPLE["discovered_devices"])
        expected[0]["open_ports"][0]["service_method"] = "probed"
        expected[0]["open_ports"][1]["service_method"] = "table"
        expected[0]["open_ports"][1]["banner"] = "UNKNOWN"
        self.assertEqual(set(result), set(SAMPLE))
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
                "cpe": [], "service_method": "probed",
            }],
        }])

    def test_empty_success_has_null_error(self):
        result, stderr = self.run_mock_scan(captured_nmap(nmap_xml()))
        self.assertEqual((result["status"], result["error"], result["discovered_devices"]),
                         ("completed", None, []))
        self.assertNotIn("Skipping", stderr)

    def test_normal_down_and_non_open_ports_are_filtered(self):
        root = nmap_xml()
        observed_host(root, "192.168.1.60", state="down")
        host = observed_host(root, "192.168.1.61")
        ports = ET.SubElement(host, "ports")
        for port_id, state in enumerate(("closed", "filtered", "unfiltered", "open|filtered",
                                         "closed|filtered"), start=80):
            port = ET.SubElement(ports, "port", protocol="tcp", portid=str(port_id))
            ET.SubElement(port, "state", state=state)
        result, stderr = self.run_mock_scan(captured_nmap(root))
        self.assertEqual((result["status"], result["error"], result["discovered_devices"]),
                         ("completed", None, []))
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
