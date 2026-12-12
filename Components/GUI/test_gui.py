"""Offline Stage 5 widget tests. Run with a Tk-enabled Python and the compiled FSM."""

import copy
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, get_ident
import time
import unittest
from unittest.mock import patch

import customtkinter as ctk

from Components.Scanner.s_scanner import run_network_scan
from . import main as gui


ENGINE = os.environ.get("PAIDEIA_FSM_ENGINE", str(gui.DEFAULT_ENGINE))
SYNTHETIC = gui.ROOT / "Components/FSM/tests/synthetic_probed_telnet.json"


def widgets(widget):
    for child in widget.winfo_children():
        yield child
        yield from widgets(child)


@unittest.skipUnless(Path(ENGINE).is_file(), "Set PAIDEIA_FSM_ENGINE to the compiled engine")
class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        gui.app.withdraw()
        cls.callback_errors = []
        gui.app.report_callback_exception = lambda kind, error, trace: cls.callback_errors.append(error)

    @classmethod
    def tearDownClass(cls):
        gui.app.destroy()

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        db = patch.object(gui, "database_path", Path(self.temp.name) / "test.sqlite3")
        db.start()
        self.addCleanup(db.stop)
        guard = patch.object(gui, "scan_and_analyze", side_effect=AssertionError("Offline tests cannot scan"))
        self.scanner = guard.start()
        self.addCleanup(guard.stop)
        self.callback_errors.clear()
        gui.last_result = None
        gui.result_source = ""
        gui.saved_run_summary = ""
        gui.close_requested = False
        gui.mode.set(gui.OFFLINE)
        gui.target.set("")
        gui.engine_path.set(ENGINE)
        gui.catalogue_path.set("")
        gui.sample_path.set(str(gui.DEFAULT_SAMPLE))
        gui.show_scan()

    def wait_for_scan(self):
        deadline = time.monotonic() + 10

        def check():
            if gui.scan_thread is None or time.monotonic() >= deadline:
                gui.app.quit()
            else:
                gui.app.after(10, check)

        gui.app.after(0, check)
        gui.app.mainloop()
        self.assertIsNone(gui.scan_thread)
        self.assertFalse(self.callback_errors)

    def run_sample(self, path):
        gui.sample_path.set(str(path))
        gui.show_scan()
        gui.start_scan()
        self.assertEqual(gui.scan_button.cget("state"), "disabled")
        self.wait_for_scan()
        self.assertEqual(gui.scan_button.cget("state"), "normal")
        self.scanner.assert_not_called()

    def labels(self):
        return "\n".join(str(widget.cget("text")) for widget in widgets(gui.content)
                         if isinstance(widget, ctk.CTkLabel))

    def buttons(self, text):
        return [widget for widget in widgets(gui.content)
                if isinstance(widget, ctk.CTkButton) and widget.cget("text") == text]

    def save_fixture(self, **changes):
        scan = json.loads(gui.DEFAULT_SAMPLE.read_text(encoding="utf-8"))
        scan.update(changes)
        path = Path(self.temp.name) / "fixture.json"
        path.write_text(json.dumps(scan), encoding="utf-8")
        return path

    def test_original_sample_dashboard_and_device_selection(self):
        self.run_sample(gui.DEFAULT_SAMPLE)
        gui.show_dashboard()
        self.assertIn("CCTV CANDIDATES", self.labels())
        self.assertIn("Offline sample (sample_scan_result.json)", self.labels())
        gui.show_devices()
        self.assertIn("2 with insufficient evidence", self.labels())
        self.assertEqual(len(self.buttons("View Details")), 2)
        self.buttons("View Details")[0].invoke()
        self.assertIn("Device Details · 192.168.1.50", self.labels())
        self.assertIn("Insufficient evidence", self.labels())
        self.assertIn("CCTV candidate · IP camera", self.labels())
        self.assertIn("Policy rules evaluated: 0 of 4", self.labels())
        self.assertIn("CVE matching was not performed", self.labels())
        self.assertIn("Coverage: 0 of 2 observed ports", self.labels())
        self.assertIn("TCP 554 · RTSP", self.labels())
        self.assertNotIn("No matching policy observations", self.labels())
        self.buttons("Back to Devices")[0].invoke()
        self.buttons("View Details")[1].invoke()
        self.assertIn("Device Details · 192.168.1.51", self.labels())
        self.assertIn("Unknown device", self.labels())

    def test_read_only_catalogue_and_saved_inventory_review(self):
        from Components.Database.test_catalogue import create_test_catalogue, synthetic_inventory

        catalogue = Path(self.temp.name) / "synthetic.db"
        create_test_catalogue(catalogue)
        gui.catalogue_path.set(str(catalogue))
        self.run_sample(self.save_fixture(**synthetic_inventory()))
        gui.show_devices()
        self.assertIn("Offline catalogue", self.labels())
        self.buttons("View Details")[0].invoke()
        self.assertIn("CVE-2099-0001", self.labels())
        self.assertIn("Device exposure is unconfirmed", self.labels())
        self.assertIn("POL-TELNET-01", self.labels())
        gui.catalogue_path.set(str(catalogue.with_name("absent.db")))
        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[0].invoke()
        self.wait_for_scan()
        self.buttons("View Details")[0].invoke()
        self.assertIn("CVE-2099-0001", self.labels())
        self.run_sample(SYNTHETIC)
        self.assertIn("Catalogue unavailable", self.labels())
        gui.show_devices()
        self.buttons("View Details")[0].invoke()
        self.assertNotIn("CVE-2099-0001", self.labels())
        self.assertIn("POL-TELNET-01", self.labels())

    def test_synthetic_finding_details(self):
        self.run_sample(SYNTHETIC)
        gui.show_devices()
        self.buttons("View Details")[0].invoke()
        self.assertIn("Partial assessment", self.labels())
        self.assertIn("Coverage: 1 of 2 observed ports", self.labels())
        self.assertIn("Policy rules evaluated: 1 of 2 · 1 matched · 1 with insufficient evidence", self.labels())
        self.assertIn("POL-TELNET-01 · matched", self.labels())
        self.buttons("Telnet service observed · TCP 23")[0].invoke()
        self.assertIn("Rule: POL-TELNET-01", self.labels())
        self.assertIn("Network service policy observation", self.labels())
        self.assertIn("Evidence: TCP 23 · TELNET", self.labels())
        self.assertIn("Service source: probed", self.labels())
        for text in ("Explain with AI", "Fix Finding"):
            self.assertEqual(self.buttons(text)[0].cget("state"), "disabled")

    def test_unknown_only_notice_preserves_findings_and_survives_reopening(self):
        self.run_sample(SYNTHETIC)
        notice = "No CCTV candidates were identified from the available evidence."
        self.assertIn(notice, gui.scan_status_label.cget("text"))
        gui.show_dashboard()
        self.assertIn(notice, self.labels())
        self.run_sample(gui.DEFAULT_SAMPLE)
        self.assertNotIn(notice, gui.operation_status)
        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[1].invoke()
        self.wait_for_scan()
        self.assertIn(notice, self.labels())
        self.buttons("View Details")[0].invoke()
        self.assertIn("Unknown device", self.labels())
        self.buttons("Telnet service observed · TCP 23")[0].invoke()
        self.assertIn("Rule: POL-TELNET-01", self.labels())

    def test_no_candidate_message_keeps_warning_and_assessment_errors(self):
        scan = json.loads(SYNTHETIC.read_text(encoding="utf-8"))
        host = scan["discovered_devices"][0]
        self.run_sample(self.save_fixture(discovered_devices=[host], observation_status="incomplete",
                                          warnings=["Synthetic incomplete result"]))
        self.assertIn("Incomplete observations", gui.operation_status)
        self.assertIn("No CCTV candidates", gui.operation_status)
        conflict = [dict(host, model="A"), dict(host, model="B")]
        self.run_sample(self.save_fixture(discovered_devices=conflict))
        self.assertIn("device errors", gui.operation_status)
        self.assertNotIn("No CCTV candidates", gui.operation_status)
        self.run_sample(self.save_fixture(discovered_devices=conflict + [dict(host, ip="192.0.2.2")]))
        self.assertIn("device errors", gui.operation_status)
        self.assertIn("No CCTV candidates", gui.operation_status)

    def test_empty_and_failed_scans_replace_previous_results(self):
        self.run_sample(SYNTHETIC)
        self.run_sample(self.save_fixture(discovered_devices=[]))
        gui.show_devices()
        self.assertIn("No host records were reported within the scan scope", self.labels())
        self.assertNotIn("No CCTV candidates", self.labels())
        self.assertEqual(self.buttons("View Details"), [])
        self.run_sample(SYNTHETIC)
        self.run_sample(self.save_fixture(status="failed", error="Synthetic failure", discovered_devices=[]))
        gui.show_devices()
        self.assertIn("Scan failed. Synthetic failure", self.labels())
        self.assertNotIn("No CCTV candidates", self.labels())
        self.assertEqual(self.buttons("View Details"), [])

    def test_incomplete_empty_scan_shows_warning_without_claiming_no_hosts(self):
        self.run_sample(self.save_fixture(discovered_devices=[], observation_status="incomplete",
                                          warnings=["Host count mismatch"]))
        gui.show_devices()
        self.assertIn("Incomplete observations", self.labels())
        self.assertIn("Host count mismatch", self.labels())
        self.assertNotIn("No CCTV candidates", self.labels())
        self.assertNotIn("No hosts were discovered", self.labels())
        self.assertEqual(self.buttons("View Details"), [])

    def test_scanner_evidence_and_empty_ports_survive_analysis_and_history(self):
        xml = b"""<nmaprun>
            <host><status state="up"/><address addrtype="ipv4" addr="192.168.1.50"/></host>
            <host><status state="up"/><address addrtype="ipv4" addr="192.168.1.51"/>
              <address addrtype="mac" addr="02:00:00:00:00:01" vendor="Example NIC"/>
              <ports><port protocol="tcp" portid="443"><state state="open"/>
                <service name="http" method="probed" conf="9" product="Example software"
                         version="1.2" devicetype="example" tunnel="ssl"/>
              </port></ports>
            </host>
            <runstats><finished exit="success"/><hosts up="2"/></runstats>
        </nmaprun>"""
        process = subprocess.CompletedProcess([], 0, xml, b"Example scanner warning")
        with patch.dict(os.environ, {"PAIDEIA_AUTHORIZED_LAN": "192.168.1.0/24"}), \
                patch.object(subprocess, "run", return_value=process) as nmap, patch("sys.stderr"):
            scan_json = run_network_scan("192.168.1.0/24")
            nmap.assert_called_once()
        path = Path(self.temp.name) / "mocked-scanner.json"
        path.write_text(scan_json, encoding="utf-8")
        self.run_sample(path)
        self.assertEqual(gui.last_result["exit_code"], 0)
        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[0].invoke()
        self.wait_for_scan()
        self.assertEqual(gui.last_result["scan"], json.loads(scan_json))
        self.assertIn("Example scanner warning", self.labels())
        self.assertIn("Incomplete observations", self.labels())
        self.assertEqual(len(self.buttons("View Details")), 2)
        self.buttons("View Details")[0].invoke()
        self.assertIn("Insufficient evidence", self.labels())
        self.assertIn("No open port records", self.labels())
        gui.show_devices()
        self.buttons("View Details")[1].invoke()
        for label in ("MAC vendor hint: Example NIC", "Firmware: Unavailable", "Vendor: Unavailable",
                      "Service product: Example software", "Service version: 1.2", "Service confidence: 9",
                      "Device type hint: example", "Tunnel: ssl"):
            self.assertIn(label, self.labels())

    def test_missing_engine_and_previously_loaded_results(self):
        self.run_sample(SYNTHETIC)
        gui.engine_path.set(str(Path(self.temp.name) / "absent.exe"))
        self.run_sample(gui.DEFAULT_SAMPLE)
        self.assertIn("Analysis engine not found", self.labels())
        gui.show_devices()
        self.assertIn("Assessment unavailable", self.labels())
        self.assertNotIn("No CCTV candidates", gui.operation_status)
        self.assertIn("192.168.1.50", self.labels())
        self.assertNotIn("Partial assessment", self.labels())

    def test_conflicting_records_and_present_identification_fields(self):
        scan = json.loads(gui.DEFAULT_SAMPLE.read_text(encoding="utf-8"))
        records = scan["discovered_devices"]
        records[0].update(vendor="Fixture Vendor A", model="Model A", firmware_version="1.0")
        duplicate = copy.deepcopy(records[0])
        duplicate.update(mac="02:00:00:00:00:02", vendor="Fixture Vendor B")
        records.append(duplicate)
        self.run_sample(self.save_fixture(discovered_devices=records))
        gui.show_devices()
        self.assertIn("2 separate scan records for this IP", self.labels())
        self.buttons("View Details")[0].invoke()
        labels = self.labels()
        for text in ("Analysis failed", "Conflicting MAC addresses, vendors", "Scan record 1",
                     "Scan record 2", "Fixture Vendor A", "Fixture Vendor B", "Model A", "Firmware: 1.0"):
            self.assertIn(text, labels)

    def test_synthetic_role_evidence_and_rule_coverage_survive_reopen(self):
        records = json.loads(SYNTHETIC.read_text(encoding="utf-8"))["discovered_devices"]
        records[0]["open_ports"][1]["device_type_hint"] = "Network video recorder"
        self.run_sample(self.save_fixture(discovered_devices=records))
        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[0].invoke()
        self.wait_for_scan()
        self.assertIn("1 partial", self.labels())
        self.buttons("View Details")[0].invoke()
        self.assertIn("CCTV candidate · NVR", self.labels())
        self.assertIn("Device type hint: Network video recorder", self.labels())
        self.assertIn("Policy rules evaluated: 1 of 4 · 1 matched · 3 with insufficient evidence", self.labels())

    def test_saved_multi_policy_review_shows_selected_service_and_confidence(self):
        record = json.loads(SYNTHETIC.read_text(encoding="utf-8"))["discovered_devices"][0]
        probe = dict(record["open_ports"][1], device_type_hint="NVR", service_confidence=9, banner="Synthetic")
        record["open_ports"] = [dict(probe, port=9001, service="FTP"), dict(probe, port=9002, service="RTSP"),
                                dict(probe, port=9003, service="HTTP", tunnel="ssl")]
        self.run_sample(self.save_fixture(discovered_devices=[record]))
        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[0].invoke()
        self.wait_for_scan()
        self.buttons("View Details")[0].invoke()
        self.assertIn("Policy rules evaluated: 4 of 4 · 2 matched", self.labels())
        self.assertIn("POL-HTTP-01 · not matched", self.labels())
        self.assertEqual(len(self.buttons("FTP service observed · TCP 9001")), 1)
        self.buttons("RTSP transport review · TCP 9002")[0].invoke()
        self.assertIn("Rule: POL-RTSP-01", self.labels())
        self.assertIn("Evidence: TCP 9002 · RTSP", self.labels())
        self.assertIn("Service confidence: 9 of 10", self.labels())
        self.assertIn("Verify stream transport settings", self.labels())
        self.assertIn("Transport protection is unverified", self.labels())
        self.assertNotIn("Rule: POL-FTP-01", self.labels())

    def test_single_ip_with_conflicting_models_shows_both_without_findings(self):
        record = json.loads(SYNTHETIC.read_text(encoding="utf-8"))["discovered_devices"][0]
        records = [dict(record, model="Model A"), dict(record, model="Model B")]
        self.run_sample(self.save_fixture(discovered_devices=records))
        gui.show_devices()
        self.assertIn("1 failed", self.labels())
        self.buttons("View Details")[0].invoke()
        for text in ("Conflicting identity evidence", "Conflicting models", "Model A", "Model B",
                     "Policy evaluation unavailable"):
            self.assertIn(text, self.labels())
        self.assertEqual(self.buttons("Telnet service observed · TCP 23"), [])

    def test_legacy_saved_device_does_not_gain_invented_coverage(self):
        self.run_sample(gui.DEFAULT_SAMPLE)
        analysis = gui.last_result["analysis"]
        del analysis["device_status_counts"]
        for device in analysis["devices"]:
            for key in ("coverage", "rule_results", "identity_reason", "device_type"):
                del device[key]
        gui.save_run(gui.last_result, source="offline_sample", source_label="Legacy sample",
                     db_path=gui.database_path)
        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[0].invoke()
        self.wait_for_scan()
        self.buttons("View Details")[0].invoke()
        self.assertIn("CCTV candidate", self.labels())
        self.assertIn("Insufficient evidence", self.labels())
        self.assertNotIn("Policy rules evaluated", self.labels())

    def test_completed_policy_assessment_without_observations(self):
        scan = json.loads(SYNTHETIC.read_text(encoding="utf-8"))
        record = scan["discovered_devices"][0]
        record["open_ports"] = [{"port": 80, "service": "HTTP", "banner": "UNKNOWN",
                                 "cpe": [], "service_method": "probed"}]
        self.run_sample(self.save_fixture(discovered_devices=[record]))
        gui.show_devices()
        self.assertIn("Completed assessment · no matching policy observations", self.labels())
        self.assertNotIn("Insufficient evidence", self.labels())

    def test_navigation_and_overlap_while_worker_is_running(self):
        release = Event()
        started = Event()
        threads = []
        heartbeats = []
        original = gui.analyze_sample

        def delayed(*args):
            threads.append(get_ident())
            started.set()
            if not release.wait(5):
                raise RuntimeError("GUI test did not release the worker")
            return original(*args)

        with patch.object(gui, "analyze_sample", side_effect=delayed) as run:
            try:
                gui.start_scan()
                self.assertIn("Analyzing saved observations", gui.scan_status_label.cget("text"))
                self.assertTrue(started.wait(2))
                gui.app.after(0, lambda: heartbeats.append(get_ident()))
                gui.show_dashboard()
                gui.app.update()
                self.assertEqual(heartbeats, [get_ident()])
                self.assertIn("Operation in progress", self.labels())
                gui.show_scan()
                self.assertEqual(gui.scan_button.cget("state"), "disabled")
                gui.start_scan()
                self.assertEqual(run.call_count, 1)
                self.assertNotEqual(threads, [get_ident()])
            finally:
                release.set()
                self.wait_for_scan()
        self.assertEqual(gui.scan_button.cget("state"), "normal")

    def test_live_requires_acknowledgement_and_target_changes_reset_it(self):
        gui.mode.set(gui.LIVE)
        gui.target.set("192.0.2.0/24")
        gui.authorized.set(True)
        gui.target.set("192.0.2.10")
        gui.show_scan()
        self.assertFalse(gui.authorized.get())
        gui.start_scan()
        self.assertIn("Confirm authorization to scan 192.0.2.10", self.labels())
        self.scanner.assert_not_called()

    def test_authorization_cannot_override_missing_or_exceeded_boundary(self):
        gui.mode.set(gui.LIVE)
        gui.target.set("192.168.2.1")
        for boundary, reason in (("", "PAIDEIA_AUTHORIZED_LAN"), ("192.168.1.0/24", "within the approved LAN")):
            with patch.dict(os.environ, {"PAIDEIA_AUTHORIZED_LAN": boundary}):
                gui.show_scan()
                gui.authorized.set(True)
                gui.start_scan()
                self.assertFalse(gui.authorized.get())
                self.assertIn(reason, gui.scan_status_label.cget("text"))
                self.assertIsNone(gui.scan_thread)
                self.scanner.assert_not_called()

    def test_planned_actions_are_disabled(self):
        for show, title, actions in (
            (gui.show_ai_explainer, "AI Explainer", ["Explain with AI"]),
            (gui.show_fix, "Fix & Rollback", ["Apply Fix", "Rollback"]),
            (gui.show_reports, "Reports", ["Generate Report"]),
            (gui.show_audit, "Audit Log", []),
        ):
            show()
            self.assertIn(title, self.labels())
            self.assertIn("Planned functionality", self.labels())
            for action in actions:
                self.assertEqual(self.buttons(action)[0].cget("state"), "disabled")

    def test_close_waits_for_current_worker_cleanup(self):
        release = Event()
        original = gui.analyze_sample

        def delayed(*args):
            if not release.wait(5):
                raise RuntimeError("GUI test did not release the worker")
            return original(*args)

        with patch.object(gui, "analyze_sample", side_effect=delayed), patch.object(gui.app, "destroy") as destroy:
            try:
                gui.start_scan()
                gui.close_app()
                self.assertTrue(gui.close_requested)
                destroy.assert_not_called()
            finally:
                release.set()
                self.wait_for_scan()
            destroy.assert_called_once()
            self.scanner.assert_not_called()


    def test_reopen_saved_runs_in_existing_device_and_finding_views(self):
        self.run_sample(gui.DEFAULT_SAMPLE)
        self.run_sample(SYNTHETIC)
        gui.last_result = None
        gui.result_source = ""
        gui.show_devices()
        self.buttons("Saved Runs")[0].invoke()
        self.wait_for_scan()
        self.assertIn("Offline sample (synthetic_probed_telnet.json)", self.labels())
        self.assertEqual(len(self.buttons("Open Run")), 2)
        self.buttons("Open Run")[0].invoke()
        self.wait_for_scan()
        self.assertIn("Saved run 2", self.labels())
        self.assertIn("2026-12-11 00:00:00 UTC", self.labels())
        self.assertIn("Analysis finished · see individual device assessments", self.labels())
        self.buttons("View Details")[0].invoke()
        self.assertIn("Partial assessment", self.labels())
        self.buttons("Telnet service observed · TCP 23")[0].invoke()
        self.assertIn("Evidence: TCP 23 · TELNET", self.labels())
        self.assertIn("Saved run 2", self.labels())
        gui.show_devices()
        gui.show_saved_runs()
        self.wait_for_scan()
        self.assertEqual(len(self.buttons("Open Run")), 2)

    def test_database_save_error_keeps_current_result_and_prior_history(self):
        self.run_sample(gui.DEFAULT_SAMPLE)
        with patch.object(gui, "save_run", side_effect=gui.sqlite3.OperationalError("database is locked")):
            self.run_sample(SYNTHETIC)
        self.assertIn("Could not save this run", self.labels())
        gui.show_devices()
        self.assertIn("Partial assessment", self.labels())
        gui.show_saved_runs()
        self.wait_for_scan()
        self.assertEqual(len(self.buttons("Open Run")), 1)
        self.assertIn("Offline sample (sample_scan_result.json)", self.labels())

    def test_damaged_saved_finding_preserves_selection_and_other_runs(self):
        self.run_sample(gui.DEFAULT_SAMPLE)
        self.run_sample(SYNTHETIC)
        # Reopen the good run first so its historical source and timestamp are visible.
        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[1].invoke()
        self.wait_for_scan()
        previous = gui.last_result
        selection = (gui.result_source, gui.saved_run_summary, gui.operation_status)
        with closing(gui.sqlite3.connect(gui.database_path)) as db, db:
            analysis = json.loads(db.execute("SELECT analysis_json FROM analysis_runs WHERE run_id=2").fetchone()[0])
            del analysis["devices"][0]["findings"][0]["evidence"]
            damaged = json.dumps(analysis)
            db.execute("UPDATE analysis_runs SET analysis_json=? WHERE run_id=2", (damaged,))

        gui.show_saved_runs()
        self.wait_for_scan()
        self.buttons("Open Run")[0].invoke()
        self.wait_for_scan()
        self.assertIn("Could not open saved run", self.labels())
        self.assertIn("evidence", self.labels())
        self.assertIs(gui.last_result, previous)
        self.assertEqual((gui.result_source, gui.saved_run_summary, gui.operation_status), selection)
        self.assertEqual(len(self.buttons("Open Run")), 2)
        self.buttons("Open Run")[1].invoke()
        self.wait_for_scan()
        self.buttons("View Details")[0].invoke()
        self.assertIn("CCTV candidate", self.labels())
        with closing(gui.sqlite3.connect(gui.database_path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM analysis_runs").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT analysis_json FROM analysis_runs WHERE run_id=2").fetchone()[0],
                             damaged)

    def test_database_read_error_leaves_current_result_available(self):
        self.run_sample(SYNTHETIC)
        previous = gui.last_result
        with patch.object(gui, "list_runs", side_effect=gui.sqlite3.DatabaseError("invalid database")):
            gui.show_saved_runs()
            self.wait_for_scan()
        self.assertIn("Could not read saved runs", self.labels())
        self.assertIs(gui.last_result, previous)
        gui.show_devices()
        self.assertIn("Partial assessment", self.labels())
        gui.show_saved_runs()
        self.wait_for_scan()
        with patch.object(gui, "load_run", side_effect=ValueError("invalid result data")):
            self.buttons("Open Run")[0].invoke()
            self.wait_for_scan()
        self.assertIn("Could not open saved run", self.labels())
        self.assertIs(gui.last_result, previous)

    def test_history_reads_use_shared_worker_and_allow_navigation(self):
        release = Event()
        started = Event()
        threads = []
        original = gui.list_runs

        def delayed(*args):
            threads.append(get_ident())
            started.set()
            if not release.wait(5):
                raise RuntimeError("GUI test did not release the history worker")
            return original(*args)

        with patch.object(gui, "list_runs", side_effect=delayed) as read:
            try:
                gui.show_saved_runs()
                self.assertTrue(started.wait(2))
                gui.show_scan()
                self.assertEqual(gui.scan_button.cget("state"), "disabled")
                gui.start_scan()
                gui.show_saved_runs()
                self.assertEqual(read.call_count, 1)
                self.assertNotEqual(threads, [get_ident()])
            finally:
                release.set()
                self.wait_for_scan()
        self.assertEqual(gui.current_screen, "scan")
        self.assertEqual(gui.scan_button.cget("state"), "normal")


if __name__ == "__main__":
    unittest.main()
