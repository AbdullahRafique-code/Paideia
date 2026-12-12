"""Stage 7E offline acceptance checks for UC-01 and UC-02.

Use a Tk-enabled Python and the built FSM. Only temporary history files are used.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from Components import orchestrator
from Components.Database import database
from Components.Database.test_catalogue import create_test_catalogue, synthetic_inventory
from Components.Scanner import s_scanner


ROOT = Path(__file__).resolve().parents[1]
ENGINE = Path(os.environ.get("PAIDEIA_FSM_ENGINE") or ROOT / "build/fsm/Release/fsm_engine.exe").resolve()
TELNET = ROOT / "Components/FSM/tests/synthetic_probed_telnet.json"
# No Nmap process runs. This literal is the only source of scanner observations.
XML = b"""<nmaprun>
  <host><status state="up"/><address addrtype="ipv4" addr="192.168.1.50"/>
    <ports><port protocol="tcp" portid="9001"><state state="open"/>
      <service name="http" method="probed" devicetype="NVR" conf="9" version="example"/>
    </port></ports>
  </host>
  <host timedout="true"><status state="up"/><address addrtype="ipv4" addr="192.168.1.51"/></host>
  <runstats><finished exit="success"/><hosts up="2" down="0" total="2"/></runstats>
</nmaprun>"""


def gui_session(phase, folder):
    """Run in a fresh interpreter so no GUI state survives between sessions."""
    import customtkinter as ctk
    from Components.GUI import main as gui
    from Components.GUI.test_gui import widgets

    gui.app.withdraw()
    gui.database_path = folder / "history.sqlite3"
    errors = []
    gui.app.report_callback_exception = lambda kind, error, trace: errors.append(error)

    def click(text):
        button = next(w for w in widgets(gui.content)
                      if isinstance(w, ctk.CTkButton) and w.cget("text") == text)
        button.invoke()

    def wait():
        deadline = time.monotonic() + 15
        while gui.scan_thread is not None:
            gui.app.update()
            if time.monotonic() > deadline:
                raise TimeoutError("GUI worker did not finish")
            time.sleep(0.01)
        if errors:
            raise errors[0]

    try:
        with patch.object(gui, "scan_and_analyze", side_effect=AssertionError("Offline only")) as live:
            if phase == "save":
                gui.mode.set(gui.OFFLINE)
                gui.sample_path.set(str(folder / "inventory.json"))
                gui.catalogue_path.set(str(folder / "fictional.db"))
                gui.engine_path.set(str(ENGINE))
                gui.show_scan()
                click("Analyze Sample")
                wait()
                if gui.last_result["exit_code"] != 0:
                    raise RuntimeError(gui.last_result["error"])
            else:
                with patch.object(gui, "analyze_sample", side_effect=AssertionError("Unexpected reanalysis")) as run:
                    gui.show_saved_runs()
                    wait()
                    click("Open Run")
                    wait()
                    click("View Details")
                    click("Telnet service observed · TCP 23")
                    run.assert_not_called()
            live.assert_not_called()
            labels = [w.cget("text") for w in widgets(gui.content) if isinstance(w, ctk.CTkLabel)]
            print(json.dumps({"result": gui.last_result, "source": gui.result_source, "labels": labels}))
    finally:
        gui.app.destroy()


class OfflinePipelineTests(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.history = self.folder / "history.sqlite3"

    def save(self, result):
        return database.save_run(result, source="offline_sample", source_label="Synthetic offline case",
                                 db_path=self.history)

    def test_synthetic_xml_through_engine_and_history(self):
        # Replace only the scanner's process module. The engine subprocess is real.
        with patch.object(s_scanner, "subprocess") as fake, patch("sys.stderr"), \
                patch.dict(os.environ, {"PAIDEIA_AUTHORIZED_LAN": "192.168.1.0/24"}):
            fake.run.return_value = subprocess.CompletedProcess([], 0, XML, b"")
            result = orchestrator.scan_and_analyze("192.168.1.0/24", ENGINE)
            fake.run.assert_called_once()
        self.assertEqual(result["exit_code"], 0, result)
        scan = result["scan"]
        self.assertEqual(scan["observation_status"], "incomplete")
        self.assertTrue(scan["warnings"])
        self.assertEqual(scan["discovered_devices"][1]["open_ports"], [])
        self.assertNotIn("firmware_version", scan["discovered_devices"][0])
        candidate, unknown = result["analysis"]["devices"]
        self.assertEqual((candidate["device_type"], candidate["analysis_status"]), ("nvr", "partial"))
        self.assertEqual(candidate["coverage"]["rules_insufficient_evidence"], 3)
        self.assertEqual([f["rule_id"] for f in candidate["findings"]], ["POL-HTTP-01"])
        self.assertEqual(unknown["analysis_status"], "insufficient_evidence")
        self.assertEqual(result["analysis"]["cve_status"], "not_evaluated")
        self.assertEqual(database.load_run(self.save(result), self.history)["result"], result)

    def test_repeat_and_failures_keep_earlier_results(self):
        good = orchestrator.analyze_sample(TELNET, ENGINE)
        first = self.save(good)
        self.save(orchestrator.analyze_sample(TELNET, ENGINE))
        missing = orchestrator.analyze_sample(TELNET, self.folder / "missing.exe")
        self.assertIsNone(missing["analysis"])
        self.save(missing)
        failed_scan = dict(good["scan"], status="failed", error="Synthetic failure", discovered_devices=[])
        failed = orchestrator.analyze_scan_json(json.dumps(failed_scan), ENGINE)
        self.save(failed)
        runs = database.list_runs(self.history)
        self.assertEqual([r["exit_code"] for r in runs], [1, 2, 0, 0])
        self.assertEqual(database.load_run(first, self.history)["result"], good)
        self.assertEqual(database.load_run(runs[0]["run_id"], self.history)["result"], failed)
        with closing(sqlite3.connect(self.history)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM scans").fetchone()[0], 2)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_gui_reopens_saved_review_in_new_process(self):
        def session(phase):
            child = subprocess.run([sys.executable, "-B", "-m", "Components.test_offline_pipeline",
                                    "--gui-session", phase, str(self.folder)], cwd=ROOT, shell=False,
                                   capture_output=True, text=True, timeout=40)
            self.assertEqual(child.returncode, 0, child.stderr)
            return json.loads(child.stdout)

        create_test_catalogue(self.folder / "fictional.db")
        (self.folder / "inventory.json").write_text(json.dumps(synthetic_inventory()), encoding="utf-8")
        first = session("save")
        before = database.load_run(1, self.history)
        self.assertEqual(before["source"], "offline_sample")
        self.assertEqual(before["result"], first["result"])
        self.assertEqual(first["result"]["analysis"]["cve_status"], "matched")
        restored = session("open")
        self.assertIn("Saved run 1", restored["source"])
        self.assertEqual(restored["result"], first["result"])
        self.assertIn("Rule: POL-TELNET-01", restored["labels"])
        self.assertIn("Evidence: TCP 23 · TELNET", restored["labels"])
        self.assertEqual(database.load_run(1, self.history), before)
        self.assertEqual(len(database.list_runs(self.history)), 1)

    def test_uc02_rejects_saved_finding_without_evidence(self):
        result = orchestrator.analyze_sample(TELNET, ENGINE)
        run_id = self.save(result)
        analysis = result["analysis"]
        del analysis["devices"][0]["findings"][0]["evidence"]
        with closing(sqlite3.connect(self.history)) as db, db:
            db.execute("UPDATE analysis_runs SET analysis_json=? WHERE run_id=?", (json.dumps(analysis), run_id))
        with self.assertRaisesRegex(ValueError, "evidence"):
            database.load_run(run_id, self.history)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--gui-session" and sys.argv[2] in ("save", "open"):
        gui_session(sys.argv[2], Path(sys.argv[3]))
    else:
        unittest.main()
