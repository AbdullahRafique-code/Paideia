"""Offline catalogue tests. All inventory and matching advisories here are fictional."""

from contextlib import closing
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from Components import orchestrator
from .catalogue import read_catalogue
from .database import load_run, save_run


ROOT = Path(__file__).resolve().parents[2]
ENGINE = os.environ.get("PAIDEIA_FSM_ENGINE", str(ROOT / "build/fsm/Release/fsm_engine.exe"))
CATALOGUE = os.environ.get("PAIDEIA_TEST_CATALOGUE")
SAMPLE = ROOT / "Components/FSM/SampleScan/sample_scan_result.json"
TELNET = ROOT / "Components/FSM/tests/synthetic_probed_telnet.json"
PRODUCT = {
    "vendor": "Fictional Lab", "product": "Paper Recorder", "defaultStatus": "unknown",
    "versions": [{"version": "1.0", "status": "affected"}, {"version": "1.1", "status": "unaffected"}],
}


def synthetic_inventory():
    scan = json.loads(TELNET.read_text(encoding="utf-8"))
    device = scan["discovered_devices"][0]
    device.update(vendor="Fictional Lab", model="Paper Recorder", firmware_version="1.0")
    device["open_ports"][1].update(device_type_hint="NVR", banner="Synthetic service")
    return scan


def create_test_catalogue(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            PRAGMA user_version = 1;
            CREATE TABLE metadata(key, value);
            INSERT INTO metadata VALUES ('current_import_run', '1');
            CREATE TABLE import_runs(run_id, completed_at);
            INSERT INTO import_runs VALUES (1, '2099-01-01T00:00:00+00:00');
            CREATE TABLE source_manifest(run_id, source, details_json);
            INSERT INTO source_manifest VALUES (1, 'NVD', '{"timestamp":"2099-01-01T00:00:00"}');
            CREATE TABLE vulnerabilities(cve_id PRIMARY KEY, run_id, state, scope_class, nvd_status);
            CREATE TABLE configurations(cve_id);
            CREATE TABLE cpe_matches(cve_id);
            CREATE TABLE affected_products(affected_id INTEGER PRIMARY KEY, cve_id, origin, vendor, product, raw_json);
            INSERT INTO vulnerabilities VALUES ('CVE-2099-0001', 1, 'PUBLISHED', 'direct', 'Analyzed');
        """)
        db.execute("INSERT INTO affected_products VALUES (NULL, ?, ?, ?, ?, ?)",
                   ("CVE-2099-0001", "CVE:CNA", PRODUCT["vendor"], PRODUCT["product"], json.dumps(PRODUCT)))


@unittest.skipUnless(Path(ENGINE).is_file(), "Build the FSM engine first")
class CatalogueTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "catalogue #1.db"
        create_test_catalogue(self.db)
        self.scan = synthetic_inventory()
        self.devices = self.scan["discovered_devices"]
        self.device = self.devices[0]
        guard = patch.object(orchestrator, "run_network_scan", side_effect=AssertionError("Offline only"))
        guard.start()
        self.addCleanup(guard.stop)

    def change(self, sql, *params):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(sql, params)

    def analyze(self, path=None):
        result = orchestrator.analyze_scan_json(json.dumps(self.scan), ENGINE, catalogue_path=path or self.db)
        self.assertEqual(result["exit_code"], 0, result)
        self.assertEqual(result["scan"], self.scan)
        return result["analysis"]

    def review(self, status, evaluated=0, unresolved=0):
        analysis = self.analyze()
        self.assertEqual(analysis["cve_status"], status, analysis)
        review = analysis["devices"][0]["cve_assessment"]
        self.assertEqual((review["status"], review["evaluated"], review["unresolved"]),
                         (status, evaluated, unresolved))
        if status not in ("matched", "partial"):
            self.assertEqual(review["matches"], [])
        return review

    def test_exact_affected_and_unaffected_are_distinct_from_unknown(self):
        self.device.update(vendor="fictional LAB", model=" Paper Recorder ")
        review = self.review("matched", 1)
        self.assertEqual(review["matches"], [{"cve_id": "CVE-2099-0001", "source": "CVE:CNA",
                                             "vendor": "fictional LAB", "model": " Paper Recorder ",
                                             "firmware_version": "1.0"}])
        self.device["firmware_version"] = "1.1"
        self.review("no_match", 1)
        self.device["firmware_version"] = "1.00"
        self.review("unsupported", 0, 1)

    def test_version_strings_are_literal_and_case_sensitive(self):
        self.device["firmware_version"] = "V1.0"
        self.change("UPDATE affected_products SET raw_json=?",
                    json.dumps(dict(PRODUCT, versions=[{"version": "v1.0", "status": "affected"}])))
        self.review("unsupported", 0, 1)
        for value in ("1.0+", "1.0-2.0", "1.x", "1.*", "<2.0"):
            self.device["firmware_version"] = value
            self.review("insufficient_evidence")

    def test_no_substring_alias_keyword_or_sql_fragment(self):
        for field, value in (("model", "Paper"), ("model", "Paper Recorder Pro"),
                             ("vendor", "Fictional"), ("vendor", "' OR 1=1 --")):
            with self.subTest(value=value), patch.dict(self.device, {field: value}):
                self.review("no_records")

    def test_no_service_version_mac_or_split_inventory_fallback(self):
        self.device["open_ports"][1].update(service_version="1.0", product="Paper Recorder")
        self.device["mac_vendor"] = "Fictional Lab"
        for field in ("vendor", "model", "firmware_version"):
            for value in (None, "UNKNOWN", "*", ""):
                with self.subTest(field=field, value=value), patch.dict(self.device, {field: value}):
                    self.review("insufficient_evidence")
        self.devices.append(dict(self.device, model=None))
        self.device["firmware_version"] = None
        self.review("insufficient_evidence")

    def test_unknown_role_and_conflicting_records(self):
        self.device["open_ports"][1].pop("device_type_hint")
        self.review("insufficient_evidence")
        self.device["open_ports"][1]["device_type_hint"] = "NVR"
        self.devices.append(dict(self.device, firmware_version="2.0"))
        self.review("not_evaluated")
        self.assertEqual(self.analyze()["devices"][0]["identity"], "conflicting")

    def test_duplicate_observations_and_advisories_count_once(self):
        self.devices.append(deepcopy(self.device))
        self.change("INSERT INTO affected_products SELECT NULL,cve_id,origin,vendor,product,raw_json FROM affected_products")
        self.assertEqual(len(self.review("matched", 1)["matches"]), 1)
        self.change("UPDATE affected_products SET raw_json=? WHERE affected_id=2",
                    json.dumps(dict(PRODUCT, versions=[{"version": "1.0", "status": "unaffected"}])))
        self.review("unsupported", 0, 1)

    def test_ranges_wildcards_defaults_qualifiers_and_ambiguity_are_unresolved(self):
        affected = PRODUCT["versions"][0]
        for product in (dict(PRODUCT, versions=[dict(affected, lessThan="2.0")]),
                        dict(PRODUCT, versions=[dict(affected, version="1.*"), affected]),
                        dict(PRODUCT, versions=[], defaultStatus="affected"),
                        dict(PRODUCT, versions=[dict(affected, status="unknown")]),
                        dict(PRODUCT, versions=[affected, dict(affected, status="unaffected")]),
                        dict(PRODUCT, platforms=["Example"]), dict(PRODUCT, modules=["Example"])):
            with self.subTest(product=product):
                self.change("UPDATE affected_products SET raw_json=?", json.dumps(product))
                self.review("unsupported", 0, 1)

    def test_non_cna_and_extra_configurations_cannot_be_flattened(self):
        self.change("UPDATE affected_products SET origin='CVE:ADP:0'")
        self.review("unsupported", 0, 1)
        self.change("UPDATE affected_products SET origin='CVE:CNA'")
        self.change("INSERT INTO configurations VALUES ('CVE-2099-0001')")
        self.review("unsupported", 0, 1)

    def test_partial_coverage_and_multiple_devices(self):
        self.change("INSERT INTO vulnerabilities VALUES ('CVE-2099-0002',1,'PUBLISHED','direct',NULL)")
        self.change("""INSERT INTO affected_products SELECT NULL,'CVE-2099-0002',origin,vendor,product,raw_json
                       FROM affected_products""")
        self.change("INSERT INTO cpe_matches VALUES ('CVE-2099-0002')")
        self.assertEqual(len(self.review("partial", 1, 1)["matches"]), 1)
        self.devices.append(dict(self.device, ip="192.0.2.2", model="Other model"))
        analysis = self.analyze()
        self.assertEqual(analysis["cve_status"], "mixed")
        self.assertEqual({d["cve_assessment"]["status"] for d in analysis["devices"]}, {"partial", "no_records"})

    def test_excluded_rows_never_enter_the_matcher(self):
        for index, values in enumerate(((2, "PUBLISHED", "direct", None),
                                        (1, "REJECTED", "direct", None),
                                        (1, "PUBLISHED", "direct", "Rejected"),
                                        (1, "PUBLISHED", "vendor_candidate", None)), 2):
            key = f"CVE-2099-{index:04}"
            self.change("INSERT INTO vulnerabilities VALUES (?,?,?,?,?)", key, *values)
            self.change("""INSERT INTO affected_products SELECT NULL,?,origin,vendor,product,raw_json
                           FROM affected_products WHERE affected_id=1""", key)
        self.assertEqual(len(self.review("matched", 1)["matches"]), 1)

    def test_catalogue_failure_keeps_policy_and_never_creates_a_missing_file(self):
        missing = self.db.with_name("missing.db")
        broken = self.db.with_name("broken.db")
        broken.write_text("invalid", encoding="utf-8")
        self.change("UPDATE affected_products SET raw_json='{}'")
        for path in (missing, broken, self.db):
            analysis = self.analyze(path)
            self.assertEqual(analysis["cve_status"], "catalogue_unavailable")
            self.assertTrue(analysis["catalogue"]["error"])
            self.assertEqual(analysis["devices"][0]["findings"][0]["rule_id"], "POL-TELNET-01")
        self.assertFalse(missing.exists())

    def test_incomplete_import_unknown_schema_and_sidecar(self):
        self.change("UPDATE import_runs SET completed_at=NULL")
        self.review("catalogue_unavailable")
        self.change("PRAGMA user_version=42")
        self.review("catalogue_unavailable")
        Path(str(self.db) + "-wal").touch()
        self.assertIn("standalone", self.analyze()["catalogue"]["error"])

    def test_failed_and_empty_scans(self):
        self.devices.clear()
        self.assertEqual(self.analyze()["cve_status"], "not_evaluated")
        self.scan.update(status="failed", error="Synthetic failure")
        with patch.object(orchestrator, "read_catalogue") as read:
            result = orchestrator.analyze_scan_json(json.dumps(self.scan), ENGINE, catalogue_path=self.db)
        read.assert_not_called()
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(result["analysis"]["cve_status"], "not_evaluated")

    def test_catalogue_is_external_read_only_and_history_is_independent(self):
        before = self.db.read_bytes()
        self.scan["catalogue"] = {"records": [{"cve_id": "invented"}]}
        plain = orchestrator.analyze_scan_json(json.dumps(self.scan), ENGINE)
        self.assertEqual(plain["analysis"]["cve_status"], "not_evaluated")
        with patch.object(orchestrator.subprocess, "run", wraps=subprocess.run) as process:
            result = orchestrator.analyze_scan_json(json.dumps(self.scan), ENGINE, catalogue_path=self.db)
        args = process.call_args.args[0]
        self.assertEqual(args[3], "--catalogue-json")
        self.assertFalse(process.call_args.kwargs["shell"])
        self.assertFalse(Path(args[4]).exists())
        self.assertEqual(before, self.db.read_bytes())
        self.assertEqual(list(self.db.parent.iterdir()), [self.db])
        self.assertEqual(result["analysis"]["cve_status"], "matched")
        self.assertNotIn("records", result["analysis"]["catalogue"])
        history = self.db.with_name("history.sqlite3")
        run = save_run(result, source="offline_sample", source_label="Synthetic", db_path=history)
        self.assertEqual(load_run(run, history)["result"], result)

    def test_reject_fabricated_or_duplicated_citations_and_counts(self):
        analysis = self.analyze()
        refs = read_catalogue(self.db, self.scan)
        for change in ("cve_id", "firmware_version", "duplicate", "count"):
            altered = deepcopy(analysis)
            review = altered["devices"][0]["cve_assessment"]
            del altered["catalogue"]
            if change == "count":
                review["evaluated"] = 2
            elif change == "duplicate":
                review["matches"] *= 2
            else:
                review["matches"][0][change] = "invented"
            with self.assertRaises(ValueError):
                orchestrator._parse_analysis(json.dumps(altered), self.scan, 0, refs)

    @unittest.skipUnless(CATALOGUE, "Set PAIDEIA_TEST_CATALOGUE for the supplied snapshot check")
    def test_supplied_snapshot_with_unmodified_fixtures(self):
        path = Path(CATALOGUE)
        before = hashlib.sha256(path.read_bytes()).digest()
        for sample in (SAMPLE, TELNET):
            result = orchestrator.analyze_sample(sample, ENGINE, catalogue_path=path)
            self.assertEqual(result["exit_code"], 0, result)
            analysis = result["analysis"]
            self.assertEqual(analysis["catalogue"]["status"], "ready")
            self.assertGreater(analysis["catalogue"]["direct_count"], 0)
            self.assertEqual(analysis["cve_status"], "insufficient_evidence")
            self.assertTrue(all(d["cve_assessment"]["matches"] == [] for d in analysis["devices"]))
        self.assertEqual(before, hashlib.sha256(path.read_bytes()).digest())
