"""Read a static Paideia advisory catalogue for an offline inventory review."""

from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3


# The original CNA product JSON includes the version list and any restrictions.
# Keep conditional records visible to the engine without flattening their criteria.
_PRODUCT_ROWS = """
    SELECT v.cve_id, a.origin, a.vendor, a.product, a.raw_json,
           EXISTS (SELECT 1 FROM configurations c WHERE c.cve_id = v.cve_id)
           OR EXISTS (SELECT 1 FROM cpe_matches m WHERE m.cve_id = v.cve_id) AS conditional
    FROM vulnerabilities v JOIN affected_products a ON a.cve_id = v.cve_id
    WHERE v.run_id = ? AND v.state = 'PUBLISHED' AND v.scope_class = 'direct'
      AND lower(coalesce(v.nvd_status, '')) != 'rejected'
      AND trim(a.vendor) = ? COLLATE NOCASE AND trim(a.product) = ? COLLATE NOCASE
    ORDER BY v.cve_id, a.affected_id
"""


def _catalogue_metadata(db):
    if db.execute("PRAGMA user_version").fetchone()[0] != 1:
        raise ValueError("Unsupported catalogue schema version.")
    run = db.execute("""
        SELECT r.run_id, r.completed_at
        FROM import_runs r JOIN metadata m ON m.value = CAST(r.run_id AS TEXT)
        WHERE m.key = 'current_import_run'
    """).fetchone()
    if not run or not run["completed_at"]:
        raise ValueError("The catalogue has no completed active import.")
    run_id = run["run_id"]
    count = db.execute("""
        SELECT count(*) FROM vulnerabilities
        WHERE run_id = ? AND state = 'PUBLISHED' AND scope_class = 'direct'
          AND lower(coalesce(nvd_status, '')) != 'rejected'
    """, (run_id,)).fetchone()[0]
    if not count:
        raise ValueError("No published direct records in the active import.")
    feed_date = db.execute("""
        SELECT max(substr(json_extract(details_json, '$.timestamp'), 1, 10))
        FROM source_manifest WHERE run_id = ? AND source = 'NVD'
    """, (run_id,)).fetchone()[0]
    # Validate required tables even when the sample has no inventory fields.
    db.execute(_PRODUCT_ROWS + " LIMIT 0", (run_id, "", ""))
    return {"status": "ready", "run_id": run_id, "imported_at": run["completed_at"],
            "latest_nvd_feed": feed_date, "direct_count": count}


def read_catalogue(path, scan):
    """Return active reference data only for explicitly supplied inventory pairs."""
    file = Path(path).expanduser().resolve(strict=True)
    if not file.is_file() or any(Path(str(file) + ext).exists() for ext in ("-wal", "-journal")):
        raise ValueError("Select a standalone, closed SQLite catalogue snapshot.")

    products = set()
    devices = scan.get("discovered_devices")
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict):
            continue
        fields = (device.get("vendor"), device.get("model"), device.get("firmware_version"))
        if all(isinstance(value, str) and value.strip() for value in fields):
            products.add((fields[0].strip(), fields[1].strip()))

    rows = []
    uri = file.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only = ON")
        db.execute("PRAGMA trusted_schema = OFF")
        metadata = _catalogue_metadata(db)
        for vendor, model in sorted(products):
            for row in db.execute(_PRODUCT_ROWS, (metadata["run_id"], vendor, model)):
                if (not isinstance(row["cve_id"], str)
                        or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", row["cve_id"])
                        or not isinstance(row["raw_json"], str)):
                    raise ValueError("Invalid CVE identifier or product data in the catalogue.")
                product = json.loads(row["raw_json"])
                if not isinstance(row["origin"], str):
                    raise ValueError("Invalid catalogue source.")
                if (not isinstance(product, dict) or product.get("vendor") != row["vendor"]
                        or product.get("product") != row["product"]):
                    raise ValueError("The catalogue product disagrees with its source record.")
                rows.append({"cve_id": row["cve_id"], "origin": row["origin"],
                             "conditional": bool(row["conditional"]), "product": product})
    return {"metadata": metadata, "records": rows}


def _validate_citations(review, records, rows):
    fields = ("vendor", "model", "firmware_version")
    inventory = [tuple(r[k] for k in fields) for r in records
                 if all(isinstance(r.get(k), str) and r[k].strip() for k in fields)]
    if not inventory:
        raise ValueError("missing declared CVE inventory")

    vendor, model, firmware = inventory[0]
    by_id = {}
    for row in rows:
        product = row["product"]
        if (product["vendor"].strip().upper() == vendor.strip().upper()
                and product["product"].strip().upper() == model.strip().upper()):
            by_id.setdefault(row["cve_id"], []).append(row)
    if review["evaluated"] + review["unresolved"] != len(by_id):
        raise ValueError("CVE coverage disagrees with the catalogue")

    seen = set()
    for match in review["matches"]:
        if (not isinstance(match, dict) or not isinstance(match.get("cve_id"), str)
                or match["cve_id"] in seen or match.get("source") != "CVE:CNA"
                or tuple(match.get(k) for k in fields) not in inventory):
            raise ValueError("duplicate or unsupported CVE evidence")
        cited = by_id.get(match["cve_id"], [])
        affected = {"version": firmware, "status": "affected"}
        if not cited or any(row["conditional"] or row["origin"] != "CVE:CNA"
                            or not isinstance(row["product"].get("versions"), list)
                            or affected not in row["product"]["versions"] for row in cited):
            raise ValueError("CVE reference lacks explicit affected evidence")
        seen.add(match["cve_id"])


def validate_cve_assessment(device, records, catalogue):
    """Check the engine's coverage and cited evidence against the two inputs."""
    review = device.get("cve_assessment")
    if review is None and catalogue is None:  # Earlier engines without catalogue support.
        return "not_evaluated"
    if (not isinstance(review, dict) or not isinstance(review.get("matches"), list)
            or not isinstance(review.get("reason"), str) or not review["reason"].strip()
            or any(type(review.get(k)) is not int or review[k] < 0 for k in ("evaluated", "unresolved"))):
        raise ValueError("invalid CVE assessment")

    matches = review["matches"]
    evaluated, unresolved = review["evaluated"], review["unresolved"]
    if len(matches) > evaluated:
        raise ValueError("more CVE matches than evaluated records")
    expected = "not_evaluated"
    if catalogue and device["analysis_status"] != "failed":
        if catalogue["metadata"]["status"] != "ready":
            expected = "catalogue_unavailable"
        elif device["identity"] != "cctv_candidate" or review.get("status") == "insufficient_evidence":
            expected = "insufficient_evidence"
        else:
            _validate_citations(review, records, catalogue["records"])
            expected = "no_records"
            if unresolved:
                expected = "partial" if evaluated else "unsupported"
            elif evaluated:
                expected = "matched" if matches else "no_match"
    if (review.get("status") != expected
            or (expected in ("not_evaluated", "catalogue_unavailable", "insufficient_evidence")
                and (evaluated or unresolved))):
        raise ValueError("inconsistent CVE assessment status")
    return expected
