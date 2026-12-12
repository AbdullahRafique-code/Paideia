"""Run the Paideia scanner and C++ analysis engine synchronously."""

import argparse
import ipaddress
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

from .Database.catalogue import read_catalogue, validate_cve_assessment
from .Scanner.s_scanner import run_network_scan


def _empty_result():
    return {"scan": None, "analysis": None, "exit_code": 2, "error": None, "diagnostics": ""}


def _reject_json_constant(token):
    raise ValueError(f"{token} is not a JSON value")


def _has_text(value):
    return isinstance(value, str) and bool(value.strip())


def _check_counts(actual, expected):
    # JSON booleans compare equal to 0 and 1 in Python. They are not counts.
    if actual != expected or any(type(actual[key]) is not int for key in expected):
        raise ValueError("missing or inconsistent coverage counts")


def _validate_identity(device, ports):
    identity = device.get("identity")
    category = device.get("device_type")
    evidence = device.get("identity_evidence")
    if (identity not in ("unknown", "cctv_candidate", "conflicting")
            or not _has_text(device.get("identity_reason")) or not isinstance(evidence, list)):
        raise ValueError("invalid device identity or missing reason. Check that fsm_engine was rebuilt for Stage 7B.")
    if identity == "cctv_candidate":
        if category not in ("ip_camera", "nvr", "dvr") or not evidence:
            raise ValueError("CCTV candidate lacks a supported category or evidence")
    elif category != "unknown" or (identity == "conflicting" and device["analysis_status"] != "failed"):
        raise ValueError("inconsistent device identity")

    seen = set()
    for item in evidence:
        if not isinstance(item, dict) or type(item.get("port")) is not int:
            raise ValueError("invalid identity evidence")
        field, value = item.get("field"), item.get("value")
        sources = ports.get(item["port"], [])
        if field == "cpe":
            supported = any(value in p["cpe"] for p in sources)
        elif field in ("product", "device_type_hint"):
            supported = any(p.get("service_method") == "probed" and p.get(field) == value for p in sources)
        else:
            supported = False
        if not supported or not _has_text(value):
            raise ValueError("identity evidence missing from original scan")
        key = (item["port"], field, value)
        if key in seen:
            raise ValueError("duplicate identity evidence")
        seen.add(key)


# The engine decides each rule. Check its output against the original observations
# before the GUI or saved history can rely on it.
_GENERAL_POLICIES = {
    "POL-TELNET-01": ("TELNET", "Telnet service observed"),
    "POL-FTP-01": ("FTP", "FTP service observed"),
}
_CANDIDATE_POLICIES = {
    "POL-HTTP-01": ("HTTP", "HTTP transport review"),
    "POL-RTSP-01": ("RTSP", "RTSP transport review"),
}


def _resolved_services(ports):
    resolved = {}
    for number, records in ports.items():
        probes = [p for p in records if p.get("service_method") == "probed"
                  and p["service"].strip().upper() not in ("", "UNKNOWN", "N/A", "UNAVAILABLE", "-", "TCPWRAPPED")]
        labels = set()
        for probe in probes:
            confidence = probe.get("service_confidence")
            tunnel = probe.get("tunnel")
            if confidence is not None and (type(confidence) is not int or not 0 <= confidence <= 10):
                raise ValueError("invalid service confidence")
            if tunnel is not None and not isinstance(tunnel, str):
                raise ValueError("invalid tunnel metadata")
            labels.add((probe["service"].strip().upper(), (tunnel or "").strip().upper()))
        if len(labels) != 1:
            continue
        _, tunnel = labels.pop()
        scores = [p["service_confidence"] for p in probes if p.get("service_confidence") is not None]
        strongest = max(scores, default=None)
        if (strongest is not None and strongest < 8) or tunnel not in ("", "SSL", "TLS"):
            continue
        if not tunnel and any(p.get("tunnel") for p in probes):
            continue
        resolved[number] = [p for p in probes if p.get("service_confidence") == strongest]
    return resolved


def _validate_policy_results(device, ports, incomplete):
    status = device["analysis_status"]
    observed, evaluated = device.get("ports_observed"), device.get("ports_evaluated")
    if (type(observed) is not int or observed != len(ports)
            or type(evaluated) is not int or not 0 <= evaluated <= observed):
        raise ValueError("invalid observed or evaluated port count")

    rules, findings = device.get("rule_results"), device["findings"]
    if status == "failed":
        if not _has_text(device.get("error")) or evaluated or findings or rules != []:
            raise ValueError("failed device needs an error and no policy results")
    else:
        resolved = _resolved_services(ports)
        if evaluated != len(resolved):
            raise ValueError("port coverage unsupported by the scan evidence")
        expected = "completed" if evaluated == observed and not incomplete else "partial"
        if not evaluated:
            expected = "insufficient_evidence"
        if status != expected or device.get("error") is not None:
            raise ValueError("device status disagrees with coverage")

        policies = _GENERAL_POLICIES.copy()
        if device["identity"] == "cctv_candidate":
            policies.update(_CANDIDATE_POLICIES)
        if not isinstance(rules, list) or len(rules) != len(policies):
            raise ValueError("missing or unexpected policies. Rebuild fsm_engine for Stage 7D.")
        matched = _validate_findings(findings, policies, resolved)
        seen = set()
        for rule in rules:
            if not isinstance(rule, dict) or not _has_text(rule.get("rule_id")):
                raise ValueError("invalid policy result")
            rule_id = rule["rule_id"]
            outcome = "not_matched" if status == "completed" else "insufficient_evidence"
            if rule_id in matched:
                outcome = "matched"
            if (rule_id not in policies or rule_id in seen or rule.get("outcome") != outcome
                    or not _has_text(rule.get("reason"))):
                raise ValueError("duplicate or inconsistent policy result")
            seen.add(rule_id)

    _check_counts(device.get("coverage"), {
        "rules_applicable": len(rules),
        "rules_evaluated": sum(r["outcome"] in ("matched", "not_matched") for r in rules),
        "rules_matched": sum(r["outcome"] == "matched" for r in rules),
        "rules_insufficient_evidence": sum(r["outcome"] == "insufficient_evidence" for r in rules),
    })


def _validate_findings(findings, policies, resolved):
    expected = {(rule_id, number) for rule_id, (service, _) in policies.items()
                for number, probes in resolved.items()
                if probes[0]["service"].strip().upper() == service and not probes[0].get("tunnel")}
    seen = set()
    for finding in findings:
        if (not isinstance(finding, dict) or not _has_text(finding.get("rule_id"))
                or finding["rule_id"] not in policies or finding.get("title") != policies[finding["rule_id"]][1]
                or finding.get("type") != "policy_observation" or finding.get("scope") != "network_service"
                or "severity" not in finding or finding["severity"] is not None
                or finding.get("remediation_status") != "not_evaluated"):
            raise ValueError("invalid network service finding")
        evidence = finding.get("evidence")
        if not isinstance(evidence, dict) or type(evidence.get("port")) is not int:
            raise ValueError("invalid finding evidence")
        key = (finding["rule_id"], evidence["port"])
        if key in seen or key not in expected:
            raise ValueError("duplicate or unsupported finding evidence")
        fields = {"port", "service", "service_method", "banner", "cpe"}
        probes = resolved[evidence["port"]]
        if probes[0].get("service_confidence") is not None:
            if type(evidence.get("service_confidence")) is not int:
                raise ValueError("missing or invalid finding confidence")
            fields.add("service_confidence")
        if set(evidence) != fields or not any(all(p.get(k) == evidence[k] for k in fields) for p in probes):
            raise ValueError("finding evidence differs from the original service record")
        seen.add(key)
    if seen != expected:
        raise ValueError("missing service observation")
    return {rule_id for rule_id, _ in seen}


def _parse_analysis(stdout, scan, exit_code, catalogue=None):
    analysis = json.loads(stdout, parse_constant=_reject_json_constant)
    if not isinstance(analysis, dict):
        raise ValueError("expected an analysis JSON object")
    if analysis.get("scan_id") != scan["scan_id"]:
        raise ValueError("analysis scan ID does not match the original scan ID")

    failed = exit_code == 1
    scan_status = "failed" if failed else "completed"
    if analysis.get("scan_status") != scan.get("status") or analysis.get("scan_status") != scan_status:
        raise ValueError("analysis scan status does not match the input and process exit code")

    statuses = ("not_run",) if failed else ("completed", "partial")
    devices = analysis.get("devices")
    if analysis.get("analysis_status") not in statuses or not isinstance(devices, list):
        raise ValueError("invalid analysis status or device list")
    if failed and (devices or not isinstance(analysis.get("error"), str) or not analysis["error"]):
        raise ValueError("a failed scan analysis must contain an error and an empty device list")

    # Duplicate scan records can share an IP. The FSM must assess each IP once.
    if not isinstance(scan.get("discovered_devices"), list):
        raise ValueError("missing device records in original scan")
    observations = {}
    records = {}
    for record in scan["discovered_devices"]:
        if (not isinstance(record, dict) or not _has_text(record.get("ip"))
                or not isinstance(record.get("open_ports"), list)):
            raise ValueError("invalid device in original scan")
        ipaddress.IPv4Address(record["ip"])
        records.setdefault(record["ip"], []).append(record)
        ports = observations.setdefault(record["ip"], {})
        for port in record["open_ports"]:
            if (not isinstance(port, dict) or type(port.get("port")) is not int
                    or not isinstance(port.get("service"), str) or not isinstance(port.get("cpe"), list)):
                raise ValueError("invalid port in original scan")
            ports.setdefault(port["port"], []).append(port)

    counts = {"completed": 0, "partial": 0, "insufficient_evidence": 0, "failed": 0}
    cve_statuses = set()
    for device in devices:
        if (not isinstance(device, dict)
                or not isinstance(device.get("ip"), str)
                or device.get("analysis_status") not in ("completed", "partial", "insufficient_evidence", "failed")
                or not isinstance(device.get("findings"), list)):
            raise ValueError("invalid device assessment in analysis")
        ports = observations.pop(device["ip"], None)
        if ports is None:
            raise ValueError("unexpected or duplicate device IP in analysis")
        _validate_identity(device, ports)
        _validate_policy_results(device, ports, scan.get("observation_status") == "incomplete")
        cve_statuses.add(validate_cve_assessment(device, records[device["ip"]], catalogue))
        counts[device["analysis_status"]] += 1
    if observations:
        raise ValueError("missing device assessment in analysis")
    expected = "mixed" if len(cve_statuses) > 1 else next(iter(cve_statuses), "not_evaluated")
    if analysis.get("cve_status") != expected or "catalogue" in analysis:
        raise ValueError("inconsistent CVE review summary")
    if catalogue:
        analysis["catalogue"] = catalogue["metadata"]
    if failed:
        if analysis["error"] != scan.get("error"):
            raise ValueError("failed scan error differs from input")
    elif (analysis.get("error") is not None
          or (analysis["analysis_status"] == "partial") != bool(counts["failed"])):
        raise ValueError("scan analysis status disagrees with device errors")
    _check_counts(analysis.get("device_status_counts"), counts)
    return analysis


def analyze_scan_json(scan_json, engine_path, *, timeout=30, catalogue_path=None):
    """Analyze scanner JSON and return the original scan plus the engine result."""
    result = _empty_result()
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        result["error"] = "The engine timeout must be a finite positive number of seconds."
        return result
    if not isinstance(scan_json, str):
        result["error"] = "Invalid scan JSON: expected JSON text."
        return result
    try:
        scan = json.loads(scan_json, parse_constant=_reject_json_constant)
    except ValueError as error:
        result["error"] = f"Invalid scan JSON: {error}"
        return result
    if not isinstance(scan, dict) or not _has_text(scan.get("scan_id")):
        result["error"] = "Invalid scan JSON: expected an object with a nonempty string scan_id."
        return result
    result["scan"] = scan

    catalogue = None
    if catalogue_path and scan.get("status") == "completed":
        try:
            catalogue = read_catalogue(catalogue_path, scan)
        except (OSError, sqlite3.Error, ValueError) as error:
            # A missing or unusable reference snapshot must not erase policy results.
            catalogue = {"metadata": {"status": "unavailable", "error": str(error)}, "records": []}

    try:
        engine = Path(engine_path).expanduser().absolute()
        with TemporaryDirectory(prefix="paideia-") as directory:
            input_path = Path(directory) / "scan.json"
            input_path.write_text(scan_json, encoding="utf-8")
            command = [str(engine), "--analyze", str(input_path)]
            if catalogue:
                references = Path(directory) / "catalogue.json"
                references.write_text(json.dumps(catalogue, allow_nan=False), encoding="utf-8")
                command.extend(["--catalogue-json", str(references)])
            try:
                process = subprocess.run(
                    command,
                    shell=False, capture_output=True, timeout=timeout,
                )
            except FileNotFoundError:
                result["error"] = f"Analysis engine not found: {engine}"
                return result
            except OSError as error:
                result["error"] = f"Could not start the analysis engine: {error}"
                return result
    except subprocess.TimeoutExpired as error:
        result["error"] = f"Analysis engine timed out after {timeout} seconds."
        if error.stderr:
            result["diagnostics"] = error.stderr.decode("utf-8", errors="replace").strip()
        return result
    except (OSError, ValueError) as error:
        result["error"] = f"Could not prepare or clean up analysis input: {error}"
        return result

    result["diagnostics"] = process.stderr.decode("utf-8", errors="replace").strip()
    if process.returncode not in (0, 1):
        result["error"] = f"Analysis engine exited with code {process.returncode}."
        return result
    try:
        result["analysis"] = _parse_analysis(process.stdout, scan, process.returncode, catalogue)
    except ValueError as error:
        result["error"] = f"Invalid analysis output: {error}"
        return result

    result["exit_code"] = process.returncode
    return result


def analyze_sample(sample_path, engine_path, *, timeout=30, catalogue_path=None):
    """Analyze a saved scan file offline."""
    try:
        scan_json = Path(sample_path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as error:
        result = _empty_result()
        result["error"] = f"Could not read sample file: {error}"
        return result
    return analyze_scan_json(scan_json, engine_path, timeout=timeout, catalogue_path=catalogue_path)


def scan_and_analyze(target_subnet, engine_path, *, timeout=30):
    """Run the existing scanner. The caller must have authorization for the target."""
    return analyze_scan_json(run_network_scan(target_subnet), engine_path, timeout=timeout)


def main():
    parser = argparse.ArgumentParser(description="Analyze a saved Paideia scan offline.")
    parser.add_argument("--sample", required=True, help="path to a saved scan JSON file")
    parser.add_argument("--engine", required=True, help="path to the compiled fsm_engine executable")
    parser.add_argument("--catalogue", default=os.environ.get("PAIDEIA_CATALOGUE"),
                        help="optional read-only paideia.db for offline inventory review")
    parser.add_argument("--timeout", type=float, default=30, help="engine timeout in seconds (default: 30)")
    args = parser.parse_args()

    result = analyze_sample(args.sample, args.engine, timeout=args.timeout, catalogue_path=args.catalogue)
    if result["diagnostics"]:
        print(result["diagnostics"], file=sys.stderr)
    if result["error"]:
        print(result["error"], file=sys.stderr)
    print(json.dumps(result, indent=2))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
