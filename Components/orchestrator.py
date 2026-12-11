"""Run the Paideia scanner and C++ analysis engine synchronously."""

import argparse
import json
import math
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from .Scanner.s_scanner import run_network_scan


def _empty_result():
    return {"scan": None, "analysis": None, "exit_code": 2, "error": None, "diagnostics": ""}


def _reject_json_constant(token):
    raise ValueError(f"{token} is not a JSON value")


def _parse_analysis(stdout, scan, exit_code):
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

    for device in devices:
        if (not isinstance(device, dict)
                or not isinstance(device.get("ip"), str)
                or device.get("analysis_status") not in ("completed", "partial", "insufficient_evidence", "failed")
                or not isinstance(device.get("findings"), list)):
            raise ValueError("invalid device assessment in analysis")
    return analysis


def analyze_scan_json(scan_json, engine_path, *, timeout=30):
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
    if not isinstance(scan, dict) or not isinstance(scan.get("scan_id"), str):
        result["error"] = "Invalid scan JSON: expected an object with a string scan_id."
        return result
    result["scan"] = scan

    try:
        engine = Path(engine_path).expanduser().absolute()
        with TemporaryDirectory(prefix="paideia-") as directory:
            input_path = Path(directory) / "scan.json"
            input_path.write_text(scan_json, encoding="utf-8")
            try:
                process = subprocess.run(
                    [str(engine), "--analyze", str(input_path)],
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
        result["analysis"] = _parse_analysis(process.stdout, scan, process.returncode)
    except ValueError as error:
        result["error"] = f"Invalid analysis output: {error}"
        return result

    result["exit_code"] = process.returncode
    return result


def analyze_sample(sample_path, engine_path, *, timeout=30):
    """Analyze a saved scan file offline."""
    try:
        scan_json = Path(sample_path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as error:
        result = _empty_result()
        result["error"] = f"Could not read sample file: {error}"
        return result
    return analyze_scan_json(scan_json, engine_path, timeout=timeout)


def scan_and_analyze(target_subnet, engine_path, *, timeout=30):
    """Run the existing scanner. The caller must have authorization for the target."""
    return analyze_scan_json(run_network_scan(target_subnet), engine_path, timeout=timeout)


def main():
    parser = argparse.ArgumentParser(description="Analyze a saved Paideia scan offline.")
    parser.add_argument("--sample", required=True, help="path to a saved scan JSON file")
    parser.add_argument("--engine", required=True, help="path to the compiled fsm_engine executable")
    parser.add_argument("--timeout", type=float, default=30, help="engine timeout in seconds (default: 30)")
    args = parser.parse_args()

    result = analyze_sample(args.sample, args.engine, timeout=args.timeout)
    if result["diagnostics"]:
        print(result["diagnostics"], file=sys.stderr)
    if result["error"]:
        print(result["error"], file=sys.stderr)
    print(json.dumps(result, indent=2))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
