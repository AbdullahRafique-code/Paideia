# Paideia
Offline CCTV cybersecurity scanner using an FSM based vulnerability engine, local CVE/CVSS database, automatic fixing wherever applicable and an optional local LLM explainer.

## Run the desktop GUI

Use Python with Tk support. Install CustomTkinter and launch the GUI from the repository root.

```powershell
python -m pip install customtkinter
python Components/GUI/main.py
```

The current GUI displays sample data.

## Scanner and scan JSON

The scanner uses the installed Nmap executable. Its CLI requires an explicit local IPv4 address or CIDR network and the `--authorized` flag to confirm permission for that target. Python callers must obtain explicit permission for the target before calling `run_network_scan(target_subnet)`. The scanner checks the address format. Authorization comes from the user or caller.

`run_network_scan(target_subnet)` returns a JSON string. It calls `parse_nmap_xml(xml_output)` to turn captured XML into device and port observations. The CLI writes the result to stdout and sends progress and diagnostics to stderr.

| Level | Fields |
| --- | --- |
| Scan | `scan_id` (UUID string), `timestamp` (UTC scan start), `target_network`, `status`, `error`, `discovered_devices` |
| Device | `ip` (IPv4), `mac`, `open_ports`. The contract permits optional `vendor`, `model`, and `firmware_version` when known. |
| Port | `port` (integer), `service`, `banner`, `cpe` (array of strings), and optional `service_method` (`table` or `probed`) when Nmap reports it. |

A `completed` result has `error: null` and may contain zero devices. A `failed` result has an error message and an empty device array. The scanner uses `UNKNOWN` for missing MAC, service, or banner text and omits unavailable device identity fields. The banner combines available Nmap service details. An open port, service name, or service version is an observation and does not establish CCTV identity, firmware version, or a vulnerability.

The [sample scan](Components/FSM/SampleScan/sample_scan_result.json) is an offline example. It predates the optional `service_method` field.
