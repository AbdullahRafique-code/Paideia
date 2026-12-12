# Paideia
Paideia is a Phase-I CCTV assessment prototype with a C++ device FSM, four service review policies, local history and optional offline inventory review against a read-only advisory catalogue. Remediation and LLM explanations remain planned.

## Run the desktop GUI

Use Python with Tk support. Install CustomTkinter and launch the GUI from the repository root.

```powershell
python -m pip install customtkinter
python -m Components.GUI.main
```

Network Scan opens in Offline Sample mode with the original bundled scan selected. Choose another saved JSON file with Browse. Configure the FSM executable with PAIDEIA_FSM_ENGINE or the executable field. The default is build/fsm/Release/fsm_engine.exe.

Run the offline GUI tests with a Tk-enabled Python after building the engine. Use the same PAIDEIA_FSM_ENGINE setting if the executable is elsewhere.

    python -B -m unittest -v Components.GUI.test_gui

## Saved runs

The GUI saves each attempt to `%LOCALAPPDATA%\Paideia\paideia.sqlite3`. Open Devices & Findings → Saved Runs to reopen a result after restarting. Keep private scan JSON outside the checkout or under the ignored `local-data/` directory.

Run the SQLite tests from the repository root. Set `PAIDEIA_FSM_ENGINE` to your compiled executable to include the offline engine round-trip checks.

    python -B -m unittest -v Components.Database.test_database

## Scanner and scan JSON

Offline samples and saved runs need no LAN configuration. For live operation the operator must first set `PAIDEIA_AUTHORIZED_LAN` in the application's environment to one explicitly approved, canonical IPv4 CIDR. Use only a network you have permission to assess. The Phase-I boundary must fit entirely inside one of the private ranges `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`. A single approved host can use a /32 boundary. There is no default. The application does not discover the local interface or independently verify ownership.

`validate_lan_target(target_subnet)` checks that the entire requested address or subnet falls within the configured boundary. The GUI also requires target-specific acknowledgment and clears it when the target changes. The scanner CLI still requires `--authorized`. Python callers must obtain explicit permission for that target before calling `run_network_scan(target_subnet)`.

`run_network_scan(target_subnet)` returns a JSON string. It calls `parse_nmap_xml(xml_output, warnings=None)`, which still returns the device list. Supplying a list captures parser warnings in addition to stderr. The CLI writes one JSON result to stdout. The scanner allows 600 seconds for the whole Nmap process, independently of the existing two-minute host limit and the separate FSM timeout.

The scanner keeps its original 12 TCP ports and service detection settings. Nmap's `--open` output filter can hide entire reachable hosts, so the parser now filters ports itself. Each valid IPv4 host reported up is retained even with `open_ports: []`. Missing hosts cannot be recovered from filtered XML. A host-count mismatch generates a warning. An empty result means no usable host records were reported within scope. Reachability, filtering and timeouts limit what can be observed.

| Level | Fields |
| --- | --- |
| Scan | `scan_id` (UUID string), `timestamp` (UTC scan start), `target_network`, `status`, `error`, `discovered_devices`, `observation_status`, `warnings` (list of strings) |
| Device | `ip` (IPv4), `mac`, `open_ports`. Optional `mac_vendor` is an interface vendor hint. The contract also permits `vendor`, `model` and `firmware_version` when known. |
| Port | `port` (integer), `service`, `banner`, `cpe` (array of strings). Optional `protocol`, `service_method` (`table` or `probed`), `product`, `service_version`, `service_confidence` (integer 0–10), `device_type_hint` and `tunnel` reflect XML fields. |

A `completed` result has `error: null` and may contain zero devices. A `failed` result has an error message and an empty device array. The scanner uses `UNKNOWN` for missing MAC, service, or banner text and omits unavailable device identity fields. The banner combines available Nmap service details. An open port, service name, or service version is an observation and does not establish CCTV identity, firmware version, or a vulnerability.

Only a successful process and explicit XML completion of `success` produce a completed scan. The separate `observation_status` describes the scan data, independently of the FSM assessment.

- `reported` means no warning was detected. Coverage is still limited to the scan scope.
- `incomplete` preserves usable observations alongside warnings. This includes successful-process stderr, skipped or malformed records, host timeouts and inconsistent host counts.
- `unavailable` accompanies a failed scan. Unfinished XML is never treated as a successful empty scan.

The orchestrator and SQLite keep the original scan fields. Older JSON files, including the [original sample](Components/FSM/SampleScan/sample_scan_result.json) and [synthetic Telnet sample](Components/FSM/tests/synthetic_probed_telnet.json), remain valid without the additional fields.

Run the scanner tests with mocked Nmap and synthetic XML. No network access or live configuration is required.

    python -B -m unittest -v Components.Scanner.test_s_scanner

## Device identification and assessment coverage

The C++ engine groups records by IP within a single scan. It retains each original observation in the Python result. A matching sample camera CPE, or an exact supported camera, NVR or DVR label in a probed `device_type_hint` or `product`, can support a `cctv_candidate`. The output includes `device_type`, `identity_reason` and the original `identity_evidence`. These are provisional categories. Banners, port numbers, vendor names and service versions alone cannot establish a device role.

Missing identity information stays unknown. Contradictory MAC addresses, vendors, models, firmware versions or supported role evidence produce a `conflicting` identity and a failed assessment for that IP. Other IPs continue. A conflicting service label excludes only that port from policy evaluation. The parser accepts the existing TCP fixtures without a protocol field and rejects explicitly unsupported transports.

### Predefined service policies (FR-07, UC-01 and UC-02)

The C++ `service_policies` table is evaluated in the existing `EvaluatePolicies` state. These rules flag services for review when the scanner reports the exact service label without a tunnel label. All findings retain `scope: network_service`. The observations cannot establish plaintext traffic, anonymous access, missing authentication, a confirmed misconfiguration or a CVE.

| Rule | Exact service | Applies to | Review |
| --- | --- | --- | --- |
| `POL-TELNET-01` | TELNET | Unknown hosts and CCTV candidates | Is remote terminal access needed? |
| `POL-FTP-01` | FTP | Unknown hosts and CCTV candidates | Is file transfer necessary and protected? |
| `POL-HTTP-01` | HTTP | CCTV candidates only | Check web transport settings. |
| `POL-RTSP-01` | RTSP | CCTV candidates only | Check stream transport settings. |

`resolve_service()` considers each distinct TCP port once. It requires a probed service name and ignores case and surrounding spaces. Port numbers, banners and table guesses alone never trigger a rule. Conflicting service or tunnel labels, unknown tunnels and unresolved service names leave a port unevaluated. Explicit SSL or TLS tunnel labels exclude these review matches, without validating the transport configuration.

For agreeing probes the engine keeps the strongest reported confidence. A reported score below 8 out of 10 leaves the port unresolved. This is a local Phase-I threshold, not a calibrated probability. Older probes without any score remain usable. The scan JSON retains all original records.

`evaluate_policies()` emits one `rule_results` entry per applicable rule. A finding is unique per device, rule and port. Two matching ports for the same rule yield two observations and one matched rule. Coverage counts evaluated rules as `matched` plus `not_matched`. Adding `rules_insufficient_evidence` gives `rules_applicable`. Failed devices have no policy decisions. CVE review has separate coverage.

- `matched` requires at least one qualifying service observation.
- `not_matched` requires at least one observed port, full port coverage and no incomplete scan flag.
- `insufficient_evidence` covers all remaining rule decisions. A host with zero evaluated ports has insufficient evidence. If some ports are evaluated but the scan or port coverage is incomplete, the device assessment is partial. Reliable positive observations survive.

For example, the unchanged synthetic Telnet fixture has one resolved port and one unknown port. The Telnet rule matches, the FTP rule has insufficient evidence and the device remains partial. The original fixture has no probed service labels, so neither host has a policy finding.

`device_status_counts` reports the individual outcomes independently of scan processing completion. The orchestrator rejects missing or duplicate devices, unrelated evidence, inconsistent coverage and malformed findings with exit code 2. It preserves the original scan when available. Previously saved runs remain readable. Rebuild the executable for new analyses.

## Read-only offline inventory review

Use a trusted, closed version-1 `paideia.db` snapshot outside the repository. Select it in Offline Sample mode or set `PAIDEIA_CATALOGUE` before opening the GUI. The offline CLI also accepts `--catalogue`. The Python API accepts `analyze_sample(..., catalogue_path=path)`. Leaving the catalogue unset retains the policy-only workflow. Live operations do not invoke the catalogue.

1. Python opens the snapshot with SQLite `mode=ro&immutable=1` and query-only access. It reads the active completed import and selects published direct records by declared vendor and product. Rejected records and vendor-only candidates are excluded. The import and latest NVD feed dates describe the local snapshot. No refresh or online check occurs.
2. The orchestrator passes a separate temporary reference JSON to the C++ engine. `IdentifyDevice` rejects conflicting identity. `EvaluateCVEs` requires a surveillance candidate and one complete device-level `vendor`, `model` and `firmware_version` record. Only supply these fields from known inventory. The scanner does not infer them from services. Neither bundled sample includes sufficient inventory.
3. The engine compares vendor and product labels ignoring ASCII case and outer spaces. It compares firmware literally, including case. The narrow version format uses letters, digits, dots and underscores and requires a digit. Only an explicit `CVE:CNA` version status counts. Missing versions, default status alone, conflicting declarations, extra qualifiers, ranges, CPE matches and NVD configuration logic stay unresolved. Each advisory ID counts once per device.
4. `EvaluatePolicies` continues independently. A catalogue error leaves policy observations available. Saved runs retain the original scan, review decisions, citations and import metadata in the separate history database. Reopening a run does not query the current catalogue.

Each device's `cve_assessment` contains `status`, `reason`, `evaluated`, `unresolved` and `matches`. The scan-level `cve_status` is the common status or `mixed`. No devices means `not_evaluated`.

| Review status | Meaning |
| --- | --- |
| `matched` | At least one explicit affected inventory match. Device exposure still needs verification. |
| `no_match` | All reviewed product records explicitly list this version as unaffected. |
| `partial` | Some IDs were evaluated and others remain unresolved. Inspect matches too. |
| `unsupported` | All relevant IDs remain unresolved. |
| `no_records` | No exact product in the selected subset. |
| `insufficient_evidence` | Missing role or insufficient device inventory. |
| `catalogue_unavailable` | Catalogue access or validation failed. See `analysis.catalogue.error`. |
| `not_evaluated` | Review was skipped, for example after an identity conflict. |

These results describe only the reviewed inventory and snapshot. They cannot establish device security. The positive tests use fictional inventory and a separate temporary catalogue.

## Run the offline analysis pipeline

Build the C++ engine with a configured C++20 toolchain, then pass its executable and a saved scan to the Python orchestrator. On Windows with the Visual Studio generator and a Release build, run these commands from the repository root.

```powershell
cmake -S Components/FSM -B build/fsm
cmake --build build/fsm --config Release --target fsm_engine
$engine = "build/fsm/Release/fsm_engine.exe"
python -m Components.orchestrator --engine $engine --sample Components/FSM/SampleScan/sample_scan_result.json
python -m Components.orchestrator --engine $engine --sample Components/FSM/tests/synthetic_probed_telnet.json
```

The JSON result contains the original `scan`, the C++ `analysis`, the `exit_code`, an orchestration `error` when applicable, and engine stderr as `diagnostics`. Exit code 0 covers a completed scan, including partial device assessments. Exit code 1 carries valid analysis of a failed scan. Exit code 2 indicates an input or execution error. The engine timeout defaults to 30 seconds and can be set with `--timeout`.

Set `PAIDEIA_FSM_ENGINE` to the executable path to run tests against the compiled engine.

```powershell
$env:PAIDEIA_FSM_ENGINE = $engine
python -B -m unittest -v Components.test_orchestrator
```

For a snapshot check and the complete offline suite, replace the example path with your existing catalogue path. The snapshot test checks both unchanged samples and compares the file hash before and after.

```powershell
$env:PAIDEIA_TEST_CATALOGUE = "C:\path\to\paideia.db"
python -m Components.orchestrator --engine $engine --sample Components/FSM/SampleScan/sample_scan_result.json --catalogue $env:PAIDEIA_TEST_CATALOGUE
python -B -m unittest -v Components.Scanner.test_s_scanner Components.FSM.tests.test_fsm_engine Components.test_orchestrator Components.Database.test_database Components.Database.test_catalogue Components.GUI.test_gui
```
