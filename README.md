# Paideia
Offline CCTV cybersecurity scanner using an FSM based vulnerability engine, local CVE/CVSS database, automatic fixing wherever applicable and an optional local LLM explainer.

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

The scanner uses the installed Nmap executable. Its CLI requires an explicit local IPv4 address or CIDR network and the `--authorized` flag to confirm permission for that target. Python callers must obtain explicit permission for the target before calling `run_network_scan(target_subnet)`. The scanner checks the address format. Authorization comes from the user or caller.

`run_network_scan(target_subnet)` returns a JSON string. It calls `parse_nmap_xml(xml_output)` to turn captured XML into device and port observations. The CLI writes the result to stdout and sends progress and diagnostics to stderr.

| Level | Fields |
| --- | --- |
| Scan | `scan_id` (UUID string), `timestamp` (UTC scan start), `target_network`, `status`, `error`, `discovered_devices` |
| Device | `ip` (IPv4), `mac`, `open_ports`. The contract permits optional `vendor`, `model`, and `firmware_version` when known. |
| Port | `port` (integer), `service`, `banner`, `cpe` (array of strings), and optional `service_method` (`table` or `probed`) when Nmap reports it. |

A `completed` result has `error: null` and may contain zero devices. A `failed` result has an error message and an empty device array. The scanner uses `UNKNOWN` for missing MAC, service, or banner text and omits unavailable device identity fields. The banner combines available Nmap service details. An open port, service name, or service version is an observation and does not establish CCTV identity, firmware version, or a vulnerability.

The [sample scan](Components/FSM/SampleScan/sample_scan_result.json) is an offline example. It predates the optional `service_method` field.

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
