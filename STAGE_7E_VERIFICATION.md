# Paideia Phase-I verification

> **Stage 7F follow-up.** The results below describe the Stage 7E baseline. E-04 is now a required regression test. Saved results are checked before display, and UC-01 A1 identifies runs with assessed hosts but no CCTV candidates. The GUI tests also check that a damaged run leaves the previous selection and stored records intact.

**Stage 7E | 12 December 2026 | Offline testing only**

**Decision.** The offline prototype is suitable for a supervised demonstration with the tested fixtures. One acceptance check remains open. A historical policy finding with missing evidence can break the device details view. The full product specified in v7 remains incomplete.

The baseline is the local `vs/integration` working tree at `54efeb1` plus the approved, uncommitted work through Stage 7D. The commit alone does not reproduce this build. Stage 7E adds verification material only. The source of requirements is [FYP Phase-I Documentation Working v7](<FYP Phase-I Documentation Working v7.docx>), including the requirements lists and Tables 3–10. IDs below match that document.

## What ran

The Windows x64 Release build succeeded on Windows 11 25H2, build 26200, with CMake 4.4.2, MSVC and C++20. The GUI tests used 64-bit Python 3.14.4, Tk 8.6, CustomTkinter 5.2.2 and SQLite 3.50.4. The initial 126 tests passed. The final run executed 130 tests in 37.539 seconds, with 129 passes, one expected failure and no skips.

| Suite | Passed | Open | Main evidence |
| --- | ---: | ---: | --- |
| [Scanner](Components/Scanner/test_s_scanner.py) | 28 | 0 | Scope checks, XML parsing, warnings, timeouts, process failures |
| [FSM and parser](Components/FSM/tests/test_fsm_engine.py) | 30 | 0 | Identity conflicts, role evidence, four policy rules, duplicates, coverage |
| [Orchestrator](Components/test_orchestrator.py) | 20 | 0 | Real executable, exit codes, output validation and temporary files |
| [History](Components/Database/test_database.py) | 10 | 0 | Snapshot identity, attempts, transactions, malformed JSON and read errors |
| [Catalogue](Components/Database/test_catalogue.py) | 16 | 0 | Fictional applicability cases, unsupported declarations, real snapshot and hash |
| [GUI](Components/GUI/test_gui.py) | 22 | 0 | Worker, navigation, status, history, errors and disabled actions |
| [New end-to-end suite](Components/test_offline_pipeline.py) | 3 | 1 | XML to saved assessment, failed attempts, process restart, damaged evidence |

The Python test runner prints `OK (expected failures=1)`. The expected failure below is a real unmet acceptance criterion. It is excluded from the pass count.

### Acceptance cases

| Case | Inputs and steps | Expected result | Observed result |
| --- | --- | --- | --- |
| E-01 · UC-01, NFR-07 | Substitute synthetic XML at the scanner process boundary. Pass the result through the real orchestrator, C++ executable and temporary SQLite history. | Preserve warnings and both hosts. Evaluate supported observations only. | **Pass.** One NVR candidate had a partial assessment with one HTTP review and three inconclusive rules. The second host timed out and remained listed with no ports. No firmware was inferred. The reloaded result equalled the original. |
| E-02 · FR-05, FR-09 | Save the same sample twice, simulate a missing executable and then a failed scan. | Four separate attempts, prior successes intact, no duplicate snapshot for the repeated payload. | **Pass.** Exit codes in execution order were 0, 0, 2, 1. Two snapshots, four attempts, zero foreign key violations and SQLite integrity check `ok`. |
| E-03 · UC-02 | First GUI process saves a fictional inventory review. Exit and start a second interpreter. Open the saved run, device and Telnet observation. | Same observations, catalogue decision, evidence, source and timestamp. No reanalysis or new attempt. | **Pass.** Complete restored result and run were equal to their originals. Finding details referenced the correct TCP service. Exactly one run remained. |
| E-04 · UC-02 E2 | In a disposable history only, remove `evidence` from one stored finding while keeping valid JSON. Reopen it. | Reject the damaged result before replacing a valid selection. Show a clear error and retain access to intact runs. | **Open.** `load_run()` returned the incomplete object. Selecting the device raised `KeyError('evidence')`. A separate intact run was still readable. |
| E-05 · FR-06, FR-07 | Analyze both unchanged bundled samples with the supplied catalogue. | No inventory matches on incomplete identity. Preserve independent service observations. | **Pass.** Both returned `insufficient_evidence` for CVE review. The original had no policy observations. The synthetic Telnet fixture retained one policy observation and partial coverage. |

E-01 through E-04 are in the new suite. E-05 combines the existing catalogue, FSM and orchestrator fixture checks. Positive inventory matches use only a fictional catalogue and fictional device metadata. The supplied snapshot's last NVD feed date is 2026-07-31. Its SHA-256 before and after verification was `eec41e8989e7d1dad879a60249d50525c7334df95cc6d8ba8dbe51f670964bb2`. No catalogue update or source dataset import was performed.

### GUI and offline checks

These additional measurements are separate from the 130 test cases. The windows were withdrawn. Times use Python's monotonic performance counter through the Tk idle update. They measure widget state, excluding visible-screen painting and human interaction.

| Action | Trials | Observed time |
| --- | ---: | ---: |
| Offline start to first status | 5 | 2.86–3.55 ms |
| Dashboard | 5 | 108.20–119.55 ms |
| Scan screen | 5 | 166.69–190.19 ms |
| Device list | 5 | 167.36–179.20 ms |
| Device details | 5 | 197.46–229.87 ms |
| Finding details | 5 | 167.60–181.61 ms |
| Authorized-target control flow with simulated scanner process | 1 | 10.59 ms to first status |

For the last check, the process interface was replaced before invoking the GUI. An unacknowledged operation was blocked. With acknowledgment, the substitute held the worker while a GUI callback ran and navigation remained available. A second start was ignored. Releasing the worker produced a saved assessment. A subsequent simulated process failure cleared current device results and preserved the first run. The application labels this path as live, so its test history was confined to a disposable database. **No Nmap process or live scan ran.**

A Python audit hook in these supplementary checks observed only the expected engine launches and no requests through the monitored Python socket APIs. This is limited process evidence. Native child processes and the operating system were not covered by a network trace. The single-host widget timings fall within the numerical thresholds in NFR-12 and NFR-13 on this machine. Reference-machine, larger-history and visible-render timing remain unverified.

## Requirements traceability

| Classification | Code | Functional | Non-functional |
| --- | --- | ---: | ---: |
| Implemented and tested | T | 3 | 1 |
| Partially implemented | P | 5 | 6 |
| Implemented but not sufficiently verified | V | 2 | 4 |
| Not implemented | N | 14 | 7 |
| Total | | 24 | 18 |

Each classification applies to the stated requirement. A successful offline run alone cannot verify live network behavior. Disabled controls and absent subsystems do not establish that their safeguards work.

### Functional requirements

| ID | Scope | Status | Evidence and remaining gap |
| --- | --- | :---: | --- |
| FR-01 | Initiate an authorized local IPv4 scan | V | `validate_lan_target()` and `start_scan()` enforce the configured boundary and target acknowledgment. Tested the interface with a simulated process. No authorized hardware run. |
| FR-02 | Discover supported surveillance devices | P | Synthetic cameras, NVRs and DVRs become candidates from limited structured hints. Reachability, missed devices and false positives on physical equipment remain unmeasured. |
| FR-03 | Open ports and detected services | V | Scanner and parser preserve TCP service evidence, warnings and reachable hosts without usable ports. Twelve configured TCP ports and synthetic XML only. No physical ground truth. |
| FR-04 | Vendor, model and firmware where obtainable | P | Optional fields and conflicting records survive the pipeline. MAC vendor and service version remain hints. The scanner does not reliably populate device-level vendor, model and firmware. |
| FR-05 | Store scans and discovered devices | T | `scans` stores the original device list and `analysis_runs` stores separate attempts. E-01 to E-03 verify persistence, reuse and reopening. |
| FR-06 | Compare identified devices with local CVEs | P | `read_catalogue()` and `evaluate_cves()` cover exact declared offline inventory and a limited set of explicit affected versions. Conditional applicability, ranges and automatic scanner-derived inventory remain unresolved. |
| FR-07 | Evaluate predefined policies | P | `evaluate_policies()` covers Telnet and FTP generally, HTTP and RTSP for candidates. These are service reviews. Configuration, access and transport protection are unverified. |
| FR-08 | Bounded default-credential check | N | No credential component. No credential tests performed. |
| FR-09 | Store findings, evidence and classification | T | `analysis_json` preserves policy type, scope, original evidence, coverage and separate inventory citations. E-03 verified equality after restart. Storage does not confer authenticity on damaged data. |
| FR-10 | Display findings for each device | T | Device selection, multiple policy observations and catalogue reviews work for intact records. UC-02 E2 remains an exception-handling defect. |
| FR-11 | Plain-language local explanation | N | The AI explanation action is disabled. |
| FR-12 | Requested technical explanation with CVE information | N | Raw evidence and citations are displayed. A technical explanation workflow is absent. |
| FR-13 | Verified remediation availability | N | The engine reports `not_evaluated`. No eligibility decision exists. |
| FR-14 | Approval before remediation | N | No approval or execution workflow. LAN acknowledgment applies only to scanning. |
| FR-15 | Pre-change configuration snapshot | N | Historical scans contain observations. Restorable configuration snapshots are absent. |
| FR-16 | Verified predefined remediation | N | The Fix screen is a disabled placeholder. |
| FR-17 | Safe automatic rollback | N | No reversible-action or recovery engine. |
| FR-18 | Manual rollback | N | No rollback operation or stored restoration state. |
| FR-19 | Local scan and remediation audit | P | Attempts have timestamps, sources, exit codes and diagnostics. The audit screen is a placeholder. There is no independent action log or remediation history. |
| FR-20 | PDF export | N | No export implementation. |
| FR-21 | CSV export | N | No export implementation. |
| FR-22 | Configure periodic scans | N | No scheduler or saved scheduling preferences. |
| FR-23 | Compare periodic results | N | History can be reopened. No change comparison is computed. |
| FR-24 | Update the local vulnerability database | N | Selecting an existing read-only snapshot does not implement an update workflow. |

### Non-functional requirements

| ID | Scope | Status | Evidence and remaining gap |
| --- | --- | :---: | --- |
| NFR-01 | Local handling without cloud disclosure | P | Implemented analysis and storage use local processes, files and SQLite. Local LLM inference is absent. |
| NFR-02 | Zero external requests in normal offline use | V | No monitored Python socket requests in the supplementary checks. Need independent traffic verification for the entire process tree and normal supported operations. |
| NFR-03 | Restrict actions to approved fixes | N | Remediation catalogue and execution restrictions are absent. |
| NFR-04 | Prevent execution of LLM output | N | There is currently no LLM output or execution path. A future integration boundary cannot be tested yet. |
| NFR-05 | Sensitive access data excluded from logs and reports | N | No credential or export workflow and no tested redaction policy for stored diagnostics. No actual credential exposure was established. |
| NFR-06 | Deterministic findings remain viewable on LLM failure | N | The current views work independently of AI. There is no integrated LLM failure path to exercise. |
| NFR-07 | Isolate device failures | T | Timed-out synthetic host retained alongside a usable host in E-01. FSM conflict tests isolate the failed IP. Whole-scan input and process failures remain distinct. |
| NFR-08 | External failures logged without terminating the app | P | Missing engine, invalid output and catalogue errors preserve independent results. History captures some failures. Dedicated audit recording is absent, especially when history is unavailable. |
| NFR-09 | Preserve reversible pre-change state | N | No configuration restoration data. |
| NFR-10 | Prevent unsafe rollback of non-reversible actions | N | No action classification or rollback safeguard. |
| NFR-11 | Nonblocking scan, inference and reporting | P | The worker thread and Tk polling handle analysis and database operations. Navigation, overlap prevention and shutdown are tested. Report and inference workers are absent. |
| NFR-12 | Ordinary GUI actions within 2 seconds | V | Five trials per listed action. Longest measured widget update was 229.87 ms. Visible reference-system and large-history testing remains open. |
| NFR-13 | First scan status within 5 seconds | V | Widget status was set within 10.59 ms across the measured cases. Screen painting and physical-device operation remain unverified. |
| NFR-14 | Windows 10 and 11 x64 | V | Verified Windows 11 x64 only. No Windows 10 run. |
| NFR-15 | Complete offline operation after installation | P | Implemented sample analysis, catalogue lookup and history run locally. Explanation, remediation and export remain absent. |
| NFR-16 | Plain-language and technical options per finding | P | Rule reasons and technical evidence are visible. The two requested explanation options are incomplete. |
| NFR-17 | Audit every remediation action | N | No remediation workflow or action audit record. |
| NFR-18 | Keep policy, CVE and fix definitions outside the GUI | P | C++ owns the policy table, Python validates expected IDs and titles, and the SQLite catalogue is external to the GUI. No supported-fix definitions exist. |

## Use cases and remaining acceptance gaps

| Use case | What the demonstration supports | Gap |
| --- | --- | --- |
| UC-01 Scan Local Network | Offline replay and synthetic scanner response through the actual worker, engine and history. Unknown devices, partial coverage, no results and failures stay distinct. | Partial. A1 has a candidate count but lacks an explicit no-supported-device message for unknown-only runs. A2 works with incomplete identity. A3 separates rule and catalogue outcomes. A4 has no credential-check capability state. E1–E4 have partial error handling without the specified audit trail. No hardware verification. |
| UC-02 View Devices and Security Findings | Current and saved device selection, policy details, evidence, unknown fields, classification and offline review. E-03 confirms viewing leaves the saved payload and attempt count unchanged. | Partial. E1 load errors are surfaced. E2 detects invalid JSON but accepts damaged nested evidence. Remediation availability stays unevaluated. |
| UC-03 Apply Remediation | Disabled placeholder | No action, approval or pre-change snapshot. |
| UC-04 Request Finding Explanation | Disabled placeholder | No explanation service. |
| UC-05 Rollback Remediation | Disabled placeholder | No restore operation. |
| UC-06 Export Report | Disabled placeholder | Neither requested format is implemented. |
| UC-07 Configure Periodic Scanning | No implemented workflow | No scheduling or comparison. |
| UC-08 Update Vulnerability Database | Can select an existing snapshot | No update operation. |

## Recommended next decisions

1. **Address UC-02 E2 before cleanup.** In a separately approved fix, validate the minimum structure the GUI consumes when loading saved records. Preserve legacy optional fields, reject incomplete findings before replacing the current result, and show a readable error. Retain the damaged record unchanged. Remove the expected-failure marker once E-04 passes and verify that intact and older runs still open.
2. **Clarify the demo boundary.** Add an explicit no-supported-device message for unknown-only results if approved. Demonstrate one original sample, one policy observation and reopening a saved result. Identify fictional catalogue data whenever demonstrating a positive inventory review.
3. **Document outstanding verification.** Keep physical discovery, Windows 10, full offline traffic monitoring and visible reference-machine timings open. No conclusions about real-world detection accuracy follow from synthetic fixtures.
4. **Preserve planned scope.** Keep the remaining FR, NFR and UC IDs in the roadmap. Treat the credential, remediation, explanation, export, scheduling, audit and update workflows as separate future milestones.

### Documentation cleanup map

- **Architecture and data.** Annotate Figures 4.1–4.3 with current versus planned responsibilities. The GUI worker coordinates saving and loading. Python prepares temporary inputs and reference rows. The C++ FSM assesses a device. The two local history tables and the separate read-only catalogue cover a subset of the ERD.
- **Sequences, activities and data flows.** For Figures 4.4–4.5, 4.12–4.13 and 4.20–4.23, show the offline input branch, independent policy and inventory coverage, worker handoff, error paths, save attempts and reopening without reanalysis. Preserve the remaining planned diagrams.
- **Implementation and screenshots.** Replace product-template placeholders with the tested environment and module responsibilities. Capture only synthetic or bundled samples. Useful images include the offline selector, original insufficient evidence, a selected Telnet policy observation, the catalogue status and a saved run after restart.
- **Testing and user manual.** The v7 login examples use FR-01 even though that ID means authorized network scanning. Replace those examples with Paideia cases, including E-01 through E-05. Keep E-04 open until fixed. Describe screen navigation and evidence limits in the manual. The original Word document has not been edited.

## Reproduce the verification

Use a Tk-enabled Python with CustomTkinter installed. Run the following in PowerShell from the repository root. Set the snapshot variable to your local, closed database. That variable enables the supplied-snapshot test. Omitting it skips that check.

```powershell
cmake -S Components/FSM -B build/fsm
cmake --build build/fsm --config Release --target fsm_engine
$env:PAIDEIA_FSM_ENGINE = (Resolve-Path 'build/fsm/Release/fsm_engine.exe').Path
$env:PAIDEIA_TEST_CATALOGUE = 'C:\path\to\paideia.db'
$env:PAIDEIA_AUTHORIZED_LAN = ''
$env:PAIDEIA_CATALOGUE = ''
python -B -m unittest -v Components.Scanner.test_s_scanner Components.FSM.tests.test_fsm_engine Components.test_orchestrator Components.Database.test_database Components.Database.test_catalogue Components.GUI.test_gui Components.test_offline_pipeline
```

To repeat only the new integration checks after building, run `python -B -m unittest -v Components.test_offline_pipeline`. The separate timing measurements and manually reproduced GUI error are observations from the verification session. The automated suite has no timing pass threshold.
