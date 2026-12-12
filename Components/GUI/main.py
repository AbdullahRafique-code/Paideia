
import os
import sqlite3
from pathlib import Path
from threading import Thread
from tkinter import filedialog

import customtkinter as ctk

from Components.Database.database import DEFAULT_DB_PATH, list_runs, load_run, save_run
from Components.orchestrator import analyze_sample, scan_and_analyze
from Components.Scanner.s_scanner import validate_lan_target

# ---------------- SETTINGS ----------------
# Basic application appearance and window settings
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.title("Paideia - CCTV Cybersecurity Tool")
app.geometry("1150x700")
app.minsize(1000, 600)


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SAMPLE = ROOT / "Components/FSM/SampleScan/sample_scan_result.json"
DEFAULT_ENGINE = ROOT / "build/fsm/Release/fsm_engine.exe"
OFFLINE = "Offline Sample"
LIVE = "Live Scan"
ASSESSMENT_LABELS = {
    "completed": "Completed assessment",
    "partial": "Partial assessment",
    "insufficient_evidence": "Insufficient evidence",
    "failed": "Analysis failed",
}

mode = ctk.StringVar(master=app, value=OFFLINE)
sample_path = ctk.StringVar(master=app, value=str(DEFAULT_SAMPLE))
engine_path = ctk.StringVar(master=app, value=os.environ.get("PAIDEIA_FSM_ENGINE") or str(DEFAULT_ENGINE))
catalogue_path = ctk.StringVar(master=app, value=os.environ.get("PAIDEIA_CATALOGUE", ""))
target = ctk.StringVar(master=app, value="")
authorized = ctk.BooleanVar(master=app, value=False)

last_result = None
result_source = ""
saved_run_summary = ""
database_path = DEFAULT_DB_PATH
operation_status = "Choose an offline sample or an authorized live scan."
scan_thread = None
close_requested = False
current_screen = ""


def clear_content(screen):
    global current_screen
    current_screen = screen
    for widget in content.winfo_children():
        widget.destroy()


def device_results():
    """Group original records for display without combining their fields."""
    scan = (last_result or {}).get("scan") or {}
    analysis = (last_result or {}).get("analysis") or {}
    assessments = {item["ip"]: item for item in analysis.get("devices", [])}
    records = {}
    discovered = scan.get("discovered_devices")
    if not isinstance(discovered, list):
        return []
    for item in discovered:
        if isinstance(item, dict) and isinstance(item.get("ip"), str):
            records.setdefault(item["ip"], []).append(item)
    return [(ip, items, assessments.get(ip)) for ip, items in records.items()]


def identity_label(assessment):
    if assessment is None:
        return "Identity unavailable"
    if assessment.get("identity") == "conflicting":
        return "Conflicting identity evidence"
    if assessment.get("identity") == "cctv_candidate":
        labels = {"ip_camera": "IP camera", "nvr": "NVR", "dvr": "DVR"}
        category = labels.get(assessment.get("device_type"))
        return f"CCTV candidate · {category}" if category else "CCTV candidate"
    return "Unknown device"


def assessment_summary(assessment):
    if assessment is None:
        return "Assessment unavailable"
    state = assessment["analysis_status"]
    count = len(assessment["findings"])
    if state == "failed":
        return "Analysis failed"
    if state == "insufficient_evidence":
        return "Insufficient evidence"
    if count:
        return f"{ASSESSMENT_LABELS[state]} · {count} policy observation(s)"
    if state == "partial":
        return "Partial assessment · no observations in evaluated ports"
    return "Completed assessment · no matching policy observations"


# ---------------- DASHBOARD ----------------
# Displays the overall CCTV security status
def show_dashboard():
    clear_content("dashboard")
    rows = device_results()
    scan = (last_result or {}).get("scan") or {}
    analysis = (last_result or {}).get("analysis") or {}
    assessed = analysis.get("analysis_status") in ("completed", "partial")
    has_hosts = scan.get("status") == "completed"
    candidates = sum(item.get("identity") == "cctv_candidate" for item in analysis.get("devices", []))
    observations = sum(len(item["findings"]) for item in analysis.get("devices", []))

    ctk.CTkLabel(
        content,
        text="Dashboard",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(30, 3))

    ctk.CTkLabel(
        content,
        text="CCTV Cybersecurity Overview",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 25))

    # ---------------- SYSTEM STATUS ----------------
    # Shows that Paideia is ready for network analysis

    status = ctk.CTkFrame(content, corner_radius=14)
    status.pack(fill="x", padx=35, pady=(0, 22))

    status_left = ctk.CTkFrame(
        status,
        fg_color="transparent"
    )
    status_left.pack(side="left", padx=22, pady=18)

    ctk.CTkLabel(
        status_left,
        text="SYSTEM STATUS",
        font=("Arial", 11, "bold")
    ).pack(anchor="w")

    ctk.CTkLabel(
        status_left,
        text="Operation in progress" if scan_thread else "Scan overview",
        font=("Arial", 21, "bold")
    ).pack(anchor="w", pady=(3, 2))

    ctk.CTkLabel(
        status_left,
        text=operation_status, wraplength=420, justify="left",
        font=("Arial", 12)
    ).pack(anchor="w")

    status_right = ctk.CTkFrame(
        status,
        fg_color="transparent"
    )
    status_right.pack(side="right", padx=22, pady=18)

    ctk.CTkLabel(
        status_right,
        text="RESULT SOURCE",
        font=("Arial", 10, "bold")
    ).pack(anchor="e")

    ctk.CTkLabel(
        status_right,
        text=(result_source + "\n" + saved_run_summary if saved_run_summary else result_source or "No results yet"),
        wraplength=250, justify="right",
        font=("Arial", 13)
    ).pack(anchor="e", pady=(3, 0))

    # ---------------- DASHBOARD CARDS ----------------
    # Shows important security statistics

    cards_frame = ctk.CTkFrame(
        content,
        fg_color="transparent"
    )
    cards_frame.pack(fill="x", padx=27)

    create_card(cards_frame, "HOSTS", str(len(rows)) if has_hosts else "—", "Reported IP addresses", 0)
    create_card(cards_frame, "CCTV CANDIDATES", str(candidates) if assessed else "—", "Based on available identity evidence", 1)
    create_card(cards_frame, "POLICY OBSERVATIONS", str(observations) if assessed else "—", "From evaluated services", 2)

    # ---------------- QUICK ACTIONS ----------------
    # Provides shortcuts to important frontend features

    ctk.CTkLabel(
        content,
        text="Quick Actions",
        font=("Arial", 21, "bold")
    ).pack(anchor="w", padx=35, pady=(32, 15))

    actions = ctk.CTkFrame(
        content,
        fg_color="transparent"
    )
    actions.pack(fill="x", padx=35)

    ctk.CTkButton(
        actions,
        text="Start Network Scan",
        height=45,
        command=show_scan
    ).pack(side="left", padx=(0, 12))

    ctk.CTkButton(
        actions,
        text="View Findings",
        height=45,
        command=show_devices
    ).pack(side="left", padx=12)

    ctk.CTkButton(
        actions,
        text="Reports",
        height=45,
        command=show_reports
    ).pack(side="left", padx=12)


def create_card(parent, title, value, description, column):
    # Creates one dashboard information card

    card = ctk.CTkFrame(
        parent,
        height=145,
        corner_radius=12
    )

    card.grid(
        row=0,
        column=column,
        padx=8,
        sticky="nsew"
    )

    parent.grid_columnconfigure(
        column,
        weight=1
    )

    ctk.CTkLabel(
        card,
        text=title,
        font=("Arial", 13, "bold")
    ).pack(anchor="w", padx=20, pady=(18, 4))

    ctk.CTkLabel(
        card,
        text=value,
        font=("Arial", 32, "bold")
    ).pack(anchor="w", padx=20)

    ctk.CTkLabel(
        card,
        text=description,
        font=("Arial", 12)
    ).pack(anchor="w", padx=20, pady=(0, 10))


# ---------------- NETWORK SCAN ----------------
def show_scan():
    global scan_status_label, scan_button
    clear_content("scan")
    ctk.CTkLabel(content, text="Network Scan", font=("Arial", 30, "bold")).pack(
        anchor="w", padx=35, pady=(25, 5))
    ctk.CTkLabel(content, text="Analyze a saved scan or scan an authorized local network.",
                 font=("Arial", 14)).pack(anchor="w", padx=35, pady=(0, 15))

    settings = ctk.CTkFrame(content, corner_radius=12)
    settings.pack(fill="x", padx=35, pady=(0, 10))
    ctk.CTkLabel(settings, text="Scan Configuration", font=("Arial", 20, "bold")).pack(
        anchor="w", padx=20, pady=(14, 8))
    inputs = ctk.CTkFrame(settings, fg_color="transparent")

    def display_mode(selected):
        mode.set(selected)
        authorized.set(False)
        show_scan()

    mode_control = ctk.CTkSegmentedButton(settings, values=[OFFLINE, LIVE], command=display_mode)
    mode_control.set(mode.get())
    mode_control.pack(anchor="w", padx=20, pady=(0, 8))
    inputs.pack(fill="x", padx=20)
    inputs.grid_columnconfigure(0, weight=1)

    def file_entry(label, variable, row, filetypes):
        ctk.CTkLabel(inputs, text=label, font=("Arial", 13, "bold")).grid(
            row=row, column=0, sticky="w")
        entry = ctk.CTkEntry(inputs)
        # Bind after construction to avoid a placeholder trace outliving this screen.
        entry.configure(textvariable=variable)
        entry.grid(row=row + 1, column=0, sticky="ew", pady=(2, 8))
        ctk.CTkButton(inputs, text="Browse", width=100,
                      command=lambda: choose_file(variable, filetypes)).grid(
            row=row + 1, column=1, padx=(8, 0), pady=(2, 8))

    file_entry("FSM executable", engine_path, 0, [("Executables", "*.exe"), ("All files", "*")])
    if mode.get() == OFFLINE:
        file_entry("Saved scan JSON", sample_path, 2, [("JSON files", "*.json"), ("All files", "*")])
        file_entry("Optional offline catalogue (read-only)", catalogue_path, 4, [("SQLite catalogue", "*.db")])
    else:
        boundary = os.environ.get("PAIDEIA_AUTHORIZED_LAN", "").strip() or "set PAIDEIA_AUTHORIZED_LAN first"
        ctk.CTkLabel(inputs, text=f"LAN address or CIDR · Configured boundary: {boundary}",
                     font=("Arial", 13, "bold")).grid(
            row=2, column=0, sticky="w")
        target_entry = ctk.CTkEntry(inputs)
        target_entry.configure(textvariable=target)
        target_entry.grid(row=3, column=0, sticky="ew", pady=(2, 8))
        ctk.CTkCheckBox(inputs, text="I am authorized to scan this LAN target.", variable=authorized).grid(
            row=4, column=0, sticky="w", pady=(0, 8))

    actions = ctk.CTkFrame(settings, fg_color="transparent")
    actions.pack(fill="x", padx=20, pady=(4, 14))
    scan_button = ctk.CTkButton(
        actions, text="Analyze Sample" if mode.get() == OFFLINE else "Start Network Scan",
        height=40, command=start_scan, state="disabled" if scan_thread else "normal")
    scan_button.pack(side="left", padx=(0, 10))
    ctk.CTkButton(actions, text="View Devices & Findings", height=40, command=show_devices).pack(side="left")

    status = ctk.CTkFrame(content, corner_radius=12)
    status.pack(fill="x", padx=35, pady=(0, 10))
    ctk.CTkLabel(status, text="Scan Status", font=("Arial", 18, "bold")).pack(
        anchor="w", padx=20, pady=(12, 2))
    scan_status_label = ctk.CTkLabel(status, text=operation_status, font=("Arial", 14),
                                    justify="left", wraplength=650)
    scan_status_label.pack(anchor="w", padx=20, pady=(2, 12))


def choose_file(variable, filetypes):
    path = filedialog.askopenfilename(parent=app, filetypes=filetypes)
    if path:
        variable.set(path)


def reset_authorization(*_):
    authorized.set(False)


def run_scan_job(operation, value, executable, source, label, db_path, catalogue=""):
    """Run the backend and save the attempt before handing it back to Tk."""
    try:
        if source == "offline_sample" and catalogue:
            result = operation(value, executable, catalogue_path=catalogue)
        else:
            result = operation(value, executable)
    except Exception as error:
        result = {"scan": None, "analysis": None, "exit_code": 2,
                  "error": str(error), "diagnostics": ""}

    try:
        save_run(result, source=source, source_label=label, db_path=db_path)
    except (OSError, sqlite3.Error, ValueError) as error:
        return result, str(error)
    return result, None


def run_job(operation, args, output):
    """Worker entry point. No Tk calls are made here."""
    try:
        output.append((operation(*args), None))
    except Exception as error:
        output.append((None, str(error) or type(error).__name__))


def start_worker(operation, args, finished):
    global scan_thread
    if scan_thread is not None:
        return

    output = []
    scan_thread = Thread(target=run_job, args=(operation, args, output))
    scan_thread.start()
    app.after(50, poll_scan, output, finished)


def start_scan():
    global last_result, result_source, operation_status, saved_run_summary
    if scan_thread is not None:
        return

    executable = engine_path.get().strip()
    offline = mode.get() == OFFLINE
    value = (sample_path.get() if offline else target.get()).strip()
    if not executable:
        scan_status_label.configure(text="Choose the FSM executable.")
        return
    if not value:
        scan_status_label.configure(text="Choose a saved scan JSON file." if offline else "Enter a LAN address or CIDR.")
        return
    if not offline and not authorized.get():
        scan_status_label.configure(text=f"Confirm authorization to scan {value}.")
        return

    if not offline:
        authorized.set(False)
        try:
            validate_lan_target(value)
        except ValueError as error:
            scan_status_label.configure(text=str(error))
            return
    last_result = None
    saved_run_summary = ""
    result_source = f"Offline sample ({Path(value).name})" if offline else f"Live scan ({value})"
    operation_status = (f"{result_source}: Analyzing saved observations…" if offline
                        else f"{result_source}: Scanning and assessing the LAN target…")
    scan_status_label.configure(text=operation_status)
    scan_button.configure(state="disabled")
    operation = analyze_sample if offline else scan_and_analyze
    source = "offline_sample" if offline else "live"
    catalogue = catalogue_path.get().strip() if offline else ""
    start_worker(run_scan_job, (operation, value, executable, source, result_source, database_path, catalogue), finish_scan)


def poll_scan(output, finished):
    global scan_thread
    if scan_thread.is_alive():
        app.after(50, poll_scan, output, finished)
        return

    scan_thread = None
    if close_requested:
        app.destroy()
        return

    finished(*output[0])


def finish_scan(outcome, worker_error):
    global last_result, operation_status
    if worker_error:
        operation_status = f"{result_source}: {worker_error}"
    else:
        last_result, save_error = outcome
        operation_status = scan_result_message(last_result)
        if ((last_result.get("analysis") or {}).get("catalogue") or {}).get("status") == "unavailable":
            operation_status += "\nCatalogue unavailable. See Devices & Findings for details."
        if save_error:
            operation_status += f"\nCould not save this run. The current result remains available. {save_error}"
    refresh_result_screen()


def refresh_result_screen():
    if current_screen == "scan":
        show_scan()
    elif current_screen == "dashboard":
        show_dashboard()
    elif current_screen == "devices":
        show_devices()


def scan_result_message(result):
    scan = result.get("scan") or {}
    analysis = result.get("analysis") or {}
    if result["exit_code"] == 2:
        message = result.get("error") or "The operation failed."
        details = result.get("diagnostics")
        return f"{result_source}: {message}" + (f"\n{details}" if details and details != message else "")
    if result["exit_code"] == 1:
        return f"{result_source}: Scan failed. {scan.get('error') or analysis.get('error')}"
    devices = analysis.get("devices", [])
    no_candidates = (any(d.get("identity") == "unknown" and d.get("analysis_status") != "failed" for d in devices)
                     and not any(d.get("identity") == "cctv_candidate" for d in devices))
    notice = "No CCTV candidates were identified from the available evidence." if no_candidates else ""
    if scan.get("observation_status") == "incomplete":
        errors = " Device assessment errors also occurred." if analysis.get("analysis_status") == "partial" else ""
        message = f"{result_source}: Incomplete observations.{errors} See scanner warnings in Devices & Findings."
    elif analysis.get("analysis_status") == "partial":
        message = f"{result_source}: Assessment returned with device errors. Open Devices & Findings for details."
    elif not scan.get("discovered_devices"):
        return f"{result_source}: Scan completed. No host records were reported within the scan scope."
    elif notice:
        return f"{result_source}: {notice} Review the reported hosts in Devices & Findings."
    else:
        return f"{result_source}: Analysis finished. Open Devices & Findings for individual outcomes."
    return f"{message} {notice}" if notice else message


def close_app():
    global close_requested
    if scan_thread is None:
        app.destroy()
    else:
        close_requested = True
        app.withdraw()


# ---------------- DEVICES & FINDINGS ----------------
def show_devices():
    clear_content("devices")
    heading = ctk.CTkFrame(content, fg_color="transparent")
    heading.pack(fill="x", padx=35, pady=(28, 5))
    ctk.CTkLabel(heading, text="Devices & Findings", font=("Arial", 30, "bold")).pack(side="left")
    ctk.CTkButton(heading, text="Saved Runs", command=show_saved_runs,
                  state="disabled" if scan_thread else "normal").pack(side="right")
    summary = ctk.CTkFrame(content, corner_radius=12)
    summary.pack(fill="x", padx=35, pady=(0, 12))
    rows = device_results()
    detail_label(summary, f"{len(rows)} reported host(s)" if rows else "Device results", 18)
    if result_source:
        detail_label(summary, result_source)
    if saved_run_summary:
        detail_label(summary, saved_run_summary)
    detail_label(summary, operation_status.removeprefix(f"{result_source}: "))

    analysis = (last_result or {}).get("analysis") or {}
    counts = analysis.get("device_status_counts")
    catalogue = analysis.get("catalogue")
    if catalogue and catalogue["status"] == "ready":
        feed = catalogue["latest_nvd_feed"] or "unknown"
        detail_label(summary, f"Offline catalogue · import {catalogue['run_id']} · latest NVD feed {feed} · "
                     f"inventory review {analysis['cve_status'].replace('_', ' ')}")
    elif catalogue:
        detail_label(summary, f"Catalogue unavailable · {catalogue['error']}")
    if rows and counts:
        detail_label(summary, f"Device assessments · {counts['completed']} completed, {counts['partial']} partial, "
                     f"{counts['insufficient_evidence']} with insufficient evidence, {counts['failed']} failed.")

    scan = (last_result or {}).get("scan") or {}
    warnings = scan.get("warnings")
    if not isinstance(warnings, list):
        warnings = []
    if not rows and not warnings:
        return
    device_list = ctk.CTkScrollableFrame(content, fg_color="transparent")
    device_list.pack(fill="both", expand=True, padx=35, pady=(0, 15))
    if warnings:
        detail_label(device_list, "Scanner warnings", 17)
        for warning in warnings:
            detail_label(device_list, str(warning))
    for ip, records, assessment in rows:
        create_device_card(device_list, ip, records, assessment)


# ---------------- SAVED RUNS ----------------
def format_utc(timestamp):
    if timestamp is None:
        return "Unavailable"
    return timestamp.replace("T", " ").removesuffix("+00:00") + " UTC"


def saved_assessment_status(run):
    state = run["analysis_status"]
    if state == "completed":
        return "Analysis finished · see individual device assessments"
    if state == "not_run":
        return "Assessment not run"
    return ASSESSMENT_LABELS.get(state, "Assessment unavailable")


def show_saved_runs():
    if scan_thread is not None:
        return
    render_saved_runs([], "Loading saved runs…", busy=True)
    start_worker(list_runs, (database_path,), finish_saved_runs)


def finish_saved_runs(runs, error):
    if current_screen == "saved_runs":
        render_saved_runs(runs or [], f"Could not read saved runs. {error}" if error else "")
    else:
        refresh_result_screen()


def render_saved_runs(runs, message="", *, busy=False):
    clear_content("saved_runs")
    ctk.CTkButton(content, text="Back to Devices", command=show_devices).pack(
        anchor="w", padx=35, pady=(20, 5))
    ctk.CTkLabel(content, text="Saved Runs", font=("Arial", 30, "bold")).pack(
        anchor="w", padx=35, pady=(0, 10))
    if message or not runs:
        card = ctk.CTkFrame(content, corner_radius=12)
        card.pack(fill="x", padx=35, pady=(0, 12))
        detail_label(card, message or "No runs have been saved.")
    if not runs:
        return
    history = ctk.CTkScrollableFrame(content, fg_color="transparent")
    history.pack(fill="both", expand=True, padx=35, pady=(0, 15))
    for run in runs:
        card = ctk.CTkFrame(history, corner_radius=12)
        card.pack(fill="x", pady=5)
        ctk.CTkButton(card, text="Open Run", state="disabled" if busy else "normal",
                      command=lambda run_id=run["run_id"]: open_saved_run(run_id, runs)).pack(
            side="right", padx=15, pady=10)
        details = ctk.CTkFrame(card, fg_color="transparent")
        details.pack(side="left", fill="x", expand=True)
        detail_label(details, f"Run {run['run_id']} · {run['source_label']}", 17)
        detail_label(details, f"Saved {format_utc(run['saved_at'])} · {saved_assessment_status(run)}")


def open_saved_run(run_id, runs):
    if scan_thread is not None:
        return
    render_saved_runs(runs, "Opening saved run…", busy=True)
    start_worker(load_run, (run_id, database_path),
                 lambda saved, error: finish_saved_run(saved, error, runs))


def finish_saved_run(saved, error, runs):
    global last_result, result_source, operation_status, saved_run_summary
    if current_screen != "saved_runs":
        refresh_result_screen()
        return
    if error:
        render_saved_runs(runs, f"Could not open saved run. {error}")
        return

    last_result = saved["result"]
    result_source = f"Saved run {saved['run_id']} · {saved['source_label']}"
    saved_run_summary = f"Scan time: {format_utc(saved['scan_timestamp'])} · {saved_assessment_status(saved)}"
    operation_status = scan_result_message(last_result)
    show_devices()


def observed_ports(record):
    ports = record.get("open_ports")
    return [entry for entry in ports if isinstance(entry, dict)] if isinstance(ports, list) else []


def create_device_card(parent, ip, records, assessment):
    card = ctk.CTkFrame(parent, corner_radius=12)
    card.pack(fill="x", pady=6)
    details = ctk.CTkFrame(card, fg_color="transparent")
    details.pack(side="left", fill="x", expand=True, padx=20, pady=10)
    ctk.CTkLabel(details, text=f"{ip}  ·  {identity_label(assessment)}",
                 font=("Arial", 17, "bold")).pack(anchor="w")
    ctk.CTkLabel(details, text=assessment_summary(assessment),
                 font=("Arial", 13)).pack(anchor="w")
    if assessment:
        ctk.CTkLabel(details, text=f"Coverage: {assessment['ports_evaluated']} of "
                                  f"{assessment['ports_observed']} observed ports",
                     font=("Arial", 12)).pack(anchor="w")
    if len(records) > 1:
        preview = f"{len(records)} separate scan records for this IP"
    else:
        ports = observed_ports(records[0])
        preview = ", ".join(f"{item.get('port', '?')}/{item.get('service', 'UNKNOWN')}" for item in ports[:5])
        if len(ports) > 5:
            preview += f" and {len(ports) - 5} more"
        preview = f"Open ports: {preview}" if preview else "No open port records"
    ctk.CTkLabel(details, text=preview, justify="left", wraplength=460,
                 font=("Arial", 12)).pack(anchor="w")
    ctk.CTkButton(card, text="View Details", width=120,
                  command=lambda: show_device_details(ip, records, assessment)).pack(
        side="right", padx=15, pady=10)


def detail_label(parent, text, size=13):
    ctk.CTkLabel(parent, text=text, font=("Arial", size, "bold" if size >= 16 else "normal"),
                 justify="left", wraplength=645).pack(anchor="w", padx=18, pady=4)


def value_or_unavailable(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip() or value.strip().upper() == "UNKNOWN":
        return "Unavailable"
    return value


def show_device_details(ip, records, assessment):
    clear_content("device_details")
    ctk.CTkButton(content, text="Back to Devices", command=show_devices).pack(
        anchor="w", padx=35, pady=(18, 5))
    ctk.CTkLabel(content, text=f"Device Details · {ip}", font=("Arial", 26, "bold")).pack(
        anchor="w", padx=35)
    ctk.CTkLabel(content, text=result_source + ("\n" + saved_run_summary if saved_run_summary else ""),
                 font=("Arial", 13), wraplength=645).pack(
        anchor="w", padx=35, pady=(0, 6))
    sections = ctk.CTkScrollableFrame(content, fg_color="transparent")
    sections.pack(fill="both", expand=True, padx=35, pady=(0, 15))

    overview = ctk.CTkFrame(sections, corner_radius=12)
    overview.pack(fill="x", pady=6)
    detail_label(overview, identity_label(assessment), 17)
    detail_label(overview, assessment_summary(assessment))
    if assessment:
        detail_label(overview, f"Coverage: {assessment['ports_evaluated']} of "
                               f"{assessment['ports_observed']} observed ports")
        if assessment.get("error"):
            detail_label(overview, assessment["error"])
        elif assessment.get("identity_reason"):
            detail_label(overview, assessment["identity_reason"])
        field = {"cpe": "CPE", "device_type_hint": "Device type hint", "product": "Service product"}
        for entry in assessment.get("identity_evidence", []):
            detail_label(overview, f"Identity evidence on port {entry['port']} · "
                                   f"{field.get(entry['field'], entry['field'])}: {entry['value']}")
        # Older saved runs predate rule-level coverage.
        coverage = assessment.get("coverage")
        if coverage and assessment["analysis_status"] == "failed":
            detail_label(overview, "Policy evaluation unavailable for this device.")
        elif coverage:
            detail_label(overview, f"Policy rules evaluated: {coverage['rules_evaluated']} of "
                         f"{coverage['rules_applicable']} · {coverage['rules_matched']} matched · "
                         f"{coverage['rules_insufficient_evidence']} with insufficient evidence")
            for rule in assessment["rule_results"]:
                outcome = rule["outcome"].replace("_", " ")
                detail_label(overview, f"{rule['rule_id']} · {outcome}. {rule['reason']}")
        review = assessment.get("cve_assessment")
        if review and review["status"] != "not_evaluated":
            detail_label(overview, "Offline CVE inventory review", 16)
            detail_label(overview, f"{review['status'].replace('_', ' ').capitalize()} · "
                         f"{review['evaluated']} evaluated, {review['unresolved']} unresolved. {review['reason']}")
            if review["matches"]:
                detail_label(overview, "Inventory matches require verification. Device exposure is unconfirmed.")
            for match in review["matches"]:
                detail_label(overview, f"{match['cve_id']} · {match['source']} · {match['vendor']} "
                             f"{match['model']} · declared firmware {match['firmware_version']}")
        elif coverage:
            detail_label(overview, "CVE matching was not performed.")

    for number, record in enumerate(records, 1):
        record_frame = ctk.CTkFrame(sections, corner_radius=12)
        record_frame.pack(fill="x", pady=6)
        detail_label(record_frame, f"Scan record {number}" if len(records) > 1 else "Scan record", 17)
        detail_label(record_frame, "    ".join(f"{label}: {value_or_unavailable(record, key)}"
                     for key, label in (("mac", "MAC"), ("vendor", "Vendor"),
                                        ("model", "Model"), ("firmware_version", "Firmware"))))
        if record.get("mac_vendor"):
            detail_label(record_frame, f"MAC vendor hint: {record['mac_vendor']}")
        ports = observed_ports(record)
        if not ports:
            detail_label(record_frame, "No open port records.")
        for port in ports:
            # Original Phase-I samples predate the protocol field and use TCP.
            protocol = str(port.get("protocol", "tcp")).upper()
            text = f"{protocol} {port.get('port', '?')} · {port.get('service', 'UNKNOWN')}"
            if port.get("service_method"):
                text += f" ({port['service_method']})"
            if value_or_unavailable(port, "banner") != "Unavailable":
                text += f" — {port['banner']}"
            detail_label(record_frame, text)
            hints = [f"{label}: {port[key]}" for key, label in (
                ("product", "Service product"), ("service_version", "Service version"),
                ("service_confidence", "Service confidence"), ("device_type_hint", "Device type hint"),
                ("tunnel", "Tunnel")) if port.get(key) is not None]
            if hints:
                detail_label(record_frame, "    ".join(hints))

    if assessment and assessment["findings"]:
        findings = ctk.CTkFrame(sections, corner_radius=12)
        findings.pack(fill="x", pady=6)
        detail_label(findings, "Policy Observations", 17)
        for finding in assessment["findings"]:
            port = finding["evidence"]["port"]
            ctk.CTkButton(findings, text=f"{finding['title']} · TCP {port}",
                          command=lambda selected=finding: show_finding_details(
                              ip, records, assessment, selected)).pack(anchor="w", padx=18, pady=5)


# ---------------- FINDING DETAILS ----------------
def show_finding_details(ip, records, assessment, finding):
    clear_content("finding_details")
    ctk.CTkButton(content, text="Back to Device",
                  command=lambda: show_device_details(ip, records, assessment)).pack(
        anchor="w", padx=35, pady=(20, 5))
    ctk.CTkLabel(content, text="Finding Details", font=("Arial", 30, "bold")).pack(anchor="w", padx=35)
    ctk.CTkLabel(content, text=result_source + ("\n" + saved_run_summary if saved_run_summary else ""),
                 font=("Arial", 13), wraplength=645).pack(
        anchor="w", padx=35, pady=(0, 12))
    sections = ctk.CTkScrollableFrame(content, fg_color="transparent")
    sections.pack(fill="both", expand=True, padx=35, pady=(0, 15))
    card = ctk.CTkFrame(sections, corner_radius=12)
    card.pack(fill="x", pady=6)
    evidence = finding["evidence"]
    detail_label(card, finding["title"], 20)
    detail_label(card, f"Host {ip} · {identity_label(assessment)}")
    detail_label(card, "Network service policy observation" if finding["scope"] == "network_service"
                 else finding["scope"].replace("_", " ").capitalize())
    detail_label(card, f"Rule: {finding['rule_id']}")
    for rule in assessment.get("rule_results", []):
        if rule["rule_id"] == finding["rule_id"]:
            detail_label(card, rule["reason"])
    detail_label(card, f"Evidence: TCP {evidence['port']} · {evidence['service']}")
    detail_label(card, f"Service source: {value_or_unavailable(evidence, 'service_method')}")
    if "service_confidence" in evidence:
        detail_label(card, f"Service confidence: {evidence['service_confidence']} of 10")
    detail_label(card, "This observation does not establish plaintext traffic, anonymous access or a vulnerability.")
    detail_label(card, f"Banner: {value_or_unavailable(evidence, 'banner')}")
    for cpe in evidence.get("cpe", []):
        detail_label(card, f"CPE: {cpe}")
    detail_label(card, "Remediation status: " + finding["remediation_status"].replace("_", " ").capitalize())
    actions = ctk.CTkFrame(card, fg_color="transparent")
    actions.pack(anchor="w", padx=18, pady=10)
    ctk.CTkButton(actions, text="Explain with AI", state="disabled").pack(side="left", padx=(0, 8))
    ctk.CTkButton(actions, text="Fix Finding", state="disabled").pack(side="left")


# ---------------- PLANNED SCREENS ----------------
def show_planned_screen(title, description, buttons=()):
    clear_content("planned")
    ctk.CTkLabel(content, text=title, font=("Arial", 30, "bold")).pack(anchor="w", padx=35, pady=(35, 12))
    card = ctk.CTkFrame(content, corner_radius=12)
    card.pack(fill="x", padx=35, pady=(0, 12))
    detail_label(card, "Planned functionality", 18)
    detail_label(card, description)
    actions = ctk.CTkFrame(card, fg_color="transparent")
    actions.pack(anchor="w", padx=18, pady=(3, 12))
    for button in buttons:
        ctk.CTkButton(actions, text=button, height=40, state="disabled").pack(side="left", padx=(0, 8))


def show_ai_explainer():
    show_planned_screen("AI Explainer", "AI explanations are not implemented in this build.", ("Explain with AI",))


def show_fix():
    show_planned_screen("Fix & Rollback", "Remediation and rollback are not implemented in this build.",
                        ("Apply Fix", "Rollback"))


def show_reports():
    show_planned_screen("Reports", "Report generation and export are not implemented in this build.",
                        ("Generate Report",))


def show_audit():
    show_planned_screen("Audit Log", "Audit history is not recorded in this build.")


# ---------------- SIDEBAR ----------------
# Provides navigation between the main FYP frontend screens

sidebar = ctk.CTkFrame(
    app,
    width=235,
    corner_radius=0
)
sidebar.pack(side="left", fill="y")
sidebar.pack_propagate(False)


# ---------------- APPLICATION BRANDING ----------------
# Displays the project name and subtitle

ctk.CTkLabel(
    sidebar,
    text="PAIDEIA",
    font=("Arial", 27, "bold")
).pack(pady=(35, 3))

ctk.CTkLabel(
    sidebar,
    text="CCTV CYBERSECURITY",
    font=("Arial", 11)
).pack(pady=(0, 35))


# ---------------- NAVIGATION ----------------
# Buttons used to move between frontend screens

ctk.CTkButton(
    sidebar,
    text="Dashboard",
    height=44,
    corner_radius=8,
    command=show_dashboard
).pack(fill="x", padx=20, pady=6)

ctk.CTkButton(
    sidebar,
    text="Network Scan",
    height=44,
    corner_radius=8,
    command=show_scan
).pack(fill="x", padx=20, pady=6)

ctk.CTkButton(
    sidebar,
    text="Devices & Findings",
    height=44,
    corner_radius=8,
    command=show_devices
).pack(fill="x", padx=20, pady=6)

ctk.CTkButton(
    sidebar,
    text="AI Explainer",
    height=44,
    corner_radius=8,
    command=show_ai_explainer
).pack(fill="x", padx=20, pady=6)

ctk.CTkButton(
    sidebar,
    text="Fix & Rollback",
    height=44,
    corner_radius=8,
    command=show_fix
).pack(fill="x", padx=20, pady=6)

ctk.CTkButton(
    sidebar,
    text="Reports",
    height=44,
    corner_radius=8,
    command=show_reports
).pack(fill="x", padx=20, pady=6)

ctk.CTkButton(
    sidebar,
    text="Audit Log",
    height=44,
    corner_radius=8,
    command=show_audit
).pack(fill="x", padx=20, pady=6)


# ---------------- MAIN CONTENT ----------------
# Main area where all FYP screens are displayed

content = ctk.CTkFrame(
    app,
    corner_radius=0
)
content.pack(
    side="right",
    fill="both",
    expand=True
)


# ---------------- START APPLICATION ----------------
target.trace_add("write", reset_authorization)
app.protocol("WM_DELETE_WINDOW", close_app)


def main():
    show_dashboard()
    app.mainloop()


if __name__ == "__main__":
    main()
