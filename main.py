
import customtkinter as ctk

# ---------------- SETTINGS ----------------
# Basic application appearance and window settings
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.title("Paideia - CCTV Cybersecurity Tool")
app.geometry("1150x700")
app.minsize(1000, 600)


# ---------------- GENERAL FUNCTIONS ----------------
# Clears the current screen before opening another screen
def clear_content():
    for widget in content.winfo_children():
        widget.destroy()


# ---------------- DASHBOARD ----------------
# Displays the overall CCTV security status
def show_dashboard():
    clear_content()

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
        text="Ready to Scan",
        font=("Arial", 21, "bold")
    ).pack(anchor="w", pady=(3, 2))

    ctk.CTkLabel(
        status_left,
        text="Paideia is running locally and ready for network analysis.",
        font=("Arial", 12)
    ).pack(anchor="w")

    status_right = ctk.CTkFrame(
        status,
        fg_color="transparent"
    )
    status_right.pack(side="right", padx=22, pady=18)

    ctk.CTkLabel(
        status_right,
        text="LAST SCAN",
        font=("Arial", 10, "bold")
    ).pack(anchor="e")

    ctk.CTkLabel(
        status_right,
        text="Not performed",
        font=("Arial", 13)
    ).pack(anchor="e", pady=(3, 0))

    # ---------------- DASHBOARD CARDS ----------------
    # Shows important security statistics

    cards_frame = ctk.CTkFrame(
        content,
        fg_color="transparent"
    )
    cards_frame.pack(fill="x", padx=27)

    create_card(
        cards_frame,
        "DEVICES",
        "3",
        "CCTV devices detected",
        0
    )

    create_card(
        cards_frame,
        "VULNERABILITIES",
        "4",
        "Security findings",
        1
    )

    create_card(
        cards_frame,
        "CRITICAL",
        "1",
        "High risk finding",
        2
    )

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
        text="Generate Report",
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
# Allows the user to enter a network and start a scan
def show_scan():
    clear_content()

    ctk.CTkLabel(
        content,
        text="Network Scan",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(35, 5))

    ctk.CTkLabel(
        content,
        text="Discover CCTV, DVR and NVR devices on the local network.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 25))

    # ---------------- SCAN CONFIGURATION ----------------
    # Provides the network input and scan button

    settings_frame = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    settings_frame.pack(fill="x", padx=35, pady=10)

    ctk.CTkLabel(
        settings_frame,
        text="Scan Configuration",
        font=("Arial", 20, "bold")
    ).pack(anchor="w", padx=20, pady=(20, 15))

    ctk.CTkLabel(
        settings_frame,
        text="Target Network",
        font=("Arial", 14, "bold")
    ).pack(anchor="w", padx=20)

    target_entry = ctk.CTkEntry(
        settings_frame,
        width=450,
        height=42,
        placeholder_text="Example: 192.168.1.0/24"
    )
    target_entry.pack(anchor="w", padx=20, pady=(8, 18))

    ctk.CTkButton(
        settings_frame,
        text="Start Network Scan",
        width=220,
        height=45,
        command=start_scan
    ).pack(anchor="w", padx=20, pady=(0, 20))

    # ---------------- SCAN STATUS ----------------
    # Displays the current scan status

    status_frame = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    status_frame.pack(fill="x", padx=35, pady=15)

    ctk.CTkLabel(
        status_frame,
        text="Scan Status",
        font=("Arial", 18, "bold")
    ).pack(anchor="w", padx=20, pady=(18, 5))

    global scan_status_label

    scan_status_label = ctk.CTkLabel(
        status_frame,
        text="Ready to start a network scan.",
        font=("Arial", 14)
    )
    scan_status_label.pack(anchor="w", padx=20, pady=(5, 18))


def start_scan():
    # Updates the scan status when the button is pressed

    scan_status_label.configure(
        text="Scan started — backend scanning will be connected later."
    )


# ---------------- DEVICES & FINDINGS ----------------
# Displays detected CCTV devices and their security findings
def show_devices():
    clear_content()

    ctk.CTkLabel(
        content,
        text="Devices & Findings",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(30, 5))

    ctk.CTkLabel(
        content,
        text="Detected CCTV devices and their security findings.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 20))

    # ---------------- DEVICE SUMMARY ----------------
    # Shows the number of detected devices

    summary_frame = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    summary_frame.pack(fill="x", padx=35, pady=(0, 15))

    ctk.CTkLabel(
        summary_frame,
        text="3 Devices Detected",
        font=("Arial", 18, "bold")
    ).pack(anchor="w", padx=20, pady=(15, 3))

    ctk.CTkLabel(
        summary_frame,
        text="Sample data is currently shown for frontend development.",
        font=("Arial", 13)
    ).pack(anchor="w", padx=20, pady=(0, 15))

    # ---------------- DEVICE CARDS ----------------
    # Displays sample CCTV devices

    create_device_card(
        "CCTV Camera 01",
        "192.168.1.10",
        "Hikvision",
        "80, 554",
        "2 Findings"
    )

    create_device_card(
        "CCTV Camera 02",
        "192.168.1.11",
        "Dahua",
        "80, 443",
        "1 Finding"
    )

    create_device_card(
        "NVR Device 01",
        "192.168.1.20",
        "Unknown",
        "23, 8000",
        "1 Critical Finding"
    )


def create_device_card(name, ip, vendor, ports, findings):
    # Creates one CCTV device information card

    card = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    card.pack(fill="x", padx=35, pady=7)

    left_frame = ctk.CTkFrame(
        card,
        fg_color="transparent"
    )
    left_frame.pack(
        side="left",
        fill="both",
        expand=True,
        padx=20,
        pady=14
    )

    ctk.CTkLabel(
        left_frame,
        text=name,
        font=("Arial", 17, "bold")
    ).pack(anchor="w")

    ctk.CTkLabel(
        left_frame,
        text=f"IP: {ip}    |    Vendor: {vendor}",
        font=("Arial", 12)
    ).pack(anchor="w", pady=(5, 2))

    ctk.CTkLabel(
        left_frame,
        text=f"Open Ports: {ports}",
        font=("Arial", 12)
    ).pack(anchor="w")

    ctk.CTkLabel(
        card,
        text=findings,
        font=("Arial", 13, "bold")
    ).pack(side="right", padx=25)

    # Opens the finding details screen
    ctk.CTkButton(
        card,
        text="View Findings",
        width=120,
        command=show_finding_details
    ).pack(side="right", padx=10)


# ---------------- FINDING DETAILS ----------------
# Shows details about a selected security finding
def show_finding_details():
    clear_content()

    ctk.CTkLabel(
        content,
        text="Finding Details",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(30, 5))

    ctk.CTkLabel(
        content,
        text="Security finding detected on the selected CCTV device.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 20))

    # ---------------- FINDING INFORMATION ----------------
    # Displays sample vulnerability information

    finding_frame = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    finding_frame.pack(fill="x", padx=35, pady=10)

    ctk.CTkLabel(
        finding_frame,
        text="Critical Security Finding",
        font=("Arial", 21, "bold")
    ).pack(anchor="w", padx=20, pady=(20, 8))

    ctk.CTkLabel(
        finding_frame,
        text="Device: NVR Device 01",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=3)

    ctk.CTkLabel(
        finding_frame,
        text="IP Address: 192.168.1.20",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=3)

    ctk.CTkLabel(
        finding_frame,
        text="Finding Type: POLICY",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=3)

    ctk.CTkLabel(
        finding_frame,
        text="Issue: Telnet service is exposed on port 23.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=3)

    ctk.CTkLabel(
        finding_frame,
        text="Severity: Critical",
        font=("Arial", 14, "bold")
    ).pack(anchor="w", padx=20, pady=3)

    # ---------------- FINDING ACTIONS ----------------
    # Allows the user to explain or fix the finding

    actions = ctk.CTkFrame(
        finding_frame,
        fg_color="transparent"
    )
    actions.pack(anchor="w", padx=20, pady=20)

    ctk.CTkButton(
        actions,
        text="Explain with AI",
        width=180,
        height=45,
        command=show_ai_explainer
    ).pack(side="left", padx=(0, 10))

    ctk.CTkButton(
        actions,
        text="Fix Finding",
        width=150,
        height=45,
        command=show_fix
    ).pack(side="left", padx=10)


# ---------------- AI EXPLAINER ----------------
# Explains security findings in simple and technical language
def show_ai_explainer():
    clear_content()

    ctk.CTkLabel(
        content,
        text="AI Explainer",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(30, 5))

    ctk.CTkLabel(
        content,
        text="Understand the detected security issue using the local AI explanation system.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 20))

    # ---------------- FINDING SUMMARY ----------------
    # Shows the finding being explained

    summary = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    summary.pack(fill="x", padx=35, pady=8)

    ctk.CTkLabel(
        summary,
        text="Finding: Exposed Telnet Service",
        font=("Arial", 18, "bold")
    ).pack(anchor="w", padx=20, pady=(15, 5))

    ctk.CTkLabel(
        summary,
        text="Device: NVR Device 01  |  Port: 23  |  Severity: Critical",
        font=("Arial", 13)
    ).pack(anchor="w", padx=20, pady=(0, 15))

    # ---------------- AI EXPLANATION ----------------
    # Displays a sample AI-generated security explanation

    explanation = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    explanation.pack(fill="x", padx=35, pady=10)

    ctk.CTkLabel(
        explanation,
        text="Simple Explanation",
        font=("Arial", 19, "bold")
    ).pack(anchor="w", padx=20, pady=(18, 8))

    ctk.CTkLabel(
        explanation,
        text=(
            "Telnet is an older remote access service. "
            "It can send login information without strong encryption. "
            "If it is exposed, an attacker may try to access the device "
            "or capture sensitive information."
        ),
        font=("Arial", 13),
        wraplength=900,
        justify="left"
    ).pack(anchor="w", padx=20, pady=(0, 18))

    ctk.CTkLabel(
        explanation,
        text="Technical Explanation",
        font=("Arial", 19, "bold")
    ).pack(anchor="w", padx=20, pady=(5, 8))

    ctk.CTkLabel(
        explanation,
        text=(
            "The device exposes TCP port 23, indicating that the Telnet "
            "service is active. Telnet does not provide secure encrypted "
            "communication and should be disabled when not required."
        ),
        font=("Arial", 13),
        wraplength=900,
        justify="left"
    ).pack(anchor="w", padx=20, pady=(0, 18))

    # ---------------- AI ACTIONS ----------------
    # Provides navigation to fixing the detected issue

    ctk.CTkButton(
        content,
        text="Proceed to Fix",
        width=180,
        height=45,
        command=show_fix
    ).pack(anchor="w", padx=35, pady=15)


# ---------------- FIX / ROLLBACK ----------------
# Provides the frontend structure for safe fixes and rollback
def show_fix():
    clear_content()

    ctk.CTkLabel(
        content,
        text="Fix & Rollback",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(30, 5))

    ctk.CTkLabel(
        content,
        text="Review the recommended fix before applying it.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 20))

    # ---------------- FIX INFORMATION ----------------
    # Displays the recommended security fix

    fix_frame = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    fix_frame.pack(fill="x", padx=35, pady=10)

    ctk.CTkLabel(
        fix_frame,
        text="Recommended Fix",
        font=("Arial", 20, "bold")
    ).pack(anchor="w", padx=20, pady=(20, 10))

    ctk.CTkLabel(
        fix_frame,
        text="Disable the exposed Telnet service on the NVR device.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=5)

    ctk.CTkLabel(
        fix_frame,
        text="Fix Status: Available",
        font=("Arial", 14, "bold")
    ).pack(anchor="w", padx=20, pady=5)

    ctk.CTkLabel(
        fix_frame,
        text="Rollback: Supported for this fix.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=5)

    # ---------------- FIX BUTTONS ----------------
    # Provides buttons for applying and rolling back a fix

    buttons = ctk.CTkFrame(
        fix_frame,
        fg_color="transparent"
    )
    buttons.pack(anchor="w", padx=20, pady=20)

    ctk.CTkButton(
        buttons,
        text="Apply Fix",
        width=150,
        height=45,
        command=apply_fix
    ).pack(side="left", padx=(0, 10))

    ctk.CTkButton(
        buttons,
        text="Rollback",
        width=150,
        height=45,
        command=rollback_fix
    ).pack(side="left", padx=10)

    global fix_status_label

    fix_status_label = ctk.CTkLabel(
        fix_frame,
        text="No action performed.",
        font=("Arial", 13)
    )
    fix_status_label.pack(anchor="w", padx=20, pady=(0, 20))


def apply_fix():
    # Shows the frontend response for applying a fix

    fix_status_label.configure(
        text="Fix approved — actual backend fix will be connected later."
    )


def rollback_fix():
    # Shows the frontend response for rollback

    fix_status_label.configure(
        text="Rollback requested — actual backend rollback will be connected later."
    )


# ---------------- REPORTS ----------------
# Generates security assessment reports
def show_reports():
    clear_content()

    ctk.CTkLabel(
        content,
        text="Reports",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(35, 8))

    ctk.CTkLabel(
        content,
        text="Generate and export security assessment reports.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 25))

    # ---------------- REPORT SUMMARY ----------------
    # Displays the current report information

    report_frame = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    report_frame.pack(fill="x", padx=35, pady=10)

    ctk.CTkLabel(
        report_frame,
        text="Security Assessment Report",
        font=("Arial", 20, "bold")
    ).pack(anchor="w", padx=20, pady=(20, 15))

    ctk.CTkLabel(
        report_frame,
        text="Devices Scanned: 3",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=4)

    ctk.CTkLabel(
        report_frame,
        text="Security Findings: 4",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=4)

    ctk.CTkLabel(
        report_frame,
        text="Critical Findings: 1",
        font=("Arial", 14)
    ).pack(anchor="w", padx=20, pady=4)

    ctk.CTkButton(
        report_frame,
        text="Generate Report",
        width=210,
        height=45,
        command=generate_report
    ).pack(anchor="w", padx=20, pady=(20, 10))

    global report_status_label

    report_status_label = ctk.CTkLabel(
        report_frame,
        text="No report generated yet.",
        font=("Arial", 13)
    )
    report_status_label.pack(anchor="w", padx=20, pady=(0, 20))


def generate_report():
    # Updates the report status

    report_status_label.configure(
        text="Report generated successfully. PDF export will be connected later."
    )


# ---------------- AUDIT LOG ----------------
# Records important system activities and security actions
def show_audit():
    clear_content()

    ctk.CTkLabel(
        content,
        text="Audit Log",
        font=("Arial", 30, "bold")
    ).pack(anchor="w", padx=35, pady=(35, 8))

    ctk.CTkLabel(
        content,
        text="Record of important system activities and security actions.",
        font=("Arial", 14)
    ).pack(anchor="w", padx=35, pady=(0, 25))

    # ---------------- AUDIT RECORDS ----------------
    # Displays important system activities

    audit_frame = ctk.CTkFrame(
        content,
        corner_radius=12
    )
    audit_frame.pack(fill="x", padx=35, pady=10)

    create_log_entry(
        audit_frame,
        "10:30 AM",
        "Network Scan",
        "Network scan started"
    )

    create_log_entry(
        audit_frame,
        "10:31 AM",
        "Device Discovery",
        "3 CCTV devices detected"
    )

    create_log_entry(
        audit_frame,
        "10:32 AM",
        "Vulnerability Detection",
        "4 security findings detected"
    )

    create_log_entry(
        audit_frame,
        "10:33 AM",
        "AI Explanation",
        "Security finding explained by local AI"
    )

    create_log_entry(
        audit_frame,
        "10:35 AM",
        "Report",
        "Security report generated"
    )


def create_log_entry(parent, time, action, description):
    # Creates one audit log entry

    entry = ctk.CTkFrame(
        parent,
        fg_color="transparent"
    )
    entry.pack(fill="x", padx=20, pady=10)

    ctk.CTkLabel(
        entry,
        text=time,
        width=90,
        font=("Arial", 13, "bold")
    ).pack(side="left")

    ctk.CTkLabel(
        entry,
        text=action,
        width=180,
        anchor="w",
        font=("Arial", 13, "bold")
    ).pack(side="left")

    ctk.CTkLabel(
        entry,
        text=description,
        anchor="w",
        font=("Arial", 13)
    ).pack(side="left", fill="x", expand=True)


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
# Opens the dashboard when the application starts

show_dashboard()

# Keeps the application running
app.mainloop()
