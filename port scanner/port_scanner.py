#!/usr/bin/env python3
"""
Syntecxhub Port Scanner
-----------------------
A multithreaded TCP port scanner that supports single hosts, IP ranges,
and CIDR networks. Includes a CLI mode and a premium dark-themed GUI.

Author: Antigravity AI Code Assistant
Date: July 2026
"""

import argparse
import csv
import concurrent.futures
import ipaddress
import logging
import os
import queue
import socket
import sys
import threading
import time
from datetime import datetime

# GUI imports (safe fallbacks if running in headless environments)
try:
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog
    from tkinter.scrolledtext import ScrolledText
    GUI_AVAILABLE = True
except ImportError:
    GUI_AVAILABLE = False

# Constants
DEFAULT_PORTS = "21,22,23,25,53,80,110,135,139,443,445,1433,3306,3389,8080"
LOG_FILE = "scan_results.log"

COMMON_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 69: "TFTP",
    80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP", 135: "RPC",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP",
    443: "HTTPS", 445: "Microsoft-DS", 465: "SMTPS", 587: "SMTP-Submission",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle",
    2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    9200: "Elasticsearch", 27017: "MongoDB"
}

# Configure base logger
logger = logging.getLogger("port_scanner")
logger.setLevel(logging.INFO)
logger.handlers.clear()

# Add file logging
try:
    file_handler = logging.FileHandler(LOG_FILE, mode="a", encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S"))
    logger.addHandler(file_handler)
except Exception as e:
    print(f"Warning: Could not create log file: {e}")

# Queue for inter-thread logging communication
gui_log_queue = queue.Queue()

class QueueHandler(logging.Handler):
    """Custom logging handler to route logs to a thread-safe queue."""
    def __init__(self, log_queue):
        super().__init__()
        self.log_queue = log_queue

    def emit(self, record):
        self.log_queue.put(self.format(record))

# Define Core Scanner Functions

def get_service_name(port: int):
    """Retrieve friendly name of the port's service."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp").upper()
    except (OSError, OverflowError):
        return "UNKNOWN"

def parse_hosts(host_str: str):
    """
    Parse host string into list of IP addresses.
    Supports: Single IP/Domain, IP Range (192.168.1.1-192.168.1.10), or CIDR notation (192.168.1.0/24).
    """
    host_str = host_str.strip()
    if not host_str:
        raise ValueError("Target host or range cannot be empty.")

    # 1. CIDR Notation
    if "/" in host_str:
        try:
            network = ipaddress.ip_network(host_str, strict=False)
            return [str(ip) for ip in network.hosts()]
        except ValueError as e:
            raise ValueError(f"Invalid CIDR network format: {e}")

    # 2. IP Range Notation
    if "-" in host_str:
        try:
            start_str, end_str = host_str.split("-")
            start_ip = ipaddress.IPv4Address(start_str.strip())
            
            # If end ip is just the last octet, reconstruct it
            if "." not in end_str.strip():
                octets = start_str.strip().split(".")
                octets[-1] = end_str.strip()
                end_str = ".".join(octets)
                
            end_ip = ipaddress.IPv4Address(end_str.strip())
            if int(end_ip) < int(start_ip):
                raise ValueError("End IP must be greater than or equal to start IP.")
            
            # Keep range reasonable to prevent crashes/hangs
            num_hosts = int(end_ip) - int(start_ip) + 1
            if num_hosts > 512:
                raise ValueError("IP range size exceeds maximum limit of 512 hosts.")
                
            return [str(ipaddress.IPv4Address(ip)) for ip in range(int(start_ip), int(end_ip) + 1)]
        except Exception as e:
            raise ValueError(f"Invalid IP range format: {e}")

    # 3. Single Host (Domain Name or IP)
    return [host_str]

def parse_ports(ports_str: str):
    """
    Parse port string into sorted list of unique integers.
    Supports ranges (e.g. 80-443), lists (e.g. 22,80,443), or mixed.
    """
    ports = set()
    try:
        for part in ports_str.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                start, end = part.split("-")
                start_p, end_p = int(start), int(end)
                if start_p < 1 or end_p > 65535 or start_p > end_p:
                    raise ValueError(f"Invalid port range: {part}")
                ports.update(range(start_p, end_p + 1))
            else:
                p = int(part)
                if not (1 <= p <= 65535):
                    raise ValueError(f"Port out of range: {p}")
                ports.add(p)
    except ValueError as e:
        raise ValueError(f"Invalid ports definition '{ports_str}': {e}")

    if not ports:
        raise ValueError("No ports specified for scanning.")
    return sorted(list(ports))

def scan_port(ip: str, port: int, timeout: float):
    """
    Attempt TCP handshake connection with target port.
    Returns (ip, port, status, response_time_ms)
    """
    start_time = time.time()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        # connect_ex returns 0 on success, errno on error
        result = sock.connect_ex((ip, port))
        rtt = (time.time() - start_time) * 1000
        if result == 0:
            return ip, port, "open", rtt
        else:
            return ip, port, "closed", rtt
    except socket.timeout:
        rtt = (time.time() - start_time) * 1000
        return ip, port, "timeout", rtt
    except OSError as e:
        rtt = (time.time() - start_time) * 1000
        return ip, port, f"error", rtt
    finally:
        sock.close()

# CLI Mode Implementation

def run_cli_scan(hosts_raw, ports_raw, timeout, threads, show_closed):
    """Executes scanning engine via Command Line Interface (CLI)."""
    # Add stdout logging for CLI
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s", "%H:%M:%S"))
    logger.addHandler(console_handler)

    print("\n" + "="*50)
    print("      SYNTECXHUB PORT SCANNER (CLI Mode)      ")
    print("="*50)
    print(f"Scan Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    try:
        hosts = parse_hosts(hosts_raw)
        ports = parse_ports(ports_raw)
    except ValueError as e:
        logger.error(f"Initialization Error: {e}")
        sys.exit(1)

    print(f"Targets to Scan: {len(hosts)} host(s)")
    print(f"Ports to Scan:   {len(ports)} port(s)")
    print(f"Concurrency:     {threads} threads")
    print(f"Timeout Period:  {timeout} seconds")
    print("-"*50)

    start_time = time.time()
    open_count = 0
    total_tasks = len(hosts) * len(ports)
    completed = 0

    # Build queue of tasks
    tasks = []
    for host in hosts:
        try:
            # Pre-resolve hosts in CLI to avoid gaierror in parallel workers
            ip = socket.gethostbyname(host)
            for port in ports:
                tasks.append((host, ip, port))
        except socket.gaierror:
            logger.error(f"DNS Resolution Failed: {host} (Skipping host)")

    if not tasks:
        logger.error("No valid targets could be resolved.")
        sys.exit(1)

    # Thread Pool Scan
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, ip, port, timeout): (host, port) for host, ip, port in tasks}
        
        try:
            for future in concurrent.futures.as_completed(futures):
                host, port = futures[future]
                _, _, status, rtt = future.result()
                completed += 1
                
                service = get_service_name(port)
                if status == "open":
                    open_count += 1
                    logger.info(f"[OPEN]    {host}:{port} ({service}) - RTT: {rtt:.1f}ms")
                elif status == "timeout":
                    logger.warning(f"[TIMEOUT] {host}:{port} - RTT: {rtt:.1f}ms")
                elif show_closed:
                    logger.info(f"[CLOSED]  {host}:{port} - RTT: {rtt:.1f}ms")

                # Print simple inline progress
                sys.stdout.write(f"\rProgress: {completed}/{len(tasks)} ({int((completed/len(tasks))*100)}%) - Open: {open_count} ")
                sys.stdout.flush()
        except KeyboardInterrupt:
            print("\n\nScan Aborted by User!")
            logger.warning("Scan aborted by keyboard interrupt.")
            sys.exit(1)

    elapsed = time.time() - start_time
    print(f"\n\nScan completed in {elapsed:.2f} seconds.")
    print(f"Total Open Ports Found: {open_count}")
    print(f"Log results saved to: {os.path.abspath(LOG_FILE)}")
    print("="*50 + "\n")

# GUI Mode Custom Widget Components

class ModernButton(tk.Button):
    """Custom flat buttons with hover effects."""
    def __init__(self, parent, text, command, bg="#7f5af0", fg="#ffffff", hover_bg="#9475f3", state=tk.NORMAL, **kwargs):
        super().__init__(
            parent, text=text, command=command, bg=bg, fg=fg,
            activebackground=hover_bg, activeforeground=fg,
            bd=0, relief="flat", font=("Segoe UI", 10, "bold"),
            padx=16, pady=8, cursor="hand2", state=state, **kwargs
        )
        self.bg = bg
        self.hover_bg = hover_bg
        self.original_state = state
        self.bind("<Enter>", self.on_enter)
        self.bind("<Leave>", self.on_leave)

    def on_enter(self, event):
        if self["state"] == tk.NORMAL:
            self.config(bg=self.hover_bg)

    def on_leave(self, event):
        if self["state"] == tk.NORMAL:
            self.config(bg=self.bg)
            
    def set_state(self, state):
        self.config(state=state)
        if state == tk.DISABLED:
            self.config(bg="#32323e", fg="#72757a")
        else:
            self.config(bg=self.bg, fg="#ffffff")

class DashboardCard(tk.Frame):
    """Visual panel representing key metrics (stats)."""
    def __init__(self, parent, label_text, color, init_val="0"):
        super().__init__(parent, bg="#1e1e24", bd=0)
        
        # Color bar indicator on left side
        self.indicator = tk.Frame(self, bg=color, width=4)
        self.indicator.pack(side=tk.LEFT, fill=tk.Y)
        
        self.content_frame = tk.Frame(self, bg="#1e1e24")
        self.content_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=12, pady=8)
        
        self.lbl_title = tk.Label(self.content_frame, text=label_text.upper(), bg="#1e1e24", fg="#94a1b2", font=("Segoe UI", 8, "bold"))
        self.lbl_title.pack(anchor=tk.W)
        
        self.lbl_val = tk.Label(self.content_frame, text=init_val, bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 18, "bold"))
        self.lbl_val.pack(anchor=tk.W, pady=(2, 0))

    def update_value(self, value):
        self.lbl_val.config(text=str(value))

# Main GUI Application

class PortScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Syntecxhub Port Scanner Pro")
        self.root.geometry("1100x720")
        self.root.minsize(1000, 650)
        self.root.configure(bg="#121214")

        # DPI Awareness for crisp UI on Windows
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

        # State Variables
        self.scan_running = False
        self.cancel_flag = False
        self.scan_start_time = 0.0
        self.total_ports_to_scan = 0
        self.scanned_ports_count = 0
        self.open_ports_count = 0
        self.closed_ports_count = 0
        self.timeout_ports_count = 0
        self.scan_results = [] # Stores current scan tuple results
        
        # Configure logging to interface queue
        self.queue_handler = QueueHandler(gui_log_queue)
        self.queue_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S"))
        logger.addHandler(self.queue_handler)

        self.apply_theme_styles()
        self.build_ui()
        self.start_queue_listener()
        
        # Log session startup in GUI log viewer
        logger.info("Application initialized. Ready to scan targets.")

    def apply_theme_styles(self):
        """Configure native TK/TTK widgets to conform to dark mode guidelines."""
        self.style = ttk.Style()
        self.style.theme_use("clam")
        
        # Scrollbars
        self.style.configure("Vertical.TScrollbar", gripcount=0, background="#2a2a35", troughcolor="#121214", bordercolor="#121214", arrowcolor="#94a1b2")
        self.style.map("Vertical.TScrollbar", background=[('active', '#7f5af0')])
        
        # Notebook (Tabs)
        self.style.configure("TNotebook", background="#121214", borderwidth=0)
        self.style.configure("TNotebook.Tab", background="#1e1e24", foreground="#94a1b2", font=("Segoe UI", 9, "bold"), borderwidth=0, padding=(14, 6))
        self.style.map("TNotebook.Tab", background=[("selected", "#7f5af0")], foreground=[("selected", "#ffffff")])
        
        # Treeview (Results list)
        self.style.configure("Treeview", background="#1e1e24", foreground="#ffffff", fieldbackground="#1e1e24", borderwidth=0, font=("Segoe UI", 9), rowheight=24)
        self.style.configure("Treeview.Heading", background="#2a2a35", foreground="#ffffff", borderwidth=1, relief="flat", font=("Segoe UI", 9, "bold"))
        self.style.map("Treeview.Heading", background=[('active', '#7f5af0')])
        self.style.map("Treeview", background=[('selected', '#2d2d34')], foreground=[('selected', '#ffffff')])
        
        # Sliders (Scale)
        self.style.configure("Horizontal.TScale", background="#121214", troughcolor="#1e1e24", sliderthickness=15)

    def build_ui(self):
        # 1. Left Panel (Settings & Action)
        left_panel = tk.Frame(self.root, bg="#121214", width=360)
        left_panel.pack(side=tk.LEFT, fill=tk.Y, padx=(20, 10), pady=(10, 10))
        left_panel.pack_propagate(False)

        # Header Title
        lbl_logo = tk.Label(left_panel, text="S  SYNTECXHUB", bg="#121214", fg="#7f5af0", font=("Segoe UI", 15, "bold"))
        lbl_logo.pack(anchor=tk.W, pady=(0, 1))
        lbl_sub_logo = tk.Label(left_panel, text="CREATE | THINK | SOLVE", bg="#121214", fg="#94a1b2", font=("Segoe UI", 8))
        lbl_sub_logo.pack(anchor=tk.W, pady=(0, 10))

        # --- Target Configuration Card ---
        self.create_section_label(left_panel, "Target Host Configuration")
        target_card = tk.Frame(left_panel, bg="#1e1e24", bd=0)
        target_card.pack(fill=tk.X, pady=(0, 10), ipady=6)

        tk.Label(target_card, text="IP Address / Domain Name / Range", bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 9, "bold")).pack(anchor=tk.W, padx=12, pady=(6, 2))
        
        self.ent_target = tk.Entry(target_card, bg="#121214", fg="#ffffff", insertbackground="#ffffff", relief="flat", bd=0, font=("Segoe UI", 10))
        self.ent_target.pack(fill=tk.X, padx=12, ipady=5)
        self.ent_target.insert(0, "127.0.0.1")
        self.ent_target.bind("<Return>", lambda event: self.toggle_scan())

        lbl_desc = tk.Label(target_card, text="Supports: 127.0.0.1, scanme.nmap.org,\n192.168.1.1-50, or 192.168.1.0/24", bg="#1e1e24", fg="#94a1b2", font=("Segoe UI", 8), justify=tk.LEFT)
        lbl_desc.pack(anchor=tk.W, padx=12, pady=(4, 0))

        # --- Ports Configuration Card ---
        self.create_section_label(left_panel, "Port Range Selector")
        ports_card = tk.Frame(left_panel, bg="#1e1e24", bd=0)
        ports_card.pack(fill=tk.X, pady=(0, 10), ipady=6)

        # Presets dropdown
        tk.Label(ports_card, text="Select Port Range Pattern", bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 9, "bold")).pack(anchor=tk.W, padx=12, pady=(6, 2))
        
        self.preset_var = tk.StringVar(value="Common Ports")
        presets = ["Common Ports (15 key services)", "Web Services (80, 443, 8080)", "Standard Server Range (1-1024)", "Custom Range/List"]
        self.drop_presets = ttk.Combobox(ports_card, textvariable=self.preset_var, values=presets, state="readonly")
        self.drop_presets.pack(fill=tk.X, padx=12, pady=2)
        self.drop_presets.bind("<<ComboboxSelected>>", self.on_preset_change)

        # Custom Port Entry
        tk.Label(ports_card, text="Custom Port Definition", bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 9, "bold")).pack(anchor=tk.W, padx=12, pady=(4, 2))
        self.ent_ports = tk.Entry(ports_card, bg="#121214", fg="#ffffff", insertbackground="#ffffff", relief="flat", bd=0, font=("Segoe UI", 10))
        self.ent_ports.pack(fill=tk.X, padx=12, ipady=5)
        self.ent_ports.insert(0, DEFAULT_PORTS)
        self.ent_ports.bind("<Return>", lambda event: self.toggle_scan())

        # --- Scan Performance Card ---
        self.create_section_label(left_panel, "Scan Speed & Performance")
        perf_card = tk.Frame(left_panel, bg="#1e1e24", bd=0)
        perf_card.pack(fill=tk.X, pady=(0, 12), ipady=6)

        # Concurrency Threads Slider
        self.lbl_threads = tk.Label(perf_card, text="Concurrency Limit: 100 threads", bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 9, "bold"))
        self.lbl_threads.pack(anchor=tk.W, padx=12, pady=(6, 0))
        self.slider_threads = ttk.Scale(perf_card, from_=1, to=500, value=100, command=self.update_thread_lbl)
        self.slider_threads.pack(fill=tk.X, padx=12, pady=(2, 4))

        # Timeout Slider
        self.lbl_timeout = tk.Label(perf_card, text="Timeout Interval: 1.0s", bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 9, "bold"))
        self.lbl_timeout.pack(anchor=tk.W, padx=12, pady=(2, 0))
        self.slider_timeout = ttk.Scale(perf_card, from_=0.1, to=5.0, value=1.0, command=self.update_timeout_lbl)
        self.slider_timeout.pack(fill=tk.X, padx=12, pady=(2, 4))

        # Controls Checkbox
        self.show_closed_var = tk.BooleanVar(value=False)
        self.chk_closed = tk.Checkbutton(left_panel, text="Include closed/filtered ports in results list", variable=self.show_closed_var, bg="#121214", fg="#ffffff", selectcolor="#121214", activebackground="#121214", activeforeground="#ffffff", font=("Segoe UI", 8), bd=0)
        self.chk_closed.pack(anchor=tk.W, pady=(0, 10))

        # --- Execution Action Area ---
        self.btn_scan = ModernButton(left_panel, text="Launch Port Scan", command=self.toggle_scan, bg="#7f5af0", hover_bg="#9475f3")
        self.btn_scan.pack(fill=tk.X, pady=3)
        
        self.btn_save = ModernButton(left_panel, text="Export CSV Results", command=self.export_results, bg="#2cb67d", hover_bg="#3dc289")
        self.btn_save.pack(fill=tk.X, pady=3)
        self.btn_save.set_state(tk.DISABLED)

        # 2. Right Panel (Telemetry & Results Dashboard)
        right_panel = tk.Frame(self.root, bg="#121214")
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(10, 20), pady=20)

        # --- Telemetry Row (Dashboard stats cards) ---
        stats_frame = tk.Frame(right_panel, bg="#121214")
        stats_frame.pack(fill=tk.X, pady=(0, 15))
        
        stats_frame.columnconfigure((0, 1, 2, 3), weight=1, uniform="equal")

        self.card_scanned = DashboardCard(stats_frame, "Total Scanned", "#7f5af0")
        self.card_scanned.grid(row=0, column=0, padx=(0, 6), sticky="nsew")

        self.card_open = DashboardCard(stats_frame, "Open Ports", "#2cb67d")
        self.card_open.grid(row=0, column=1, padx=6, sticky="nsew")

        self.card_closed = DashboardCard(stats_frame, "Closed Ports", "#72757a")
        self.card_closed.grid(row=0, column=2, padx=6, sticky="nsew")

        self.card_time = DashboardCard(stats_frame, "Elapsed Time", "#3da9fc", "00:00.0")
        self.card_time.grid(row=0, column=3, padx=(6, 0), sticky="nsew")

        # --- Progress Area ---
        self.progress_frame = tk.Frame(right_panel, bg="#1e1e24", height=45)
        self.progress_frame.pack(fill=tk.X, pady=(0, 15), ipady=5)
        self.progress_frame.pack_propagate(False)

        self.lbl_progress = tk.Label(self.progress_frame, text="Scanner Idle: Enter target information and start scan.", bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 9, "bold"))
        self.lbl_progress.pack(side=tk.TOP, anchor=tk.W, padx=12, pady=(4, 2))

        self.progress_bar = ttk.Progressbar(self.progress_frame, orient="horizontal", style="Purple.Horizontal.TProgressbar", mode="determinate")
        self.progress_bar.pack(side=tk.BOTTOM, fill=tk.X, padx=12, pady=(0, 6))

        # --- Results & Logs Tabs Notebook ---
        self.notebook = ttk.Notebook(right_panel)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Tab 1: Live Results Table
        self.tab_results = tk.Frame(self.notebook, bg="#1e1e24")
        self.notebook.add(self.tab_results, text="LIVE RESULTS")

        # Table scrollbar
        scroll_table = ttk.Scrollbar(self.tab_results, orient="vertical")
        scroll_table.pack(side=tk.RIGHT, fill=tk.Y)

        cols = ("Host", "Port", "Service", "Status", "Response Time")
        self.tree_results = ttk.Treeview(self.tab_results, columns=cols, show="headings", yscrollcommand=scroll_table.set, selectmode="browse")
        self.tree_results.pack(fill=tk.BOTH, expand=True)
        scroll_table.config(command=self.tree_results.yview)

        # Set Column Headers & Widths
        column_widths = {"Host": 160, "Port": 80, "Service": 110, "Status": 100, "Response Time": 120}
        for col in cols:
            self.tree_results.heading(col, text=col.upper(), command=lambda _col=col: self.sort_treeview_column(_col, False))
            self.tree_results.column(col, width=column_widths[col], anchor=tk.CENTER if col != "Host" else tk.W)

        # Config tags for colors
        self.tree_results.tag_configure("open", foreground="#2cb67d")
        self.tree_results.tag_configure("timeout", foreground="#ffb65c")
        self.tree_results.tag_configure("closed", foreground="#72757a")

        # Tab 2: Logs console
        self.tab_logs = tk.Frame(self.notebook, bg="#1e1e24")
        self.notebook.add(self.tab_logs, text="SYSTEM LOGS")

        self.txt_logs = ScrolledText(self.tab_logs, bg="#1a1a1f", fg="#a0a0b2", relief="flat", borderwidth=0, font=("Courier New", 9))
        self.txt_logs.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # Tab 3: About
        self.tab_about = tk.Frame(self.notebook, bg="#1e1e24")
        self.notebook.add(self.tab_about, text="ABOUT & TIPS")
        
        self.build_about_content()

    def build_about_content(self):
        about_container = tk.Frame(self.tab_about, bg="#1e1e24")
        about_container.pack(fill=tk.BOTH, expand=True, padx=25, pady=25)
        
        title = tk.Label(about_container, text="TCP Connect Port Scanner Pro", bg="#1e1e24", fg="#ffffff", font=("Segoe UI", 12, "bold"))
        title.pack(anchor=tk.W, pady=(0, 10))
        
        info_text = (
            "This application performs a standard TCP Port Connection scan (often referred to as a TCP Connect scan)\n"
            "by conducting full three-way handshakes with the target ports. High execution speeds are achieved\n"
            "by orchestrating multithreaded workers concurrently.\n\n"
            "Safety Warning:\n"
            "Scanning hosts that you do not own or have explicit administrative permissions for is strictly\n"
            "unauthorized in many contexts. Always obtain explicit authorization before scanning networks.\n\n"
            "Supported Formats:\n"
            "• Host Range: 192.168.1.1-192.168.1.15 (Scans a range of sequential addresses)\n"
            "• CIDR Notation: 192.168.1.0/24 (Scans the full IP subnet boundary)\n"
            "• Target Port syntax supports ranges and commas, e.g.: 21, 22, 80-100, 443"
        )
        lbl_info = tk.Label(about_container, text=info_text, bg="#1e1e24", fg="#94a1b2", font=("Segoe UI", 10), justify=tk.LEFT)
        lbl_info.pack(anchor=tk.W)

    def create_section_label(self, parent, text):
        lbl = tk.Label(parent, text=text.upper(), bg="#121214", fg="#72757a", font=("Segoe UI", 8, "bold"))
        lbl.pack(anchor=tk.W, pady=(5, 3))

    def update_thread_lbl(self, val):
        self.lbl_threads.config(text=f"Concurrency Limit: {int(float(val))} threads")

    def update_timeout_lbl(self, val):
        self.lbl_timeout.config(text=f"Timeout Interval: {float(val):.1f}s")

    def on_preset_change(self, event):
        val = self.preset_var.get()
        self.ent_ports.config(state=tk.NORMAL)
        if "Common" in val:
            self.ent_ports.delete(0, tk.END)
            self.ent_ports.insert(0, DEFAULT_PORTS)
        elif "Web" in val:
            self.ent_ports.delete(0, tk.END)
            self.ent_ports.insert(0, "80,443,8080,8443")
        elif "Standard" in val:
            self.ent_ports.delete(0, tk.END)
            self.ent_ports.insert(0, "1-1024")
        else:
            # Custom range selected
            self.ent_ports.delete(0, tk.END)
            self.ent_ports.focus_set()

    def start_queue_listener(self):
        """Poll the logging queue to dynamically write console output in GUI."""
        while True:
            try:
                record = gui_log_queue.get_nowait()
                self.txt_logs.insert(tk.END, record + "\n")
                self.txt_logs.see(tk.END)
            except queue.Empty:
                break
        self.root.after(100, self.start_queue_listener)

    def sort_treeview_column(self, col, reverse):
        """Sort live results treeview columns numerically or alphabetically."""
        l = [(self.tree_results.set(k, col), k) for k in self.tree_results.get_children('')]
        
        # Determine sorting keys
        try:
            # Try sorting numerically if possible
            if col == "Port":
                l.sort(key=lambda t: int(t[0]), reverse=reverse)
            elif col == "Response Time":
                l.sort(key=lambda t: float(t[0].split()[0]), reverse=reverse)
            else:
                l.sort(reverse=reverse)
        except Exception:
            l.sort(reverse=reverse)

        for index, (val, k) in enumerate(l):
            self.tree_results.move(k, '', index)

        self.tree_results.heading(col, command=lambda: self.sort_treeview_column(col, not reverse))

    def toggle_scan(self):
        if self.scan_running:
            # Trigger abort sequence
            self.cancel_flag = True
            logger.info("Termination requested. Aborting threads...")
            self.lbl_progress.config(text="Stopping scan... waiting for thread pool teardown.")
        else:
            self.start_scan_sequence()

    def start_scan_sequence(self):
        hosts_input = self.ent_target.get().strip()
        ports_input = self.ent_ports.get().strip()
        timeout = float(self.slider_timeout.get())
        threads = int(self.slider_threads.get())
        
        try:
            hosts = parse_hosts(hosts_input)
            ports = parse_ports(ports_input)
        except ValueError as e:
            messagebox.showerror("Validation Error", str(e))
            return

        # Prepare UI State for scanning
        self.scan_running = True
        self.cancel_flag = False
        self.btn_scan.config(text="Abort Port Scan", bg="#ef4444", activebackground="#f05a5a")
        self.btn_save.set_state(tk.DISABLED)
        self.disable_controls(True)
        
        # Clear previous records
        for item in self.tree_results.get_children():
            self.tree_results.delete(item)
        self.scan_results.clear()
        
        # Reset telemetry numbers
        self.scanned_ports_count = 0
        self.open_ports_count = 0
        self.closed_ports_count = 0
        self.timeout_ports_count = 0
        self.card_scanned.update_value("0")
        self.card_open.update_value("0")
        self.card_closed.update_value("0")
        self.card_time.update_value("00:00.0")

        self.total_ports_to_scan = len(hosts) * len(ports)
        self.progress_bar.config(maximum=self.total_ports_to_scan, value=0)
        self.lbl_progress.config(text=f"Initializing scan on {len(hosts)} target(s) for {len(ports)} port(s)...")

        # Start Clock Timer
        self.scan_start_time = time.time()
        self.update_clock()

        # Execute scan thread
        threading.Thread(target=self.scan_worker_thread, args=(hosts, ports, timeout, threads), daemon=True).start()

    def disable_controls(self, disable):
        state = tk.DISABLED if disable else tk.NORMAL
        self.ent_target.config(state=state)
        self.ent_ports.config(state=state)
        self.drop_presets.config(state=state if not disable else "disabled")
        # Scale/Sliders don't use standard states directly, we change interactiveness
        self.slider_threads.state(["disabled"] if disable else ["!disabled"])
        self.slider_timeout.state(["disabled"] if disable else ["!disabled"])
        self.chk_closed.config(state=state)

    def update_clock(self):
        if not self.scan_running:
            return
        
        elapsed = time.time() - self.scan_start_time
        mins = int(elapsed // 60)
        secs = int(elapsed % 60)
        ms = int((elapsed % 1) * 10)
        self.card_time.update_value(f"{mins:02d}:{secs:02d}.{ms:01d}")
        self.root.after(100, self.update_clock)

    def scan_worker_thread(self, hosts, ports, timeout, threads):
        """Background worker executing port scans."""
        logger.info(f"Scan Session Initiated. Target hosts: {len(hosts)}, Target ports: {len(ports)}")
        
        tasks = []
        for host in hosts:
            if self.cancel_flag:
                break
            try:
                # Resolve DNS here to update live table properly
                ip = socket.gethostbyname(host)
                for port in ports:
                    tasks.append((host, ip, port))
            except socket.gaierror:
                logger.error(f"DNS Resolution Failed: {host} (skipping host)")
                self.scanned_ports_count += len(ports)
                self.root.after(0, self.update_progress_ui)

        # Thread Pool Executor
        if tasks and not self.cancel_flag:
            with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
                futures = {executor.submit(scan_port, ip, port, timeout): (host, port) for host, ip, port in tasks}
                
                for future in concurrent.futures.as_completed(futures):
                    if self.cancel_flag:
                        break
                    
                    host, port = futures[future]
                    try:
                        _, _, status, rtt = future.result()
                    except Exception as e:
                        status = "error"
                        rtt = 0.0

                    self.scan_results.append((host, port, get_service_name(port), status, rtt))
                    
                    # Update counters
                    self.scanned_ports_count += 1
                    if status == "open":
                        self.open_ports_count += 1
                        logger.info(f"[OPEN]    {host}:{port} ({get_service_name(port)}) - RTT: {rtt:.1f}ms")
                    elif status == "timeout":
                        self.timeout_ports_count += 1
                        logger.warning(f"[TIMEOUT] {host}:{port} - RTT: {rtt:.1f}ms")
                    else:
                        self.closed_ports_count += 1
                        
                    # Queue GUI table insertion
                    self.root.after(0, self.insert_result_to_table, host, port, status, rtt)
                    # Queue progress updates
                    self.root.after(0, self.update_progress_ui)

        # Teardown / Finish scan
        self.root.after(0, self.finalize_scan_ui)

    def insert_result_to_table(self, host, port, status, rtt):
        """Append scanning result to visual treeview in GUI."""
        show_closed = self.show_closed_var.get()
        service = get_service_name(port)
        
        # Decide if we insert this record into tree
        if status == "open" or status == "timeout" or show_closed:
            tag = "open" if status == "open" else ("timeout" if status == "timeout" else "closed")
            rtt_str = f"{rtt:.1f} ms" if rtt > 0 else "--"
            self.tree_results.insert("", "end", values=(host, port, service, status.upper(), rtt_str), tags=(tag,))

    def update_progress_ui(self):
        """Refresh telemetry dashboard values and progress bar."""
        self.card_scanned.update_value(self.scanned_ports_count)
        self.card_open.update_value(self.open_ports_count)
        self.card_closed.update_value(self.closed_ports_count + self.timeout_ports_count)
        
        self.progress_bar.config(value=self.scanned_ports_count)
        
        # Calculate rates/eta
        pct = int((self.scanned_ports_count / self.total_ports_to_scan) * 100) if self.total_ports_to_scan > 0 else 100
        elapsed = time.time() - self.scan_start_time
        
        if elapsed > 0.5 and self.scanned_ports_count > 0:
            rate = self.scanned_ports_count / elapsed
            rem_tasks = self.total_ports_to_scan - self.scanned_ports_count
            eta = rem_tasks / rate
            eta_str = f"{int(eta // 60):02d}:{int(eta % 60):02d}"
            self.lbl_progress.config(text=f"Scanning target: {pct}% complete ({self.scanned_ports_count}/{self.total_ports_to_scan}) — ETA: {eta_str}")
        else:
            self.lbl_progress.config(text=f"Scanning target: {pct}% complete ({self.scanned_ports_count}/{self.total_ports_to_scan}) — ETA: calculating...")

    def finalize_scan_ui(self):
        """Revert UI states when scanning terminates or aborts."""
        self.scan_running = False
        self.disable_controls(False)
        self.btn_scan.config(text="Launch Port Scan", bg="#7f5af0", activebackground="#9475f3")
        
        # Enable Export Button if we generated rows
        if self.scan_results:
            self.btn_save.set_state(tk.NORMAL)

        # Summary Log Output
        elapsed = time.time() - self.scan_start_time
        if self.cancel_flag:
            logger.warning(f"Scan Session Terminated prematurely. Scanned: {self.scanned_ports_count} in {elapsed:.2f}s.")
            self.lbl_progress.config(text=f"Scan Terminated by User! Scanned {self.scanned_ports_count} port(s).")
            messagebox.showwarning("Scan Halted", "The port scanning operation was canceled by the user.")
        else:
            logger.info(f"Scan Session Completed. Scanned: {self.scanned_ports_count} ports in {elapsed:.2f}s. Open found: {self.open_ports_count}")
            self.lbl_progress.config(text=f"Scan Completed successfully in {elapsed:.1f}s. Open ports found: {self.open_ports_count}")
            messagebox.showinfo("Scan Completed", f"Successfully completed port scanning.\n\nOpen ports found: {self.open_ports_count}")

    def export_results(self):
        """Dumps current session results into a CSV file."""
        if not self.scan_results:
            return
        
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv"), ("Text Files", "*.txt"), ("All Files", "*.*")],
            title="Export Scan Results"
        )
        if not file_path:
            return

        try:
            with open(file_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Host/IP", "Port", "Service", "Status", "Response Time (ms)"])
                for row in self.scan_results:
                    writer.writerow([row[0], row[1], row[2], row[3].upper(), f"{row[4]:.2f}"])
            
            messagebox.showinfo("Export Successful", f"Scan results exported successfully to:\n{file_path}")
            logger.info(f"Scan results exported to {file_path}")
        except Exception as e:
            messagebox.showerror("Export Failed", f"An error occurred while saving the file:\n{e}")
            logger.error(f"Failed to export results: {e}")

# Application Entry Points

def main_gui():
    """Launch GUI mode."""
    if not GUI_AVAILABLE:
        print("Error: Tkinter GUI environment is not available on this platform.")
        print("Please run in CLI mode using command line arguments.")
        print("Example: python port_scanner.py --host 127.0.0.1 --ports 80,443")
        sys.exit(1)
        
    root = tk.Tk()
    app = PortScannerGUI(root)
    root.mainloop()

def main():
    parser = argparse.ArgumentParser(
        description="Syntecxhub Port Scanner - Multithreaded TCP Port Scanning tool (CLI/GUI)."
    )
    parser.add_argument("--host", help="Target Host IP address, Domain name, Range (e.g. 192.168.1.1-192.168.1.10), or Subnet CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("--ports", help="Ports to scan: common presets (e.g. 80), list (e.g. 21,22,80), or range (e.g. 1-1024)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--threads", type=int, default=100, help="Number of concurrent thread workers (default: 100)")
    parser.add_argument("--show-closed", action="store_true", help="Print closed ports output to console")
    parser.add_argument("--gui", "-g", action="store_true", help="Force launching the GUI client")

    args = parser.parse_args()

    # Trigger GUI if explicitly asked, or if no target host command line arguments were passed
    if args.gui or (not args.host and not args.ports):
        main_gui()
    else:
        if not args.host or not args.ports:
            parser.error("CLI mode requires both --host and --ports arguments. Alternatively, run without arguments to start the GUI.")
        run_cli_scan(args.host, args.ports, args.timeout, args.threads, args.show_closed)

if __name__ == "__main__":
    main()
