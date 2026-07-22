# Syntecxhub Port Scanner Pro

A high-performance, multithreaded TCP Connect Port Scanner written in Python. It includes a beautiful, modern dark-themed Graphical User Interface (GUI) and a fully featured Command Line Interface (CLI). Designed for the Syntecxhub internship project.

## Key Features

- **High Performance Multithreading**: Utilizes standard library thread pools to scan hundreds of ports concurrently.
- **Robust Host Range Parsing**: Supports single hosts (domain name or IP), CIDR subnets (e.g. `192.168.1.0/24`), and start-end ranges (e.g. `192.168.1.1-192.168.1.15`).
- **Flexible Port Formats**: Presets for common services and custom ranges/lists (e.g. `21,22,80-100,443`).
- **Premium Dark UI**: Built with custom `tkinter` styling, complete with progress tracking, ETA estimates, dashboard telemetry, and sorting options.
- **Live Output Stream**: Read and filter port states directly in the interactive GUI or output standard logs in real time.
- **CSV Data Exporter**: Export scan records to structured CSV files for report generation.
- **Zero External Dependencies**: Runs entirely on Python's built-in libraries (no `pip install` required).

---

## Running in VS Code

This project is fully pre-configured for VS Code:

1. Open the project folder in VS Code.
2. Ensure you have the official **Python Extension** installed in VS Code.
3. Open `port_scanner.py`.
4. Press **`F5`** (or go to the Run and Debug side panel).
5. Choose one of the pre-configured profiles from the dropdown:
   - **`Launch Port Scanner (GUI Mode)`** *(Default)*: Launches the visual scanner dashboard.
   - **`Launch Port Scanner (CLI - Scan Localhost)`**: Runs a command-line scan against localhost (ports 1-1024) in the terminal.
   - **`Launch Port Scanner (CLI - Help Info)`**: Displays command-line flags and parameters.

---

## Command Line Usage

To run the application from the CLI, open your terminal in the project directory and execute:

```bash
# Print help and usage parameters
python port_scanner.py --help

# Scan a single host's common ports
python port_scanner.py --host scanme.nmap.org --ports 21,22,80,443

# Scan a range of IP addresses for a range of ports
python port_scanner.py --host 192.168.1.1-192.168.1.5 --ports 80-100 --threads 200

# Scan a full CIDR subnet network with custom timeout
python port_scanner.py --host 192.168.1.0/24 --ports 80,443 --timeout 0.5

# Scan and print closed ports too (defaults to only showing open/timeout)
python port_scanner.py --host 127.0.0.1 --ports 1-100 --show-closed
```

---

## GUI Dashboard Walkthrough

When launched in GUI mode (either by pressing `F5` with no arguments, or executing `python port_scanner.py`), the application opens a modern dark window containing:

1. **Target Config Frame (Left)**: Configure IP addresses, ranges, or domains. Setup custom ports or presets, and customize connection speed (threads) and timeout intervals.
2. **Dashboard Telemetry cards (Top Right)**: View running statistics of the active scan (Total ports, Open ports, Closed/Filtered, and Elapsed time).
3. **Live Progress (Middle Right)**: A dynamic progress bar showing the active status, completion percentage, and estimated time remaining (ETA).
4. **Live Results Table**: Tabulated list of discovered ports, detected network service names, statuses, and Round Trip Time (RTT). Double-click column headings to sort results.
5. **System Logs Tab**: Real-time logging console stream that updates concurrently as the background threads execute.

*Note: All output records are appended to a persistent file named `scan_results.log` in the project directory.*

---

## Ethical & Safety Guidelines

> [!WARNING]
> Only scan systems you own or have explicit, documented authorization to test. Performing unauthorized port scans can be interpreted as hostile behavior or security incidents. Use this tool responsibly.
