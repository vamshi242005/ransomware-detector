# AegisGuard: Real-Time Anti-Ransomware SOC & Detection System

AegisGuard (Project 12) is a local, behavior-based intrusion detection and response system designed to identify and block ransomware-like activities. It monitors a designated "Honeypot" decoy folder recursively, correlating file system events with system processes, calculating file byte entropy, and initiating active responses (suspending or killing offending processes).

---

## 1. Architectural Layout

The application operates in three layers:

```
┌────────────────────────────────────────────────────────┐
│                      Web Dashboard                     │
│  - Real-time event velocity graph (Chart.js)           │
│  - Settings configuration & background agent toggles   │
│  - Attack simulator control & active incident alerts   │
└──────────────────────────▲─────────────────────────────┘
                           │ API Polling / Configuration
┌──────────────────────────▼─────────────────────────────┐
│                    Flask API Backend                   │
│  - Coordinates detector thread lifecycle & parameters  │
│  - Triggers simulator routines                         │
│  - Exposes REST endpoints for system metrics & log stream│
└──────────────────────────▲─────────────────────────────┘
                           │ Imports / IPC
┌──────────────────────────▼─────────────────────────────┐
│                  Core Detection Agent                  │
│  - Watchdog: cross-platform file system hooking        │
│  - Entropy Engine: Shannon entropy checker             │
│  - Process Auditor: scans active file handles (psutil)  │
│  - Active Responder: logs, alerts, suspends/kills PIDs │
└────────────────────────────────────────────────────────┘
```

### Key Detection Signals:
1. **High-Velocity File Activity (Rate Limiting):** Ransomware encrypts files as fast as possible. If the number of file events (writes, creates, moves) exceeds the threshold within the configured sliding time window, an alert is triggered.
2. **Shannon Entropy Spike:** Normal documents (text, spreadsheets) have low entropy (high compressibility, low byte randomness). Encrypted files are highly random and non-compressible, exhibiting high entropy. Any modified file with a byte entropy score exceeding the threshold (default: `7.3` out of `8.0`) triggers an alert.
3. **Suspicious Extension Rename:** Catches files renamed to typical ransomware extensions (e.g. `.locked`, `.encrypted`, `.crypt`).
4. **Ransom Note Dropped:** Triggers immediately when common note filenames (e.g., `README.txt`, `ransom.txt`) are created in the honeypot.

---

## 2. Setup & Installation

### Prerequisite
Ensure you have **Python 3.10+** installed on your system.

### Step 1: Install Dependencies
Open your command terminal, navigate to this directory, and install the required libraries:
```bash
pip install -r requirements.txt
```
*(Dependencies: `watchdog`, `psutil`, `plyer`, `Flask`)*

---

## 3. Usage Guide

### Method A: Web UI Dashboard (Recommended)
To run the complete system with the interactive visual control panel:
1. Start the Flask application:
   ```bash
   python app.py
   ```
2. Open your browser and navigate to:
   ```
   http://127.0.0.1:5000
   ```
3. Use the dashboard controls to toggle the detector agent, change settings (thresholds, auto-kill actions), trigger simulated attacks, and watch alerts fire in real-time.

### Method B: Standalone Detection Agent (CLI)
You can run the background monitor alone in your console:
```bash
python detector.py
```
It will automatically create the `./honeypot` folder and monitor it using default configurations. Detections will write to `ransomware_detector.log`.

---

## 4. Validating & Simulating Attacks

The project includes a safe, benign ransomware simulation tool (`simulator.py`) to test and demonstrate the detector's capability. **You do not need real malware to test this lab.**

### via Web Dashboard (Easiest)
- Click **"Populate Decoy Files"** to load the honeypot folder with fake documents.
- Click **"Simulate File Encryption"** or **"Trigger Rename Attack"** to simulate ransomware.
- Observe the **Live Event Velocity** chart spike, the **Desktop Alert** popup, the **Active Incident alerts** pane update, and the **Critical Modal Overlay** warning!

### via Command Line (CLI)
Ensure the detector agent is running in one terminal (`python detector.py` or `python app.py`). In another terminal, run:

1. **Populate the honeypot:**
   ```bash
   python simulator.py --populate
   ```
   *(Creates 20 decoy document files with low-entropy textual content).*

2. **Simulate a file encryption attack:**
   ```bash
   python simulator.py --attack-encrypt
   ```
   *(Overwrites files in the honeypot with high-entropy random bytes at a very high velocity).*

3. **Simulate a rename/lock attack:**
   ```bash
   python simulator.py --attack-rename
   ```
   *(Renames files to append `.locked` at high velocity).*

4. **Drop a ransom note:**
   ```bash
   python simulator.py --attack-note
   ```
   *(Creates a dummy `README.txt` note detailing a simulated ransom payment).*

5. **Clean/Purge the honeypot folder:**
   ```bash
   python simulator.py --clean
   ```

---

## 5. Directory Mapping

- `detector.py`: Main detection engine & watchdog handler.
- `simulator.py`: Adversary attack simulator script.
- `app.py`: Flask web app API server.
- `templates/`: Folder containing dashboard HTML structures.
- `static/`: Frontend style sheets (CSS) and javascript handlers.
- `config.json`: Live state engine configuration.
- `ransomware_detector.log`: Incident alerts database and console history log file.
- `requirements.txt`: Python modules specification sheet.
