# Incident Response Playbook: Ransomware Infection

This playbook outlines the step-by-step procedures for detecting, analyzing, containing, and eradicating ransomware-like activity detected by AegisGuard.

---

## Phase 1: Preparation
- **Agent Deployment:** Ensure the AegisGuard service is active, running, and configured to monitor critical user directories (or honeypots placed strategically early in directories).
- **Hardened Backups:** Establish immutable or off-site backups for all sensitive database configurations and user files.
- **Incident Response Kit:** Prepare manual isolation scripts (PowerShell/Bash) and sysinternals tools (Process Explorer, Autoruns).

---

## Phase 2: Detection & Analysis
When AegisGuard triggers a high-severity alert (`[ALERT_JSON]` in logs or a dashboard modal):

1. **Verify Alert Details:**
   - Access the dashboard or open `ransomware_detector.log`.
   - Identify the offending Process Name, PID, and binary location path.
   - Note the average Shannon entropy score (scores > `7.0` indicate active cryptographic modification).
   - List the modified/moved files in the honeypot folder.
2. **Determine False Positives:**
   - Is the offending process a known administrative tool (e.g., `7-zip`, `WinRAR`, `backup_agent.py`) actively compressing files? If yes, classify as a False Positive and document.
   - If the process is unknown or unexpected (e.g., `simulator.py`, `explorer_host.exe` from a temp folder), classify as a True Positive.

---

## Phase 3: Containment
*Immediate containment minimizes the blast radius of ransomware encryption.*

1. **Process Isolation (Automatic or Manual):**
   - If Auto-Kill is enabled, verify the process was terminated.
   - If not, terminate it immediately via CLI:
     - **Windows (PowerShell):** `Stop-Process -Id <PID> -Force`
     - **Linux (Bash):** `kill -9 <PID>`
2. **Endpoint Isolation:**
   - Disconnect the host from the network (disable Wi-Fi, unplug ethernet) to prevent lateral movement (network share encryption).
   - In virtual environments, disconnect the virtual network interface card (vNIC).

---

## Phase 4: Eradication
1. **Identify the Malware Source:**
   - Locate the parent process and binary path identified in the alert.
   - Check persistence mechanisms (Registry `Run` keys, Scheduled Tasks, Cron jobs).
2. **Remove the Threat:**
   - Delete the malicious executable binary.
   - Wipe system temporary folders (`%TEMP%`, `/tmp`).
   - Remove any suspicious scheduled tasks or registry keys created around the incident window.

---

## Phase 5: Recovery
1. **Restore Data:**
   - Purge the corrupted/encrypted honeypot files using the dashboard or `python simulator.py --clean`.
   - Restore legitimate files from offline, clean backups.
2. **Verify Integrity:**
   - Run a full system antivirus scan.
   - Verify that standard applications are operating normally.
3. **Bring Online:**
   - Reconnect the network interface.
   - Re-enable and start the AegisGuard monitor.

---

## Phase 6: Post-Incident Activity
- **Lessons Learned:** Analyze how the malware bypassed primary defenses (antivirus, firewall) to write to the honeypot.
- **Tuning:** Refine AegisGuard rate limits (Threshold/Window) to prevent false alerts or decrease response latency.
- **Improve Traps:** Place additional honeypot folders in common directories (Desktop, Documents, Downloads).
