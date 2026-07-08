# Incident Response Playbook: Credential Brute-Force Triage

This playbook outlines procedures for detecting, analyzing, containing, and recovering from credential brute-force attacks targeting endpoint services (SSH, RDP, Web Apps).

---

## Phase 1: Preparation
- **Centralized Logging:** Ensure system authentication logs (Linux `/var/log/auth.log` or `/var/log/secure`, Windows Security Event ID `4625` / `4624`) are flowing into the central SIEM (Wazuh / Splunk).
- **Hardened SSH/RDP policies:** Disable root logins, enforce key-based authentication, and configure lockout policies (e.g. Account Lockout Threshold).
- **Active Defense:** Install automated host blocking tools (e.g. Fail2ban, Wazuh Active Response block-IP scripts).

---

## Phase 2: Detection & Analysis
Brute force activity is detected when a high number of failed authentications occur within a short window, or when a correlation rule fires (e.g., "Brute Force Followed by Success").

1. **Verify Authentication Logs:**
   - **Source IP Address:** Track the external or internal IP address initiating the login attempts.
   - **Target Username(s):** Determine if the attacker is targeting a single user (Targeted Attack) or scanning generic accounts (e.g., `admin`, `root`, `user`, `test`).
   - **Failed Login Event ID (Windows):** Event ID `4625` (An account failed to log on) with Sub-Status Code (e.g. `0xC000006A` - Incorrect Password).
   - **Failed Login Message (Linux):** `Failed password for invalid user...` or `Failed password for root...`
2. **Correlate Success Logs (Critical):**
   - Check if there is an Event ID `4624` (Successful Logon) or `Accepted publickey/password` from the *same* source IP immediately following the failed attempts.
   - If a success occurred, classify as **Compromised Host** and escalate to Critical priority. If only failures occurred, classify as **Blocked Attempt**.

---

## Phase 3: Containment
1. **Network-level Block:**
   - Add a firewall rule (Windows Advanced Firewall / iptables / pfSense) to block the offending Source IP.
   - **Linux CLI:** `iptables -A INPUT -s <Source_IP> -j DROP`
   - **Windows CLI:** `netsh advfirewall firewall add rule name="Block Brute Force" dir=in action=block remoteip=<Source_IP>`
2. **Account Lockout/Disable:**
   - If the targeted account has no lockout policy and was compromised, disable or lock it:
     - **Windows CLI:** `net user <username> /active:no`
     - **Linux CLI:** `passwd -l <username>`

---

## Phase 4: Eradication (If Compromised)
1. **Password Expiry & Reset:**
   - Reset the password of the targeted account to a strong, high-entropy password.
2. **Session Termination:**
   - Terminate all active sessions connected from the offending IP or for the compromised user account:
     - **Windows:** Logoff the user via Task Manager or `logoff <Session_ID>`.
     - **Linux:** Kill SSH processes for the user using `pkill -u <username> -t <tty>`.
3. **Scan for Backdoors:**
   - Check persistence mechanisms (Registry `Run` keys, SSH authorized_keys additions, local Administrator group additions).

---

## Phase 5: Recovery
1. **Enable Multi-Factor Authentication (MFA):** Enforce MFA on the service if exposed externally.
2. **Account Recovery:** Re-enable the user account after verification and password reset.
3. **Audit Lateral Movement:** Review logs from other network servers to ensure the attacker did not pivot using the compromised credentials.

---

## Phase 6: Post-Incident Activity
- **Lessons Learned:** Analyze why the host was targetable (e.g., exposed RDP port 3389 or SSH port 22 directly to the internet).
- **Rule Tuning:** Lower the threshold for alerts in the SIEM if the brute force succeeded before detection.
- **Port Knocks/VPN:** Require VPN access for RDP/SSH instead of exposing ports directly.
