Case 004: ClickFix Phishing & Lumma Stealer Compromise Investigation

Investigation Overview
- Alert ID / Rule: `SOC338 - Lumma Stealer - DLL Side-Loading via Click Fix Phishing` (`EventID: 316`)
- Severity: Critical
- Platform & Tools: LetsDefend SOC Simulation (SIEM Log Management, Email Security, Endpoint Security, Threat Intel), VirusTotal
- Target User: `Dylan` (`dylan@letsdefend.io`)
- Compromised Endpoint: `Dylan` (`172.16.17.216` | OS: Windows 10 | User Context: `EC2AMAZ-ILGVOIN\LetsDefend`)
- Incident Verdict: True Positive — Confirmed Endpoint Compromise & Infostealer Execution

---

Executive Summary
On March 13, 2025, an email gateway rule triggered a critical alert (`EventID 316`) for a phishing campaign targeting `dylan@letsdefend.io` from `update@windows-update.site` (`132.232.40.201`) with the subject *"Upgrade your system to Windows 11 Pro for FREE"*. Because the mail gateway action was set to `Allowed`, the lure reached the user's inbox.
Telemetry correlation across Email Security, Proxy/Firewall logs, and Endpoint Security confirmed that the user clicked the embedded URL (`hxxps://www.windows-update[.]site/`), interacted with a social-engineering **ClickFix** fake verification prompt, and executed an obfuscated PowerShell command via the Windows Run dialog. This spawned `mshta.exe` (`PID 7284`) to fetch and execute a remote payload from `hxxps://overcoatpassably[.]shop/Z8UZbPyVpGfdRS/maloy.mp4` (`172.67.139.19`), infrastructure attributed to **Lumma Stealer**. Host `172.16.17.216` was isolated via EDR containment and the malicious email was purged from the mailbox.

---

Key Technical Findings
1. Mail Gateway Bypass (`Allowed`): Spoofed Microsoft Windows 11 upgrade email delivered from `132.232.40.201` (`update@windows-update.site`) with urgency countdown timers (`4 Days 23 Hours 59 Mins`) to induce user action.
2. Confirmed User Click & Redirect: Proxy logs recorded `chrome.exe` (`PID 5188`) on `172.16.17.216` requesting `hxxps://www.windows-update[.]site/` (`HTTP 200 OK`) with `Referrer: https://mail.letsdefend.io/`.
3. ClickFix Obfuscated Execution: Endpoint Terminal History and Process telemetry captured user-pasted Run-dialog PowerShell commands (`PID 624` and `PID 7308`) stripping `]` obfuscation characters (`-replace ']',''`) to launch `mshta.exe` (`PID 7284`).
4. C2 Staging & Threat Intelligence Attribution: Firewall logs confirmed `Allowed` outbound HTTPS (`TCP/443`) traffic from `mshta.exe` (`PID 7284`) to `172.67.139.19` (`overcoatpassably[.]shop`), flagged by VirusTotal (`14/92` vendors) and LetsDefend Threat Intel (`LUMMA Stealer`).
5. Containment & Remediation: Isolated workstation `Dylan` (`172.16.17.216`), deleted the malicious email from the recipient mailbox, and initiated corporate credential/session token resets due to infostealer exposure.

---

Repository Contents
| File | Description |
| :--- | :--- |
| `README.md` | High-level case overview, summary of findings, and artifact index |
| `investigation-report.md` | Full 5W SOC incident report, process/network forensics, MITRE ATT&CK mapping, IOCs, and remediation plan |
| `evidence-timeline.md` | Chronological correlation of Email Security, Proxy, Firewall, and Endpoint Security events |
| `screenshots/` | Sanitized SIEM, Email Security, Endpoint Security, and VirusTotal evidence captures |