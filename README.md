# SOC Investigations

A hands-on cybersecurity portfolio documenting endpoint telemetry analysis, SIEM alert triage, phishing & malware investigation, packet forensics, evidence validation, and SOC reporting.

## Case Studies

### Case 001 — Windows Authentication Analysis
- Focus: Windows Security Event ID 4624
- Tools: PowerShell, Windows Event Logs, Git, GitHub
- Skills: Logon type analysis, process validation, authentication investigation, evidence-based reporting

[View Case 001](./case-001-authentication/)

### Case 002 — SIEM Alert Triage and Investigation
- Focus: Suricata IDS Alerts, HTTP/DNS Streams, and Windows Sysmon Correlation
- Tools: Splunk Enterprise (BOTS v1), Suricata, Sysmon, Git, GitHub
- Skills: Alert triage, false-positive filtering, web shell and C2 traffic analysis, evidence-based reporting

[View Case 002](./case-002-siem-alert-triage/)

### Case 003 — Endpoint Malware & Ransomware Forensics
- Focus: Cerber Ransomware Execution Chain, Sysmon Process Trees, and C2 Discovery
- Tools: Splunk Enterprise (BOTS v1), Windows Sysmon, Git, GitHub
- Skills: Parent-child process analysis, masquerading detection, shadow copy deletion triage, MITRE ATT&CK mapping

[View Case 003](./case-003-malware-process-investigation/)

### Case 004 — Phishing & Infostealer Triage (ClickFix / Lumma Stealer)
- Focus: Social Engineering Phishing Alert (`SOC338`), Obfuscated PowerShell, and `mshta.exe` Execution
- Tools: LetsDefend SIEM/EDR, VirusTotal, MITRE ATT&CK, Git, GitHub
- Skills: Phishing alert triage, LOLBin command-line decoding, C2 indicator validation, host containment

[View Case 004](./case-004-phishing-and-identity-triage/)

### Case 005 — Network Intrusion & Packet Forensics (NetSupport RAT)
- Focus: Enterprise Active Directory PCAP Triage, Malvertising Redirects, and HTTP C2 Beaconing
- Tools: Wireshark, Malware-Traffic-Analysis PCAP, MITRE ATT&CK, Git, GitHub
- Skills: Packet capture filtering, Kerberos user attribution, HTTP object extraction, C2 stream reconstruction

[View Case 005](./case-005-network-intrusion-wireshark/)

---

## Methodology

Each investigation documents the evidence collected, analysis performed, findings, telemetry limitations, and conclusions.
Findings are not classified as malicious without supporting evidence.

## Responsible Evidence Handling

Raw logs, packet captures (`.pcap`), and live malware binaries are never published. Shared evidence and screenshots are reviewed and sanitized before publication.
