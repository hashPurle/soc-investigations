Windows SOC Investigations
A hands-on cybersecurity learning portfolio focused on Windows event log analysis, authentication monitoring, evidence validation, and incident documentation.

Case Studies

Case 001 — Windows Authentication Analysis

Objective: 
Examine successful Windows logons and understand common service and interactive authentication patterns.

Techniques used:
- PowerShell event collection with `Get-WinEvent`
- Analysis of Windows Security Event ID 4624
- Interpretation of logon types
- Inspection of authentication package and process fields
- Authenticode signature validation
- Evidence-based reporting and documentation

Preliminary finding:
The sampled activity was consistent with routine Windows service activity. No malicious activity was established, and further validation remains necessary.

Tools
- Windows PowerShell
- Windows Security Event Logs
- Python (planned for subsequent analysis)
- Git and GitHub

Responsible Handling:
Evidence is collected from a local lab environment. Sensitive usernames, hostnames, IP addresses, and raw logs should be sanitized before sharing. Findings distinguish observations from assumptions and document investigative limitations.

Learning Goal:
Build practical SOC analysis skills through repeatable investigations, transparent evidence handling, and clear technical reporting.