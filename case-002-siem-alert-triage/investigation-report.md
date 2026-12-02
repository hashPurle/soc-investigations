Investigation Report - Case 002: SIEM Alert Triage and Investigation

1. Objective and Scenario:
In this scenario, I worked as a SOC Analyst monitoring Wayne Enterprises (`waynecorpinc.local`). The goal was to triage high-severity Suricata IDS alerts in Splunk, separate real intrusions from automated scanning noise and authorized internal tools, trace the full attack path across network and Windows host logs, and document clear containment steps.

2. Environment and Tools:
* SIEM Platform: Splunk Enterprise 7.2.4 (Search and Reporting app)
* Dataset: Splunk Boss of the SOC (BOTS) Version 1 (`index=botsv1`)
* Log Sources Used:
  * suricata - Network IDS alerts and signature names
  * stream:http - HTTP requests, methods, User-Agents, URLs, and response status codes
  * stream:dns - DNS lookups and reverse-DNS queries
  * XmlWinEventLog:Microsoft-Windows-Sysmon/Operational - Windows process creation (`EventCode=1`) and network connections (`EventCode=3`)
* Hosts Identified:
  * we1149srv (192.168.250.70) - Public Windows IIS web server running Joomla CMS
  * we8105desk (192.168.250.100) - Corporate Windows workstation
  * 192.168.250.20 - Internal DNS server
  * 192.168.2.50 - Internal authorized Nessus vulnerability scanner

3. Scope:
* Included:
  * Triage of all `771` Suricata IDS alerts (`event_type=alert`) in `index=botsv1`.
  * Network and host correlation for the August 10, 2016 web server attack and defacement on `we1149srv` (`192.168.250.70`).
  * Initial alert triage, host identification, and DNS check for the August 24, 2016 Cerber ransomware alerts on `we8105desk` (`192.168.250.100`).
* Excluded:
  * Deep-dive process and malware analysis on `we8105desk` (saved for Case 003: Malware and Suspicious Process Investigation).

4. Evidence Collected:
* Suricata IDS (`suricata`):
  * `538` high-severity alerts from `40.80.148.42` to `192.168.250.70` on port `80` (Acunetix scan signatures, SQL injection, XSS, XXE, and CVE-2014-6271 Shellshock attempts).
  * `13` RDP DoS alerts (port `3389`) and `5` SMB scan alerts (port `445`) coming from internal IP `192.168.2.50`.
  * `2` alerts for `ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup` from `192.168.250.100` to internal DNS server `192.168.250.20` on port `53`, along with `2` `ETPRO TROJAN Ransomware/Cerber Checkin Error ICMP Response` alerts.
* HTTP Traffic (`stream:http`):
  * `40.80.148.42` to `192.168.250.70`: `20,996` HTTP requests containing `acunetix_wvs_security_test`, SQLi (`select sleep(9)`), and XSS payloads inside the `User-Agent` headers.
  * `23.22.63.114` to `192.168.250.70`: `1,430` HTTP requests using `Python-urllib/2.7` and rotating older browser User-Agents. This included `824` `GET` and `412` `POST` requests to `/joomla/administrator/index.php`, followed by `194` `GET` requests to `/joomla/agent.php` returning `HTTP 200 OK`.
  * `192.168.250.70` to `23.22.63.114`: `2` outbound `GET` requests on TCP port `1337` downloading `/poisonivy-is-coming-for-you-batman.jpeg`.
  * `192.168.2.50` to `192.168.250.70`: `214` HTTP requests with the `Nessus` User-Agent string.
* Windows Sysmon (`we1149srv`):
  * `EventCode=1` showing IIS (`C:\Windows\System32\inetsrv\w3wp.exe`) running the `"joomla"` application pool and launching `C:\Program Files (x86)\PHP\v5.5\php-cgi.exe`.
  * `EventCode=3` confirming network connections between `we1149srv` and `23.22.63.114`.
* DNS Traffic (`stream:dns` on `we8105desk`):
  * `20` reverse DNS (PTR) lookups for `176.103.117.199.in-addr.arpa`, which points to external IP `199.117.103.176`.

5. Investigation Methodology:
Instead of reading raw logs line by line, I used a simple 5W check (When, Who/Source, Where/Destination, What Action, Outcome) across three steps:
1. Alert Grouping: Grouped all Suricata alerts by rule name, severity, and source/destination IP pairs to find the most critical threats first.
2. HTTP Verification: Checked `stream:http` logs to see if the noisy IDS alerts actually breached the web server (`200 OK` or `303`) or got blocked (`403 Forbidden`), and checked whether any internal host made unusual outbound connections.
3. Host Correlation: Checked Sysmon and DNS logs to match internal IP addresses (`192.168.250.70` and `192.168.250.100`) to their Windows computer names (`we1149srv` and `we8105desk`) and verify running processes.

6. Timeline:
A full event-by-event table is in `evidence-timeline.md`. The main events are:
* 2016-08-10 14:36:45 - 15:22:27 UTC: `40.80.148.42` runs an automated Acunetix vulnerability scan against `we1149srv` (`20,996` HTTP requests).
* 2016-08-10 14:45:09 - 14:46:53 UTC: `23.22.63.114` sends `412` `POST` login attempts to brute-force `/joomla/administrator/index.php`.
* 2016-08-10 14:55:22 - 15:21:34 UTC: `23.22.63.114` accesses `/joomla/agent.php` `194` times (`HTTP 200 OK`), and `we1149srv` reaches out to `23.22.63.114:1337` to download `/poisonivy-is-coming-for-you-batman.jpeg`.
* 2016-08-24 09:33:46 - 09:37:13 UTC: Internal IP `192.168.2.50` runs an authorized `Nessus` scan against `we1149srv`.
* 2016-08-24 18:18:37 UTC: Workstation `we8105desk` (`192.168.250.100`) triggers Cerber ransomware DNS alerts and looks up `199.117.103.176`.

7. Findings:
Finding 1 - Automated Vulnerability Scanning (`40.80.148.42` -> `we1149srv`)
External IP `40.80.148.42` generated `538` Suricata alerts and `20,996` HTTP requests using the Acunetix web scanner (MITRE ATT&CK `T1595.002`). While this scan mapped out the `/joomla` directory and tested SQLi, XSS, and Shellshock payloads, the server returned `403 Forbidden` and `404 Not Found` responses to the exploit probes. This IP was used for noisy reconnaissance rather than post-exploitation.
![Suricata Alert Triage](./screenshots/01-suricata-alert-triage.png)

Finding 2 - Joomla Admin Brute-Force and Web Shell Compromise (`23.22.63.114` -> `we1149srv`)
A second external IP, `23.22.63.114`, carried out a focused brute-force attack (`T1110`) against `/joomla/administrator/index.php`, sending `412` `POST` login requests in 90 seconds. Roughly nine minutes later, `23.22.63.114` began accessing a newly created PHP file at `/joomla/agent.php` (`194` `GET` requests, all returning `HTTP 200 OK`), confirming a web shell (`T1505.003`). The web server `we1149srv` then initiated two outbound connections to `23.22.63.114` on port `1337` to download `/poisonivy-is-coming-for-you-batman.jpeg` (`T1105` and `T1491.001`).
![Joomla Brute-Force and Web Shell Activity](./screenshots/03-joomla-bruteforce-webshell.png)

Finding 3 - Authorized Internal Vulnerability Scanner (`192.168.2.50`)
Suricata flagged RDP DoS (`3389`) and SMB (`445`) scan alerts coming from internal IP `192.168.2.50`. Checking HTTP logs from that IP showed the `Nessus` User-Agent string, confirming this was an authorized internal vulnerability scan and not an attacker moving laterally.
![Authorized Internal Nessus Scanner](./screenshots/02-nessus-false-positive-triage.png)

Finding 4 - Workstation Ransomware C2 Traffic (`we8105desk` / `192.168.250.100`)
Two weeks after the web server breach, workstation `we8105desk` (`192.168.250.100`) triggered Suricata alerts for Cerber ransomware `.onion` DNS lookups (`T1071.004`) and made `20` reverse DNS queries for external IP `199.117.103.176`. Because this happened on a different internal host two weeks later, it is a separate active malware infection.
![Workstation Reverse DNS and Cerber Alert](./screenshots/04-we8105desk-dns-cerber.png)

8. Analyst Disposition:
* Web Server Attack (`40.80.148.42` and `23.22.63.114` -> `we1149srv`): True Positive - Confirmed Web Server Compromise and Defacement. Escalate to Tier-2 Incident Response to take the server offline and rebuild it.
* Workstation Cerber Alerts (`we8105desk` / `192.168.250.100`): True Positive - Confirmed Ransomware C2 Activity. Isolate the workstation from the network immediately and open Case 003 for endpoint malware forensics.
* Internal Scan Alerts (`192.168.2.50`): Benign True Positive (Authorized Scanner).Document the scanner IP and tune IDS alerts to reduce false alarms.

9. Evidence Gaps: 
* Sysmon File Creation (`EventCode=11`) Not Enabled: Sysmon on `we1149srv` was not configured to log `EventCode=11` (FileCreate), so exact disk-write timestamps and file hashes for `agent.php` and `poisonivy-is-coming-for-you-batman.jpeg` were not present on the host. Their creation and transfer were verified through `HTTP 200 OK` responses in `stream:http`.
* Encrypted C2 Traffic: DNS logs showed `we8105desk` resolving external C2 infrastructure, but encrypted Tor/C2 packet contents could not be read from network stream logs.

10. Recommendations: 
1. Immediate Containment:
   * Block `23.22.63.114`, `40.80.148.42`, and `199.117.103.176` at the perimeter firewall.
   * Isolate `we1149srv` (`192.168.250.70`) and `we8105desk` (`192.168.250.100`) from the network.
   * Delete `/joomla/agent.php`, restore `we1149srv` from a clean backup, and reset all Joomla administrator passwords.
2. System Hardening:
   * Enable Multi-Factor Authentication (MFA) on Joomla admin accounts and restrict `/joomla/administrator` access to trusted internal IPs.
   * Block outbound traffic from web servers on non-standard ports like TCP `1337`.
3. Logging and Detection Tuning:
   * Enable Sysmon `EventCode=11` (FileCreate) on Windows servers to track files written to web directories (`C:\inetpub\...`).
   * Tag or suppress alerts from authorized Nessus scanner `192.168.2.50` in Splunk to reduce alert noise.

11. References
* Splunk Boss of the SOC (BOTS) v1 Dataset (`https://github.com/splunk/botsv1`)
* MITRE ATT&CK Techniques: `T1595.002`, `T1110`, `T1505.003`, `T1105`, `T1491.001`, `T1071.004`
