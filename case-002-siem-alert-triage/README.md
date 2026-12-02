Case 002 : SIEM Alert Triage and Investigation

Overview:
In this case study, I worked through a realistic SOC alert triage workflow in Splunk using the Boss of the SOC (BOTS) v1 dataset for Wayne Enterprises (`waynecorpinc.local`). Starting from raw Suricata IDS alerts, I correlated HTTP web traffic, DNS queries, and Windows Sysmon logs to separate noisy vulnerability scans from actual intrusions.
Through this analysis, I identified two separate security incidents and one benign internal scan:
1. Web Server Compromise and Defacement ( Aug 10 2016): External IP `40.80.148.42` ran an automated Acunetix vulnerability scan against the public web server `we1149srv` (`192.168.250.70`). At the same time, a second IP (`23.22.63.114`) brute-forced the Joomla administrator login page 412 times, gained access, dropped a PHP web shell (`/joomla/agent.php`), and forced the web server to download a defacement image over port `1337`.
2. Workstation Ransomware C2 activity (Aug 24 2016) : Two weeks later, corporate workstation `we8105desk` (`192.168.250.100`) triggered high-severity Suricata alerts for Cerber ransomware `.onion` lookups and made reverse DNS queries for external IP `199.117.103.176`.
3. Authorized Internal Scan (Aug 24 2016) : Internal IP `192.168.2.50` triggered RDP and SMB scan alerts on the IDS, which HTTP User-Agent checks confirmed to be an authorized internal Nessus scanner.

Indicators of Compromise : 

|              Indicator                    |        Type      |          Affected Host         |                       What It Did                                                                                   |
|-------------------------------------------|------------------|--------------------------------|---------------------------------------------------------------------------------------------------------------------|
| 40.80.148.42                              | External IPv4    | 192.168.250.70 (we1149srv)     | Automated Acunetix vulnerability scan, SQLi, XSS, and Shellshock probing (`20,996` HTTP requests)                   |
| 23.22.63.114                              | External IPv4    | 192.168.250.70 (we1149srv)     | Joomla admin brute-force (`412` POSTs), web shell access (`/joomla/agent.php`), and outbound staging on port `1337` |
| 199.117.103.176                           | External IPv4    | 192.168.250.100(we8105desk)    | External IP queried via reverse DNS (`176.103.117.199.in-addr.arpa`) alongside Cerber ransomware alerts             |
| /joomla/agent.php                         | URI Path         | we1149srv                      | Unauthorized PHP web shell accessed `194` times (`HTTP 200 OK`)                                                     |
| /poisonivy-is-coming-for-you-batman.jpeg  | URI Path         | we1149srv -> 23.22.63.114:1337 | Defacement image downloaded outbound by the compromised web server                                                  |

Folder Contents : 

1. investigation-report.md - Complete SOC report detailing the scope, evidence, methodology, timeline, findings, gaps, and remediation steps.
2. evidence-timeline.md - Chronological log of events across both incidents in UTC.
3. log-reading-and-spl-notes.md - Notes on how I read each log source using the 5W method along with the Splunk queries used.
4. screenshots - Sanitized screenshots from Splunk showing the key search results.