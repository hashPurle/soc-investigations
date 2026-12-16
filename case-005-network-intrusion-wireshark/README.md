Case 005: Network Intrusion & Packet Forensics (NetSupport RAT)

1. Executive Summary
* Alert Trigger: SIEM alert for suspected NetSupport RAT C2 communication (`93.152.209[.]36` / `93.152.209[.]136` over TCP).
* Environment: Active Directory domain `THELUCKYTURKEY` (`theluckyturkey[.]com`), subnet `10.11.10.0/24`, Domain Controller `LUCKYTURKEY-DC` (`10.11.10.10`).
* Compromised Host: `DESKTOP-5OMVI3L` (`10.11.10.147`, MAC `00:12:f0:e5:17:43`).
* Compromised User Account: `THELUCKYTURKEY\edward.winslow`.
* Verdict: **True Positive — Workstation Compromise & Active C2 Beaconing.** Following a Google search and malvertising redirect chain, the host downloaded a decoy MP4 file alongside an encrypted/user-assisted payload delivery (consistent with ClickFix campaigns) and established persistent 60-second HTTP C2 beaconing to a NetSupport Gateway server.

---

2. Investigation Methodology
1. Host & Account Attribution: Isolated DHCP Discover frames and Kerberos `AS-REQ` / `AS-REP` exchanges (`kerberos.CNameString`) to map `10.11.10.147` to hostname `DESKTOP-5OMVI3L` and user `edward.winslow`.
2. Traffic Baselining & Filtering: Filtered out Active Directory startup noise (`_ldap`, `_kerberos`, `WPAD`), Microsoft NCSI checks (`connecttest.txt`), and Windows/Edge telemetry to isolate third-party DNS queries, TLS SNI handshakes, and HTTP requests.
3. HTTP Object Extraction & Stream Reconstruction: Used `File -> Export Objects -> HTTP` and `Follow -> HTTP Stream` to carve transferred files, inspect server headers, and decode NetSupport RAT C2 protocol commands.

![IPv4 Conversations Triage](screenshots/01-ipv4-conversations-triage.png)

![Kerberos User Attribution](screenshots/02-kerberos-user-attribution.png)
---

3. Key Findings & Attack Chain
1. Initial Access via Malvertising / Redirect Chain (`23:50:31` – `23:50:44` UTC):
   * Shortly after logging in at `23:50:14` UTC, `edward.winslow` searched Google (`www[.]google[.]com` / `www[.]googleadservices[.]com`) and navigated to `crownherliving[.]com` (`66.223.49[.]89`), triggering secondary ad/staging requests to `wuntred[.]com`, `adsmanagertgo[.]click`, and `manageradsforsites[.]com`.
2. Decoy Video Delivery & Staged Execution (`23:51:49` – `23:51:59` UTC):
   * The host resolved `vericheckusgo[.]com` (`96.62.224[.]200`) and downloaded `/5555.mp4` (`6,045,311` bytes, valid `ftypisom` MP4 video container) over HTTP.
   * No executable or script binary was transferred over cleartext HTTP (`Export Objects -> HTTP` yielded only `connecttest.txt`, `5555.mp4`, and `fakeurl.htm`), indicating payload staging occurred over encrypted HTTPS (`TLSv1.3`) or via user-assisted clipboard execution (ClickFix).
   ![Initial Redirect and Staging Infrastructure](screenshots/03-initial-redirect-and-staging.png)

3. NetSupport RAT C2 Resolution & Beaconing (`23:52:05` UTC onward):
   * The host queried `dasiiiitt[.]com`, resolving to `93.152.209[.]36` (identifying a third-octet discrepancy against the initial alert string `93.152.209[.]136`).
   * At `23:52:07` UTC, `User-Agent: NetSupport Manager/1.3` initiated HTTP `POST` requests to `hxxp://93.152.209[.]36/fakeurl.htm` (`Server: NetSupport Gateway/1.92 (Windows NT)`), issuing `CMD=POLL` (`INFO=1`, `ACK=1`) followed by encrypted `CMD=ENCD` (`ES=1`) beacons at strict **60-second intervals**.
   ![Decoy Download and NetSupport C2 DNS Resolution](screenshots/04-decoy-download-and-c2-dns.png)
   ![NetSupport RAT C2 Beacon HTTP Stream](screenshots/06-netsupport-c2-beacon-stream.png)

---

4. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Evidence Observed |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1189` | Drive-by Compromise | Google search redirect to `crownherliving[.]com` and malvertising infrastructure |
| Execution | `T1204.001` | User Execution: Malicious Link | Browser navigation to malicious landing page and decoy `5555.mp4` download |
| Defense Evasion | `T1036` | Masquerading | C2 traffic disguised as `/fakeurl.htm`; decoy MP4 used to mask background execution |
| Command & Control | `T1071.001` | Application Layer Protocol: Web Protocols | HTTP `POST` C2 check-ins (`CMD=POLL`, `CMD=ENCD`) via `NetSupport Manager/1.3` |
| Command & Control | `T1568` | Dynamic Resolution | C2 IP `93.152.209[.]36` resolved dynamically via `dasiiiitt[.]com` |

---

5. Telemetry Boundaries & Escalation Recommendations
* PCAP Visibility Boundary: Because the initial landing and redirect domains operated over `TLSv1.3`, packet capture alone cannot reveal the exact script or command executed prior to `dasiiiitt[.]com` resolution.
* Immediate Containment:
  1. Isolate `DESKTOP-5OMVI3L` (`10.11.10.147`) via EDR network containment.
  2. Block outbound traffic to `93.152.209[.]36`, `96.62.224[.]200`, `66.223.49[.]89`, and sinkhole `dasiiiitt[.]com`, `vericheckusgo[.]com`, `crownherliving[.]com`, and `wuntred[.]com`.
  3. Reset Active Directory credentials and revoke Kerberos TGTs for `edward.winslow`.
* Endpoint Escalation (Tier-2 / EDR): Inspect Windows PowerShell Operational logs (`Event ID 4104`), Sysmon Process Creation (`Event ID 1`), and `C:\ProgramData` / `%AppData%` for unauthorized `client32.exe` / NetSupport Manager binaries and persistence keys.