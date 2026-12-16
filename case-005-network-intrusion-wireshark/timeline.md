# Incident Timeline (UTC) — Case 005

* **Capture Date:** `2026-11-10`
* **Source Artifact:** `2026-11-10-traffic-analysis-exercise.pcap` (Malware-Traffic-Analysis.net)

| Timestamp (UTC) | Source | Destination | Protocol | Event / Forensic Significance |
| :--- | :--- | :--- | :--- | :--- |
| `23:49:52` | `0.0.0.0` | `255.255.255.255` | DHCP | `DESKTOP-5OMVI3L` (`00:12:f0:e5:17:43`) broadcasts DHCP Discover on `10.11.10.0/24` |
| `23:49:53` | `10.11.10.147` | `10.11.10.10` | DNS / KRB5 | Workstation baseline Active Directory LDAP/Kerberos lookups and machine authentication |
| `23:50:14` | `10.11.10.147` | `10.11.10.10` | KRB5 | User `edward.winslow` authenticates via Kerberos (`AS-REQ` / `AS-REP`) |
| `23:50:31` | `10.11.10.147` | `142.251.154[.]119` | DNS / TLSv1.3 | User initiates Google search (`www[.]google[.]com` and `www[.]googleadservices[.]com`) |
| `23:50:43` | `10.11.10.147` | `66.223.49[.]89` | DNS / TLSv1.3 | Host resolves and connects to `crownherliving[.]com` (NS: `ns1.hosting.businessidentity[.]llc`) |
| `23:50:43` | `10.11.10.147` | `104.21.42[.]198` | DNS / TLSv1.3 | Secondary redirect/asset requests to `wuntred[.]com` and AWS S3 bucket (`3.5.129[.]54`) |
| `23:50:44` | `10.11.10.147` | `104.21.68[.]221` | DNS / TLSv1.3 | Ad/tracking domain queries for `adsmanagertgo[.]click` and `manageradsforsites[.]com` |
| `23:51:49` | `10.11.10.147` | `10.11.10.10` | DNS | Host queries `vericheckusgo[.]com` -> resolves to `96.62.224[.]200` |
| `23:51:59` | `10.11.10.147` | `96.62.224[.]200` | HTTP | `GET /5555.mp4 HTTP/1.1` (`200 OK`, `6,045,311` bytes decoy video downloaded) |
| `23:52:05` | `10.11.10.147` | `10.11.10.10` | DNS | Host queries `dasiiiitt[.]com` -> resolves to `93.152.209[.]36` |
| `23:52:07` | `10.11.10.147` | `93.152.209[.]36` | HTTP | Initial NetSupport RAT C2 check-in: `POST hxxp://93.152.209[.]36/fakeurl.htm` (`CMD=POLL`) |
| `23:53:08+` | `10.11.10.147` | `93.152.209[.]36` | HTTP | Automated `CMD=ENCD` (`ES=1`) C2 beaconing repeating every 60 seconds |