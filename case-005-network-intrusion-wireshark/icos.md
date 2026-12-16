Indicators of Compromise (IOCs) — Case 005

> Note: All network indicators below are defanged for safe documentation and sharing.

Network Indicators (C2 & Staging)
| Type | Indicator | Role / Context |
| :--- | :--- | :--- |
| IPv4 | `93.152.209[.]36` | NetSupport RAT C2 server (`NetSupport Gateway/1.92`) |
| Domain | `dasiiiitt[.]com` | C2 domain resolving to `93.152.209[.]36` |
| URL | `hxxp://93.152.209[.]36/fakeurl.htm` | NetSupport RAT HTTP `POST` C2 beacon URI |
| IPv4 | `96.62.224[.]200` | Staging/decoy server (`Apache/2.4.58 (Ubuntu)`) |
| Domain | `vericheckusgo[.]com` | Staging domain resolving to `96.62.224[.]200` |
| URL | `hxxp://vericheckusgo[.]com/5555.mp4` | Decoy MP4 video download (`6,045,311` bytes) |
| Domain | `crownherliving[.]com` | Initial malicious landing domain (`66.223.49[.]89`) |
| IPv4 | `66.223.49[.]89` | Hosting IP for `crownherliving[.]com` |
| Domain | `wuntred[.]com` | Secondary redirect domain (`104.21.42[.]198` / `172.67.165[.]144`) |
| Domain | `adsmanagertgo[.]click` | Associated malvertising/redirect domain |
| Domain | `manageradsforsites[.]com` | Associated malvertising/redirect domain (`104.21.68[.]221`) |

Protocol & Host Artifacts
* HTTP User-Agent: `NetSupport Manager/1.3`
* HTTP Server Header: `NetSupport Gateway/1.92 (Windows NT)`
* C2 Payload Strings: `CMD=POLL`, `INFO=1`, `ACK=1`, `CMD=ENCD`, `ES=1`
* Affected Internal Host: `DESKTOP-5OMVI3L` (`10.11.10.147` / `00:12:f0:e5:17:43`)
* Affected User Account: `THELUCKYTURKEY\edward.winslow`