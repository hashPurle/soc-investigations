LOG-READING NOTES AND SPLUNK SPL REFERENCE - CASE 002

PART 1: HOW I READ LOGS (THE 5W METHOD)

Instead of reading every raw field in a log event, I look for five basic details first:

1. When (_time)
   Puts events in order and shows how network alerts line up with host activity.

2. Who / Source (src_ip, ParentImage)
   Shows which IP address or parent program started the action.

3. Where / Destination (dest_ip, dest_port, host)
   Shows which server, workstation, or port was targeted.

4. What Action (alert.signature, http_method, uri_path, EventCode)
   Shows what happened (scanning, login brute-force, web shell access, or DNS query).

5. Outcome (status, alert.action)
   Shows whether the request was blocked (403 Forbidden) or succeeded (200 OK, 303).


USEFUL PATTERNS WHEN READING NETWORK AND HOST LOGS

- IDS Alerts vs. HTTP Logs
  Suricata alerts tell you an attack signature crossed the network, but stream:http status codes (200 OK vs. 403 Forbidden) prove whether the web server actually processed the request.

- Traffic Direction Flip
  Normal web traffic goes from an external IP to the web server on port 80. When the web server (192.168.250.70) initiates an outbound request to an external IP on an unusual port like 1337, the server has likely been compromised.

- Reverse DNS (.in-addr.arpa)
  Domains ending in .in-addr.arpa are reverse IP lookups where the four numbers of the IPv4 address are written backward (for example, 176.103.117.199.in-addr.arpa is a lookup for 199.117.103.176).


PART 2: SPLUNK SPL QUERIES USED

1. Group Suricata Alerts by Signature and Severity
   What it does: Summarizes all IDS alerts into a table sorted with Severity 1 (High) alerts at the top.
   Query:
   index=botsv1 sourcetype=suricata event_type=alert | stats count by alert.signature, alert.category, alert.severity | sort alert.severity - count

2. Map Source and Destination IP Pairs
   What it does: Shows which IP addresses triggered alerts against which targets and ports.
   Query:
   index=botsv1 sourcetype=suricata event_type=alert | stats count values(alert.signature) as signatures by src_ip, dest_ip, dest_port | sort - count

3. Check HTTP Clients, User-Agents, Status Codes, and Timestamps
   What it does: Lists every IP talking to the web server along with its User-Agent strings, HTTP response codes, and first/last seen times.
   Query:
   index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 | stats count values(http_user_agent) as user_agents values(status) as status_codes earliest(_time) as first_seen latest(_time) as last_seen by src_ip | convert ctime(first_seen) ctime(last_seen) | sort - count

4. Check Both Inbound and Outbound HTTP Traffic for One IP
   What it does: Searching an IP without src_ip= finds both requests coming from that IP and outbound connections going to that IP.
   Query:
   index=botsv1 sourcetype=stream:http 23.22.63.114 | stats count values(src_ip) as sources values(dest_ip) as destinations values(http_method) as methods values(uri_path) as paths by dest_port | sort - count

5. Check Windows Process Creation on the Web Server
   What it does: Filters Sysmon logs on we1149srv to EventCode=1 (Process Create) to confirm the IIS and PHP processes running the web application.
   Query:
   index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host=we1149srv EventCode=1 (23.22.63.114 OR "joomla" OR "cmd.exe" OR "powershell.exe") | table _time EventCode ParentImage Image CommandLine MD5 | sort _time