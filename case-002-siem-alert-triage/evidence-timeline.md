EVIDENCE TIMELINE - CASE 002 (UTC)

1. 2016-08-10 14:36:45
   Source: 40.80.148.42
   Target: 192.168.250.70 (we1149srv)
   Log Source: stream:http / suricata
   What Happened: Automated Acunetix vulnerability scan starts against web server port 80.

2. 2016-08-10 14:37:56
   Source: svchost.exe
   Target: we1149srv (w3wp.exe)
   Log Source: Sysmon (EventCode=1)
   What Happened: IIS worker process starts the joomla application pool and spawns php-cgi.exe.

3. 2016-08-10 14:45:09
   Source: 23.22.63.114
   Target: 192.168.250.70 (/joomla/administrator/index.php)
   Log Source: stream:http / Sysmon (EventCode=3)
   What Happened: Second external IP starts brute-forcing the Joomla admin login page using Python-urllib/2.7.

4. 2016-08-10 14:46:51
   Source: 23.22.63.114
   Target: 192.168.250.70 (/joomla/administrator/index.php)
   Log Source: stream:http
   What Happened: Brute-force stops after 412 POST login attempts (HTTP 303).

5. 2016-08-10 14:55:22
   Source: 23.22.63.114
   Target: 192.168.250.70 (/joomla/agent.php)
   Log Source: stream:http
   What Happened: First confirmed GET request to unauthorized PHP web shell /joomla/agent.php (HTTP 200 OK).

6. 2016-08-10 14:55 to 15:21
   Source: 192.168.250.70 (we1149srv)
   Target: 23.22.63.114:1337
   Log Source: stream:http
   What Happened: Compromised web server makes 2 outbound GET requests on port 1337 to download /poisonivy-is-coming-for-you-batman.jpeg.

7. 2016-08-10 15:21:34
   Source: 23.22.63.114
   Target: 192.168.250.70 (/joomla/agent.php)
   Log Source: stream:http
   What Happened: Last recorded request to /joomla/agent.php (194 total GET requests).

8. 2016-08-10 15:22:27
   Source: 40.80.148.42
   Target: 192.168.250.70 (we1149srv)
   Log Source: stream:http
   What Happened: Acunetix scan ends (20,996 total HTTP requests and 538 Suricata alerts).

9. 2016-08-24 09:33:46
   Source: 192.168.2.50
   Target: 192.168.250.70 (we1149srv)
   Log Source: stream:http / suricata
   What Happened: Authorized internal Nessus scan starts (214 HTTP requests; triggers RDP/SMB IDS alerts).

10. 2016-08-24 09:37:13
    Source: 192.168.2.50
    Target: 192.168.250.70 (we1149srv)
    Log Source: stream:http
    What Happened: Authorized internal Nessus scan ends.

11. 2016-08-24 18:18:37
    Source: 192.168.250.100 (we8105desk)
    Target: 192.168.250.20:53 / 199.117.103.176
    Log Source: suricata / stream:dns
    What Happened: Workstation we8105desk triggers Cerber ransomware .onion DNS alerts and queries 176.103.117.199.in-addr.arpa.