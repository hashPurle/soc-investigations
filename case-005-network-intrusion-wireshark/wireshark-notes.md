Wireshark PCAP Triage Reference — Case 005

1. Initial GUI Triage Workflow
1. Normalize Timestamps: `View -> Time Display Format -> UTC Date and Time of Day`
2. Identify Top Talkers: `Statistics -> Conversations -> IPv4` (sort by `Packets` or `Bytes` descending)
3. Carve Cleartext Files: `File -> Export Objects -> HTTP`
4. Reconstruct Sessions: `Right-click packet -> Follow -> HTTP Stream` (or `TCP Stream`)

2. Core Display Filters Used
```wireshark
# Identify Active Directory user accounts authenticating on the network
kerberos.CNameString

# Filter all traffic to/from a suspected C2 IP
ip.addr == 93.152.209.36

# Isolate DNS queries, HTTP requests, and HTTPS SNI server names for a specific host
(dns.qry.name || http.host || tls.handshake.extensions_server_name) && ip.addr == 10.11.10