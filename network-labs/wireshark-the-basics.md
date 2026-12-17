Wireshark: The Basics — Packet Capture Analysis


Executive Summary

• Platform: TryHackMe (Easy — 60 min)
• Tools Used: Wireshark, Network Protocol Analyzers
• Objective: Inspect PCAP files, apply display filters, follow protocol streams, and extract network artifacts to identify suspicious traffic patterns.

Investigation Methodology & Wireshark Techniques


1. Packet Capture Overview & Triage

• Goal: Establish a high-level baseline of network conversations, protocols, and endpoints inside a PCAP file.
• Techniques Used:
	• Reviewed Capture File Properties and Protocol Hierarchy (Statistics > Protocol Hierarchy) to spot unusual protocol distributions.
	• Used Endpoints and Conversations (Statistics > Conversations) to identify top talkers and anomalous external IP addresses.

2. Precision Display Filtering

• Goal: Isolate relevant packets from high-volume background network noise.
• Key Display Filters Applied:
	• IP & Port Filtering: ip.addr == <Target_IP>, ip.src == <Attacker_IP>, tcp.port == 443
	• Protocol-Specific Filtering: http.request.method == "POST", dns.qry.name contains "<domain>", icmp
	• Payload & String Matching: frame contains "password", http contains "admin"

3. Stream Reconstruction & Object Extraction

• Goal: Reconstruct human-readable sessions and recover transferred files from raw packet flows.
• Techniques Used:
	• Used Follow TCP / HTTP Stream (Analyze > Follow > HTTP Stream) to inspect full web requests, server responses, and cleartext credentials.
	• Extracted transferred files and payloads directly from HTTP traffic via Export Objects (File > Export Objects > HTTP).

Key Takeaways & SOC Relevance

• Alert Validation: Packet-level inspection confirms whether an IDS/SIEM alert represents a true-positive compromise or benign scanning noise.
• IOC Extraction: Reconstructing HTTP and DNS streams allows analysts to quickly pull malicious URLs, user agents, and file hashes for firewall and EDR blocking.
