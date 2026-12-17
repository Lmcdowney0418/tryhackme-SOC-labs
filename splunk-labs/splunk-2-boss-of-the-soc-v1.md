Splunk 2: Boss of the SOC v1 (BOTSv1)


Executive Summary

• Platform: TryHackMe (Medium — 45 min)
• Dataset & Tools: Splunk Enterprise (BOTSv1 Dataset), SPL, Sysmon, Suricata, Stream HTTP/DNS
• Objective: Investigate real-world threat scenarios—including ransomware execution, USB-based lateral movement, and web application attacks—by correlating endpoint and network telemetry in Splunk.

Key Investigation Scenarios & Methodology


1. Ransomware Infection & Execution Triage

• Goal: Trace the initial infection vector, malicious executable name, and ransom note artifacts on a compromised Windows workstation.
• Approach: Queried Sysmon process creation (EventCode=1) and file creation (EventCode=11) events to spot suspicious binaries running from user temporary directories (AppData\Local\Temp) and mass file encryption behavior.
• Example SPL Query:spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search Image="*Temp*" OR CommandLine="*vssadmin*"
| table _time, host, User, Image, CommandLine, ParentImage
Use code with caution.

2. Endpoint & Registry Persistence Analysis

• Goal: Identify registry modifications and scheduled tasks created to maintain access after reboot.
• Approach: Filtered Windows Registry events (EventCode=12, 13, 14) and Security Event Logs (EventCode=4688) to locate unauthorized Run key entries.
• Example SPL Query:spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| search TargetObject="*\\CurrentVersion\\Run*"
| table _time, host, Image, TargetObject, Details
Use code with caution.

3. Network & C2 Traffic Correlation

• Goal: Identify external Command-and-Control (C2) domains and IP addresses contacted by the infected endpoint.
• Approach: Cross-referenced Sysmon network connection logs (EventCode=3) with stream:dns and stream:http logs to isolate suspicious domains and non-standard user agents.

Key Takeaways & SOC Remediation

• Endpoint Protection: Block execution of unsigned binaries from user-writable paths (%TEMP%, %APPDATA%) via AppLocker or Windows Defender Application Control (WDAC).
• Shadow Copy Protection: Alert immediately on processes attempting to delete Volume Shadow Copies (vssadmin.exe delete shadows or wbadmin), a high-confidence ransomware indicator.
• DNS & Egress Filtering: Monitor high-entropy or newly registered domains in DNS logs and restrict outbound SMB/HTTP traffic from non-administrative workstations.
