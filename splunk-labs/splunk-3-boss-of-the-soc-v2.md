Splunk 3: Boss of the SOC v2 (BOTSv2)


Executive Summary

• Platform: TryHackMe (Medium — 45 min)
• Dataset & Tools: Splunk Enterprise (BOTSv2 Dataset), SPL, Zeek/Bro, Sysmon, OSQuery, Palo Alto Firewall Logs
• Objective: Conduct multi-source threat hunting across enterprise network and endpoint logs to uncover APT reconnaissance, credential harvesting, phishing, and data exfiltration.

Key Investigation Scenarios & Methodology


1. Phishing & Malicious Attachment Analysis

• Goal: Identify the targeted employee, sender address, and malicious payload delivered via email.
• Approach: Searched SMTP and HTTP proxy logs alongside endpoint process telemetry to trace a macro-enabled document spawning powershell.exe or cmd.exe.
• Example SPL Query:spl
index=botsv2 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| where match(ParentImage, "(?i)(winword|excel|outlook)\.exe")
| table _time, host, User, ParentImage, Image, CommandLine
Use code with caution.

2. Credential Access & Lateral Movement Hunting

• Goal: Detect credential dumping tools and unauthorized lateral movement across internal hosts.
• Approach: Analyzed Sysmon process access logs (EventCode=10 targeting lsass.exe) and Windows Authentication logs (EventCode=4624 Logon Types 3 and 10) to map attacker movement.
• Example SPL Query:spl
index=botsv2 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
| search TargetImage="*\\lsass.exe"
| stats count by host, SourceImage, GrantedAccess
Use code with caution.

3. Data Exfiltration & Protocol Anomaly Detection

• Goal: Uncover covert data staging and exfiltration over DNS or FTP/HTTP channels.
• Approach: Used statistical aggregation (stats, eval, len) on DNS queries and outbound firewall traffic (pan:traffic) to detect unusually long DNS subdomains (DNS tunneling) and large outbound byte transfers.
• Example SPL Query:spl
index=botsv2 sourcetype="stream:dns"
| eval query_len=len(query)
| where query_len > 50
| stats count values(query) by src_ip
Use code with caution.

Key Takeaways & SOC Remediation

• Macro & Script Controls: Disable Office macros from the internet by default and enforce PowerShell Constrained Language Mode with Script Block Logging enabled.
• LSASS Hardening: Enable Credential Guard and LSA Protection (RunAsPPL) to prevent memory-scraping tools from dumping credentials from lsass.exe.
• Outbound Data Monitoring: Implement DNS query-length anomaly alerts and egress bandwidth thresholds to detect stealthy exfiltration early.
