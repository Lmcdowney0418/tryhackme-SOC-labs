Incident Handling With Splunk


Executive Summary

• Platform: TryHackMe (Medium — 300 min)
• Tools Used: Splunk Enterprise (SPL), VirusTotal / Threat Intelligence
• Framework: Lockheed Martin Cyber Kill Chain
• Objective: Investigate a multi-stage web server compromise and defacement using Splunk SIEM logs across multiple data sources (HTTP, Suricata IDS, Sysmon, and Windows Event Logs).

Investigation Methodology (Cyber Kill Chain)


1. Reconnaissance

• Goal: Identify external scanning activity targeting the web server prior to exploitation.
• Approach: Filtered web server HTTP logs (sourcetype=stream:http) and Suricata IDS alerts (sourcetype=suricata) to identify high-volume requests, anomalous User-Agent strings (such as vulnerability scanners), and the primary attacker IP address.
• Example SPL Query:spl
index=botsv1 sourcetype=stream:http dest_ip="<Target_Web_Server_IP>"
| stats count by src_ip, http_user_agent
| sort -count
Use code with caution.

2. Exploitation & Delivery

• Goal: Determine how the attacker gained initial access to the web application.
• Approach: Analyzed HTTP POST requests and URI paths originating from the attacker's IP to uncover brute-force login attempts against the CMS portal and subsequent malicious file upload activity.
• Example SPL Query:spl
index=botsv1 sourcetype=stream:http src_ip="<Attacker_IP>" http_method=POST
| table _time, uri_path, status, form_data
Use code with caution.

3. Installation & Persistence

• Goal: Detect malicious executables or scripts dropped onto the host after initial compromise.
• Approach: Correlated web upload timestamps with Sysmon process creation events (EventCode=1) and file creation events (EventCode=11) to identify unauthorized binaries spawned by the web server process.
• Example SPL Query:spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| table _time, Image, CommandLine, ParentImage, Hashes
Use code with caution.

4. Command & Control (C2) & Actions on Objectives

• Goal: Identify external C2 callbacks and trace the final defacement activity.
• Approach: Examined outbound DNS queries (sourcetype=stream:dns), Suricata threat signatures, and modified web root files to confirm the staging server used to pull the defacement payload.

Key Takeaways & SOC Remediation

• Web Application Hardening: Enforce multi-factor authentication (MFA) and account lockout policies on administrative CMS login pages to prevent brute-force compromise.
• File Upload Restrictions: Restrict executable file extensions (.exe, .php, .jsp) in public upload directories and disable script execution permissions on upload folders.
• SIEM Detection Engineering: Build automated Splunk correlation alerts for web server processes (httpd.exe / w3wp.exe) spawning command shells (cmd.exe / powershell.exe) or making outbound network connections.
