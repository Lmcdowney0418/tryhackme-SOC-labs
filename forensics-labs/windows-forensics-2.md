Windows Forensics 2: File System, Execution & Event Log Artifacts


Executive Summary

• Platform: TryHackMe (Medium — 70 min)
• Tools Used: PECmd, AmcacheParser, AppCompatCacheParser, LECmd, JLECmd, Windows Event Viewer / EvtxECmd
• Objective: Investigate program execution, file access, persistence, and attacker activity across Windows file system artifacts and .evtx Event Logs.

Forensic Artifacts & Investigation Methodology


1. Application Execution Artifacts

• Goal: Verify whether suspicious executables ran on the host, how many times they executed, and what files they loaded.
• Artifacts Analyzed:
	• Prefetch (C:\Windows\Prefetch\*.pf): Parsed with PECmd to identify executable names, run counts, last execution timestamps (up to 8 timestamps), and referenced DLLs/files.
	• Shimcache / AppCompatCache (SYSTEM hive): Parsed with AppCompatCacheParser to track file paths and last modified times of executables evaluated by Windows.
	• Amcache (C:\Windows\AppCompat\Programs\Amcache.hve): Extracted SHA-1 hashes, file paths, and publisher metadata for executed binaries to cross-reference against threat intelligence.

2. User Activity & File Access Artifacts

• Goal: Trace local and remote files opened by the user during the incident window.
• Artifacts Analyzed:
	• LNK Files (Recent folder) & Jump Lists (AutomaticDestinations / CustomDestinations): Parsed with LECmd and JLECmd to recover original file paths, volume serial numbers, and access timestamps for opened documents.
	• Recycle Bin ($Recycle.Bin): Inspected $I metadata files alongside $R data files to determine original file paths and exact deletion timestamps.

3. Windows Event Logs (.evtx)

• Goal: Correlate authentication events, privilege escalation, and suspicious PowerShell or service activity.
• Key Event IDs Investigated:
	• Security Logs (Security.evtx): 4624 (Successful Logon & Logon Types), 4625 (Failed Logon), 4672 (Special Privileges Assigned), 4688 (Process Creation).
	• System Logs (System.evtx): 7045 (New Service Installed — common persistence and lateral movement indicator).
	• PowerShell Logs (Microsoft-Windows-PowerShell/Operational.evtx): 4103 & 4104 (Module and Script Block Logging for encoded or obfuscated commands).

Key Takeaways & SOC Relevance

• Multi-Artifact Corroboration: Combining Prefetch, Amcache SHA-1 hashes, and Event ID 4688 / 7045 provides high-confidence proof of execution when investigating endpoint alerts.
• Detection Engineering: Monitoring Event ID 7045 (new service installation) and PowerShell Event ID 4104 in a SIEM enables rapid detection of lateral movement tools like PsExec and malicious scripts.
