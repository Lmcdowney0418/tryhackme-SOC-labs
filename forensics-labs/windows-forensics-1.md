Windows Forensics 1: Registry Hive Analysis


Executive Summary

• Platform: TryHackMe (Medium — 60 min)
• Tools Used: Registry Explorer, Eric Zimmerman's Forensic Tools, Windows Registry Hives (SAM, SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat)
• Objective: Extract system configuration details, user account activity, connected USB devices, network history, and program execution artifacts from offline Windows Registry hives.

Forensic Artifacts & Investigation Methodology


1. System Information & Installed Software

• Goal: Determine the operating system version, computer name, time zone, and installed applications to establish an accurate forensic timeline.
• Registry Paths Analyzed:
	• SOFTWARE\Microsoft\Windows NT\CurrentVersion (OS build, install date, registered owner)
	• SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName (Hostname)
	• SYSTEM\CurrentControlSet\Control\TimeZoneInformation (System time zone offset)
	• SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall (Installed software)

2. User Accounts & Authentication History

• Goal: Enumerate local user accounts, RIDs, last login timestamps, and password change history.
• Registry Paths Analyzed:
	• SAM\Domains\Account\Users (User account metadata, login counts, and group memberships)

3. Persistence & Autostart Locations

• Goal: Identify programs configured to launch automatically upon boot or user logon.
• Registry Paths Analyzed:
	• SOFTWARE\Microsoft\Windows\CurrentVersion\Run & RunOnce
	• NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run

4. External Storage & Network Activity

• Goal: Reconstruct connected USB external drives and Wi-Fi networks accessed by the host.
• Registry Paths Analyzed:
	• SYSTEM\CurrentControlSet\Enum\USBSTOR & USB (Vendor, product, serial number, and first/last connection times)
	• SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles (SSID names, gateway MAC addresses, and connection timestamps)

5. Program Execution & User File Activity

• Goal: Prove which applications were executed and which files or folders the user interacted with.
• Registry Paths Analyzed:
	• NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist (ROT13-encoded GUI execution counts and last run timestamps)
	• NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs & TypedPaths (Recently opened files and Explorer address bar history)
	• UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU & Bags (Shellbags showing folder browsing history, even for deleted or external folders)

Key Takeaways & SOC Relevance

• Timeline Reconstruction: Normalizing system time zone data from the SYSTEM hive is essential before correlating Registry timestamps with SIEM logs.
• Anti-Forensics Resilience: Artifacts like Shellbags and UserAssist retain evidence of folder access and binary execution even after an attacker deletes the original files from disk.
