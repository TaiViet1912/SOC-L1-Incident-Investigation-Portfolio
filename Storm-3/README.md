# 🔍 Storm 3 — Incident Investigation Report

> **Category:** SIEM Threat Hunting, Active Directory Compromise & Ransomware Staging  
> **Difficulty:** Hard   
> **Role:** Security Analyst (SOC Level 1 / MSSP)  
> **Status:** ✅ Completed

---

## 📋 Scenario Overview

Following consecutive attacks from the **Storm** threat group, **Quick Logistics LLC** onboarded a Managed Security Service Provider (MSSP) to monitor its environment and operate its Security Operations Center (SOC) via **Elastic Stack (Kibana)**. However, the adversary had already silently compromised an employee's mailbox without triggering existing defences and waited for an opportune moment to strike.

Using this internal email access, the attackers launched a targeted phishing campaign against the CEO, **Evan Hutchinson** (`evan.hutchinson`). Despite harbouring suspicion, Evan opened the attached ISO-packaged payload (`ProjectFinancialSummary_Q3.pdf` / ISO containing an HTML trigger and a disguised DLL `review.dat`). Seeing nothing happen, he reported the phishing email to the security team.

Behind the scenes, the payload had already staged `review.dat`, executed it via `rundll32.exe`, established a scheduled task (`Review`), initiated an HTTP C2 beacon to `cdn[.]bananapeelparty[.]net`, and bypassed User Account Control (UAC) via `fodhelper.exe`. From there, the threat actor deployed **Mimikatz**, performed **Pass-the-Hash (PtH)**, harvested credentials from a remote IT share (`IT_Automation.ps1`), moved laterally via **WinRM** to `WKSTN-1327`, compromised the Domain Controller to execute a **DCSync attack**, and finally staged a ransomware binary (`ransomboogey.exe`) on `WKSTN-0051`.

As a SOC Analyst, my objective is to investigate the complete intrusion timeline in **Elastic Stack** (`winlogbeat-*` logs spanning August 29–30, 2023) from initial payload execution through domain-wide compromise and ransomware deployment.

---

## 🏗️ Environment

| Item               | Details                                                                 |
|--------------------|-------------------------------------------------------------------------|
| **Target Company** | Quick Logistics LLC (`quicklogistics.org` / `QUICKLOGISTICS`)           |
| **Initial Victim** | Evan Hutchinson — CEO (`evan.hutchinson`)                               |
| **Other Hosts**    | `WKSTN-1327.quicklogistics.org`, `WKSTN-0051.quicklogistics.org`, Domain Controller |
| **Compromised Accts** | `evan.hutchinson`, `itadmin`, `allan.smith`, `administrator`, `backupda` |
| **Platform**       | Windows Active Directory Lab (Virtual Environment)                      |
| **Threat Group**   | Storm                                                                   |
| **Investigation**  | SIEM-based threat hunting via Elastic Stack (`winlogbeat-*`)            |

---

## 🗂️ Artefacts & Data Sources

| Data Source / Artefact | Description                                                                 |
|------------------------|-----------------------------------------------------------------------------|
| `winlogbeat-*` (Elastic) | 28,302 Windows & Sysmon telemetry events (Aug 29 – Aug 30, 2023)          |
| Phishing Attachment    | `ProjectFinancialSummary_Q3.pdf` (ISO) containing HTML trigger & `review.dat` |

---

## 🛠️ Tools Used

| Tool               | Purpose                                                                                      |
|--------------------|----------------------------------------------------------------------------------------------|
| **Elastic Stack (Kibana)** | Querying, filtering, and correlating `winlogbeat-*` endpoint, Sysmon, and PowerShell logs |
| **CyberChef**      | Decoding multi-layer Base64 and UTF-16LE encoded PowerShell payloads to uncover C2 details   |
| **External Research** | Identifying LOLBIN abuse (`fodhelper.exe`, `rundll32.exe`) and credential dumping tools (`Mimikatz`) |

---

## 🎯 Investigation Objectives

1. Identify the Stage 1 ISO/HTML payload execution process and trace its child processes.
2. Analyse how `review.dat` was staged (`xcopy.exe`) and executed (`rundll32.exe`).
3. Uncover the scheduled task persistence and decode the C2 communication channel.
4. Trace UAC bypass (`fodhelper.exe`) and credential dumping via Mimikatz.
5. Reconstruct lateral movement across `WKSTN-1327` using Pass-the-Hash, SMB share enumeration, and WinRM.
6. Identify the Domain Controller compromise via DCSync (`administrator`, `backupda`).
7. Locate the ransomware staging command targeting `WKSTN-0051`.
8. Map all observed TTPs to **MITRE ATT&CK** and compare attacker evolution across Tempest and Storm 1–3.

---

## 📂 Repository Structure

```
Storm-3/
├── README.md                   ← This file
├── Investigation-Report.md     ← Full forensic investigation report & 4-project TTP comparison
└── Evidence/                   ← 25 Kibana & CyberChef investigation screenshots
```

---

## 🔑 Key Findings Summary

| Item                        | Value                                                                                      |
|-----------------------------|--------------------------------------------------------------------------------------------|
| **Initial Vector**          | Internal spearphishing targeting CEO Evan Hutchinson (`ProjectFinancialSummary_Q3.pdf` ISO)|
| **Stage 1 Process PID**     | `6392`                                                                                     |
| **Stage 1 Dropped File**    | `D:\review.dat` → `C:\Users\EVAN~1.HUT\AppData\Local\Temp\review.dat` (via `xcopy.exe`)    |
| **DLL Execution Command**   | `"C:\Windows\System32\rundll32.exe" D:\review.dat,DllRegisterServer` (PID `4672`)          |
| **Scheduled Task**          | `Review` (Daily at `06:00`, executes `review.dat` via `rundll32.exe`)                      |
| **C2 Domain & IP:Port**     | `cdn[.]bananapeelparty[.]net` → `165.232.170.151:80`                                       |
| **UAC Bypass Binary**       | `fodhelper.exe`                                                                            |
| **Credential Dumping Tool** | Mimikatz (`gentilkiwi/mimikatz` v2.2.0-20220919)                                           |
| **Pass-the-Hash #1**        | `itadmin:F84769D250EB95EB2D7D8B4A1C5613F2`                                                 |
| **Remote Share Secret**     | `\\WKSTN-1327.quicklogistics.org\ITFiles\IT_Automation.ps1`                                |
| **Harvested Credentials**   | `QUICKLOGISTICS\allan.smith:Tr!ckyP@ssw0rd987`                                             |
| **Lateral Movement Process**| `wsmprovhost.exe` (WinRM on `WKSTN-1327`)                                                  |
| **Pass-the-Hash #2**        | `administrator:00f80f2538dcb54e7adc715c0e7091ec`                                           |
| **DCSync Targets**          | `administrator` and `backupda` (`quicklogistics.org`)                                      |
| **Ransomware Download URL** | `http[:]//ff[.]sillytechninja[.]io/ransomboogey[.]exe` → `C:\Users\itadmin\ransomboogey.exe` on `WKSTN-0051` |

---

## 🗺️ MITRE ATT&CK Techniques

| Tactic               | Technique ID | Technique Name                                              | Evidence / Artefact                                       |
|----------------------|--------------|-------------------------------------------------------------|-----------------------------------------------------------|
| Initial Access       | T1566.001    | Phishing: Spearphishing Attachment (Internal Compromise)    | ISO/HTML lure sent to CEO Evan Hutchinson                 |
| Execution            | T1204.002    | User Execution: Malicious File                              | CEO opened `ProjectFinancialSummary_Q3.pdf` ISO           |
| Execution            | T1059.001    | Command and Scripting Interpreter: PowerShell               | Encoded PowerShell C2, `Invoke-Command`, `iwr`            |
| Persistence          | T1053.005    | Scheduled Task/Job: Scheduled Task                          | `Register-ScheduledTask Review` (Daily 06:00)             |
| Privilege Escalation | T1548.002    | Abuse Elevation Control Mechanism: Bypass UAC               | `fodhelper.exe` spawning elevated PowerShell              |
| Defense Evasion      | T1218.011    | System Binary Proxy Execution: Rundll32                     | `rundll32.exe D:\review.dat,DllRegisterServer`            |
| Defense Evasion      | T1553.005    | Subvert Trust Controls: Mark-of-the-Web Bypass              | ISO container delivery (`D:\review.dat`)                  |
| Defense Evasion      | T1027        | Obfuscated Files or Information                             | Multi-layer Base64 + UTF-16LE PowerShell                  |
| Credential Access    | T1003.001    | OS Credential Dumping: LSASS Memory                         | Mimikatz dumping NTLM hashes (`itadmin`, `administrator`) |
| Credential Access    | T1003.006    | OS Credential Dumping: DCSync                               | `lsadump::dcsync` against `administrator` & `backupda`    |
| Credential Access    | T1552.001    | Unsecured Credentials: Credentials in Files                 | Plaintext credentials in `IT_Automation.ps1`              |
| Discovery            | T1135        | Network Share Discovery                                     | Accessing `\\WKSTN-1327.quicklogistics.org\ITFiles`       |
| Lateral Movement     | T1550.002    | Use Alternate Authentication Material: Pass the Hash        | `sekurlsa::pth` for `itadmin` and `administrator`         |
| Lateral Movement     | T1021.006    | Remote Services: Windows Remote Management (WinRM)          | `Invoke-Command` spawning `wsmprovhost.exe`               |
| Command & Control    | T1071.001    | Application Layer Protocol: Web Protocols                   | HTTP C2 to `cdn[.]bananapeelparty[.]net` (`165.232.170.151:80`) |
| Impact               | T1486        | Data Encrypted for Impact (Ransomware Staging)              | Staging `ransomboogey.exe` on `WKSTN-0051`                |

---

## 📌 Notes

- All investigation was conducted within a **controlled virtual environment** on the TryHackMe platform. All IOCs are **defanged** (e.g., `bananapeelparty[.]net`, `sillytechninja[.]io`) and are for educational purposes only.
- This project concludes the 4-part **SOC Level 1 Incident Investigation Portfolio**, showcasing SIEM-driven detection and full Active Directory attack path reconstruction.

---

*Investigation conducted by: **Viet Tai** | Date: December 2026*
