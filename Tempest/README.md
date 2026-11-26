# 🔍 Tempest – Incident Investigation Report

> **Category:** Endpoint Forensics & Network Traffic Analysis  
> **Difficulty:** Medium    
> **Role:** Incident Responder (SOC Level 1)  
> **Status:** ✅ Completed

---

## 📋 Scenario Overview

A Security Operations Center (SOC) analyst has triaged an alert indicating that a user on the **TEMPEST** workstation has been compromised via a malicious document. As an Incident Responder, my objective is to conduct a full forensic investigation—tracing every step of the attacker's actions from initial access through to full system ownership—using the available log artefacts and network captures.

**Initial Intel provided by the SOC analyst:**
- The malicious document has a `.doc` extension.
- The user downloaded the malicious document via `chrome.exe`.

The compromise unfolded across multiple stages, beginning with a phishing document that exploited **CVE-2022-30190 (Follina)**, progressing through staged payload delivery, C2 communication, privilege escalation via **PrintSpoofer**, and ultimately culminating in full machine takeover with persistent access established.

---

## 🏗️ Environment

| Item              | Details                                               |
|-------------------|-------------------------------------------------------|
| **Machine Name**  | TEMPEST                                               |
| **Victim User**   | `TEMPEST\benimaru`                                    |
| **Platform**      | Windows (Virtual Environment)                         |
| **Investigation** | Log-based forensic analysis (no live system access)   |

---

## 🗂️ Artefacts Provided

| Artefact           | Description                                                     |
|--------------------|-----------------------------------------------------------------|
| `sysmon.evtx`      | Sysmon event log — process creation, network, file events       |
| `windows.evtx`     | Windows Security event log — authentication, account management |
| `sysmon.csv`       | CSV export of Sysmon logs (via EvtxECmd) for Timeline Explorer  |
| `windows.csv`      | CSV export of Windows Security logs for Timeline Explorer       |
| `capture.pcapng`   | Full network packet capture of the incident traffic             |

---

## 🛠️ Tools Used

### Endpoint Log Analysis

| Tool                  | Purpose                                                                              |
|-----------------------|--------------------------------------------------------------------------------------|
| **EvtxECmd**          | Parses `.evtx` Windows Event Log files into CSV/JSON/XML for structured analysis     |
| **Timeline Explorer** | GUI-based data filtering and navigation tool for large CSV log datasets              |
| **Event Viewer**      | Native Windows tool for real-time and offline `.evtx` log inspection                 |

### Network Traffic Analysis

| Tool          | Purpose                                                                                  |
|---------------|------------------------------------------------------------------------------------------|
| **Wireshark** | Deep packet inspection and protocol analysis of `capture.pcapng`                         |
| **Brim**      | High-performance log search and C2 traffic analysis (Zeek/Suricata-based query language) |

### Threat Intelligence & Utilities

| Tool           | Purpose                                                               |
|----------------|-----------------------------------------------------------------------|
| **VirusTotal** | Hash reputation lookup and malware identification                     |
| **CyberChef**  | Decoding Base64-encoded payloads extracted from C2 traffic and logs   |

---

## 🎯 Investigation Objectives

1. Identify the initial infection vector and malicious document.
2. Trace the execution chain triggered by the malicious document (CVE-2022-30190).
3. Analyse staged payload delivery and C2 communication mechanisms.
4. Document internal reconnaissance and sensitive data harvested by the attacker.
5. Identify the privilege escalation technique and tool used.
6. Uncover persistence mechanisms established post-compromise.
7. Map all observed attacker behaviours to the **MITRE ATT&CK** framework.
8. Assess the full impact of the compromise and provide recommended response actions.

---

## 📂 Repository Structure

```
Tempest/
├── README.md                   ← This file
├── Investigation-Report.md     ← Full forensic investigation report
└── Evidence/                   ← Screenshots and supporting evidence
    ├── 01_preparation/
    ├── 02_initial_access/
    ├── 03_stage2_execution/
    ├── 04_malicious_traffic/
    ├── 05_discovery/
    ├── 06_privilege_escalation/
    └── 07_actions_on_objective/
```

---

## 🔑 Key Findings Summary

| Item                       | Value                                                                      |
|----------------------------|----------------------------------------------------------------------------|
| **Malicious Document**     | `free_magicules.doc`                                                       |
| **CVE Exploited**          | CVE-2022-30190 (Follina – Microsoft Support Diagnostic Tool)               |
| **Attacker C2 Domain #1**  | `phishteam[.]xyz` → `167.71.199.191`                                       |
| **Attacker C2 Domain #2**  | `resolvecyber[.]xyz` → `167.71.222.162`                                    |
| **Persistence Method**     | Startup folder (`T1547.001`) + Windows Service (`TempestUpdate2`)          |
| **Priv. Esc. Tool**        | PrintSpoofer (`spf.exe`) via `SeImpersonatePrivilege`                      |
| **Priv. Esc. Technique**   | `T1134.001` – Token Impersonation                                          |
| **Accounts Created**       | `shion` (added to Administrators), `shuna`                                 |
| **Encoding Used**          | Base64 (C2 command-and-control channel)                                    |
| **C2 Programming Language**| Nim (identified via HTTP User-Agent in `first.exe`)                        |
| **Reverse Proxy Tool**     | Chisel (`ch.exe`)                                                          |
| **Sensitive Data Exposed** | Hardcoded credentials in `automation.ps1` (`infernotempest`)               |

---

## 🗺️ MITRE ATT&CK Techniques

| Tactic               | Technique ID   | Technique Name                                     | Tool / Artefact                        |
|----------------------|----------------|----------------------------------------------------|----------------------------------------|
| Initial Access       | T1566.001      | Phishing: Spearphishing Attachment                 | `free_magicules.doc`                   |
| Execution            | T1203          | Exploitation for Client Execution (CVE-2022-30190) | `msdt.exe`, `WINWORD.exe`              |
| Execution            | T1059.001      | Command and Scripting Interpreter: PowerShell      | Encoded PowerShell payload             |
| Persistence          | T1547.001      | Boot or Logon AutoStart: Startup Folder            | `update.zip` → Startup folder          |
| Persistence          | T1543.003      | Create or Modify System Process: Windows Service   | `sc.exe` → `TempestUpdate2`            |
| Discovery            | T1046          | Network Service Scanning                           | Listening port enumeration             |
| Credential Access    | T1552.001      | Unsecured Credentials: Credentials in Files        | `automation.ps1`                       |
| Lateral Movement     | T1021.006      | Remote Services: Windows Remote Management (WinRM) | `wsmprovhost.exe`, port 5985           |
| Command & Control    | T1090.001      | Proxy: Internal Proxy                              | Chisel (`ch.exe`)                      |
| Command & Control    | T1071.001      | Application Layer Protocol: Web Protocols (HTTP)   | Port 80,8080 Base64-encoded requests   |
| Privilege Escalation | T1134.001      | Access Token Manipulation: Token Impersonation     | PrintSpoofer (`spf.exe`)               |
| Privilege Escalation | T1548          | Abuse Elevation Control Mechanism                  | `SeImpersonatePrivilege`               |

---

## 📌 Notes

- All investigation was conducted within a **controlled virtual environment** on the TryHackMe platform. IOCs listed in this report are **defanged** (e.g., `phishteam[.]xyz`) and do **not** reflect real-world threat actors.
- Hash values were verified against VirusTotal for educational purposes; results within the virtual environment do not necessarily match real-world detections.
- This project is part of a **SOC Level 1 Incident Investigation Portfolio** developed to demonstrate practical blue-team skills for professional job applications.

---

*Investigation conducted by: **Viet Tai** | Date: November 2026*
