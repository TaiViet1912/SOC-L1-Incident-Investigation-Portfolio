# 🔍 Storm 2 — Incident Investigation Report

> **Category:** Spearphishing Analysis, Malware Macro Forensics & Memory Forensics  
> **Difficulty:** Medium    
> **Role:** Security Analyst (SOC Level 1)  
> **Status:** ✅ Completed

---

## 📋 Scenario Overview

Following a previous severe cyberattack attributed to the **Storm** threat group, **Quick Logistics LLC** strengthened its security defences. However, the adversary returned with refined tactics, techniques, and procedures (TTPs) in a follow-up campaign targeting the Human Resources department.

**Maxine Beck**, a Human Resources Specialist at Quick Logistics LLC (`maxine.beck@quicklogisticcsorg[.]onmicrosoft[.]com`), received a spearphishing email purporting to be a job application from a candidate named Wesley Taylor (`westaylor23@outlook[.]com`). Attached to the email was a weaponised Microsoft Word document (`Resume_WesleyTaylor.doc`) containing malicious **VBA macros**. Upon opening the document, the macro dropped a Stage 2 JavaScript payload (`C:\ProgramData\update.js`) executed via `wscript.exe`, which subsequently downloaded a C2 binary (`C:\Windows\Tasks\updater.exe`) and established persistence via a **Scheduled Task** executing a fileless PowerShell payload stored in the Windows Registry.

As a Security Analyst, my objective is to investigate the phishing email, dissect the malicious VBA macro, and perform **memory forensics** on the workstation's RAM dump to reconstruct the complete attack chain.

---

## 🏗️ Environment

| Item               | Details                                                                 |
|--------------------|-------------------------------------------------------------------------|
| **Target Company** | Quick Logistics LLC                                                     |
| **Victim User**    | Maxine Beck (`maxine.beck@quicklogisticcsorg[.]onmicrosoft[.]com`)      |
| **Department**     | Human Resources                                                         |
| **Platform**       | Windows (Virtual Environment)                                           |
| **Threat Group**   | Storm                                                                   |
| **Investigation**  | Offline email, macro, and memory dump forensics                         |

---

## 🗂️ Artefacts Provided

| Artefact              | Description                                                              |
|-----------------------|--------------------------------------------------------------------------|
| `Email / .eml`        | Copy of the spearphishing email sent to Maxine Beck                      |
| `Resume_WesleyTaylor.doc` | Extracted malicious Word document containing obfuscated VBA macros   |
| `Memory Dump (.raw)`  | Full physical memory dump captured from Maxine Beck's workstation        |

---

## 🛠️ Tools Used

### Email & Document Macro Analysis

| Tool         | Purpose                                                                                  |
|--------------|------------------------------------------------------------------------------------------|
| **grep**     | Case-insensitive header filtering (`From:`, `To:`) on raw email files                    |
| **md5sum**   | Generates the MD5 cryptographic hash of the malicious attachment for IOC tracking        |
| **Olevba**   | Extracts and analyses VBA (Visual Basic for Applications) macros from `.doc` files       |

### Memory Forensics & String Analysis

| Tool           | Purpose                                                                                |
|----------------|----------------------------------------------------------------------------------------|
| **Volatility 3** | Open-source memory forensics framework (`windows.psscan`, `pstree`, `netscan`, `dlllist`, `filescan`) |
| **strings**    | Extracts printable ASCII/Unicode strings from the raw memory dump                      |
| **grep**       | Filters Volatility plugin and `strings` output for targeted artefacts and IOCs         |

---

## 🎯 Investigation Objectives

1. Identify the phishing sender, victim recipient, and malicious attachment metadata.
2. Extract and analyse VBA macros from `Resume_WesleyTaylor.doc` using **Olevba**.
3. Reconstruct the process execution tree (`WINWORD.EXE` → `wscript.exe` → `updater.exe`) from memory using **Volatility 3**.
4. Identify all malicious URLs, C2 IP addresses, ports, and dropped file paths.
5. Uncover the persistence mechanism implanted by the attacker after establishing C2 communication.
6. Map all observed attacker behaviours to the **MITRE ATT&CK** framework.
7. Assess the impact and provide actionable containment, eradication, and detection recommendations.

---

## 📂 Repository Structure

```
Storm-2/
├── README.md                   ← This file
├── Investigation-Report.md     ← Full forensic investigation report
└── Evidence/                   ← Screenshots supporting each investigation step
```

---

## 🔑 Key Findings Summary

| Item                        | Value                                                                                      |
|-----------------------------|--------------------------------------------------------------------------------------------|
| **Phishing Sender**         | `westaylor23@outlook[.]com`                                                                |
| **Victim Email**            | `maxine.beck@quicklogisticcsorg[.]onmicrosoft[.]com`                                       |
| **Malicious Attachment**    | `Resume_WesleyTaylor.doc`                                                                  |
| **Attachment MD5 Hash**     | `52c4384a0b9e248b95804352ebec6c5b`                                                         |
| **Outlook Cache Path**      | `C:\Users\maxine.beck\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc` |
| **Stage 2 Payload URL**     | `https[:]//files[.]boogeymanisback[.]lol/aa2a9c53cbb80416d3b47d85538d9971/update[.]png`  |
| **Stage 2 Local Path**      | `C:\ProgramData\update.js`                                                                 |
| **Stage 2 Executor**        | `wscript.exe` (PID: `4260`, PPID: `1124` — `WINWORD.EXE`)                                  |
| **Stage 3 Binary URL**      | `https[:]//files[.]boogeymanisback[.]lol/aa2a9c53cbb80416d3b47d85538d9971/update[.]exe`  |
| **C2 Process & PID**        | `updater.exe` (PID: `6216`, PPID: `4260`)                                                  |
| **C2 Binary Path**          | `C:\Windows\Tasks\updater.exe`                                                             |
| **C2 Server IP & Port**     | `128.199.95.189:8080`                                                                      |
| **Persistence Mechanism**   | Scheduled Task `Updater` (Daily at `09:00`) executing Base64 PowerShell from Registry (`HKCU:\Software\Microsoft\Windows\CurrentVersion\debug`) |

---

## 🗺️ MITRE ATT&CK Techniques

| Tactic            | Technique ID | Technique Name                                              | Evidence / Artefact                                       |
|-------------------|--------------|-------------------------------------------------------------|-----------------------------------------------------------|
| Initial Access    | T1566.001    | Phishing: Spearphishing Attachment                          | `Resume_WesleyTaylor.doc` from `westaylor23@outlook[.]com`|
| Execution         | T1204.002    | User Execution: Malicious File                              | Victim opened malicious `.doc` attachment in Outlook      |
| Execution         | T1059.005    | Command and Scripting Interpreter: Visual Basic             | Malicious VBA macro inside `Resume_WesleyTaylor.doc`      |
| Execution         | T1059.007    | Command and Scripting Interpreter: JavaScript               | `wscript.exe` executing `C:\ProgramData\update.js`        |
| Execution         | T1059.001    | Command and Scripting Interpreter: PowerShell               | Scheduled task invoking hidden Base64 PowerShell          |
| Persistence       | T1053.005    | Scheduled Task/Job: Scheduled Task                          | `schtasks /Create ... /TN Updater /ST 09:00`              |
| Defense Evasion   | T1027        | Obfuscated Files or Information                             | Base64-encoded PowerShell payload stored in Registry      |
| Defense Evasion   | T1112        | Modify Registry                                             | Payload stored in `HKCU:\Software\Microsoft\Windows\CurrentVersion` (`debug`) |
| Defense Evasion   | T1036        | Masquerading                                                | Malicious payload masqueraded as `update.png` / `Updater` |
| Command & Control | T1105        | Ingress Tool Transfer                                       | Downloading `update.png` (`update.js`) & `update.exe`     |
| Command & Control | T1071.001    | Application Layer Protocol: Web Protocols (HTTPS/HTTP)      | HTTPS payload delivery & C2 callback to `128.199.95.189:8080` |

---

## 📌 Notes

- All investigation was conducted within a **controlled virtual environment** on the TryHackMe platform. All IOCs are **defanged** (e.g., `boogeymanisback[.]lol`) and are strictly for educational purposes.
- This project is part of a **SOC Level 1 Incident Investigation Portfolio** demonstrating practical skills in phishing triage, VBA macro analysis, and Volatility 3 memory forensics.

---

*Investigation conducted by: **Viet Tai** | Date: December 2026*
