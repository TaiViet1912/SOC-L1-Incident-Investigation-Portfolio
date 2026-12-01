# 🔍 Storm 1 — Incident Investigation Report

> **Category:** Email Forensics, Endpoint Security & Network Traffic Analysis  
> **Difficulty:** Medium   
> **Role:** Security Analyst  
> **Status:** ✅ Completed

---

## 📋 Scenario Overview

**Quick Logistics LLC** — a company in the logistics sector — was targeted by a threat group named **Storm** in a sophisticated, multi-stage phishing campaign directed specifically at the finance department. Julianne Westcott (`julianne.westcott@hotmail.com`), a finance employee, received what appeared to be a legitimate follow-up email from a business partner, **B Packaging Inc.**, concerning an unpaid invoice.

The email contained a password-protected ZIP attachment (`Invoice.zip`) that concealed a malicious **LNK (Windows Shortcut)** file. When opened, the LNK file silently executed an encoded PowerShell payload that initiated the full attack chain — downloading additional malicious binaries, performing internal reconnaissance, and ultimately exfiltrating the victim's **KeePass password database** (`protected_data.kdbx`) containing sensitive credentials and financial information, including credit card numbers.

The Security Operations team flagged the suspicious attachment execution and received additional phishing reports from other finance employees, confirming this was a **targeted spearphishing campaign** against the logistics sector.

---

## 🏗️ Environment

| Item              | Details                                               |
|-------------------|-------------------------------------------------------|
| **Target Company**| Quick Logistics LLC                                   |
| **Victim User**   | Julianne Westcott (`julianne.westcott@hotmail.com`)   |
| **Victim Host**   | Julianne's workstation                                |
| **Platform**      | Windows (Virtual Environment)                         |
| **Threat Group**  | Storm (targets logistics sector)                      |
| **Investigation** | Offline artefact analysis (email, endpoint logs, PCAP)|

---

## 🗂️ Artefacts Provided

| Artefact           | Description                                                                 |
|--------------------|-----------------------------------------------------------------------------|
| `dump.eml`         | Raw copy of the phishing email received by the victim                       |
| `powershell.json`  | JSON-formatted PowerShell logs from the victim's workstation (via evtx2json)|
| `capture.pcapng`   | Full network packet capture from the victim's workstation                   |

---

## 🛠️ Tools Used

### Email Analysis

| Tool            | Purpose                                                                                     |
|-----------------|---------------------------------------------------------------------------------------------|
| **Thunderbird** | Free and open-source email client used to open and visually inspect `dump.eml`              |
| **cat**         | Built-in CLI tool used to display the raw content of `dump.eml` for header analysis         |
| **CyberChef**   | Decoding Base64-encoded ZIP attachment to preview archive contents                          |
| **lnkparse3**    | Python-based forensic tool for parsing LNK (Windows Shortcut) files and extracting metadata |

### Endpoint Log Analysis

| Tool       | Purpose                                                                                          |
|------------|--------------------------------------------------------------------------------------------------|
| **nano**   | CLI text editor used to preview the structure and format of `powershell.json`                    |
| **jq**     | Lightweight command-line JSON processor for filtering and parsing PowerShell log entries         |
| **grep**   | Pattern matching and filtering within command outputs                                            |
| **sed**    | Stream editor for text transformation and field extraction                                       |
| **base64** | Decoding Base64-encoded strings from PowerShell logs                                             |

### Network Traffic Analysis

| Tool          | Purpose                                                                                     |
|---------------|---------------------------------------------------------------------------------------------|
| **Wireshark** | GUI-based packet analysis — TCP stream reconstruction and C2 POST traffic inspection        |
| **TShark**    | CLI-based Wireshark — scripted filtering, DNS query extraction, and exfiltration analysis   |
| **Python**    | Custom script to convert hex-encoded DNS exfiltration data back into binary `.kdbx` format  |
| **KeePass**   | Opened the reconstructed `.kdbx` database using the harvested master password               |

### Threat Intelligence & Utilities

| Tool           | Purpose                                                                                   |
|----------------|-------------------------------------------------------------------------------------------|
| **CyberChef**  | Decoding Base64/UTF-8 encoded C2 POST payloads to recover attacker commands               |
| **Google**     | External research on tools (Seatbelt, `sq3.exe`), file types (`.kdbx`, `.lnk`), and TTPs  |

---

## 🎯 Investigation Objectives

1. Identify the sender, delivery mechanism, and third-party infrastructure used in the phishing email.
2. Analyse the malicious LNK attachment to recover the encoded payload.
3. Trace the full attack chain via PowerShell logs — from initial download through to exfiltration.
4. Identify all attacker-controlled domains, C2 infrastructure, and malicious binaries used.
5. Reconstruct the attacker's data staging and exfiltration methods.
6. Recover the contents of the exfiltrated file from network traffic.
7. Map all attacker behaviours to the **MITRE ATT&CK** framework.
8. Assess the full impact of the compromise and recommend response actions.

---

## 📂 Repository Structure

```
Storm-1/
├── README.md                   ← This file
├── Investigation-Report.md     ← Full forensic investigation report
└── Evidence/
    ├── 01_email_analysis/      ← Phishing email, DKIM headers, attachment, lnkparse output
    ├── 02_endpoint_security/   ← PowerShell log parsing, C2 domains, recon, exfiltration prep
    └── 03_network_traffic/     ← TShark/Wireshark PCAP analysis, DNS exfil, KeePass recovery
```

---

## 🔑 Key Findings Summary

| Item                         | Value                                                                        |
|------------------------------|------------------------------------------------------------------------------|
| **Phishing Sender**          | `agriffin@bpakcaging[.]xyz`                                                  |
| **Victim**                   | `julianne.westcott@hotmail.com`                                              |
| **Mail Relay (DKIM)**        | Elastic Email (third-party mail relay service)                               |
| **Malicious Attachment**     | `Invoice.zip` → `Invoice_20230103.lnk`                                       |
| **Archive Password**         | `Invoice_2023!`                                                              |
| **Payload Encoding**         | UTF-16LE Base64 (within LNK Command Line Arguments)                          |
| **File Hosting Domain**      | `files[.]bpakcaging[.]xyz`                                                   |
| **C2 Domain**                | `cdn[.]bpakcaging[.]xyz:8080`                                                |
| **Exfil IP #1**              | `167.71.211.113`                                                             |
| **Second Malicious IP**      | `159.89.205.40`                                                              |
| **C2 Server Software**       | Python (HTTP server)                                                         |
| **C2 Output Method**         | HTTP POST                                                                    |
| **Enumeration Tool**         | Seatbelt                                                                     |
| **SQLite Reader Binary**     | `sq3.exe` (accessed Microsoft Sticky Notes database)                         |
| **Targeted Sensitive File**  | `plum.sqlite` (Microsoft Sticky Notes) → `protected_data.kdbx` (KeePass)     |
| **Exfiltrated File**         | `protected_data.kdbx`                                                        |
| **Exfiltration Encoding**    | Hexadecimal                                                                  |
| **Exfiltration Mechanism**   | DNS tunnelling via `nslookup` to `bpakcaging[.]xyz`                          |
| **KeePass Master Password**  | `%p9^3!lL^Mz47E2GaT^y`                                                       |
| **Exfiltrated Credit Card**  | `4024007128269551`                                                           |

---

## 🗺️ MITRE ATT&CK Techniques

| Tactic            | Technique ID | Technique Name                                              | Evidence                                     |
|-------------------|--------------|-------------------------------------------------------------|----------------------------------------------|
| Initial Access    | T1566.001    | Phishing: Spearphishing Attachment                          | `Invoice.zip` via `agriffin@bpakcaging[.]xyz`|
| Execution         | T1059.001    | Command and Scripting Interpreter: PowerShell               | Encoded PowerShell in LNK Command Line Args  |
| Execution         | T1204.002    | User Execution: Malicious File                              | Victim opened `Invoice_20230103.lnk`         |
| Defense Evasion   | T1027        | Obfuscated Files or Information                             | UTF-16LE Base64 in LNK file                  |
| Defense Evasion   | T1140        | Deobfuscate/Decode Files or Information                     | CyberChef / base64 decoding                  |
| Discovery         | T1087        | Account Discovery                                           | Seatbelt enumeration tool                    |
| Discovery         | T1083        | File and Directory Discovery                                | `cd` traversal and `ls` commands via C2      |
| Collection        | T1005        | Data from Local System                                      | `plum.sqlite`, `protected_data.kdbx`         |
| Collection        | T1555        | Credentials from Password Stores                            | KeePass `.kdbx` database                     |
| Command & Control | T1071.001    | Application Layer Protocol: Web Protocols (HTTP)            | C2 over HTTP port 8080, GET/POST             |
| Command & Control | T1095        | Non-Application Layer Protocol                              | DNS tunnelling for exfiltration              |
| Exfiltration      | T1048.003    | Exfiltration Over Alternative Protocol: DNS                 | `nslookup` hex-encoded DNS queries           |
| Exfiltration      | T1132.001    | Data Encoding: Standard Encoding                            | Hexadecimal encoding of `.kdbx` contents     |

---

## 📌 Notes

- All investigation was conducted within a **controlled virtual environment** on the TryHackMe platform. All IOCs are **defanged** (e.g., `bpakcaging[.]xyz`) and are for educational purposes only.
- This project is part of a **SOC Level 1 Incident Investigation Portfolio** developed to demonstrate practical blue-team Security Analyst skills for professional job applications.
- The Storm threat group specifically targets logistics companies — this campaign followed a business email compromise (BEC) lure pattern combined with LNK-based execution to evade attachment scanning.

---

*Investigation conducted by: **Viet Tai** | Date: November 2026*
