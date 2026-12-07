# 🛡️ SOC Level 1 — Incident Investigation Portfolio

> **Focus Areas:** Endpoint Forensics · Email Analysis · Memory Forensics · Network Traffic Analysis · SIEM Threat Hunting · Incident Response Reporting  
> **Environment:** Controlled Virtual Labs (TryHackMe)  
> **Frameworks:** PICERL Incident Response Lifecycle · MITRE ATT&CK®

---

## 📌 Portfolio Overview

This repository documents **four end-to-end Blue Team / SOC Level 1 incident investigations** conducted across realistic enterprise compromise scenarios. Acting in the role of **Incident Responder / Security Analyst / Threat Intelligence Analyst**, each investigation reconstructs the full adversary kill chain—from initial access through persistence, credential harvesting, lateral movement, and final impact—using industry-standard forensic, network, memory, and SIEM tooling.

Each project includes:
- A structured technical **`README.md`** summarising scope, artefacts, tooling, IOCs, and MITRE ATT&CK coverage.
- A formal **`Investigation-Report.md`** following professional incident reporting standards (*Executive Summary, Methodology, Findings & Evidence, Command Breakdowns, Attack Timeline, MITRE ATT&CK Mapping, IOCs, Impact Assessment, Recommended Response, and Lessons Learned*).
- An **`Evidence/`** directory containing annotated investigation screenshots.

---

## 🎯 Core Competencies Demonstrated

| Domain                       | Hands-On Capabilities                                                                                  |
|------------------------------|--------------------------------------------------------------------------------------------------------|
| **SIEM & Log Analysis**      | Elastic Stack (Kibana `winlogbeat-*` hunting), EvtxECmd, Timeline Explorer, Event Viewer, SysmonView, `jq` |
| **Network & PCAP Forensics** | Wireshark, TShark, Brim (Zeek-style queries), HTTP/DNS C2 decoding, DNS tunnelling reconstruction      |
| **Memory Forensics**         | Volatility 3 (`psscan`, `pstree`, `netscan`, `dlllist`, `filescan`), `strings` extraction              |
| **Email & Macro Forensics**  | Thunderbird, MIME/DKIM header inspection, `lnkparse3`, `olevba` VBA macro dissection                   |
| **Threat Intel & Decoding**  | VirusTotal hash reputation, CyberChef (multi-layer Base64, UTF-16LE, hex, UTF-8 byte decoding)         |
| **Incident Reporting**       | PICERL-aligned containment/eradication/recovery playbooks, detection engineering, MITRE ATT&CK mapping |

---

## 📂 Repository Structure

```text
SOC-L1-Incident-Investigation-Portfolio/
│
├── README.md                           ← Portfolio overview & cross-project TTP comparison
│
├── Tempest/                            ← Project 1: Endpoint & Network Forensics (Follina + PrintSpoofer)
│   ├── README.md
│   ├── Investigation-Report.md
│   └── Evidence/
│
├── Storm-1/                            ← Project 2: Phishing, PowerShell Logs & DNS Exfiltration
│   ├── README.md
│   ├── Investigation-Report.md
│   └── Evidence/
│
├── Storm-2/                            ← Project 3: Spearphishing, VBA Macros & Memory Forensics
│   ├── README.md
│   ├── Investigation-Report.md
│   └── Evidence/
│
└── Storm-3/                            ← Project 4: Elastic SIEM Hunting, AD DCSync & Ransomware Staging
    ├── README.md
    ├── Investigation-Report.md
    └── Evidence/
```

---

## 🔍 Investigation Summaries

### 1. [Tempest](./Tempest/README.md) — *CVE-2022-30190 (Follina), Chisel Tunnel & PrintSpoofer Privilege Escalation*
- **Role:** Incident Responder | **Artefacts:** `sysmon.evtx`, `windows.evtx`, `sysmon.csv`, `windows.csv`, `capture.pcapng`
- **Summary:** Investigated a workstation compromise (`TEMPEST\benimaru`) triggered by a weaponised Word document (`free_magicules.doc`) exploiting **CVE-2022-30190 (Follina)** via `msdt.exe`. Traced Startup folder persistence, a **Nim-compiled** HTTP C2 implant (`first.exe`) using Base64-encoded GET parameters, credential discovery in `automation.ps1`, a **Chisel** reverse SOCKS proxy (`ch.exe`), **WinRM** authentication, **PrintSpoofer** (`spf.exe`) privilege escalation to `NT AUTHORITY\SYSTEM`, rogue local administrator account creation (`shion`, `shuna`), and Windows Service persistence (`TempestUpdate2`).
- 📄 **[Read Full Investigation Report](./Tempest/Investigation-Report.md)** · 🖼️ **[View Evidence](./Tempest/Evidence/)**

### 2. [Storm-1](./Storm-1/README.md) — *Targeted Finance Spearphishing, LNK Execution & DNS Exfiltration*
- **Role:** Security Analyst | **Artefacts:** `dump.eml`, `powershell.json`, `capture.pcapng`
- **Summary:** Investigated the first wave of the **Storm** threat group targeting Quick Logistics LLC's finance team (`julianne.westcott@hotmail.com`). Analysed a spoofed invoice email relayed via Elastic Email carrying a password-protected ZIP (`Invoice.zip`) and malicious `.lnk` shortcut (`Invoice_20230103.lnk`) executing a fileless UTF-16LE Base64 PowerShell payload. Correlated `powershell.json` (`jq`) and PCAP traffic (`TShark`, `Wireshark`) to uncover **Seatbelt** reconnaissance, Sticky Notes (`plum.sqlite`) access via `sq3.exe`, and covert hex-encoded exfiltration of a **KeePass database** (`protected_data.kdbx`) over **DNS tunnelling** (`nslookup`), successfully recovering the stolen credit card record (`4024007128269551`).
- 📄 **[Read Full Investigation Report](./Storm-1/Investigation-Report.md)** · 🖼️ **[View Evidence](./Storm-1/Evidence/)**

### 3. [Storm-2](./Storm-2/README.md) — *HR Spearphishing, VBA Macro Analysis & Volatility 3 Memory Forensics*
- **Role:** Security Analyst | **Artefacts:** Phishing `.eml`, `Resume_WesleyTaylor.doc`, Workstation RAM dump (`.raw`)
- **Summary:** Analysed a follow-up campaign by **Storm** against Quick Logistics LLC's HR Specialist (`maxine.beck@quicklogisticcsorg[.]onmicrosoft[.]com`). Dissected `Resume_WesleyTaylor.doc` with **Olevba** to extract malicious VBA macros staging a JScript payload disguised as `update.png` (`C:\ProgramData\update.js`). Used **Volatility 3** (`psscan`, `pstree`, `netscan`, `dlllist`, `filescan`) and `strings` to reconstruct the memory-resident process tree (`WINWORD.EXE` → `wscript.exe` → `updater.exe`), identify the C2 channel (`128.199.95.189:8080`), and uncover a daily Scheduled Task (`Updater`) executing a fileless Base64 PowerShell payload from the Windows Registry (`HKCU:\Software\Microsoft\Windows\CurrentVersion\debug`).
- 📄 **[Read Full Investigation Report](./Storm-2/Investigation-Report.md)** · 🖼️ **[View Evidence](./Storm-2/Evidence/)**

### 4. [Storm-3](./Storm-3/README.md) — *Elastic SIEM Threat Hunting, Active Directory DCSync & Ransomware Staging*
- **Role:** Security Analyst (MSSP SOC) | **Artefacts:** `winlogbeat-*` Elastic Stack telemetry (28,302 events)
- **Summary:** Hunted the third and most destructive intrusion against Quick Logistics LLC using **Elastic Stack (Kibana)**. After silently compromising an internal mailbox, the adversary sent an ISO-packaged lure (`ProjectFinancialSummary_Q3.pdf`) to CEO **Evan Hutchinson**. Traced `xcopy.exe` staging `review.dat`, `rundll32.exe` execution, `Review` scheduled task persistence, multi-layer Base64/UTF-16LE C2 (`165.232.170.151:80`), **UAC bypass** via `fodhelper.exe`, **Mimikatz** credential dumping and **Pass-the-Hash** (`itadmin`), remote SMB credential harvesting (`IT_Automation.ps1` → `allan.smith`), **WinRM** lateral movement to `WKSTN-1327`, Domain Admin compromise, **DCSync** replication (`administrator`, `backupda`), and staging of **`ransomboogey.exe`** on `WKSTN-0051`.
- 📄 **[Read Full Investigation Report](./Storm-3/Investigation-Report.md)** · 🖼️ **[View Evidence](./Storm-3/Evidence/)**

---

## ⚔️ Cross-Project Attacker TTP Comparison (`Tempest` vs. `Storm 1–3`)

A core theme across this portfolio is observing how threat actors adapt their **Tactics, Techniques, and Procedures (TTPs)**—particularly across the three consecutive **Storm** intrusions against **Quick Logistics LLC** compared against the **Tempest** single-host intrusion.

### 1. Tactical & Technical Comparison Matrix

| Dimension                     | Tempest                                              | Storm-1                                                  | Storm-2                                                   | Storm-3                                                   |
|-------------------------------|------------------------------------------------------|----------------------------------------------------------|-----------------------------------------------------------|-----------------------------------------------------------|
| **Primary Telemetry / Tools** | EVTX + PCAP (EvtxECmd, Timeline Explorer, Wireshark, Brim) | EML + JSON + PCAP (Thunderbird, `lnkparse3`, `jq`, TShark, Python) | EML + DOC + RAM Dump (`olevba`, Volatility 3, `strings`)  | SIEM Logs (`winlogbeat-*` in Elastic Stack / Kibana, CyberChef) |
| **Target Scope**              | Single workstation (`TEMPEST\benimaru`)              | Finance employee (`julianne.westcott`)                   | HR Specialist (`maxine.beck`)                             | CEO (`evan.hutchinson`) → **Full Active Directory Domain** |
| **Initial Access**            | Browser-downloaded malicious `.doc` (`free_magicules.doc`) | External spearphishing via Elastic Email (`Invoice.zip`, pw: `Invoice_2023!`) | External spearphishing resume lure (`Resume_WesleyTaylor.doc`) | **Compromised internal mailbox** phishing CEO with ISO lure (`ProjectFinancialSummary_Q3.pdf`) |
| **Execution Method**          | **CVE-2022-30190 (Follina)**: `WINWORD.exe` → `msdt.exe` | Encrypted ZIP → `.lnk` (`Invoice_20230103.lnk`) → fileless PowerShell `iex` | VBA Macro (`AutoOpen`) → `wscript.exe` executing `C:\ProgramData\update.js` | ISO container (MoTW bypass) → HTML → `xcopy.exe` + `rundll32.exe review.dat,DllRegisterServer` |
| **Defense Evasion**           | Base64 PowerShell; `certutil` download; masqueraded service name | Password-protected ZIP (sandbox bypass); fileless script; UTF-8 byte POST; DNS tunnelling | `.js` payload disguised as `update.png`; fileless payload stored in Registry | ISO Mark-of-the-Web bypass; DLL disguised as `.dat`; `fodhelper.exe` UAC bypass; nested Base64 + UTF-16LE |
| **C2 Infrastructure & Tooling** | Nim binary (`first.exe`), `phishteam[.]xyz`, `resolvecyber[.]xyz`, Chisel (`ch.exe`) | Python HTTP server (`cdn[.]bpakcaging[.]xyz:8080`) with `GET`/`POST` polling | HTTPS staging (`files[.]boogeymanisback[.]lol`) + `updater.exe` (`128.199.95.189:8080`) | HTTP C2 (`cdn[.]bananapeelparty[.]net` / `165.232.170.151:80`) + `ff[.]sillytechninja[.]io` |
| **Persistence**               | Startup Folder (`update.zip`) + Windows Service (`TempestUpdate2`) | None dropped on disk (live in-memory session)            | Scheduled Task `Updater` (`09:00`) pulling Base64 payload from Registry (`debug`) | Scheduled Task `Review` (`06:00`) running `review.dat` + Registry UAC-bypass persistence |
| **Privilege Escalation & Cred Theft** | Hardcoded creds in `automation.ps1` + **PrintSpoofer** (`SeImpersonatePrivilege` → `SYSTEM`) | **Seatbelt** recon + `sq3.exe` reading Sticky Notes (`plum.sqlite`) for KeePass master key | Local HR host compromise (no privilege escalation observed in memory capture) | `fodhelper.exe` UAC bypass + **Mimikatz** LSASS dump + **PtH** + `IT_Automation.ps1` + **DCSync** |
| **Lateral Movement**          | Chisel reverse SOCKS proxy + local WinRM (`wsmprovhost.exe`) | None (single-host data exfiltration)                     | None captured                                             | SMB share enumeration (`WKSTN-1327`) + WinRM (`Invoke-Command`) + PtH to DC & `WKSTN-0051` |
| **Consequences / Impact**     | **Full single-host takeover:** `SYSTEM` access, two rogue admin accounts (`shion`, `shuna`) | **Confidential & financial breach:** KeePass vault (`protected_data.kdbx`) + credit card (`4024007128269551`) exfiltrated via DNS | **Persistent HR endpoint compromise:** Active C2 backdoor threatening sensitive HR records | **Enterprise-wide AD compromise & imminent ransomware:** Domain Admin takeover, DCSync (`administrator`, `backupda`), `ransomboogey.exe` staged |

### 2. Key Behavioural Progression Across the Four Incidents

1. **Initial Access & Sandbox Evasion:**
   - **Tempest** exploited a public client-side vulnerability (**CVE-2022-30190 / Follina**).
   - **Storm-1** bypassed automated email sandboxes using a **password-protected archive + LNK shortcut**.
   - **Storm-2** switched to **weaponised VBA macros** camouflaging a JavaScript dropper as an image (`.png`).
   - **Storm-3** bypassed external email filtering entirely by abusing an **internal compromised account** to deliver an **ISO container** directly to the CEO—evading Mark-of-the-Web (MoTW) controls.

2. **Living-off-the-Land (LOLBIN) & Stealth Evolution:**
   - Every operation leveraged legitimate Windows binaries (`powershell.exe`, `certutil.exe`, `nslookup.exe`, `xcopy.exe`, `rundll32.exe`, `fodhelper.exe`, `schtasks.exe`, `sc.exe`).
   - However, persistence evolved from easily spotted artifacts in **Tempest** (new local accounts `shion`/`shuna` + `sc.exe` service) to **fileless Registry-backed Scheduled Tasks** in **Storm-2** (`Updater`) and **Storm-3** (`Review` + `fodhelper.exe`).

3. **Recurring Root Causes & Escalating Blast Radius:**
   - **Plaintext Credential Exposure:** Hardcoded secrets in scripts or notes were a decisive pivot point in three of four cases (`automation.ps1` in **Tempest**, Sticky Notes `plum.sqlite` in **Storm-1**, and `IT_Automation.ps1` on an SMB share in **Storm-3**).
   - **Impact Trajectory:** While **Tempest** and **Storm-2** established persistent control over individual machines and **Storm-1** monetised access via covert **DNS exfiltration**, **Storm-3** chained UAC bypass, Mimikatz Pass-the-Hash, WinRM lateral movement, and **DCSync** to compromise the entire Active Directory domain and stage **ransomware**.

---

## 🛠️ Consolidated Toolkit

| Category                | Tools Used                                                                 |
|-------------------------|----------------------------------------------------------------------------|
| **SIEM & Log Parsing**  | Elastic Stack (Kibana), EvtxECmd, Timeline Explorer, Event Viewer, SysmonView, `jq` |
| **Network Forensics**   | Wireshark, TShark, Brim                                                    |
| **Memory Forensics**    | Volatility 3, `strings`                                                    |
| **Email & Doc Triage**  | Thunderbird, `olevba`, `lnkparse3`, `grep`, `sed`, `base64`, `md5sum`, Python |
| **Threat Intelligence** | VirusTotal, CyberChef, MITRE ATT&CK®                                       |

---

## ⚠️ Disclaimer

All investigations, artefacts, and Indicators of Compromise (IOCs) documented in this repository originate from **controlled virtual lab environments (TryHackMe)** and are intended strictly for educational and portfolio demonstration purposes. All malicious domains and URLs have been **defanged** (`[.]` / `[:]`) to prevent accidental access.

---

*Maintained by **VIET TAI** — Aspiring SOC Analyst (Level 1) | December 2026*
