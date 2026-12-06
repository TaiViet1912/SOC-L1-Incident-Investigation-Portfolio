# Evidence Directory — Storm 3 Investigation

This folder contains screenshots supporting the **Storm 3** Elastic Stack (SIEM) investigation into the compromise of Quick Logistics LLC.

## Screenshot Index

| File                                   | Question | Description                                                                                 |
|----------------------------------------|----------|---------------------------------------------------------------------------------------------|
| `Q1_Malicious_email.png`               | Q1       | Phishing email reported by CEO Evan Hutchinson                                              |
| `Q1_Download_folder_victim.png`        | Q1       | Attachment `ProjectFinancialSummary_Q3.pdf` (ISO) located in victim's Downloads folder      |
| `Q1_File_inside_payload.png`           | Q1       | Contents inside the ISO payload (`ProjectFinancialSummary_Q3` HTML & `review.dat`)          |
| `Q1_Filter_by_timestamp.png`           | Q1       | Kibana timestamp filter (August 29–30, 2023) returning 28,302 events in `winlogbeat-*`      |
| `Q1_Kibana_file_name.png`              | Q1       | Kibana filter revealing process PID `6392` executing the Stage 1 HTML payload               |
| `Q2_Parent_PID_6392.png`               | Q2       | `process.parent.pid: "6392"` showing `xcopy.exe` staging `review.dat` to `Temp`             |
| `Q3_Review_dat_executed.png`           | Q3       | `rundll32.exe` executing `D:\review.dat,DllRegisterServer`                                  |
| `Q4_Scheduled_task_name.png`           | Q4       | PowerShell creating daily scheduled task `Review`                                           |
| `Q5_Filter_DNS_22.png`                 | Q5       | Sysmon Event ID 22 DNS queries triggered by `powershell.exe` (PID `6160`)                   |
| `Q5_Filter_PPID_6160.png`              | Q5       | Tracing PID `6160` spawning `cmd.exe` (PID `4896`) with Base64 payload                      |
| `Q5_Cyberchef_base64_utf16.png`        | Q5       | CyberChef Base64 + UTF-16LE decode (Part 1)                                                 |
| `Q5_Cyberchef_base64_utf16_part2.png`  | Q5       | CyberChef Base64 + UTF-16LE decode (Part 2)                                                 |
| `Q5_Decode_base64_c2_domain.png`       | Q5       | Inner Base64 decode revealing C2 domain `cdn[.]bananapeelparty[.]net` and port `80`         |
| `Q5_Get_ip_c2_domain.png`              | Q5       | Sysmon EID 22 `QueryResults` resolving C2 domain to `165.232.170.151`                       |
| `Q6_Rundll32_4672.png`                 | Q6       | `rundll32.exe` (PID `4672`) spawning `fodhelper.exe` for UAC bypass                         |
| `Q6_Powershell_7116.png`               | Q6       | Elevated PowerShell spawned by `fodhelper.exe` establishing registry persistence            |
| `Q7_Mikizat_github_tool.png`           | Q7       | PowerShell downloading Mimikatz from GitHub (`gentilkiwi/mimikatz`)                         |
| `Q8_Login_itadmin_hash.png`            | Q8       | Mimikatz Pass-the-Hash (`sekurlsa::pth`) using `itadmin` NTLM hash                          |
| `Q9_Access_IT_file.png`                | Q9       | Enumerating remote SMB share and reading `IT_Automation.ps1` on `WKSTN-1327`                |
| `Q10_Alan_leaked_password.png`         | Q10      | Lateral movement via `Invoke-Command` using `allan.smith` credentials                       |
| `Q11_Process_name_wsmprovhost.png`     | Q11      | WinRM provider host (`wsmprovhost.exe`) executing remote commands on `WKSTN-1327`           |
| `Q12_Admin_compromise_ntlm.png`        | Q12      | Mimikatz Pass-the-Hash on `WKSTN-1327` using Domain `administrator` NTLM hash               |
| `Q13_Dump_dcsync_admin.png`            | Q13      | Mimikatz DCSync attack dumping `administrator` hash from Domain Controller                  |
| `Q13_Dump_backupda_account.png`        | Q13      | Mimikatz DCSync attack dumping `backupda` account hash from Domain Controller               |
| `Q14_Download_ransomware_link.png`     | Q14      | Remote PowerShell downloading `ransomboogey.exe` onto `WKSTN-0051`                          |
