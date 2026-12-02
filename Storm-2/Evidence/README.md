# Evidence Directory — Storm 2 Investigation

This folder contains screenshots supporting the **Storm 2** spearphishing, VBA macro analysis, and Volatility 3 memory forensics investigation.

## Screenshot Index

| File                                        | Question | Description                                                                 |
|---------------------------------------------|----------|-----------------------------------------------------------------------------|
| `Q1_Artefacts.png`                          | Q1       | Overview of investigation artefacts                                         |
| `Q1_Phishing_email.png`                     | Q1       | Phishing email targeting Maxine Beck                                        |
| `Q1_Grep_get_sender_email.png`              | Q1       | `grep -i` extracting sender email (`westaylor23@outlook.com`)               |
| `Q2_Grep_get_vicim_email.png`               | Q2       | `grep -i` extracting victim email                                           |
| `Q4_Md5_hash_malicious_document.png`        | Q4       | `md5sum` output for `Resume_WesleyTaylor.doc`                               |
| `Q5_Olevba_get_url.png`                     | Q5       | `olevba` macro analysis revealing Stage 2 URL (`update.png`)                |
| `Q6_Vol_find_update.png`                    | Q6       | Volatility `windows.psscan \| grep update` finding `updater.exe`            |
| `Q6_Vol_find_parent_ps_update.png`          | Q6/Q8/Q9 | Volatility `windows.pstree` showing `WINWORD.EXE` → `wscript.exe` → `updater.exe` |
| `Q7_Full_path_stage2_payload.png`           | Q7       | `olevba` macro line showing `C:\ProgramData\update.js`                      |
| `Q10_Strings_get_url_download_binary.png`   | Q10      | `strings \| grep boogeymanisback` revealing Stage 3 `update.exe` URL        |
| `Q11_PID_updater_exe.png`                   | Q11/Q13  | Volatility `windows.netscan \| grep updater` showing PID `6216` & C2 IP/Port |
| `Q12_Dlllist_file_path.png`                 | Q12      | Volatility `windows.dlllist` showing `C:\Windows\Tasks\updater.exe`         |
| `Q14_Full_path_attachment.png`              | Q14      | Volatility `windows.filescan` showing Outlook `INetCache` attachment path   |
| `Q15_Strings_schedule_task.png`             | Q15      | `strings \| grep -i schtask` revealing `Updater` scheduled task persistence |
