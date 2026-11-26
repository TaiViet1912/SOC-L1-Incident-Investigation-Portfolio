# Evidence Directory — Tempest Investigation

This folder contains screenshots and supporting evidence for the Tempest incident investigation.

## Folder Structure

| Subfolder                    | Contents                                                                 |
|------------------------------|--------------------------------------------------------------------------|
| `01_preparation/`            | EvtxECmd convertion commands, Get-FileHash output, SysmonView XML export |
| `02_initial_access/`         | EID 15 (Zone.Identifier), WINWORD PID 496, EID 22 DNS, EID 1 msdt.exe, CyberChef Base64 decode |
| `03_stage2_execution/`       | EID 11 payload path, Timeline Explorer startup command, first.exe hash, EID 22 C2 DNS, EID 3 port 80 |
| `04_malicious_traffic/`      | Wireshark HTTP filter results, Brim query C2 traffic, CyberChef encoding decode |
| `05_discovery/`              | Brim sorted C2 commands, automation.ps1 password decode, port enumeration, ch.exe Chisel execution, wsmprovhost.exe |
| `06_privilege_escalation/`   | spf.exe download (Timeline Explorer), VirusTotal PrintSpoofer result, spf.exe -c final.exe command |
| `07_actions_on_objective/`   | EID 4720 (shion/shuna creation), EID 4732 (shion → Admins), failed net user commands, sc.exe TempestUpdate2 |

## Naming Convention


```
<question_number>_<brief_description>.png: Mark follow the order of questions
Pre_<brief_description>.png: Processing some jobs before begin the investigation
```

- `Pre_Convert into sysmon_xml.png`
- `Pre_Convert sysmon_evtx to sysmon_csv.png`
- `Pre_Convert windows_evtx to windows_csv.png`
- `Pre_Hash values of sysmon_windows_capture.png`
- `Q1_EID15_malicious_doc_download.png`
- `Q1_VirusTotal_verify_hash.png`
- `Q2_EID15_WinWord.png`
- `Q3_EID22_malicious_domain.png`
- `Q4_Cyberchef_decode_command.png`
- `Q4_EID1_base64_encoded_command.png`
- `Q4_illustrate_target_command.png`
- `Q5_Search_infomation_payload.png`
- `Q6_EID11_update_zip_path.png`
- `Q7_TimeLine_Explorer_get_command.png`
- `Q8_Hash_value_first_exe.png`
- `Q9_EID3_destination_port.png`
- `Q9_EID22_malicious_ip_domain.png`
- `Q10_Wireshark_url_embedded.png`
- `Q11_Confirm_base64_encoded.png`
- `Q11_Encoding_attacker_used.png`
- `Q12_Brim_encoded_command.png`
- `Q12_Uncover_password.png`
- `Q13_Enumeration_port.png`
- `Q14_Download_ch_exe.png`
- `Q14_Hash_value_ch_exe.png`
- `Q14_Reverse_sock_command.png`
- `Q14_Virustotal_context_ch_exe.png`
- `Q15_EID1_authenticate_service.png`
- `Q15_Search_context_wsmprovhost.png`
- `Q16_Hash_value_spf_exe.png`
- `Q16_Tool_privilege_escalation.png`
- `Q17_Virustotal_spf_printspoofer.png`
- `Q18_Exploit_privilege.png`
- `Q19_C2_another_port.png`
- `Q19_File_established_c2.png`
- `Q20_EID4720_new_user_shion.png`
- `Q20_EID4720_new_user_shuna.png`
- `Q21_Base64_encoded_port_8080.png`
- `Q21_Confirm_more_failed_create.png`
- `Q21_First_failed_create_shion.png`
- `Q21_First_failed_create_shuna.png`
- `Q21_Second_failed_create_shion.png`
- `Q21_Second_failed_create_shuna.png`
- `Q21_Success_create_shion.png`
- `Q21_Success_create_shuna.png`
- `Q22_Add_admin_group.png`
- `Q23_EID4720_sid_shion.png`
- `Q23_EID4732_sid_same_confirm.png`
- `Q24_Persistence_command.png`