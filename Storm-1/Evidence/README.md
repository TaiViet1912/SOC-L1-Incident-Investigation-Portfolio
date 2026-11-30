# Evidence Directory — Storm 1 Investigation

This folder contains all screenshots and supporting evidence for the Storm 1 incident investigation, organised by investigation phase.

## Folder Structure

| Subfolder               | Contents                                                                            |
|-------------------------|-------------------------------------------------------------------------------------|
| `01_email_analysis/`    | Phishing email sender, plaintext raw view, ZIP extraction, lnkparse output, DKIM header, Base64 decode of attachment |
| `02_endpoint_security/` | PowerShell log structure (nano), jq parsing, C2 domain discovery, Seatbelt download, directory traversal (cd trail), sq3.exe access, exfiltrated file identification, hex encoding |
| `03_network_traffic/`   | TShark/Wireshark C2 server header, POST method filter, TCP stream reconstruction, plum.sqlite follow, CyberChef master password decode, Python hex-to-binary script, KeePass open, credit card evidence |

## Screenshot Index

### 01 — Email Analysis

| File                              | Question | Description                                              |
|-----------------------------------|----------|----------------------------------------------------------|
| `Q1_Sender_phishing_email.png`    | Q1       | Thunderbird showing phishing sender address              |
| `Q1_Plaintext_email.png`          | Q1       | Raw plaintext view of `dump.eml` via `cat`               |
| `Q1_Extract_zip_file.png`         | Q1 / Q3  | Extracting `Invoice.zip` with password                   |
| `Q1_After_extracted.png`          | Q3       | Contents of archive — `Invoice_20230103.lnk`             |
| `Q2_Dkim_signature_third_party.png`| Q2      | DKIM-Signature header revealing Elastic Email            |
| `Q3_File_Invoice_zip.png`         | Q3       | Base64 attachment block in raw email body                |
| `Q3_Decode_base64_string.png`     | Q3       | CyberChef Base64 decode of ZIP attachment                |
| `Q4_Command_argument_field.png`   | Q4       | lnkparse3 output showing encoded payload in Command Line Arguments |

### 02 — Endpoint Security

| File                                              | Question | Description                                              |
|---------------------------------------------------|----------|----------------------------------------------------------|
| `Q5_powershell_log_nano.png`                      | Q5       | nano preview of `powershell.json` structure              |
| `Q5_jq_parse_log.png`                             | Q5       | jq filter: `{Timestamp, ScriptBlockText}` output         |
| `Q5_first_C2_domain.png`                          | Q5       | First C2/file hosting domain in ScriptBlockText          |
| `Q5_Second_c2_domain.png`                         | Q5       | Second C2 domain in ScriptBlockText                      |
| `Q6_Enumeration_tool_download.png`                | Q6       | PowerShell command downloading Seatbelt                  |
| `Q6_External_searched_tool.png`                   | Q6       | External research confirming Seatbelt                    |
| `Q7_17_10_31_cd_C.png`                            | Q7       | cd C:\ at 17:10:31                                       |
| `Q7_17_10_41_cd_users.png`                        | Q7       | cd Users at 17:10:41                                     |
| `Q7_17_10_47_cd_jwestcott.png`                    | Q7       | cd j.westcott at 17:10:47                                |
| `Q7_17_13_53_cd_music.png`                        | Q7       | cd Music at 17:13:53                                     |
| `Q7_17_19_06_ls_document_protected_data.png`      | Q7       | ls listing protected_data.kdbx at 17:19:06               |
| `Q7_17_21_51_cd_back_into_jwestcott_and_into_appdata.png` | Q7 | cd AppData at 17:21:51                            |
| `Q7_17_22_45_cd_back_into_jwestcott.png`          | Q7       | cd back to j.westcott at 17:22:45                        |
| `Q7_17_23_38_download_sq3_exe.png`                | Q7       | Download of sq3.exe at 17:23:38                          |
| `Q7_17_25_38_executed_sq3.png`                    | Q7       | Execution of sq3.exe at 17:25:38                         |
| `Q7_Attacker_move_folder.png`                     | Q7       | Summary view of attacker's folder traversal              |
| `Q9_Exfiltrated_file.png`                         | Q9       | PowerShell command staging protected_data.kdbx           |
| `Q10_Hex_encoded_to_exfiltrate.png`               | Q10      | Hex encoding of .kdbx binary content                     |
| `Q11_Important_malicious_command.png`             | Q11      | Key nslookup exfiltration command                        |
| `Q11_full_command_exfiltrate_and_tool_used.png`   | Q11      | Full exfiltration command chain                          |

### 03 — Network Traffic Analysis

| File                                  | Question | Description                                              |
|---------------------------------------|----------|----------------------------------------------------------|
| `Q12_software_host_payload.png`       | Q12      | TShark output showing Python HTTP Server header          |
| `Q13_Filter_post_method.png`          | Q13      | Wireshark filter: `http.request.method == POST`          |
| `Q13_Follow_malicious_ip.png`         | Q13      | Following TCP stream to malicious IP                     |
| `Q13_Follow_tcp_stream_plum_sqlite.png`| Q13     | Following TCP stream containing plum.sqlite access       |
| `Q13_Tcp_stream_plum_sqlite.png`      | Q13      | TCP stream contents — plum.sqlite query output           |
| `Q13_Wireshark_sq3_exe.png`           | Q13      | Wireshark view of sq3.exe related traffic                |
| `Q13_Cyberchef_decode_master_key.png` | Q13      | CyberChef decode revealing KeePass master password       |
| `Q14_Python_script.png`               | Q14      | Python hex-to-binary reconstruction script               |
| `Q14_Keepass_open_kdbx_file.png`      | Q14      | KeePass opening reconstructed .kdbx file                 |
| `Q14_Account_number.png`              | Q14      | Credit card number revealed in KeePass database          |

## Naming Convention

For any additional screenshots, use the format:

```
Q<number>_<brief_description>.png
```
