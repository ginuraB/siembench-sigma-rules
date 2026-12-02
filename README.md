# SIEMBench Sigma rules for Windows Event IDs

50 vendor-agnostic [Sigma](https://sigmahq.io) detection rules for the Windows Security, System,
PowerShell, Defender and Sysmon events documented at **[SIEMBench](https://siembench.com)**, plus JSON exports of the
reference data behind the site.

Each rule links back to its event page on [siembench.com](https://siembench.com), which explains every
field, the benign causes, the attacker techniques and the triage steps, with matching Splunk SPL, Microsoft Sentinel
KQL and PowerShell queries.

## Validation

All 50 rules are validated with [pySigma](https://github.com/SigmaHQ/pySigma) before each release:

- every rule parses and every `condition` resolves with no errors;
- every rule converts to a Splunk search with `pysigma-backend-splunk`;
- every `id` is a unique UUID v4 that never changes between releases, so you can track rules across updates.

The rules use `service:` log sources with explicit `EventID` values (for example `service: sysmon` with
`EventID: 1`), rather than generic categories such as `process_creation`, so each rule maps to exactly one
event and its field names match the event XML.

## Layout

| Path | Contents |
| --- | --- |
| [`sigma/`](sigma) | 50 Sigma rules, one per event (21 high, 14 medium, 12 low, 3 informational) |
| [`data/event-ids.json`](data/event-ids.json) | 50 Event IDs: title, channel, category, MITRE ATT&CK techniques, page URL and Sigma rule |
| [`data/windows-substatus-codes.json`](data/windows-substatus-codes.json) | 13 Event ID 4625 Status and SubStatus codes with page URLs |
| [`data/kerberos-error-codes.json`](data/kerberos-error-codes.json) | 14 Kerberos error codes for Event IDs 4768, 4769 and 4771 with page URLs |

## Using the rules

Convert a rule with [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```sh
pip install sigma-cli
sigma plugin install splunk
sigma convert -t splunk --without-pipeline sigma/windows_4625_failed_logon.yml
```

Rules are `status: experimental`. Several of them select events that only matter in volume, such as password
sprays or service-ticket fan-out: the `falsepositives` section of those rules gives the threshold to apply in your
SIEM, and their `level` is `low` or `informational` until you add it. Tune the filters to your environment
before alerting on them.

## Rules

| Event | Rule | Level | Service | File |
| --- | --- | --- | --- | --- |
| [Event ID 104](https://siembench.com/event-ids/104) | Windows Event Log Cleared | high | `system` | [windows_104_event_log_cleared_system.yml](sigma/windows_104_event_log_cleared_system.yml) |
| [Event ID 1102](https://siembench.com/event-ids/1102) | Security Event Log Cleared | high | `security` | [windows_1102_security_log_cleared.yml](sigma/windows_1102_security_log_cleared.yml) |
| [Event ID 1116](https://siembench.com/event-ids/1116) | Defender Detected a Hacktool, Behavior, AMSI or Network Share Threat | high | `windefend` | [windows_1116_defender_malware_detected.yml](sigma/windows_1116_defender_malware_detected.yml) |
| [Event ID 4103](https://siembench.com/event-ids/4103) | PowerShell Module Logging of Download, Defender Tampering or Remoting Cmdlets | medium | `powershell` | [windows_4103_powershell_module_logging.yml](sigma/windows_4103_powershell_module_logging.yml) |
| [Event ID 4104](https://siembench.com/event-ids/4104) | PowerShell Script Block With AMSI Bypass, Shellcode or Download Cradle | high | `powershell` | [windows_4104_powershell_script_block_logging.yml](sigma/windows_4104_powershell_script_block_logging.yml) |
| [Event ID 4624](https://siembench.com/event-ids/4624) | Logon With New Credentials Through seclogo (Overpass the Hash) | high | `security` | [windows_4624_successful_logon.yml](sigma/windows_4624_successful_logon.yml) |
| [Event ID 4625](https://siembench.com/event-ids/4625) | Failed Network or Remote Desktop Logon | low | `security` | [windows_4625_failed_logon.yml](sigma/windows_4625_failed_logon.yml) |
| [Event ID 4634](https://siembench.com/event-ids/4634) | Network Logoff by a User Account | informational | `security` | [windows_4634_account_logoff.yml](sigma/windows_4634_account_logoff.yml) |
| [Event ID 4647](https://siembench.com/event-ids/4647) | User-Initiated Logoff | informational | `security` | [windows_4647_user_initiated_logoff.yml](sigma/windows_4647_user_initiated_logoff.yml) |
| [Event ID 4648](https://siembench.com/event-ids/4648) | Explicit Credentials Used for Another Account on a Remote Server | medium | `security` | [windows_4648_explicit_credential_logon.yml](sigma/windows_4648_explicit_credential_logon.yml) |
| [Event ID 4662](https://siembench.com/event-ids/4662) | Directory Replication Rights Used by a Non-Computer Account (DCSync) | high | `security` | [windows_4662_directory_object_operation.yml](sigma/windows_4662_directory_object_operation.yml) |
| [Event ID 4663](https://siembench.com/event-ids/4663) | LSASS Process Memory Read Through Object Access Auditing | high | `security` | [windows_4663_object_access_attempt.yml](sigma/windows_4663_object_access_attempt.yml) |
| [Event ID 4672](https://siembench.com/event-ids/4672) | Debug or Act-As-OS Privilege Assigned to a User Account | medium | `security` | [windows_4672_special_privileges_assigned.yml](sigma/windows_4672_special_privileges_assigned.yml) |
| [Event ID 4688](https://siembench.com/event-ids/4688) | Shell or LOLBin Started by an Office Application or Server Process | high | `security` | [windows_4688_process_creation.yml](sigma/windows_4688_process_creation.yml) |
| [Event ID 4689](https://siembench.com/event-ids/4689) | Security Agent Process Exited | medium | `security` | [windows_4689_process_exit.yml](sigma/windows_4689_process_exit.yml) |
| [Event ID 4697](https://siembench.com/event-ids/4697) | Service Installed With a Shell, Script or User-Writable Path | high | `security` | [windows_4697_service_installed_security.yml](sigma/windows_4697_service_installed_security.yml) |
| [Event ID 4698](https://siembench.com/event-ids/4698) | Scheduled Task Created With a Script Host or User-Writable Path | medium | `security` | [windows_4698_scheduled_task_created.yml](sigma/windows_4698_scheduled_task_created.yml) |
| [Event ID 4699](https://siembench.com/event-ids/4699) | Scheduled Task Deleted Outside the Windows Task Folder | low | `security` | [windows_4699_scheduled_task_deleted.yml](sigma/windows_4699_scheduled_task_deleted.yml) |
| [Event ID 4702](https://siembench.com/event-ids/4702) | Scheduled Task Updated to Run a Script Host or User-Writable Path | medium | `security` | [windows_4702_scheduled_task_updated.yml](sigma/windows_4702_scheduled_task_updated.yml) |
| [Event ID 4719](https://siembench.com/event-ids/4719) | Audit Policy Success or Failure Auditing Removed | high | `security` | [windows_4719_audit_policy_changed.yml](sigma/windows_4719_audit_policy_changed.yml) |
| [Event ID 4720](https://siembench.com/event-ids/4720) | User Account Created | medium | `security` | [windows_4720_user_account_created.yml](sigma/windows_4720_user_account_created.yml) |
| [Event ID 4722](https://siembench.com/event-ids/4722) | User Account Enabled by a User | low | `security` | [windows_4722_user_account_enabled.yml](sigma/windows_4722_user_account_enabled.yml) |
| [Event ID 4723](https://siembench.com/event-ids/4723) | Password Change Attempted for Another Account | medium | `security` | [windows_4723_password_change_attempt.yml](sigma/windows_4723_password_change_attempt.yml) |
| [Event ID 4724](https://siembench.com/event-ids/4724) | Password Reset for an Admin, Service or krbtgt Account | high | `security` | [windows_4724_password_reset_attempt.yml](sigma/windows_4724_password_reset_attempt.yml) |
| [Event ID 4725](https://siembench.com/event-ids/4725) | User Account Disabled | low | `security` | [windows_4725_user_account_disabled.yml](sigma/windows_4725_user_account_disabled.yml) |
| [Event ID 4726](https://siembench.com/event-ids/4726) | User Account Deleted | low | `security` | [windows_4726_user_account_deleted.yml](sigma/windows_4726_user_account_deleted.yml) |
| [Event ID 4728](https://siembench.com/event-ids/4728) | Member Added to a Privileged Domain Group | high | `security` | [windows_4728_member_added_to_global_group.yml](sigma/windows_4728_member_added_to_global_group.yml) |
| [Event ID 4732](https://siembench.com/event-ids/4732) | Member Added to a Privileged Local or Builtin Group | high | `security` | [windows_4732_member_added_to_local_group.yml](sigma/windows_4732_member_added_to_local_group.yml) |
| [Event ID 4738](https://siembench.com/event-ids/4738) | Kerberos Pre-Authentication Disabled or Reversible Encryption Enabled | high | `security` | [windows_4738_user_account_changed.yml](sigma/windows_4738_user_account_changed.yml) |
| [Event ID 4740](https://siembench.com/event-ids/4740) | User Account Locked Out | low | `security` | [windows_4740_account_locked_out.yml](sigma/windows_4740_account_locked_out.yml) |
| [Event ID 4742](https://siembench.com/event-ids/4742) | Computer Account Changed Anonymously or by Another Account | high | `security` | [windows_4742_computer_account_changed.yml](sigma/windows_4742_computer_account_changed.yml) |
| [Event ID 4768](https://siembench.com/event-ids/4768) | Kerberos TGT Issued Without Pre-Authentication (AS-REP Roasting) | high | `security` | [windows_4768_kerberos_tgt_requested.yml](sigma/windows_4768_kerberos_tgt_requested.yml) |
| [Event ID 4769](https://siembench.com/event-ids/4769) | Kerberos Service Ticket With RC4 Encryption for a User Service Account | medium | `security` | [windows_4769_kerberos_service_ticket_requested.yml](sigma/windows_4769_kerberos_service_ticket_requested.yml) |
| [Event ID 4770](https://siembench.com/event-ids/4770) | Kerberos Ticket Renewed for a User Account | informational | `security` | [windows_4770_kerberos_ticket_renewed.yml](sigma/windows_4770_kerberos_ticket_renewed.yml) |
| [Event ID 4771](https://siembench.com/event-ids/4771) | Kerberos Pre-Authentication Failed With a Wrong Password | low | `security` | [windows_4771_kerberos_pre_authentication_failed.yml](sigma/windows_4771_kerberos_pre_authentication_failed.yml) |
| [Event ID 4776](https://siembench.com/event-ids/4776) | NTLM Credential Validation Failed | low | `security` | [windows_4776_ntlm_credential_validation.yml](sigma/windows_4776_ntlm_credential_validation.yml) |
| [Event ID 4778](https://siembench.com/event-ids/4778) | Remote Desktop Session Reconnected | low | `security` | [windows_4778_rdp_session_reconnected.yml](sigma/windows_4778_rdp_session_reconnected.yml) |
| [Event ID 4946](https://siembench.com/event-ids/4946) | Firewall Rule Added for Remote Access or a Port | medium | `security` | [windows_4946_firewall_rule_added.yml](sigma/windows_4946_firewall_rule_added.yml) |
| [Event ID 4948](https://siembench.com/event-ids/4948) | Firewall Rule Deleted | low | `security` | [windows_4948_firewall_rule_deleted.yml](sigma/windows_4948_firewall_rule_deleted.yml) |
| [Event ID 5025](https://siembench.com/event-ids/5025) | Windows Firewall Service Stopped | high | `security` | [windows_5025_windows_firewall_stopped.yml](sigma/windows_5025_windows_firewall_stopped.yml) |
| [Event ID 5140](https://siembench.com/event-ids/5140) | Administrative Share Accessed | low | `security` | [windows_5140_network_share_accessed.yml](sigma/windows_5140_network_share_accessed.yml) |
| [Event ID 5145](https://siembench.com/event-ids/5145) | Executable Written to an Admin Share or Remote Execution Pipe Opened | medium | `security` | [windows_5145_detailed_file_share_access.yml](sigma/windows_5145_detailed_file_share_access.yml) |
| [Event ID 5156](https://siembench.com/event-ids/5156) | Script Host or LOLBin Allowed to Reach a Public Address by the Windows Filtering Platform | medium | `security` | [windows_5156_wfp_connection_permitted.yml](sigma/windows_5156_wfp_connection_permitted.yml) |
| [Event ID 7040](https://siembench.com/event-ids/7040) | Start Type Changed for a Security or Recovery Service | high | `system` | [windows_7040_service_start_type_changed.yml](sigma/windows_7040_service_start_type_changed.yml) |
| [Event ID 7045](https://siembench.com/event-ids/7045) | Service Installed With a Shell, Admin Share, Temp Path or Random Name | high | `system` | [windows_7045_new_service_installed_system.yml](sigma/windows_7045_new_service_installed_system.yml) |
| [Sysmon Event ID 1](https://siembench.com/event-ids/sysmon-1) | Renamed Windows Binary Executed | high | `sysmon` | [sysmon_1_process_creation.yml](sigma/sysmon_1_process_creation.yml) |
| [Sysmon Event ID 3](https://siembench.com/event-ids/sysmon-3) | Script Host or LOLBin Network Connection to a Public Address | medium | `sysmon` | [sysmon_3_network_connection.yml](sigma/sysmon_3_network_connection.yml) |
| [Sysmon Event ID 7](https://siembench.com/event-ids/sysmon-7) | Unsigned Sideloading-Prone DLL Loaded From a User-Writable Folder | medium | `sysmon` | [sysmon_7_image_loaded.yml](sigma/sysmon_7_image_loaded.yml) |
| [Sysmon Event ID 11](https://siembench.com/event-ids/sysmon-11) | Web Shell, Startup Folder or Office-Dropped Executable File Created | high | `sysmon` | [sysmon_11_file_created.yml](sigma/sysmon_11_file_created.yml) |
| [Sysmon Event ID 22](https://siembench.com/event-ids/sysmon-22) | DNS Query With a Very Long Label | low | `sysmon` | [sysmon_22_dns_query.yml](sigma/sysmon_22_dns_query.yml) |

## Reference data

- [Windows Event ID reference](https://siembench.com/event-ids)
- [Event ID 4625 SubStatus codes](https://siembench.com/guides/windows-substatus-codes)
- [Kerberos error codes](https://siembench.com/guides/kerberos-error-codes)

MITRE ATT&CK® technique names are © The MITRE Corporation and are reproduced under the
[ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

## License

[MIT](LICENSE). Corrections and new rules are welcome: open an issue or pull request, or use the
[contact page](https://siembench.com/contact).
