# Investigation report

## Scope and provenance

The analyst collected six Windows VM event logs on November 29, 2026, for a university cybersecurity investigation, and re-examined them on December 31, 2026. The original capture window spans October 15 through November 29. The acquired files, earlier evidence manifest, custody documentation, and subsequent analysis reports are retained privately. The original case directory was not located during re-examination; six acquired VM logs remained in the evidence vault. Host evidence was excluded.

This report is based on terminal results supplied by the analyst, including native event counts, provider-specific screening, XML field extraction, and hash verification. Raw EVTX files have not been publicly distributed or independently reviewed by the packaging environment. The regenerated reusable scripts in this repository implement the methods; they are not asserted to be byte-identical to the original interactive commands.

## Evidence integrity

For all six VM logs, the recomputed SHA-256 digest matched the original manifest. Reconstructed working copies also matched their acquired counterparts. At closeout, all six acquired files and all six working copies still matched the original manifest. Sixteen private analysis artifacts were inventoried with SHA-256 digests.

| Source | Events |
|---|---:|
| Security | 21,771 |
| System | 2,887 |
| Application | 1,127 |
| Defender | 632 |
| Firewall | 836 |
| PowerShell | 495 |
| Total | 27,748 |

Hash matching demonstrates consistency with the preserved manifest, not acquisition authenticity or chain-of-custody completeness by itself.

## Finding 1: Failed authentication patterns

Security recorded 1,270 Event 4624 records, 12 Event 4625 records, 66 Event 4648 records, and 1,205 Event 4672 records. The latter is special privilege assignment, not a count of unique users or sessions. Eleven Type 2 failures involved the same pseudonymous target account and returned status `0xC000006D`, substatus `0xC000006A`. One Type 5 failure targeted another identifier and returned status `0xC00000DC`. Two Type 2 failures were about 8.3 seconds apart. These observations do not establish brute force, unauthorized access, or the identity of a person.

## Finding 2: Clock rollback and timeline reliability

Two failed-logon records appeared out of chronological order: the larger Security Record ID 19659 had an earlier reported timestamp than Record ID 19171. Security 4616 (Record 19404) and Kernel-General 1 (System Record 1079) each described the same clock rollback of 7,098.645 seconds. This accounts for the observed sequence discrepancy. There were 14 Security clock-change records and 21 System clock-change records across the case. They are records, not necessarily 35 distinct adjustments. No motive or initiating cause was established; no global timestamp correction was attempted.

## Finding 3: Targeted security-control triage

No selected Defender detection (1116), remediation (1117–1119), real-time-protection-disabled (5001), or tamper-block event (5013) was observed. No Security 1102, System 104, or Security 4719 matching the selected providers was observed. The screen identified 17,084 object auditing settings changes (4907), 162 service start-type changes (7040), 25 service installations (7045), 513 Defender configuration changes (5007), and 426 PowerShell script block events (4104). Absence of the selected indicators does not establish absence of compromise, prevention bypass, logging gaps, or other evidence.

Defender 5007 classification returned 485 other configurations, 12 service-state records, 10 exclusion records, four signature/update settings, and two tamper protection records. None matched the selected protection-disable setting names. The 12 service-state values changed from 0x0 to 0x1; the two tamper-setting values changed from 0x0 to 0x1 and 0x0 to 0x5. No interpretation of undocumented tamper values was assigned. Classification is keyword based.

## Finding 4: FTK installation hypothesis

A focused 30-minute window on November 13 contained 375 events across the six sources. Public milestones use elapsed seconds from the window start instead of exact clock times. Four System 7045 service-installation records identified CodeMeter Runtime Server, CmWebAdmin, Bonjour Service, and AccessData Driver 10. Application MsiInstaller 11707 records identified successful CodeMeter, Bonjour, and Exterro FTK installations (Records 925, 937, 941). Application 1033 records provided additional CodeMeter and FTK indicators (926, 942).

Defender records 579–588 described one path exclusion-related event and nine process exclusion-related events in a roughly 3.3-millisecond span. All ten contained both AccessData and FTK indicators. The old/new exclusion values were not publicly retained; whether the exclusions were added, removed, or refreshed is unproven.

Within the same window, 77 selected PowerShell Event 4104 records reconstructed into 24 complete script blocks with no parser errors. Static AST inspection returned zero direct references to a small selected list of Defender and service-management commands. The recovered scripts were not executed. This does not exclude indirect execution or commands not selected. The recorded service authentication failure followed the exclusion events by about 8 minutes 10 seconds; a causal connection was not established.

**Assessment:** the installation and product references are strongly corroborated. The Defender activity is consistent with FTK-associated installation/configuration, not necessarily initiated by the installer. Authorization and binary authenticity remain unverified. The targeted analysis did not establish malicious activity.

## References

- Microsoft Learn, [Event 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625).
- Microsoft, [NTSTATUS values](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55).
- Microsoft Learn, [Event 4616](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4616).
- Microsoft Learn, [Secure Time Seeding recommendations](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/sts-recommendations-for-windows-server).
- Microsoft Learn, [Defender antivirus event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).
- Microsoft Learn, [Advanced audit policy configuration](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration).
- Microsoft Learn, [Event 1102](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102).
- Microsoft Learn, [Windows Installer event logging](https://learn.microsoft.com/en-us/windows/win32/msi/event-logging).
- Exterro, [FTK 7.4.2 user guide, chapter 40](https://www.exterro.com/uploads/documents/FTK_7.4.2_UG.pdf#page=541) (documents CodeMeter installation with the FTK suite; does not establish the case's FTK version).
- Apple, [Bonjour FAQ](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/NetServices/Articles/faq.html).
