# Limitations and confidence

- The scope is six acquired VM logs, not the analyst's physical computer, network infrastructure, all applications, or the live system.
- Event log completeness, retention, audit configuration, acquisition authenticity, original case directory contents, and omitted evidence were not independently established.
- Hashes matched the supplied preserved manifest and working copies before and after analysis. This does not prove the state of the source before capture.
- A backward clock adjustment was matched in two logs. Timestamps were not normalized across the full case. Causal sequences inferred from wall-clock time alone are unsafe.
- Authentication counts are events, not unique persons, sessions, or successful attacks. Account labels are locally assigned pseudonyms for this report only.
- Selected provider/ID rules and keyword categories have limited coverage. No recorded match is not equivalent to a clean system.
- The installation of FTK and related components is corroborated by MSI and service records. Product-name matches are not digital signature verification or evidence of an authorized installer, and no claim is made about the installer version or whether all Defender exclusions remained active.
- The PowerShell examination reconstructed selected logged fragments and performed static AST inspection; dynamic commands, alternate tools and unlogged activity were outside the selected check. A command reference, if found, would not prove execution or success.
- Firewall counts were cataloged; packet traffic, rule bodies, and connection outcomes were not reconstructed.
- The public data comprises curated, manually transcribed observations derived from the analyst's terminal outputs. It is not the set of 16 private hashed analysis artifacts and does not substitute for the raw logs.
- Local validation completed successfully: 16 Python dataset tests, 35 Windows PowerShell checks, and 16 end-to-end integration checks. The initial GitHub Actions workflow passed for commit 78c8c2e. CI uses synthetic fixtures and sanitized datasets, not private acquired EVTX files.
- No screenshots are supplied. Add only genuine, sanitized screenshots from the actual investigation after review if desired.
