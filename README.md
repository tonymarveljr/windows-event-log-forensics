# Windows Event Log Forensics and Incident Triage

**Tony Marvel Jr.** | Cybersecurity B.S. candidate | Windows forensics, incident triage, and IT support

A documented re-examination of preserved Windows virtual-machine event logs collected during university cybersecurity coursework. This repository demonstrates how an analyst can preserve evidence, identify investigative leads, correlate multiple event sources, and validate a plausible explanation without overstating the findings.

## Case at a glance

| Result | Count |
|---|---:|
| EVTX evidence sets verified before and after analysis | 6 / 6 |
| Recorded events cataloged | 27,748 |
| Recorded failed logons | 12 |
| Correlated clock rollback | 7,098.645 seconds |
| Events in a focused 30-minute window | 375 |
| PowerShell records examined in that window | 77 |
| Complete script blocks reconstructed | 24 |
| Defender exclusion events referencing AccessData and FTK | 10 / 10 |

**Primary finding:** MSI installation records and service events corroborated the installation of Exterro FTK, CodeMeter, and Bonjour. Ten tightly clustered Microsoft Defender exclusion records referenced AccessData and FTK. The evidence strongly supports an association with the FTK installation; the specific initiating process, authorization, and exact exclusion-state changes were not established.

**Secondary finding:** Independent Security and System records documented a backward clock adjustment of 1 hour, 58 minutes, and 18.645 seconds. This explains the observed ordering discrepancy between two Security records.

The targeted indicators did not establish malicious activity. This is not a finding that the system was uncompromised.

## Repository contents

- [Investigation report](docs/investigation-report.md): findings, evidence references, and confidence.
- [Methodology and commands](docs/methodology.md): reproduce the workflow on authorized offline EVTX copies.
- [Evidence handling](docs/evidence-handling.md): original vs working evidence and public-data controls.
- [Limitations](docs/limitations.md): scope, uncertainties, and testing status.
- [Sanitized data](data/sanitized/README.md): curated extracts and aggregate observations from the analyst's verified terminal output.
- [PowerShell analysis scripts](scripts/): profiling, integrity checks, authentication, clock changes, Defender, services, installation indicators, static script-block analysis, and timeline reconstruction.
- [Tests](tests/): dependency-free PowerShell tests and Python dataset consistency checks.

## Run the tests

The public datasets are independent of proprietary evidence. Python 3 is sufficient to validate the aggregate data:

```text
python -m unittest discover -s tests -p "test_*.py" -v
```

On Windows, open PowerShell 5.1 or later in the repository directory and run the test harness after reviewing its source and applying your organization's script execution policy:

```powershell
.\tests\Run-Tests.ps1
```

The CI workflow is included for future execution on GitHub Actions. It runs the Python tests and Windows PowerShell tests separately. Local validation completed on December 31, 2026: 16 Python dataset tests, 35 Windows PowerShell checks, and 16 end-to-end integration checks passed. See [Validation results](docs/validation.md). The initial [GitHub Actions workflow](https://github.com/tonymarveljr/windows-event-log-forensics/actions/runs/53024113007) passed both validation jobs.

## Analyze your own evidence

Use only authorized offline copies. Keep the evidence directory and analysis output outside the repository.

```powershell
.\scripts\Get-EventLogProfile.ps1 -EvidenceDirectory "D:\Case\Working" -OutputDirectory "D:\Case\Analysis"
```

See the methodology for the full sequence, manifest schema, and example arguments. The repository intentionally contains no EVTX files. The scripts never execute recovered PowerShell content and do not modify acquired event logs.

## Skills demonstrated

Windows endpoint event analysis, SHA-256 verification, PowerShell, XML parsing, event provider filtering, temporal correlation, static AST analysis, investigative documentation, privacy-aware reporting, and test-driven reproducibility.

## License and data

MIT covers the original code and documentation in this repository. The historical event logs, third-party software, and university course materials are not included or licensed by this repository. The published datasets are selective, sanitized transcriptions of observations, not original event log exports. Product names are used for identification only.
