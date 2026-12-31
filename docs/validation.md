# Validation Results

Validation date: December 31, 2026.

## Test Results

| Test category | Passed | Failed |
|---|---:|---:|
| Python dataset consistency | 16 | 0 |
| Windows PowerShell | 35 | 0 |
| End-to-end integration | 16 | 0 |
| Total | 67 | 0 |

## Integration Results

- Initial evidence integrity: 6 evidence sets verified.
- Event log profiling: 27,748 events.
- Service installations: 25.
- Defender configuration changes: 513.
- Failed authentication events: 12.
- Clock-change records: 35.
- Corroborating clock rollback records: 2.
- Corroborated FTK exclusion events: 10.
- Cross-log correlation window: 375 events.
- Correlated service installations: 4.
- Installation indicator records: 5.
- PowerShell script block records: 77.
- Complete script blocks: 24.
- Script block parser errors: 0.
- Selected command references: 0.
- Final evidence integrity: 6 evidence sets verified.

The integration tests executed on Windows PowerShell 5.1 using
authorized forensic working copies.

Private validation reports are retained separately from this
public repository.

GitHub Actions run #1 passed both the Windows PowerShell and Python dataset validation jobs for commit 78c8c2e.