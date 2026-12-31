# Reproduction guide

## Requirements

Windows PowerShell 5.1 (or compatible Windows PowerShell host), permission to read authorized offline EVTX copies, and sufficient disk space. Python 3 is optional for the public data checks. No additional PowerShell modules are required. Run from the repository root.

**Do not analyze live logs or execute recovered script blocks with these instructions.** Review the source before using it. Set your own directories; the paths below are illustrative. Output folders must be outside the repository and evidence directories. The filename patterns reflect this case; if other source names are used, review the provider-specific triage rules.

## 1. Prepare and verify

A private acquisition manifest must contain `EvidenceFile` (basename) and `OriginalSHA256` (64 hexadecimal characters). Optional acquisition/working paths, sizes and verification dates are ignored by the reusable verifier. The script checks both acquired and working copies. It does not create or modify EVTX files.

```powershell
$Acquired = 'D:\Case\Acquired'
$Working = 'D:\Case\Working'
$Manifest = 'D:\Case\Documentation\Evidence-Manifest.csv'
$Out = 'D:\Case\Analysis'

.\scripts\Verify-Evidence.ps1 -ManifestPath $Manifest -AcquiredDirectory $Acquired -WorkingDirectory $Working -OutputDirectory $Out
```

## 2. Profile and triage

```powershell
.\scripts\Get-EventLogProfile.ps1 -EvidenceDirectory $Working -OutputDirectory $Out

# Set this to the actual frequency report from the preceding run.
$Freq = 'D:\Case\Analysis\Event-ID-Frequencies-YYYYMMDD-HHMMSS-fff.csv'
.\scripts\Get-SecurityControlTriage.ps1 -FrequencyCsv $Freq -OutputDirectory $Out

.\scripts\Analyze-Authentication.ps1 -LogPath (Join-Path $Working '01_Security.evtx') -OutputDirectory $Out

.\scripts\Analyze-ClockChanges.ps1 -SecurityLog (Join-Path $Working '01_Security.evtx') -SystemLog (Join-Path $Working '02_System.evtx') -OutputDirectory $Out

.\scripts\Analyze-Defender.ps1 -LogPath (Join-Path $Working '04_Defender.evtx') -OutputDirectory $Out
```

## 3. Correlate a bounded window

Set an explicit UTC start and exclusive end from your case notes. The example is a hypothetical window, not a disclosure of the original window's exact timestamps.

```powershell
$Start = [DateTimeOffset]::Parse('2026-01-01T12:00:00Z')
$End = $Start.AddMinutes(30)
.\scripts\Invoke-EventCorrelation.ps1 -EvidenceDirectory $Working -StartUTC $Start -EndUTC $End -OutputDirectory $Out

.\scripts\Get-ServiceInstallations.ps1 -LogPath (Join-Path $Working '02_System.evtx') -RecordIDs @(2447,2448,2454,2456) -OutputDirectory $Out

.\scripts\Find-InstallationIndicators.ps1 -LogPath (Join-Path $Working '03_Application.evtx') -StartUTC $Start -EndUTC $End -OutputDirectory $Out

$IDs = @(445..487) + @(491..524)
.\scripts\Analyze-PowerShellScriptBlocks.ps1 -LogPath (Join-Path $Working '06_PowerShell.evtx') -RecordIDs $IDs -OutputDirectory $Out
```

These Record ID examples refer to the historical case and must be replaced when using another evidence set. Service names, binary basenames, custom keyword outputs, timestamps and hashes can be sensitive. Review every generated report before sharing. The XML methods retain only named fields where appropriate and the static parser does not execute content.

## 4. Verify again and document

Re-run the evidence verification after analysis; retain both results and inventory each private report by filename, size, and SHA-256. Compare event counts with the initial profile and reconcile selected details. Explicitly distinguish observed events, interpretations, hypotheses, and unknowns.

## Testing

Run the local scripts on the user's private working copies only after the Windows PowerShell test harness passes. The historical analyst executed interactive versions of these workflows successfully. The reusable repository scripts were successfully tested against the six verified Windows EVTX working copies on December 31, 2026, reproducing the documented case findings.
