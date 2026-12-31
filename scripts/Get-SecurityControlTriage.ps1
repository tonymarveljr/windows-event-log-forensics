[CmdletBinding()]
param([Parameter(Mandatory)][string]$FrequencyCsv,[Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Frequencies = @(Import-Csv -LiteralPath $FrequencyCsv)
if ($Frequencies.Count -eq 0) { throw 'Frequency CSV is empty.' }
# Exact filename/provider/ID combination prevents counts from unrelated providers.
$Rules = @(
    '01_Security.evtx|Microsoft-Windows-Eventlog|1102|Security log cleared'
    '01_Security.evtx|Microsoft-Windows-Security-Auditing|4719|Audit policy changed'
    '01_Security.evtx|Microsoft-Windows-Security-Auditing|4907|Object auditing settings changed'
    '02_System.evtx|Microsoft-Windows-Eventlog|104|Event log cleared'
    '02_System.evtx|Service Control Manager|7040|Service startup type changed'
    '02_System.evtx|Service Control Manager|7045|Service installed'
    '04_Defender.evtx|Microsoft-Windows-Windows Defender|1116|Detection'
    '04_Defender.evtx|Microsoft-Windows-Windows Defender|1117|Protection action'
    '04_Defender.evtx|Microsoft-Windows-Windows Defender|1118|Protection action failed'
    '04_Defender.evtx|Microsoft-Windows-Windows Defender|1119|Critical protection action error'
    '04_Defender.evtx|Microsoft-Windows-Windows Defender|5001|Real-time protection disabled'
    '04_Defender.evtx|Microsoft-Windows-Windows Defender|5007|Configuration changed'
    '04_Defender.evtx|Microsoft-Windows-Windows Defender|5013|Tamper protection blocked change'
    '06_PowerShell.evtx|Microsoft-Windows-PowerShell|4104|Script block logging'
)
$Results = @(foreach ($Rule in $Rules) {
    $P = $Rule -split '\|'
    $Present = @($Frequencies | Where-Object { $_.EvidenceFile -eq $P[0] })
    $Count = $null; $Status = 'Source file absent'
    if ($Present.Count -gt 0) {
        $Count = 0; $Status = 'Screened'
        foreach ($Row in ($Present | Where-Object { $_.Provider -eq $P[1] -and $_.EventID -eq $P[2] })) {
            $Count += [int]$Row.Count
        }
    }
    [PSCustomObject]@{
        EvidenceFile = $P[0]; Provider = $P[1]; EventID = [int]$P[2]
        Description = $P[3]; Count = $Count; Status = $Status
    }
})
Export-AnalysisCsv $Results $OutputDirectory ("Security-Control-Triage-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$Results
