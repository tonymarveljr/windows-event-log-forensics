[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SecurityLog,
    [Parameter(Mandatory)][string]$SystemLog,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Clock = @(
    Get-OfflineEvents $SecurityLog | Where-Object {
        $_.Id -eq 4616 -and $_.ProviderName -eq 'Microsoft-Windows-Security-Auditing'
    }
    Get-OfflineEvents $SystemLog | Where-Object {
        $_.Id -eq 1 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-General'
    }
)
$Results = @(foreach ($Event in $Clock) {
    $Fields = Get-EventFields ($Event.ToXml())
    $Prior = [string]$Fields['PreviousTime']
    if (-not $Prior) { $Prior = [string]$Fields['OldTime'] }
    $New = [string]$Fields['NewTime']
    [PSCustomObject]@{
        Provider = $Event.ProviderName; EventID = $Event.Id; RecordID = $Event.RecordId
        TimeUTC = (Get-UtcString $Event.TimeCreated)
        PreviousTime = $Prior; NewTime = $New
        DeltaSeconds = (Get-ClockDeltaSeconds $Prior $New)
    }
})
Export-AnalysisCsv $Results $OutputDirectory ("Clock-Change-Analysis-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$Results
