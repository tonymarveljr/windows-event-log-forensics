[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LogPath,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [long[]]$RecordIDs
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Results = @(foreach ($Event in (Get-OfflineEvents $LogPath)) {
    if ($Event.Id -ne 7045 -or $Event.ProviderName -ne 'Service Control Manager') { continue }
    if ($RecordIDs -and $Event.RecordId -notin $RecordIDs) { continue }
    $Fields = Get-EventFields ($Event.ToXml())
    $Image = [string]$Fields['ImagePath']
    $Binary = 'Undetermined'
    if ($Image -match '(?i)^\s*"?(.+?\.(?:exe|sys|dll))(?:"|\s|$)') { $Binary = ($Matches[1] -split '[\\/]')[-1] }
    [PSCustomObject]@{
        TimeUTC = (Get-UtcString $Event.TimeCreated); RecordID = $Event.RecordId
        ServiceName = $Fields['ServiceName']; Binary = $Binary
        ServiceType = $Fields['ServiceType']; StartType = $Fields['StartType']
    }
})
Export-AnalysisCsv $Results $OutputDirectory ("Service-Installations-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$Results
