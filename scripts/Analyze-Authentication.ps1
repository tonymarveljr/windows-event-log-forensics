[CmdletBinding()]
param([Parameter(Mandatory)][string]$LogPath,[Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Events = @(Get-OfflineEvents $LogPath)
$Summary = @(Get-AuthenticationSummary $Events)
$Timeline = @(Get-FailedLogonTimeline $Events)
$Patterns = @(foreach ($Group in ($Timeline | Group-Object LogonType, Status, SubStatus)) {
    [PSCustomObject]@{
        LogonType = $Group.Group[0].LogonType
        Status = $Group.Group[0].Status
        SubStatus = $Group.Group[0].SubStatus
        Count = $Group.Count
    }
})
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
Export-AnalysisCsv $Summary $OutputDirectory "Authentication-Summary-$Stamp.csv"
Export-AnalysisCsv $Patterns $OutputDirectory "Failed-Logon-Patterns-$Stamp.csv"
Export-AnalysisCsv $Timeline $OutputDirectory "Failed-Authentication-Timeline-$Stamp.csv"
$Summary
