[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LogPath,
    [Parameter(Mandatory)][datetimeoffset]$StartUTC,
    [Parameter(Mandatory)][datetimeoffset]$EndUTC,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string[]]$Keywords = @('AccessData','Forensic Toolkit','FTK','Exterro','CodeMeter','WIBU','Bonjour')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
if ($EndUTC -le $StartUTC) { throw 'Invalid window.' }
$Results = @(foreach ($Event in (Get-OfflineEvents $LogPath)) {
    if ($null -eq $Event.TimeCreated) { continue }
    $UTC = $Event.TimeCreated.ToUniversalTime()
    if ($UTC -lt $StartUTC.UtcDateTime -or $UTC -ge $EndUTC.UtcDateTime) { continue }
    $Xml = [xml]$Event.ToXml()
    $Data = @($Xml.SelectNodes("//*[local-name()='EventData' or local-name()='UserData']") | ForEach-Object { $_.InnerText }) -join ' '
    $Indicators = @(Get-ProductIndicators $Data $Keywords)
    if ($Indicators.Count -gt 0) {
        [PSCustomObject]@{
            TimeUTC = $UTC.ToString('o'); Provider = $Event.ProviderName
            EventID = $Event.Id; RecordID = $Event.RecordId; Indicators = $Indicators -join '; '
        }
    }
})
Export-AnalysisCsv $Results $OutputDirectory ("Installation-Indicators-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$Results
