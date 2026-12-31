[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LogPath,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string[]]$ProductKeywords = @('AccessData','Exterro','Forensic Toolkit','FTK','FTKImager','CodeMeter','WIBU','Bonjour')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Changes = @(Get-OfflineEvents $LogPath | Where-Object {
    $_.Id -eq 5007 -and $_.ProviderName -eq 'Microsoft-Windows-Windows Defender'
})
$Results = @(foreach ($Event in $Changes) {
    $Fields = Get-EventFields ($Event.ToXml())
    $Old = [string]$Fields['Old Value']; $New = [string]$Fields['New Value']
    if (-not $Old) { $Old = [string]$Fields['OldValue'] }
    if (-not $New) { $New = [string]$Fields['NewValue'] }
    $Class = Get-DefenderClassification $Old $New
    $Indicators = @()
    if ($Class.Category -eq 'Exclusion configuration') {
        $Indicators = @(Get-ProductIndicators "$Old $New" $ProductKeywords)
    }
    $OldState = ''; $NewState = ''
    if ($Class.Category -in @('Service state','Tamper protection','Protection-disable setting')) {
        if ($Old -match '=\s*(0x[0-9a-fA-F]{1,8}|\d{1,10})\s*$') { $OldState = $Matches[1] }
        if ($New -match '=\s*(0x[0-9a-fA-F]{1,8}|\d{1,10})\s*$') { $NewState = $Matches[1] }
    }
    [PSCustomObject]@{
        TimeUTC = (Get-UtcString $Event.TimeCreated); RecordID = $Event.RecordId
        Category = $Class.Category; Setting = $Class.Setting; Scope = $Class.Scope
        ProductIndicators = $Indicators -join '; '; OldState = $OldState; NewState = $NewState
    }
})
Export-AnalysisCsv $Results $OutputDirectory ("Defender-Configuration-Analysis-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$Results | Group-Object Category | Select-Object Name,Count
