[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][datetimeoffset]$StartUTC,
    [Parameter(Mandatory)][datetimeoffset]$EndUTC,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
if ($EndUTC -le $StartUTC) { throw 'End must be later than start.' }
$Files = @(Get-ChildItem -LiteralPath $EvidenceDirectory -Filter '*.evtx' -File | Sort-Object Name)
if ($Files.Count -eq 0) { throw 'No EVTX files found.' }
$Results = @(foreach ($File in $Files) {
    foreach ($Event in (Get-OfflineEvents $File.FullName)) {
        if ($null -eq $Event.TimeCreated) { continue }
        $UTC = $Event.TimeCreated.ToUniversalTime()
        if ($UTC -ge $StartUTC.UtcDateTime -and $UTC -lt $EndUTC.UtcDateTime) {
            [PSCustomObject]@{
                TimeUTC = $UTC.ToString('o'); EvidenceFile = $File.Name
                Provider = $Event.ProviderName; EventID = $Event.Id; RecordID = $Event.RecordId
            }
        }
    }
})
$Results = @($Results | Sort-Object TimeUTC, EvidenceFile, RecordID)
Export-AnalysisCsv $Results $OutputDirectory ("Cross-Log-Correlation-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$Results | Group-Object EvidenceFile | Select-Object Name,Count
