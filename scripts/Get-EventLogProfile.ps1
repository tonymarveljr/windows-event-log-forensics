[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Files = @(Get-ChildItem -LiteralPath $EvidenceDirectory -Filter '*.evtx' -File | Sort-Object Name)
if ($Files.Count -eq 0) { throw 'No EVTX files found.' }
$Profile = @(); $Frequencies = @()
foreach ($File in $Files) {
    $Events = @(Get-OfflineEvents $File.FullName)
    $Profile += Get-EventProfile $File.Name $Events
    $Frequencies += @(Get-EventFrequencies $File.Name $Events)
}
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
Export-AnalysisCsv $Profile $OutputDirectory "Event-Log-Summary-$Stamp.csv"
Export-AnalysisCsv $Frequencies $OutputDirectory "Event-ID-Frequencies-$Stamp.csv"
$Profile
