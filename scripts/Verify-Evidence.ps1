[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ManifestPath,
    [Parameter(Mandatory)][string]$AcquiredDirectory,
    [Parameter(Mandatory)][string]$WorkingDirectory,
    [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Manifest = @(Import-Csv -LiteralPath $ManifestPath)
if ($Manifest.Count -eq 0) { throw 'Manifest is empty.' }
$Seen = @{}
$Results = @(
    foreach ($Row in $Manifest) {
        $Name = [string]$Row.EvidenceFile
        $Hash = [string]$Row.OriginalSHA256
        if (-not $Name -or [IO.Path]::GetFileName($Name) -ne $Name -or
            [IO.Path]::GetExtension($Name) -ne '.evtx' -or $Seen.ContainsKey($Name)) {
            throw 'Manifest has an invalid or duplicate evidence filename.'
        }
        if ($Hash -notmatch '^[a-fA-F0-9]{64}$') { throw "Invalid SHA-256: $Name" }
        $Seen[$Name] = $true
        $Original = (Get-FileHash -LiteralPath (Join-Path $AcquiredDirectory $Name) -Algorithm SHA256).Hash
        $Working = (Get-FileHash -LiteralPath (Join-Path $WorkingDirectory $Name) -Algorithm SHA256).Hash
        $Status = 'FAIL'
        if ($Original -eq $Hash -and $Working -eq $Hash) { $Status = 'PASS' }
        [PSCustomObject]@{
            EvidenceFile = $Name; ExpectedSHA256 = $Hash
            OriginalSHA256 = $Original; WorkingSHA256 = $Working
            Status = $Status; VerifiedUTC = (Get-Date).ToUniversalTime().ToString('o')
        }
    }
)
if ($OutputDirectory) {
    Export-AnalysisCsv $Results $OutputDirectory ("Integrity-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
}
$Results
if (@($Results | Where-Object Status -ne 'PASS').Count -gt 0) { throw 'Evidence integrity mismatch.' }
