$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Scripts = Join-Path $Root 'scripts'
Import-Module (Join-Path $Scripts 'Forensics.psm1') -Force
$script:Passed = 0

function Assert-Equal {
    param($Actual,$Expected,[string]$Name)
    if ($Actual -ne $Expected) { throw "$Name failed: expected '$Expected', observed '$Actual'." }
    $script:Passed++
    Write-Host "PASS: $Name" -ForegroundColor Green
}

# Parse every script without running the forensic entry points.
foreach ($File in (Get-ChildItem -LiteralPath $Scripts -File)) {
    $Tokens = $null; $Errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($File.FullName,[ref]$Tokens,[ref]$Errors)
    Assert-Equal $Errors.Count 0 ("Parse " + $File.Name)
}

# Explicitly synthetic events; no acquired case data.
$FixtureXml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>
<Data Name="TargetUserName">synthetic-user</Data><Data Name="TargetDomainName">LAB</Data>
<Data Name="LogonType">2</Data><Data Name="Status">0xc000006d</Data><Data Name="SubStatus">0xc000006a</Data>
</EventData></Event>
'@
$Fields = Get-EventFields $FixtureXml
Assert-Equal $Fields['LogonType'] '2' 'XML named field'
Assert-Equal $Fields['Status'] '0xc000006d' 'XML status'
Assert-Equal $Fields.ContainsKey('Nonexistent') $false 'Missing field'

$Fixture = @(
    [PSCustomObject]@{ Id=4625; ProviderName='Microsoft-Windows-Security-Auditing'; RecordId=1; TimeCreated=[datetime]'2026-01-01T12:00:00Z'; XmlText=$FixtureXml }
    [PSCustomObject]@{ Id=4624; ProviderName='Microsoft-Windows-Security-Auditing'; RecordId=2; TimeCreated=[datetime]'2026-01-01T12:00:10Z'; XmlText=$FixtureXml }
    [PSCustomObject]@{ Id=4625; ProviderName='unrelated-provider'; RecordId=3; TimeCreated=$null; XmlText=$FixtureXml }
    [PSCustomObject]@{ Id=4625; ProviderName='Microsoft-Windows-Security-Auditing'; RecordId=4; TimeCreated=[datetime]'2026-01-01T12:01:00Z'; XmlText=$FixtureXml }
)
foreach ($Event in $Fixture) { $Event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.XmlText } }
$Profile = Get-EventProfile 'synthetic.evtx' $Fixture
Assert-Equal $Profile.EventCount 4 'Profile count'
Assert-Equal $Profile.MissingTimes 1 'Missing timestamps counted'
$Frequency = @(Get-EventFrequencies 'synthetic.evtx' $Fixture)
Assert-Equal ($Frequency | Measure-Object Count -Sum).Sum 4 'Frequency conservation'
Assert-Equal $Frequency.Count 3 'Provider and event ID partition'
$Auth = @(Get-AuthenticationSummary $Fixture)
Assert-Equal ($Auth | Where-Object EventID -eq 4625).Count 2 'Provider-specific failure count'
Assert-Equal ($Auth | Where-Object EventID -eq 4624).Description 'Successful logon' 'String-key labels'
Assert-Equal ($Auth | Where-Object EventID -eq 4672).Count 0 'Absent selected event count'
$Timeline = @(Get-FailedLogonTimeline $Fixture)
Assert-Equal $Timeline.Count 2 'Failed logon timeline'
Assert-Equal $Timeline[0].Account 'Account-01' 'Pseudonym generated'
Assert-Equal $Timeline[1].Account $Timeline[0].Account 'Repeat target groups consistently'
Assert-Equal ($Timeline[0].PSObject.Properties.Name -contains 'TargetUserName') $false 'No raw target name field'
Assert-Equal (Get-ClockDeltaSeconds '2026-01-01T12:10:00Z' '2026-01-01T12:00:00Z') -600 'Backward clock change'
Assert-Equal (Get-ClockDeltaSeconds 'invalid' '2026-01-01T12:00:00Z') $null 'Invalid clock value'
$Class = Get-DefenderClassification 'Default\IsServiceRunning = 0x0' 'HKLM\IsServiceRunning = 0x1'
Assert-Equal $Class.Category 'Service state' 'Defender service state classification'
$Class = Get-DefenderClassification '' 'HKLM\SOFTWARE\Defender\Exclusions\Processes\example.exe = 0x0'
Assert-Equal $Class.Category 'Exclusion configuration' 'Defender exclusion category'
Assert-Equal $Class.Scope 'Processes' 'Defender exclusion scope'
$Class = Get-DefenderClassification '' ''
Assert-Equal $Class.Category 'Unparsed configuration' 'Missing configuration fields'
$Indicators = @(Get-ProductIndicators 'Example FTK; AccessData; FTKOther' @('FTK','AccessData','Other'))
Assert-Equal $Indicators.Count 2 'Product matching uses boundaries'
Assert-Equal (@(Get-ProductIndicators 'FTKOther' @('FTK')).Count) 0 'No substring false positive'

# Integrity verifier test uses deliberately synthetic byte files with EVTX
# extensions. These exercise hashing only, not actual event parsing.
$Temp = Join-Path ([IO.Path]::GetTempPath()) ('forensic-test-' + [guid]::NewGuid())
try {
    $Acquired = Join-Path $Temp 'acquired'; $Working = Join-Path $Temp 'working'
    New-Item -ItemType Directory -Path $Acquired,$Working -Force | Out-Null
    $A = Join-Path $Acquired 'synthetic.evtx'; $W = Join-Path $Working 'synthetic.evtx'
    [IO.File]::WriteAllText($A, 'synthetic bytes, not an event log')
    Copy-Item -LiteralPath $A -Destination $W
    $Hash = (Get-FileHash -LiteralPath $A -Algorithm SHA256).Hash
    $Manifest = Join-Path $Temp 'manifest.csv'
    [PSCustomObject]@{EvidenceFile='synthetic.evtx';OriginalSHA256=$Hash} |
        Export-Csv -LiteralPath $Manifest -NoTypeInformation
    $Result = @(& (Join-Path $Scripts 'Verify-Evidence.ps1') -ManifestPath $Manifest -AcquiredDirectory $Acquired -WorkingDirectory $Working)
    Assert-Equal $Result[0].Status 'PASS' 'Matching synthetic evidence'
    [IO.File]::AppendAllText($W, 'modified')
    $Rejected = $false
    try { $null = & (Join-Path $Scripts 'Verify-Evidence.ps1') -ManifestPath $Manifest -AcquiredDirectory $Acquired -WorkingDirectory $Working }
    catch { $Rejected = $_.Exception.Message -match 'integrity mismatch' }
    Assert-Equal $Rejected $true 'Altered working copy rejected'
}
finally {
    if (Test-Path -LiteralPath $Temp) { Remove-Item -LiteralPath $Temp -Recurse -Force }
}
Write-Host "All $script:Passed checks passed." -ForegroundColor Green
