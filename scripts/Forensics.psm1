# Shared analysis functions. No functions execute recovered content.
Set-StrictMode -Version 2.0

function Get-EventFields {
    param([Parameter(Mandatory)][string]$XmlText)
    $Xml = [xml]$XmlText
    $Fields = @{}
    foreach ($Element in $Xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
        $Name = $Element.GetAttribute('Name')
        if ($Name) { $Fields[$Name] = $Element.InnerText }
    }
    return $Fields
}

function Get-OfflineEvents {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing log: $Path" }
    if ([IO.Path]::GetExtension($Path) -ne '.evtx') { throw 'Expected an EVTX file.' }
    # Fail closed on read errors, including empty files; do not silently count them as zero.
    Get-WinEvent -Path $Path -Oldest -ErrorAction Stop
}

function Get-UtcString {
    param($Date)
    if ($null -ne $Date) { return $Date.ToUniversalTime().ToString('o') }
    return ''
}

function Get-EventProfile {
    param([string]$EvidenceFile, [AllowEmptyCollection()][object[]]$Events)
    $Dates = @($Events | Where-Object { $null -ne $_.TimeCreated } |
        ForEach-Object { $_.TimeCreated.ToUniversalTime() } | Sort-Object)
    $First = ''; $Last = ''
    if ($Dates.Count -gt 0) {
        $First = $Dates[0].ToString('o')
        $Last = $Dates[-1].ToString('o')
    }
    [PSCustomObject]@{
        EvidenceFile = $EvidenceFile
        EventCount = $Events.Count
        EarliestUTC = $First
        LatestUTC = $Last
        MissingTimes = $Events.Count - $Dates.Count
    }
}

function Get-EventFrequencies {
    param([string]$EvidenceFile, [AllowEmptyCollection()][object[]]$Events)
    foreach ($Group in ($Events | Group-Object ProviderName, Id)) {
        [PSCustomObject]@{
            EvidenceFile = $EvidenceFile
            Provider = $Group.Group[0].ProviderName
            EventID = $Group.Group[0].Id
            Count = $Group.Count
        }
    }
}

function Get-AuthenticationSummary {
    param([AllowEmptyCollection()][object[]]$Events)
    $Labels = [ordered]@{
        '4624' = 'Successful logon'
        '4625' = 'Failed logon'
        '4634' = 'Logoff'
        '4647' = 'User-initiated logoff'
        '4648' = 'Explicit credential usage'
        '4672' = 'Special privileges assigned'
    }
    foreach ($Key in $Labels.Keys) {
        $ID = [int]$Key
        $Matched = @($Events | Where-Object {
            $_.ProviderName -eq 'Microsoft-Windows-Security-Auditing' -and $_.Id -eq $ID
        })
        [PSCustomObject]@{ EventID = $ID; Description = $Labels[$Key]; Count = $Matched.Count }
    }
}

function Get-FailedLogonTimeline {
    param([AllowEmptyCollection()][object[]]$Events)
    $Accounts = @{}
    $Failed = @($Events | Where-Object {
        $_.ProviderName -eq 'Microsoft-Windows-Security-Auditing' -and $_.Id -eq 4625
    } | Sort-Object TimeCreated, RecordId)
    foreach ($Event in $Failed) {
        $Fields = Get-EventFields -XmlText ($Event.ToXml())
        $AccountLabel = 'Unknown'
        if ($Fields['TargetUserName'] -and $Fields['TargetUserName'] -ne '-') {
            $Key = '{0}\{1}' -f $Fields['TargetDomainName'], $Fields['TargetUserName']
            if (-not $Accounts.ContainsKey($Key)) {
                $Accounts[$Key] = 'Account-{0:D2}' -f ($Accounts.Count + 1)
            }
            $AccountLabel = $Accounts[$Key]
        }
        [PSCustomObject]@{
            TimeUTC = (Get-UtcString $Event.TimeCreated)
            RecordID = $Event.RecordId
            Account = $AccountLabel
            LogonType = $Fields['LogonType']
            Status = $Fields['Status']
            SubStatus = $Fields['SubStatus']
        }
    }
}

function Get-ClockDeltaSeconds {
    param([AllowEmptyString()][string]$Previous, [AllowEmptyString()][string]$New)
    $Before = [DateTimeOffset]::MinValue; $After = [DateTimeOffset]::MinValue
    $Style = [Globalization.DateTimeStyles]::AssumeUniversal
    $Culture = [Globalization.CultureInfo]::InvariantCulture
    if ([DateTimeOffset]::TryParse($Previous, $Culture, $Style, [ref]$Before) -and
        [DateTimeOffset]::TryParse($New, $Culture, $Style, [ref]$After)) {
        return [math]::Round(($After - $Before).TotalSeconds, 3)
    }
    return $null
}

function Get-DefenderClassification {
    param([AllowEmptyString()][string]$Old, [AllowEmptyString()][string]$New)
    $Keys = ('{0} {1}' -f (($Old -split '=', 2)[0].Trim()), (($New -split '=', 2)[0].Trim()))
    $Category = 'Other configuration'; $Setting = ''; $Scope = ''
    if (-not $Old -and -not $New) { $Category = 'Unparsed configuration' }
    elseif ($Keys -match 'DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableScriptScanning|DisableOnAccessProtection|DisableAntiSpyware|DisableAntiVirus') {
        $Category = 'Protection-disable setting'; $Setting = $Matches[0]
    }
    elseif ($Keys -match '\\Exclusions(?:\\|\s|$)') {
        $Category = 'Exclusion configuration'; $Scope = 'Other or undetermined'
        if ($Keys -match '\\Exclusions\\(Paths|Processes|Extensions|IpAddresses)(?:\\|\s|$)') { $Scope = $Matches[1] }
    }
    elseif ($Keys -match 'TamperProtection') { $Category = 'Tamper protection' }
    elseif ($Keys -match 'Signature|SecurityIntelligence|DefinitionUpdate') { $Category = 'Signature or update setting' }
    elseif ($Keys -match 'IsServiceRunning') { $Category = 'Service state' }
    [PSCustomObject]@{ Category = $Category; Setting = $Setting; Scope = $Scope }
}

function Get-ProductIndicators {
    param([AllowEmptyString()][string]$Content, [string[]]$Keywords)
    foreach ($Keyword in $Keywords) {
        if ($Keyword -and $Content -match ('\b' + [regex]::Escape($Keyword) + '\b')) { $Keyword }
    }
}

function Export-AnalysisCsv {
    param([AllowEmptyCollection()][object[]]$Rows, [string]$OutputDirectory, [string]$Filename)
    if ([IO.Path]::GetFileName($Filename) -ne $Filename) { throw 'Filename must be a basename.' }
    if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop | Out-Null
    }
    $Path = Join-Path $OutputDirectory $Filename
    if (Test-Path -LiteralPath $Path) { throw "Refusing to overwrite: $Path" }
    if ($Rows.Count -eq 0) { return }
    $Rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -NoClobber -ErrorAction Stop
    Write-Host "Report: $Path"
}

Export-ModuleMember -Function Get-EventFields,Get-OfflineEvents,Get-UtcString,Get-EventProfile,Get-EventFrequencies,Get-AuthenticationSummary,Get-FailedLogonTimeline,Get-ClockDeltaSeconds,Get-DefenderClassification,Get-ProductIndicators,Export-AnalysisCsv
