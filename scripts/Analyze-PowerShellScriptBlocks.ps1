[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LogPath,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [long[]]$RecordIDs,
    [string[]]$WatchCommands = @('Add-MpPreference','Set-MpPreference','Remove-MpPreference','Get-MpPreference','New-Service','Set-Service','Start-Service','Stop-Service','Get-Service','sc.exe','msiexec.exe')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Forensics.psm1') -Force
$Events = @(Get-OfflineEvents $LogPath | Where-Object {
    $_.Id -eq 4104 -and $_.ProviderName -eq 'Microsoft-Windows-PowerShell' -and
    (-not $RecordIDs -or $_.RecordId -in $RecordIDs)
})
$Fragments = @(foreach ($Event in $Events) {
    $Fields = Get-EventFields ($Event.ToXml())
    [PSCustomObject]@{
        BlockID = [string]$Fields['ScriptBlockId']
        Number = [int]$Fields['MessageNumber']; Total = [int]$Fields['MessageTotal']
        Text = [string]$Fields['ScriptBlockText']
    }
})
$Groups = @($Fragments | Group-Object BlockID)
$Complete = 0; $Incomplete = 0; $ParserErrors = 0
$References = @(foreach ($Group in $Groups) {
    $Totals = @($Group.Group.Total | Sort-Object -Unique)
    $ByNumber = @($Group.Group | Group-Object Number)
    $Conflict = $false
    foreach ($Part in $ByNumber) {
        # Case-sensitive comparisons preserve script text rather than ignoring conflicts.
        $Unique = @($Part.Group.Text | Sort-Object -CaseSensitive -Unique)
        if ($Unique.Count -ne 1) { $Conflict = $true }
    }
    $Parts = @($Group.Group | Sort-Object Number -Unique)
    if (-not $Group.Name -or $Conflict -or $Totals.Count -ne 1 -or $Totals[0] -lt 1 -or
        $Parts.Count -ne $Totals[0] -or $Parts[0].Number -ne 1 -or $Parts[-1].Number -ne $Totals[0]) {
        $Incomplete++; continue
    }
    $Complete++
    $Source = ($Parts | ForEach-Object { $_.Text }) -join ''
    $Tokens = $null; $Errors = $null
    $AST = [System.Management.Automation.Language.Parser]::ParseInput($Source,[ref]$Tokens,[ref]$Errors)
    if ($Errors.Count -gt 0) { $ParserErrors++; continue }
    foreach ($Command in $AST.FindAll({
        param($Node)
        $Node -is [System.Management.Automation.Language.CommandAst]
    },$true)) {
        $Name = $Command.GetCommandName()
        if (-not $Name) { continue }
        $Name = ($Name -split '\\')[-1]
        if ($Name -notin $WatchCommands) { continue }
        $Params = @($Command.CommandElements | Where-Object {
            $_ -is [System.Management.Automation.Language.CommandParameterAst]
        } | ForEach-Object { $_.ParameterName } | Where-Object {
            $_ -in @('ExclusionPath','ExclusionProcess','ExclusionExtension')
        })
        [PSCustomObject]@{ Command = $Name; Parameter = $Params -join '; ' }
    }
})
$Summary = @([PSCustomObject]@{
    EventRecords = $Events.Count; UniqueBlocks = $Groups.Count; CompleteBlocks = $Complete
    IncompleteBlocks = $Incomplete; ParserErrors = $ParserErrors; SelectedReferences = $References.Count
})
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
Export-AnalysisCsv $Summary $OutputDirectory "Script-Block-Summary-$Stamp.csv"
Export-AnalysisCsv $References $OutputDirectory "Script-Block-References-$Stamp.csv"
$Summary
