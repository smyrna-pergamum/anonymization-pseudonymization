#requires -Version 5.1
<#
.SYNOPSIS
  Pseudonymizes or anonymizes collected incident logs locally and writes a
  protected mapping list (re-identification table) to a separate vault.

.DESCRIPTION
  Two passes:
    1. Discovery (detect only): learns identifiers (users, hosts, names ...)
       from structured fields in ALL files, so they can also be replaced in
       free text and file names everywhere (pass 2).
    2. Transform: writes pseudonymized copies to -OutputPath.

  Pseudonyms are keyed HMAC-SHA256 tokens (key in the vault). Same key =
  same pseudonyms across batches. Mode 'anonymize' uses a throw-away key and
  writes no key and no mapping.

  Console output contains only counts and file ids - never original values.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-LogAnonymization.ps1 `
     -InputPath C:\IR\case42\raw -OutputPath C:\IR\case42\pseudonymized `
     -VaultPath C:\IR\case42\vault -ConfigPath C:\IR\case42\vault\config.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$VaultPath,
    [string]$ConfigPath,
    [ValidateSet('pseudonymize', 'anonymize')][string]$Mode,
    [switch]$NoDiscoveryPass,
    [switch]$AllowSyncedFolder,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LogAnon.Common.ps1')

$cfg = Get-LAConfig $ConfigPath
if ($Mode) { $cfg['Mode'] = $Mode }
$mode = $cfg.Mode
$allowSync = $AllowSyncedFolder -or -not $cfg.BlockSyncedFolders

# ---------------------------------------------------------------- path checks
if (-not (Test-Path -LiteralPath $InputPath)) { throw "InputPath not found: $InputPath" }
$inFull  = Resolve-LAFullPath $InputPath
$outFull = [System.IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $outFull) { $outFull = Resolve-LAFullPath $outFull }
Assert-LALocalPath $inFull 'InputPath' -Allow:$allowSync
Assert-LALocalPath $outFull 'OutputPath' -Allow:$allowSync
if ($outFull.StartsWith($inFull.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or $outFull -eq $inFull) { throw 'OutputPath must not be inside InputPath.' }
if ($inFull.StartsWith($outFull.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'InputPath must not be inside OutputPath.' }

$vaultFull = $null
if ($mode -eq 'pseudonymize') {
    if (-not $VaultPath) { throw 'Mode pseudonymize needs -VaultPath (separate, access-restricted folder for key + mapping).' }
    $vaultFull = [System.IO.Path]::GetFullPath($VaultPath)
    Assert-LALocalPath $vaultFull 'VaultPath' -Allow:$allowSync
    if ($vaultFull.StartsWith($outFull.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or $vaultFull -eq $outFull) { throw 'VaultPath must not be inside OutputPath (the mapping must never travel with the shared data).' }
    if (-not (Test-Path -LiteralPath $vaultFull)) {
        New-Item -ItemType Directory -Path $vaultFull | Out-Null
        Protect-LADirectory $vaultFull
    }
}

if (Test-Path -LiteralPath $outFull) {
    if (@(Get-ChildItem -LiteralPath $outFull -Force).Count -gt 0 -and -not $Force) { throw 'OutputPath is not empty. Use an empty folder or -Force.' }
} else {
    New-Item -ItemType Directory -Path $outFull | Out-Null
    $outFull = Resolve-LAFullPath $outFull
}

# ---------------------------------------------------------------- key
$runId = (Get-Date).ToString('yyyyMMdd-HHmmss')
if ($mode -eq 'pseudonymize') {
    $keyFile = Join-Path $vaultFull 'pseudonymization.key'
    if (Test-Path -LiteralPath $keyFile) {
        $key = [Convert]::FromBase64String((Get-Content -LiteralPath $keyFile -Raw).Trim())
        $keyState = 'existing key reused'
    } else {
        $key = New-LARandomBytes 32
        [System.IO.File]::WriteAllText($keyFile, [Convert]::ToBase64String($key))
        $keyState = 'new key created'
    }
} else {
    $key = New-LARandomBytes 32       # never written anywhere
    $keyState = 'ephemeral key (discarded after run)'
}
$fp = Get-LAKeyFingerprint $key

# ---------------------------------------------------------------- files
$files = Get-LAInputFiles $inFull
$i = 0
foreach ($f in $files) { $i++; $f | Add-Member -NotePropertyName Id -NotePropertyValue ('F{0:D4}' -f $i) }
Write-Host ("[anonymization-pseudonymization] mode={0} files={1} key={2} ({3})" -f $mode, $files.Count, $fp, $keyState)

# ---------------------------------------------------------------- pass 1: discovery
$known = @{}; $sweepOk = $null
$extraSweep = Import-LAKnownIdentifiers $cfg.KnownIdentifiersFile
if (-not $NoDiscoveryPass) {
    Write-Host '[pass 1/2] discovery (detect only, nothing written)'
    Initialize-LAState -Config $cfg -Key $key -DetectOnly
    foreach ($f in $files) {
        if ($f.Skip) { continue }
        $script:LA.CurrentFile = $f.Id
        [void](Convert-LALine ([System.IO.Path]::GetFileNameWithoutExtension($f.Rel)))
        try { [void](Invoke-LAProcessFile -Path $f.FullName -Writer $null) } catch { Write-Warning "$($f.Id): discovery failed - $($_.Exception.Message)" }
    }
    $known = $script:LA.Detected
    $sweepOk = $script:LA.SweepOk
}

# ---------------------------------------------------------------- pass 2: transform
Initialize-LAState -Config $cfg -Key $key
$st = $script:LA
$st.Known = $known
if ($known.ContainsKey('IPV4')) { foreach ($ip in $known['IPV4']) { $o = $ip.Split('.'); if ($o.Count -eq 4) { [void]$st.KnownNets.Add("$($o[0]).$($o[1]).$($o[2])") } } }

# seed with earlier mappings made with the same key (consistency across batches)
$seeded = 0
if ($mode -eq 'pseudonymize') {
    foreach ($mf in (Get-ChildItem -LiteralPath $vaultFull -Filter 'mapping-*.csv' -File -ErrorAction SilentlyContinue)) {
        foreach ($row in (Import-Csv -LiteralPath $mf.FullName -Encoding UTF8)) {
            if ($row.KeyFingerprint -ne $fp) { continue }
            $n = Get-LANorm $row.EntityType $row.Original
            $k = "$($row.EntityType)|$n"
            if (-not $st.Map.ContainsKey($k)) {
                $st.Map[$k] = [pscustomobject]@{ EntityType = $row.EntityType; Original = $row.Original; Pseudonym = $row.Pseudonym; Occurrences = 0; FirstSeenFileId = $row.FirstSeenFileId }
                $st.Rev["$($row.EntityType)|$($row.Pseudonym)"] = $n
                $seeded++
            }
        }
    }
}

# free-text sweep: identifiers learned in pass 1 + known identifiers list
$sweepEntries = New-Object System.Collections.Generic.List[object]
foreach ($t in @('USER', 'HOST', 'PERSON', 'DIRNAME')) {
    if (-not $known.ContainsKey($t)) { continue }
    foreach ($v in $known[$t]) { if ($null -eq $sweepOk -or $sweepOk.Contains("$t|$v")) { $sweepEntries.Add(@{ Type = $t; Value = $v }) } }
}
foreach ($e in $extraSweep) { $sweepEntries.Add($e) }
$sweepCount = Set-LASweep $sweepEntries 'transform'
Write-Host "[pass 2/2] transform (free-text sweep terms: $sweepCount, seeded mappings: $seeded)"

$fileRows = New-Object System.Collections.Generic.List[object]
$usedOut = New-LASet @()
foreach ($f in $files) {
    $row = [ordered]@{ FileId = $f.Id; OutputFile = ''; Status = ''; Note = ''; Encoding = ''; LinesIn = 0; LinesOut = 0; Replacements = 0; Categories = '' }
    if ($f.Skip) {
        $row.Status = 'skipped'; $row.Note = $f.Skip
        $fileRows.Add([pscustomobject]$row); Write-Host "  $($f.Id) skipped ($($f.Skip))"; continue
    }
    $st.CurrentFile = $f.Id
    $st.FileStats = @{}

    # output path: every path segment is run through the engine too (file names often contain user/host names)
    $segs = $f.Rel -split '[\\/]'
    $newSegs = for ($s = 0; $s -lt $segs.Count; $s++) {
        $seg = $segs[$s]
        if ($s -eq $segs.Count - 1) {
            $ext = [System.IO.Path]::GetExtension($seg); $base = [System.IO.Path]::GetFileNameWithoutExtension($seg)
            if ($ext -ieq '.gz') { $ext = [System.IO.Path]::GetExtension($base); $base = [System.IO.Path]::GetFileNameWithoutExtension($base); if (-not $ext) { $ext = '.log' } }
            if ($ext -ieq '.evtx') { $ext = '.evtx.xml' }
            (Convert-LALine $base) + $ext
        } else { Convert-LALine $seg }
    }
    $rel = ($newSegs | ForEach-Object { $_ -replace '[<>:"|?*]', '_' }) -join [System.IO.Path]::DirectorySeparatorChar
    $outFile = Join-Path $outFull $rel
    $n = 1
    while ($usedOut.Contains($outFile) -or (Test-Path -LiteralPath $outFile)) { $outFile = Join-Path $outFull ($rel + ".dup$n"); $n++ }
    [void]$usedOut.Add($outFile)
    $dir = Split-Path -Parent $outFile
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }

    $w = New-Object System.IO.StreamWriter($outFile, $false, (New-Object System.Text.UTF8Encoding($false)))
    $w.NewLine = "`n"
    try {
        $res = Invoke-LAProcessFile -Path $f.FullName -Writer $w
    } catch {
        $res = @{ Status = 'error'; LinesIn = 0; LinesOut = 0; Encoding = ''; Errors = 1 }
        $row.Note = $_.Exception.Message -replace [regex]::Escape($inFull), '<input>'
    } finally { $w.Dispose() }

    if ($res.Status -eq 'skipped-binary') { Remove-Item -LiteralPath $outFile -Force; $row.Note = 'binary / unknown encoding' }
    elseif ($res.Status -eq 'error') { Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue }
    else { $row.OutputFile = $outFile.Substring($outFull.Length).TrimStart('\', '/') }
    if ($res.Errors -gt 0 -and $res.Status -ne 'error') { $row.Note = "$($res.Errors) unreadable records skipped" }
    $row.Status = $res.Status; $row.Encoding = $res.Encoding; $row.LinesIn = $res.LinesIn; $row.LinesOut = $res.LinesOut
    $row.Replacements = ($st.FileStats.Values | Measure-Object -Sum).Sum
    if ($null -eq $row.Replacements) { $row.Replacements = 0 }
    $row.Categories = (($st.FileStats.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ')
    $fileRows.Add([pscustomobject]$row)
    Write-Host ("  {0} {1}: {2} lines, {3} replacements" -f $f.Id, $res.Status, $res.LinesIn, $row.Replacements)
}

# ---------------------------------------------------------------- mapping + manifest (vault only)
$entries = @($st.Map.Values | Where-Object { $_.Occurrences -gt 0 } | Sort-Object EntityType, Original)
if ($mode -eq 'pseudonymize') {
    $mapFile = Join-Path $vaultFull "mapping-$runId.csv"
    $entries | Select-Object EntityType, Original, Pseudonym, Occurrences, FirstSeenFileId,
        @{ n = 'KeyFingerprint'; e = { $fp } }, @{ n = 'RunId'; e = { $runId } } |
        Export-Csv -LiteralPath $mapFile -NoTypeInformation -Encoding UTF8
    $files | Select-Object Id, Rel, @{ n = 'OutputFile'; e = { $id = $_.Id; ($fileRows | Where-Object { $_.FileId -eq $id }).OutputFile } }, Size, Skip |
        Export-Csv -LiteralPath (Join-Path $vaultFull "files-$runId.csv") -NoTypeInformation -Encoding UTF8
    $manifest = [ordered]@{
        tool = "anonymization-pseudonymization $script:LA_Version"; runId = $runId; mode = $mode
        startedBy = "$env:USERDOMAIN\$env:USERNAME"; computer = $env:COMPUTERNAME
        inputPath = $inFull; outputPath = $outFull; keyFingerprint = $fp; keyState = $keyState
        files = $files.Count; mappingEntries = $entries.Count; config = $cfg
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $vaultFull "run-$runId.json") -Encoding UTF8
}

# ---------------------------------------------------------------- report (goes with the output; no personal data)
$totals = $st.Stats
$catInfo = Get-LACategoryInfo
$typeCounts = @{}
foreach ($e in $entries) { if ($typeCounts.ContainsKey($e.EntityType)) { $typeCounts[$e.EntityType]++ } else { $typeCounts[$e.EntityType] = 1 } }

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine('# Log anonymization report')
[void]$md.AppendLine('')
[void]$md.AppendLine("- Run: $runId  |  Tool: anonymization-pseudonymization $script:LA_Version  |  Mode: **$mode**")
[void]$md.AppendLine("- Key fingerprint: $fp ($keyState)")
[void]$md.AppendLine("- Files: $($files.Count) (processed: $(@($fileRows | Where-Object { $_.Status -in 'ok','sampled' }).Count), skipped: $(@($fileRows | Where-Object { $_.Status -notin 'ok','sampled' }).Count))")
[void]$md.AppendLine("- Discovery pass: $(-not $NoDiscoveryPass)  |  Free-text sweep terms: $sweepCount  |  Internal domains configured: $(@($cfg.InternalDomains).Count)  |  IOC IPs kept: $(@($cfg.KeepIPs).Count + @($cfg.KeepCIDRs).Count)")
[void]$md.AppendLine("- Settings: PreserveSubnet24=$($cfg.PreserveSubnet24), ExternalDomains=$($cfg.ExternalDomains), MailSubject=$($cfg.MailSubject), EmlBody=$($cfg.EmlBody), TimeShiftDays=$($cfg.TimeShiftDays)")
[void]$md.AppendLine('')
if ($mode -eq 'pseudonymize') {
    [void]$md.AppendLine('> Pseudonymized data is still **personal data** (GDPR Art. 4(5), Recital 26). The mapping and key are stored separately and are not part of this dataset.')
} else {
    [void]$md.AppendLine('> No key or mapping was kept. Records stay linkable to each other (same token = same entity), so check the re-identification risk before treating this data as anonymous.')
}
[void]$md.AppendLine('')
[void]$md.AppendLine('## Replacements by category')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Category | Occurrences | Distinct values | Class | Method |')
[void]$md.AppendLine('|---|---:|---:|---|---|')
foreach ($k in ($totals.Keys | Sort-Object)) {
    $info = $catInfo[$k]; if (-not $info) { $info = @('', '') }
    $dist = $typeCounts[$k]; if (-not $dist) { $dist = '' }
    [void]$md.AppendLine("| $k | $($totals[$k]) | $dist | $($info[0]) | $($info[1]) |")
}
[void]$md.AppendLine('')
[void]$md.AppendLine('## Files')
[void]$md.AppendLine('')
[void]$md.AppendLine('| File | Output | Status | Encoding | Lines in | Lines out | Replacements | Note |')
[void]$md.AppendLine('|---|---|---|---|---:|---:|---:|---|')
foreach ($r in $fileRows) { [void]$md.AppendLine("| $($r.FileId) | $($r.OutputFile) | $($r.Status) | $($r.Encoding) | $($r.LinesIn) | $($r.LinesOut) | $($r.Replacements) | $($r.Note) |") }
[void]$md.AppendLine('')
[void]$md.AppendLine('Lines out can be lower than lines in where private-key blocks or e-mail bodies were collapsed into one redaction marker.')
[System.IO.File]::WriteAllText((Join-Path $outFull '_anonymization-report.md'), $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))
[ordered]@{ runId = $runId; mode = $mode; keyFingerprint = $fp; totals = $totals; files = $fileRows } |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $outFull '_anonymization-report.json') -Encoding UTF8

[Array]::Clear($key, 0, $key.Length)
$st.Hmac.Dispose()

Write-Host ''
Write-Host '[done] category totals:'
foreach ($k in ($totals.Keys | Sort-Object)) { Write-Host ("  {0,-14} {1}" -f $k, $totals[$k]) }
Write-Host "Report : $(Join-Path $outFull '_anonymization-report.md')"
if ($mode -eq 'pseudonymize') { Write-Host "Mapping: $mapFile  (vault - keep separate, encrypt with Protect-LAMapping.ps1)" }
