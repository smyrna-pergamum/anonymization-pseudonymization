#requires -Version 5.1
<#
.SYNOPSIS
  Step 5: validates anonymized/pseudonymized output. Reports file:line:category
  of anything left over - never the value itself.

.DESCRIPTION
  Checks
   1. Detector re-scan of the output: every identifier-like value must be a
      known pseudonym (from the mapping) or in the pseudonym address space.
      Original values from the mapping           -> LEAK
      Secrets / card / IBAN / key material        -> LEAK
      Unknown identifier-like values               -> RESIDUAL (review)
   2. Literal search for every original value in the mapping (whole token,
      case-insensitive), anywhere in the output  -> LEAK
   3. Utility: line counts vs. anonymization report, JSON still parses.
   4. Linkability statistics from the mapping (distinct / single-occurrence).

  Exit code: 0 clean, 1 residuals to review, 2 leaks.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-LogAnonymization.ps1 `
     -OutputPath C:\IR\case42\pseudonymized -VaultPath C:\IR\case42\vault -ConfigPath C:\IR\case42\vault\config.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$VaultPath,
    [string]$MappingFile,
    [string]$ConfigPath,
    [string]$InputPath,          # raw logs: enables the original-value comparison (needed in anonymize mode)
    [string]$ReportPath,
    [int]$MaxFindings = 1000
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LogAnon.Common.ps1')

$cfg = Get-LAConfig $ConfigPath
$outFull = Resolve-LAFullPath $OutputPath
if (-not $ReportPath) { $ReportPath = Join-Path $outFull '_validation-report.md' }

if (-not $MappingFile -and $VaultPath) {
    $mf = Get-ChildItem -LiteralPath $VaultPath -Filter 'mapping-*.csv' -File -ErrorAction SilentlyContinue | Sort-Object Name -Descending
    if ($mf) { $MappingFile = @($mf)[0].FullName }
}

Initialize-LAState -Config $cfg -DetectOnly -RecordDetections
$st = $script:LA
$st.Counting = $true

$origSet = New-LASet @(); $pseudoSet = New-LASet @()
$mapRows = @()
$sweep = New-Object System.Collections.Generic.List[object]
if ($MappingFile) {
    $mapRows = @(Import-Csv -LiteralPath $MappingFile -Encoding UTF8)
    foreach ($r in $mapRows) {
        $origSet.Add("$($r.EntityType)|" + (Get-LANorm $r.EntityType $r.Original)) | Out-Null
        $pseudoSet.Add("$($r.EntityType)|" + (Get-LANorm $r.EntityType $r.Pseudonym)) | Out-Null
        if ($r.EntityType -in @('USER', 'HOST', 'PERSON', 'DIRNAME', 'CUSTOM', 'EMAIL', 'DOMAIN', 'SUBJECT', 'IPV4', 'IPV6', 'PHONE')) {
            $sweep.Add(@{ Type = $r.EntityType; Value = $r.Original })
        }
    }
}
foreach ($e in (Import-LAKnownIdentifiers $cfg.KnownIdentifiersFile)) { $sweep.Add($e) }

# Optional: originals re-detected from the raw input (strongest check; required for anonymize mode)
$origFromInput = $false
if ($InputPath) {
    Write-Host '[validate] reading originals from InputPath (local, detect only)'
    Initialize-LAState -Config $cfg -DetectOnly
    foreach ($f in (Get-LAInputFiles $InputPath)) {
        if ($f.Skip) { continue }
        [void](Convert-LALine ([System.IO.Path]::GetFileNameWithoutExtension($f.Rel)))
        try { [void](Invoke-LAProcessFile -Path $f.FullName -Writer $null) } catch { }
    }
    $det = $script:LA.Detected; $ok2 = $script:LA.SweepOk
    foreach ($t in $det.Keys) {
        foreach ($n in $det[$t]) {
            [void]$origSet.Add("$t|$n")
            if ($t -in @('USER', 'HOST', 'PERSON', 'DIRNAME', 'EMAIL', 'DOMAIN', 'IPV4', 'IPV6', 'PHONE') -and $ok2.Contains("$t|$n")) { $sweep.Add(@{ Type = $t; Value = $n }) }
        }
    }
    $origFromInput = $true
    Initialize-LAState -Config $cfg -DetectOnly -RecordDetections
    $st = $script:LA
}
$sweepTerms = Set-LASweep $sweep 'leakcheck'

$status = @{ LEAK = 0; RESIDUAL = 0; OK = 0 }
$byType = @{}
$findings = New-Object System.Collections.Generic.List[object]
$script:curFile = ''

function Get-LAValidationStatus {
    param($D)
    if ($D.Type.StartsWith('LITERAL-')) { return 'LEAK' }
    if ($script:LA_RedactTypes -contains $D.Type -or ($D.Type -eq 'SUBJECT' -and $cfg.MailSubject -eq 'redact')) { return 'LEAK' }
    if ($origSet.Contains("$($D.Type)|$($D.Norm)")) { return 'LEAK' }
    if ($pseudoSet.Contains("$($D.Type)|$($D.Norm)")) { return 'OK' }
    switch ($D.Type) {
        'IPV4' { if ([int]($D.Norm.Split('.')[0]) -ge 240) { return 'OK' } }
        'IPV6' { if ($D.Norm.StartsWith('2001:db8:')) { return 'OK' } }
        'MAC'  { if (-not $cfg.KeepMacOui -and $D.Norm.StartsWith('02')) { return 'OK' } }
    }
    # Originals known from the input and this value is not one of them -> it is a generated pseudonym
    if ($origFromInput -and $D.Type -in @('IPV4', 'IPV6', 'MAC', 'SID')) { return 'OK' }
    return 'RESIDUAL'
}

$after = {
    if ($st.Detections.Count -eq 0) { return }
    foreach ($d in $st.Detections) {
        $s = Get-LAValidationStatus $d
        $status[$s]++
        $key = "$($d.Type)|$s"
        if ($byType.ContainsKey($key)) { $byType[$key]++ } else { $byType[$key] = 1 }
        if ($s -ne 'OK' -and $findings.Count -lt $MaxFindings) {
            $findings.Add([pscustomobject]@{ File = $script:curFile; Line = $d.Line; Category = $d.Type; Status = $s })
        }
    }
    $st.Detections.Clear()
}

# line counts from the anonymization report
$expected = @{}
$repJson = Join-Path $outFull '_anonymization-report.json'
if (Test-Path -LiteralPath $repJson) {
    $rj = Get-Content -LiteralPath $repJson -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($f in $rj.files) { if ($f.OutputFile) { $expected[$f.OutputFile] = [int]$f.LinesOut } }
}

$fileResults = New-Object System.Collections.Generic.List[object]
$files = Get-ChildItem -LiteralPath $outFull -Recurse -File | Where-Object { $_.Name -notmatch '^_(anonymization|validation)-report\.' } | Sort-Object FullName
Write-Host "[validate] $($files.Count) files, mapping: $(if ($MappingFile) { "$($mapRows.Count) entries" } else { 'none (anonymize mode / not given)' }), literal terms: $sweepTerms"
foreach ($f in $files) {
    $rel = $f.FullName.Substring($outFull.Length).TrimStart('\', '/')
    $script:curFile = $rel
    $st.CurrentFile = $rel
    $before = $status.LEAK + $status.RESIDUAL
    $res = Invoke-LAProcessFile -Path $f.FullName -Writer $null -AfterLine $after
    $lineCheck = ''
    if ($expected.ContainsKey($rel)) { if ($expected[$rel] -eq $res.LinesIn) { $lineCheck = 'ok' } else { $lineCheck = "MISMATCH (expected $($expected[$rel]))" } }
    $jsonCheck = ''
    if ($f.Extension -in @('.json', '.jsonl', '.ndjson')) {
        $bad = 0; $n = 0
        $first = Get-Content -LiteralPath $f.FullName -TotalCount 1 -Encoding UTF8
        if ($f.Extension -eq '.json' -and $f.Length -lt 100MB -and $first -and $first.TrimStart().StartsWith('[')) {
            try { [void](Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json); $jsonCheck = 'ok' } catch { $jsonCheck = 'INVALID JSON' }
        } else {
            foreach ($l in (Get-Content -LiteralPath $f.FullName -TotalCount 2000 -Encoding UTF8)) {
                if (-not $l.Trim()) { continue }
                $n++
                try { [void]($l | ConvertFrom-Json) } catch { $bad++ }
            }
            if ($bad -eq 0) { $jsonCheck = "ok ($n lines checked)" } else { $jsonCheck = "$bad of $n lines do not parse" }
        }
    }
    $issues = $status.LEAK + $status.RESIDUAL - $before
    $fileResults.Add([pscustomobject]@{ File = $rel; Lines = $res.LinesIn; Issues = $issues; LineCount = $lineCheck; Json = $jsonCheck })
    Write-Host ("  {0}: {1} lines, {2} findings" -f $rel, $res.LinesIn, $issues)
}

# files listed in the run report but missing in the output
$present = New-LASet @($fileResults | ForEach-Object { $_.File })
foreach ($k in $expected.Keys) {
    if (-not $present.Contains($k)) {
        $status.RESIDUAL++
        $fileResults.Add([pscustomobject]@{ File = $k; Lines = 0; Issues = 1; LineCount = 'MISSING (listed in run report)'; Json = '' })
    }
}
if (-not (Test-Path -LiteralPath $repJson)) { Write-Warning '_anonymization-report.json not found - line-count and completeness checks skipped.' }

# linkability statistics
$link = @()
if ($mapRows.Count -gt 0) {
    $link = $mapRows | Group-Object EntityType | ForEach-Object {
        [pscustomobject]@{ Type = $_.Name; Distinct = $_.Count; Single = @($_.Group | Where-Object { [int]$_.Occurrences -eq 1 }).Count; MaxOcc = ($_.Group | Measure-Object { [int]$_.Occurrences } -Maximum).Maximum }
    } | Sort-Object Type
}

# report
$verdict = if ($status.LEAK -gt 0) { 'FAIL - leaks found, do NOT share' } elseif ($status.RESIDUAL -gt 0) { 'REVIEW - residual identifier-like values' } else { 'PASS - no leaks or residuals detected' }
$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine('# Validation report')
[void]$md.AppendLine('')
[void]$md.AppendLine("Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') | anonymization-pseudonymization $script:LA_Version | mapping entries: $($mapRows.Count) | literal search terms: $sweepTerms")
[void]$md.AppendLine('')
[void]$md.AppendLine("**Verdict: $verdict**")
[void]$md.AppendLine('')
[void]$md.AppendLine("- LEAK: $($status.LEAK) (original values, secrets or financial data still present)")
[void]$md.AppendLine("- RESIDUAL: $($status.RESIDUAL) (identifier-like values that are neither mapped pseudonyms nor in the pseudonym space - check; may be kept IOCs, version strings, or missed identifiers)")
[void]$md.AppendLine("- OK: $($status.OK) (verified pseudonyms)")
[void]$md.AppendLine('')
[void]$md.AppendLine('## By category')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Category | Status | Count |'); [void]$md.AppendLine('|---|---|---:|')
foreach ($k in ($byType.Keys | Sort-Object)) { $p = $k.Split('|'); [void]$md.AppendLine("| $($p[0]) | $($p[1]) | $($byType[$k]) |") }
[void]$md.AppendLine('')
[void]$md.AppendLine('## Files (utility checks)')
[void]$md.AppendLine('')
[void]$md.AppendLine('| File | Lines | Findings | Line count vs. run | JSON |'); [void]$md.AppendLine('|---|---:|---:|---|---|')
foreach ($r in $fileResults) { [void]$md.AppendLine("| $($r.File) | $($r.Lines) | $($r.Issues) | $($r.LineCount) | $($r.Json) |") }
[void]$md.AppendLine('')
if ($link.Count -gt 0) {
    [void]$md.AppendLine('## Linkability / re-identification indicators (from mapping)')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('Every pseudonym links all records of one entity (intended for incident analysis). Entities that occur only once are the easiest to single out with outside knowledge (e.g. a VIP account, a unique host).')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Entity type | Distinct | Occurring once | Max occurrences |'); [void]$md.AppendLine('|---|---:|---:|---:|')
    foreach ($l in $link) { [void]$md.AppendLine("| $($l.Type) | $($l.Distinct) | $($l.Single) | $($l.MaxOcc) |") }
    [void]$md.AppendLine('')
}
[void]$md.AppendLine("## Findings (first $MaxFindings; no values shown - open the file locally at the given line)")
[void]$md.AppendLine('')
if ($findings.Count -eq 0) { [void]$md.AppendLine('_none_') } else {
    [void]$md.AppendLine('| File | Line | Category | Status |'); [void]$md.AppendLine('|---|---:|---|---|')
    foreach ($x in ($findings | Sort-Object Status, File, Line)) { [void]$md.AppendLine("| $($x.File) | $($x.Line) | $($x.Category) | $($x.Status) |") }
}
[void]$md.AppendLine('')
[void]$md.AppendLine('## Manual checks that no script can do')
[void]$md.AppendLine('')
[void]$md.AppendLine('- Singling out: can a single person still be picked out from context (unique role, rare event, VIP mailbox, executive laptop)?')
[void]$md.AppendLine('- Linkability: could the recipient combine this dataset with data they already hold (their own logs, HR data, OSINT)?')
[void]$md.AppendLine('- Inference: do kept timestamps + locations + behaviour reveal attributes of a person (working hours, health, union activity)?')
[void]$md.AppendLine('- Motivated intruder: would a determined outsider with public information re-identify anyone?')
[void]$md.AppendLine('- Spot-check a sample of free-text fields (command lines, messages, URLs) on the local machine.')
[System.IO.File]::WriteAllText($ReportPath, $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ''
Write-Host "[validate] $verdict"
Write-Host "  LEAK=$($status.LEAK) RESIDUAL=$($status.RESIDUAL) OK=$($status.OK)"
Write-Host "  Report: $ReportPath"
if ($status.LEAK -gt 0) { exit 2 } elseif ($status.RESIDUAL -gt 0) { exit 1 } else { exit 0 }
