#requires -Version 5.1
<#
.SYNOPSIS
  Step 1+2 of the workflow: inventory and classify collected logs (data analysis)
  without changing them and without printing any original value.

.DESCRIPTION
  For every file: source type (windows/linux/macos/firewall/mail/server-web),
  format, encoding, line count and how many identifiers of each category were
  detected (users, hosts, e-mails, IPs, MACs, SIDs, secrets, cards ...).
  Also lists field names that look identifying but are not yet covered by the
  configuration, so the config can be extended before anonymizing.

  Outputs (in -ReportPath, keep it local / in the vault):
    inventory-summary.md  - no file names, no values (safe to show)
    inventory-detail.csv  - includes original relative paths (local only)

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-LogInventory.ps1 `
     -InputPath C:\IR\case42\raw -ReportPath C:\IR\case42\vault\inventory
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][string]$ReportPath,
    [string]$ConfigPath,
    [int]$MaxLinesPerFile = 0,
    [switch]$AllowSyncedFolder
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LogAnon.Common.ps1')

$cfg = Get-LAConfig $ConfigPath
$allowSync = $AllowSyncedFolder -or -not $cfg.BlockSyncedFolders
if (-not (Test-Path -LiteralPath $InputPath)) { throw "InputPath not found: $InputPath" }
$inFull = Resolve-LAFullPath $InputPath
$repFull = [System.IO.Path]::GetFullPath($ReportPath)
Assert-LALocalPath $inFull 'InputPath' -Allow:$allowSync
Assert-LALocalPath $repFull 'ReportPath' -Allow:$allowSync
if (-not (Test-Path -LiteralPath $repFull)) { New-Item -ItemType Directory -Path $repFull | Out-Null }

Initialize-LAState -Config $cfg -DetectOnly
$st = $script:LA

# field names that are already handled
$handled = New-LASet (@($cfg.UserKeys) + @($cfg.HostKeys) + @($cfg.DomainKeys) + @($cfg.PersonKeys) + @($cfg.SubjectKeys) + @($cfg.SecretColumnKeys) | ForEach-Object { Get-LAKeyNorm $_ })
$keyCounts = @{}
$rxJsonKey = [regex]::new('"([A-Za-z_][\w.@-]{1,40})"\s*:')
$rxKvKey   = [regex]::new('(?<![\w.-])([A-Za-z_][\w.-]{1,30})=')
$rxXmlKey  = [regex]::new('<Data Name=["'']([^"'']{1,60})["'']')
$collector = {
    param($line)
    foreach ($rx in @($rxJsonKey, $rxKvKey, $rxXmlKey)) {
        foreach ($m in $rx.Matches($line)) {
            $k = $m.Groups[1].Value
            if ($keyCounts.ContainsKey($k)) { $keyCounts[$k]++ } elseif ($keyCounts.Count -lt 5000) { $keyCounts[$k] = 1 }
        }
    }
}
$suspect = [regex]::new('(?i)user|usr|name|login|logon|account|acct|owner|person|member|mail|email|sender|recipient|rcpt|from|host|computer|workstation|machine|device|client|addr|ip|mac|phone|mobile|tel|sid|upn|principal|subject|cookie|token|pass|secret|session|auth|key|cred|card|iban|geo|lat|lon|location|city|country')

$files = Get-LAInputFiles $inFull
$rows = New-Object System.Collections.Generic.List[object]
$i = 0
$catNames = @((Get-LACategoryInfo).Keys)
Write-Host "[inventory] $($files.Count) files"
foreach ($f in $files) {
    $i++
    $id = 'F{0:D4}' -f $i
    $row = [ordered]@{ FileId = $id; RelativePath = $f.Rel; SizeBytes = $f.Size; Extension = $f.Ext; SourceType = ''; Format = ''; Encoding = ''; Lines = 0; Status = ''; Note = '' }
    foreach ($c in $catNames) { $row[$c] = 0 }
    if ($f.Skip) {
        $row.Status = 'skipped'; $row.Note = $f.Skip
        $rows.Add([pscustomobject]$row); continue
    }
    $st.CurrentFile = $id
    $st.FileStats = @{}
    $head = Get-LAHeadLines $f.FullName 40
    $row.Format = Get-LAFormatGuess $f.FullName $head
    $row.SourceType = Get-LASourceGuess $f.FullName $head
    [void](Convert-LALine ([System.IO.Path]::GetFileNameWithoutExtension($f.Rel)))   # identifiers inside file names
    try {
        $res = Invoke-LAProcessFile -Path $f.FullName -Writer $null -KeyCollector $collector -MaxLines $MaxLinesPerFile
        $row.Status = $res.Status; $row.Encoding = $res.Encoding; $row.Lines = $res.LinesIn
        if ($res.Errors -gt 0) { $row.Note = "$($res.Errors) unreadable records" }
        if ($res.Status -eq 'skipped-binary') { $row.Note = 'binary or unknown encoding - convert to text first' }
    } catch {
        $row.Status = 'error'; $row.Note = ($_.Exception.Message -replace [regex]::Escape($inFull), '<input>')
    }
    foreach ($k in $st.FileStats.Keys) { $row[$k] = $st.FileStats[$k] }
    $rows.Add([pscustomobject]$row)
    Write-Host ("  {0} {1,-11} {2,-22} {3,9} lines" -f $id, $row.SourceType, $row.Format, $row.Lines)
}

$rows | Export-Csv -LiteralPath (Join-Path $repFull 'inventory-detail.csv') -NoTypeInformation -Encoding UTF8

# ---------------------------------------------------------------- summary (no paths, no values)
$catInfo = Get-LACategoryInfo
$md = New-Object System.Text.StringBuilder
$ok = @($rows | Where-Object { $_.Status -in 'ok', 'sampled' })
[void]$md.AppendLine('# Log inventory and classification (summary)')
[void]$md.AppendLine('')
[void]$md.AppendLine("Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') | tool anonymization-pseudonymization $script:LA_Version | sampling: $(if ($MaxLinesPerFile -gt 0) { "first $MaxLinesPerFile lines per file" } else { 'full files' })")
[void]$md.AppendLine('')
[void]$md.AppendLine("- Files: $($rows.Count) | analysed: $($ok.Count) | skipped/error: $($rows.Count - $ok.Count)")
[void]$md.AppendLine(("- Total size: {0:N1} MB | total lines/events: {1:N0}" -f (($rows | Measure-Object SizeBytes -Sum).Sum / 1MB), (($rows | Measure-Object Lines -Sum).Sum)))
[void]$md.AppendLine('')
[void]$md.AppendLine('## By source type')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Source | Files | Lines | MB | Formats |')
[void]$md.AppendLine('|---|---:|---:|---:|---|')
foreach ($g in ($ok | Group-Object SourceType | Sort-Object Name)) {
    $fmts = (($g.Group | Group-Object Format | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ', ')
    [void]$md.AppendLine(("| {0} | {1} | {2:N0} | {3:N1} | {4} |" -f $g.Name, $g.Count, (($g.Group | Measure-Object Lines -Sum).Sum), (($g.Group | Measure-Object SizeBytes -Sum).Sum / 1MB), $fmts))
}
[void]$md.AppendLine('')
[void]$md.AppendLine('## Identifier categories found (classification and default method)')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Category | Occurrences | Distinct values | Files | Class | Default method |')
[void]$md.AppendLine('|---|---:|---:|---:|---|---|')
foreach ($c in $catNames) {
    $occ = ($rows | Measure-Object $c -Sum).Sum
    if (-not $occ) { continue }
    $dist = 0; if ($st.Detected.ContainsKey($c)) { $dist = $st.Detected[$c].Count }
    $nf = @($rows | Where-Object { $_.$c -gt 0 }).Count
    [void]$md.AppendLine("| $c | $occ | $dist | $nf | $($catInfo[$c][0]) | $($catInfo[$c][1]) |")
}
[void]$md.AppendLine('')
[void]$md.AppendLine('Timestamps are indirect identifiers too; they are kept by default (needed for the incident timeline). Optional: TimeShiftDays.')
[void]$md.AppendLine('')
[void]$md.AppendLine('## Per file')
[void]$md.AppendLine('')
[void]$md.AppendLine('| File | Source | Format | Encoding | Lines | Top categories | Status / note |')
[void]$md.AppendLine('|---|---|---|---|---:|---|---|')
foreach ($r in $rows) {
    $top = (($catNames | Where-Object { $r.$_ -gt 0 } | Sort-Object { - $r.$_ } | Select-Object -First 5 | ForEach-Object { "$_=$($r.$_)" }) -join ', ')
    [void]$md.AppendLine("| $($r.FileId) | $($r.SourceType) | $($r.Format) | $($r.Encoding) | $($r.Lines) | $top | $($r.Status) $($r.Note) |")
}
[void]$md.AppendLine('')
[void]$md.AppendLine('## Field names that look identifying and are NOT covered by the config')
[void]$md.AppendLine('')
[void]$md.AppendLine('Check these. Add user/host/person/subject fields via AddUserKeys / AddHostKeys / AddPersonKeys / AddSubjectKeys in config.json. IP/e-mail/MAC values are detected anywhere, whatever the field name.')
[void]$md.AppendLine('')
$covered = [regex]::new('(?i)^(name|.*ip|.*ipaddress|.*addr|.*mac|.*sid|.*port|.*type|nrcpt|.*count|.*id)$')   # values detected anyway / not identifying
$cand = $keyCounts.GetEnumerator() | Where-Object { $suspect.IsMatch($_.Name) -and -not $covered.IsMatch($_.Name) -and -not $handled.Contains((Get-LAKeyNorm $_.Name)) } | Sort-Object Value -Descending | Select-Object -First 60
if (@($cand).Count -eq 0) { [void]$md.AppendLine('_none_') } else {
    [void]$md.AppendLine('| Field name | Occurrences |'); [void]$md.AppendLine('|---|---:|')
    foreach ($c in $cand) { [void]$md.AppendLine("| ``$($c.Name)`` | $($c.Value) |") }
}
[void]$md.AppendLine('')
$skipped = @($rows | Where-Object { $_.Status -notin 'ok', 'sampled' })
if ($skipped.Count -gt 0) {
    [void]$md.AppendLine('## Skipped files / conversion needed')
    [void]$md.AppendLine('')
    foreach ($g in ($skipped | Group-Object Note)) { [void]$md.AppendLine("- $($g.Count) file(s): $($g.Name)") }
    [void]$md.AppendLine('')
}
[void]$md.AppendLine('## Limits of automatic detection')
[void]$md.AppendLine('')
[void]$md.AppendLine('- Person names in free text (no ML/NER, by design: nothing leaves the machine). Add them to a KnownIdentifiersFile. Names learned from structured fields are replaced everywhere.')
[void]$md.AppendLine('- Positional CSV/syslog fields without a header (e.g. Palo Alto syslog CSV). DOMAIN\user, IPs and e-mails are still caught.')
[void]$md.AppendLine('- Phone numbers without a + country prefix, postal addresses, national ID numbers.')
[System.IO.File]::WriteAllText((Join-Path $repFull 'inventory-summary.md'), $md.ToString(), (New-Object System.Text.UTF8Encoding($false)))

Write-Host ''
Write-Host '[inventory] category totals (occurrences / distinct):'
foreach ($c in $catNames) {
    $occ = ($rows | Measure-Object $c -Sum).Sum
    if ($occ) { $d = 0; if ($st.Detected.ContainsKey($c)) { $d = $st.Detected[$c].Count }; Write-Host ("  {0,-12} {1,8} / {2}" -f $c, $occ, $d) }
}
Write-Host "Summary: $(Join-Path $repFull 'inventory-summary.md')"
Write-Host "Detail : $(Join-Path $repFull 'inventory-detail.csv') (contains original file names - local only)"
