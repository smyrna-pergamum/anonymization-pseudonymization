#requires -Version 5.1
<#
  LogAnon.Common.ps1 - shared detection / pseudonymization engine of the
  anonymization-pseudonymization skill. Dot-source it from the other scripts; do not run it.

  Design rules
  * 100 % local: no network calls, no telemetry, no external modules.
  * Console output never contains original values, only counts and file ids.
  * ASCII-only source so Windows PowerShell 5.1 parses it on any code page.
#>

Set-StrictMode -Off
$script:LA_Version = '1.0.0'
$script:LA = $null
$script:LA_RxOpt   = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
$script:LA_RxOptCs = [System.Text.RegularExpressions.RegexOptions]'CultureInvariant'
$script:LA_PseudoRe = [regex]::new('^(?:(?:usr|host|mail|person|phone|cn|id|subj)-[0-9a-f]{8}(?:\$|@\S+|\.\S+)?|dom-[0-9a-f]{8}\.invalid|DOM-[0-9A-F]{6})$', $script:LA_RxOptCs)
$script:LA_CsvSplit = [regex]::new(',(?=(?:[^"]*"[^"]*")*[^"]*$)')
$script:LA_IPv4Re   = [regex]::new('^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$')

# Categories that are removed (never mapped, never reversible)
$script:LA_RedactTypes = @('SECRET','PRIVATE-KEY','HASH','CARD','IBAN','MAIL-BODY')

# Extensions that are not processed, with the reason / required conversion
$script:LA_SkipExt = @{
    '.zip'='archive - extract first'; '.7z'='archive - extract first'; '.rar'='archive - extract first'
    '.tar'='archive - extract first'; '.tgz'='archive - extract first'; '.bz2'='archive - extract first'; '.xz'='archive - extract first'
    '.journal'='systemd journal - export on Linux: journalctl --file X -o json > X.jsonl'
    '.tracev3'='macOS unified log - export on a Mac: log show --archive X.logarchive --style ndjson > X.ndjson'
    '.evt'='legacy EVT - convert: wevtutil epl X.evt X.evtx /lf:true'
    '.etl'='ETW trace - convert first: tracerpt X.etl -of CSV'
    '.pcap'='packet capture - out of scope'; '.pcapng'='packet capture - out of scope'
    '.msg'='Outlook binary - export as .eml'; '.pst'='Outlook store - export as .eml'; '.ost'='Outlook store - export as .eml'
    '.dmp'='memory/crash dump - out of scope'; '.mem'='memory image - out of scope'; '.raw'='raw image - out of scope'; '.vmem'='memory image - out of scope'
    '.exe'='binary'; '.dll'='binary'; '.sys'='binary'; '.so'='binary'
    '.png'='image'; '.jpg'='image'; '.jpeg'='image'; '.gif'='image'; '.bmp'='image'
    '.pdf'='document - out of scope'; '.docx'='document - out of scope'; '.xlsx'='spreadsheet - export as CSV'; '.xls'='spreadsheet - export as CSV'
    '.db'='database - export as CSV'; '.sqlite'='database - export as CSV'; '.sqlite3'='database - export as CSV'
}

# --------------------------------------------------------------------------- config

function Get-LADefaultConfig {
    return [ordered]@{
        Mode                            = 'pseudonymize'      # pseudonymize | anonymize
        InternalDomains                 = @()                 # e.g. corp.local, contoso.com
        DefaultInternalSuffixes         = @('local','lan','internal','intranet','localdomain','home.arpa','corp','home','private')
        PseudonymizeInternalDomainNames = $true
        ExternalDomains                 = 'keep'              # keep | pseudonymize  (external FQDNs / mail domains; often IOCs)
        KeepDomains                     = @()                 # never pseudonymized when ExternalDomains = pseudonymize
        KeepEmailLocalParts             = @('postmaster','mailer-daemon','noreply','no-reply','donotreply','do-not-reply','abuse','bounce','bounces')
        KeepIPs                         = @()                 # IOC allowlist (e.g. attacker IPs) - kept in clear
        KeepCIDRs                       = @()
        KeepUsers                       = @('root','administrator','admin','system','local service','network service','localservice','networkservice','guest','nobody','daemon','bin','sys','sync','www-data','apache','nginx','httpd','postfix','mail','sshd','dbus','polkitd','systemd-network','systemd-resolve','chrony','ntp','anonymous logon','anonymous','defaultaccount','wdagutilityaccount','krbtgt','iusr','-','unknown','n/a','dbo','sa','public','postgres','rdsadmin')
        KeepUserPatterns                = @('^(dwm|umfd)-\d+$','^_[a-z]','^systemd-','^system:','^##ms_','^nt authority','^nt service','^font driver host','^window manager')
        KeepHosts                       = @('localhost','localhost.localdomain','-','unknown','www','mail','smtp','imap','pop','pop3','ftp','dns','ns1','ns2','gateway','gw','router','firewall','proxy','vpn')
        KeepNetbiosDomains              = @('NT AUTHORITY','AUTHORITY','NT SERVICE','SERVICE','BUILTIN','WORKGROUP','Window Manager','MANAGER','Font Driver Host','HOST','IIS APPPOOL','APPPOOL','NT VIRTUAL MACHINE','MACHINE','-')
        KeepCN                          = @('users','computers','builtin','system','configuration','schema','services','domain admins','domain users','domain computers','domain controllers','domain guests','enterprise admins','schema admins','administrators','remote desktop users','account operators','backup operators','server operators','print operators','foreignsecurityprincipals','managed service accounts','program data','microsoft','policies','partitions','sites','subnets','servers','ntds settings','default-first-site-name','group policy creator owners','protected users','dnsadmins','cert publishers')
        UserKeys     = @(
                         # cloud / identity / SaaS (Entra ID, M365 UAL, AWS CloudTrail, GCP, Okta, Kubernetes)
                         'userName','userId','UserKey','principalName','principalId','loginName','login_name','actorUsername','actor_username','clientUsername','createdBy','modifiedBy','lastModifiedBy','ownerName','targetUserName',
                         # VPN / RADIUS / network devices / proxy
                         'User-Name','tunnel_user','vpn_user','xauth_user','assigned_user','auth_user','remote_user','proxy_user','cs-user',
                         # databases
                         'server_principal_name','database_principal_name','session_server_principal_name','os_user','dbuser','db_user','usename',
                         # German labels / CSV headers
                         'Benutzer','Benutzername','Anmeldename','Kontoname','Konto','Kennung',
                         'TargetUserName','SubjectUserName','TargetOutboundUserName','NewTargetUserName','OldTargetUserName','SamAccountName','AccountName','Account_Name','UserName','User','user_name','username','user','LogonUser','src_user','dst_user','srcuser','dstuser','src_user_name','dst_user_name','suser','duser','ruser','logname','acct','sasl_username','unauthuser','owner','login','Source User','Destination User','cs-username','AUID','UID','EUID','SUID','FSUID','OUID')
        HostKeys     = @('clientHostname','client_hostname','workstation_name','dhcp_hostname','ClientMachineName','machine_name','computer_name','endpointName','agentHostname','deviceDisplayName','Arbeitsstation','Arbeitsstationsname','Computername',('Ger' + [char]0xE4 + 'tename'),'Quellarbeitsstation',
                         'Computer','ComputerName','WorkstationName','Workstation','MachineName','DeviceName','HostName','Hostname','host','_HOSTNAME','devname','srcname','src_host','src_machine_name','shost','dvchost','client-hostname','ClientHostname','server-hostname','ServerHostname','ClientName','s-computername','SourceHostname','DestinationHostname','TargetServerName','helo')
        DomainKeys   = @('TargetDomainName','SubjectDomainName','DomainName','Domain','TargetOutboundDomainName')
        PersonKeys   = @('DisplayName','userDisplayName','initiatedByDisplayName','OwnerDisplayName','FullName','full_name','givenName','surname','sn','CommonName','Anzeigename','Vorname','Nachname')
        SubjectKeys  = @('Subject','message-subject','MessageSubject','Thread-Topic','Betreff')
        SecretColumnKeys = @('password','passwd','cookie','cs(Cookie)','token','authorization','secret','apikey','api_key')
        KnownIdentifiersFile            = ''                  # CSV Type,Value (PERSON, USER, HOST, EMAIL, CUSTOM)
        PreserveSubnet24                = $true
        KeepMacOui                      = $false
        MailSubject                     = 'pseudonymize'      # pseudonymize | redact | keep
        EmlBody                         = 'redact'            # redact | process
        TimeShiftDays                   = 0
        MinSweepLength                  = 3
        SweepExclude                    = @('test','user','users','guest','admin','oracle','ubuntu','git','ftp','postgres','mysql','backup','support','info','service','services','scanner','pi','ec2-user','centos','debian','deploy','jenkins','hadoop','server','client','office','default','public','shared','local','system','network','windows','linux','mac','apple','security','audit','sales','web','api','app','db','dev','prod','invalid','redacted','secret','host','mail','person','phone','dom','usr','subj','example','null','none','true','false')
        BlockSyncedFolders              = $true
    }
}

function Get-LAConfig {
    param([string]$Path)
    $cfg = Get-LADefaultConfig
    if ($Path) {
        if (-not (Test-Path -LiteralPath $Path)) { throw "Config file not found: $Path" }
        $j = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) {
            if ($p.Name.StartsWith('_')) { continue }   # _comment keys
            if ($p.Name -like 'Add*' -and $cfg.Contains($p.Name.Substring(3))) {
                # AddUserKeys / AddKeepUsers ... extend the default list instead of replacing it
                $base = $p.Name.Substring(3)
                $cfg[$base] = @($cfg[$base]) + @($p.Value)
                continue
            }
            $cfg[$p.Name] = $p.Value
        }
    }
    return $cfg
}

# --------------------------------------------------------------------------- small helpers

function New-LASet {
    param([object[]]$Items)
    $s = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in $Items) { if ($null -ne $x -and "$x" -ne '') { [void]$s.Add(([string]$x).Trim()) } }
    return ,$s
}

function New-LARandomBytes {
    param([int]$Count)
    $b = New-Object byte[] $Count
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b); $rng.Dispose()
    return ,$b
}

function Get-LAKeyFingerprint {
    param([byte[]]$Key)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $h = $sha.ComputeHash($Key); $sha.Dispose()
    return ([BitConverter]::ToString($h, 0, 6).Replace('-', '').ToLowerInvariant())
}

function Test-LAIsWindows { return ($env:OS -eq 'Windows_NT') }

function Test-LASyncedPath {
    param([string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    foreach ($r in @($env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer)) {
        if ($r -and $full.StartsWith($r.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    if ($full -match '(?i)[\\/](OneDrive[^\\/]*|Dropbox|Google Drive|GoogleDrive|My Drive|iCloudDrive|iCloud Drive|Box Sync|pCloud Drive|Nextcloud|ownCloud|MEGAsync)([\\/]|$)') { return $true }
    if ($full -match '(?i)/Library/(CloudStorage|Mobile Documents)/') { return $true }
    return $false
}

function Assert-LALocalPath {
    param([string]$Path, [string]$Label, [switch]$Allow)
    if (Test-LASyncedPath $Path) {
        $msg = "$Label is inside a cloud-synchronised folder (OneDrive/Dropbox/iCloud/...). Raw logs, mapping and key would be uploaded. Use a local, non-synced path (e.g. C:\IR\case-001\)."
        if ($Allow) { Write-Warning $msg } else { throw $msg }
    }
}

function Protect-LADirectory {
    # Restrict a directory to the current user only (vault for key + mapping).
    param([string]$Path)
    if (Test-LAIsWindows) {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
        Set-Acl -LiteralPath $Path -AclObject $acl
    } else {
        & chmod 700 $Path 2>$null
    }
}

function Get-LAHex {
    param([byte[]]$Bytes, [int]$Count = 4)
    return [BitConverter]::ToString($Bytes, 0, $Count).Replace('-', '').ToLowerInvariant()
}

function Get-LAHashBytes {
    param([string]$Type, [string]$Norm, [int]$Salt)
    $b = [System.Text.Encoding]::UTF8.GetBytes("$Type|$Salt|$Norm")
    return ,($script:LA.Hmac.ComputeHash($b))
}

function Test-LAIP {
    param([string]$Value)
    if ($script:LA_IPv4Re.IsMatch($Value)) { return $true }
    if ($Value.Contains(':')) {
        $ip = $null
        if ([System.Net.IPAddress]::TryParse(($Value -replace '%.*$', ''), [ref]$ip)) { return $true }
    }
    return $false
}

function Test-LAPseudo {
    param([string]$Value)
    return $script:LA_PseudoRe.IsMatch($Value.Trim())
}

function Set-LAGroup {
    # Replace one capture group inside the match text.
    param($Match, $Group, [string]$NewValue)
    $rel = $Group.Index - $Match.Index
    return $Match.Value.Substring(0, $rel) + $NewValue + $Match.Value.Substring($rel + $Group.Length)
}

# --------------------------------------------------------------------------- state

function Initialize-LAState {
    param(
        [System.Collections.IDictionary]$Config,
        [byte[]]$Key,
        [switch]$DetectOnly,
        [switch]$RecordDetections
    )
    if ($null -eq $Key) { $Key = New-LARandomBytes 32 }
    $st = @{
        Config = $Config
        Hmac = [System.Security.Cryptography.HMACSHA256]::new($Key)
        Map = @{}; Rev = @{}; Stats = @{}; FileStats = $null
        Detected = @{}; Known = @{}
        KnownNets = (New-LASet @())
        SweepOk = (New-LASet @())
        CtxNoSweep = $false
        DetectOnly = [bool]$DetectOnly
        RecordDetections = [bool]$RecordDetections
        Detections = (New-Object System.Collections.Generic.List[object])
        CurrentFile = ''; CurrentLine = 0; LineIsJson = $false
        SweepRes = @(); SweepType = @{}; SweepMode = 'transform'; SweepEval = $null
    }
    $st.KeepUsers      = New-LASet $Config.KeepUsers
    $st.KeepUserRes    = @(foreach ($p in $Config.KeepUserPatterns) { [regex]::new($p, $script:LA_RxOpt) })
    $st.KeepHosts      = New-LASet $Config.KeepHosts
    $st.KeepNb         = New-LASet $Config.KeepNetbiosDomains
    $st.KeepCN         = New-LASet $Config.KeepCN
    $st.KeepDomains    = New-LASet $Config.KeepDomains
    $st.KeepEmailLocal = New-LASet $Config.KeepEmailLocalParts
    $st.KeepIPs        = New-LASet $Config.KeepIPs
    $st.KeepCidrs      = @(foreach ($c in $Config.KeepCIDRs) { ConvertTo-LACidr $c })
    $st.SweepExclude   = New-LASet (@($Config.SweepExclude) + @($Config.KeepUsers) + @($Config.KeepHosts))
    $st.InternalDomains = @($Config.InternalDomains | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant().Trim('.') } | Sort-Object { $_.Length } -Descending)
    $st.DefaultSuffixes = New-LASet $Config.DefaultInternalSuffixes

    # field-name -> kind lookup (normalised: lower case, alphanumerics only)
    $kinds = @{}
    foreach ($k in $Config.UserKeys)    { $kinds[(Get-LAKeyNorm $k)] = 'USER' }
    foreach ($k in $Config.HostKeys)    { $kinds[(Get-LAKeyNorm $k)] = 'HOST' }
    foreach ($k in $Config.DomainKeys)  { $kinds[(Get-LAKeyNorm $k)] = 'NBDOM' }
    foreach ($k in $Config.PersonKeys)  { $kinds[(Get-LAKeyNorm $k)] = 'PERSON' }
    foreach ($k in $Config.SubjectKeys) { $kinds[(Get-LAKeyNorm $k)] = 'SUBJECT' }
    $st.KeyKinds = $kinds
    $colKinds = @{} + $kinds
    foreach ($k in $Config.SecretColumnKeys) { $colKinds[(Get-LAKeyNorm $k)] = 'SECRET' }
    $st.ColKinds = $colKinds

    $script:LA = $st
    $st.Rules = New-LARules
}

function Get-LAKeyNorm { param([string]$Key) return ($Key.ToLowerInvariant() -replace '[^a-z0-9]', '') }

function ConvertTo-LACidr {
    param([string]$Cidr)
    $parts = $Cidr.Trim().Split('/')
    $bits = 32; if ($parts.Count -gt 1) { $bits = [int]$parts[1] }
    $ipNum = ConvertTo-LAUInt32 $parts[0]
    $mask = [uint32]0
    if ($bits -gt 0) { $mask = [uint32]([uint64]0xFFFFFFFF -shl (32 - $bits) -band 0xFFFFFFFF) }
    return [pscustomobject]@{ Net = ($ipNum -band $mask); Mask = $mask }
}

function ConvertTo-LAUInt32 {
    param([string]$Ip)
    $o = $Ip.Split('.')
    return [uint32](([uint64]$o[0] -shl 24) + ([uint64]$o[1] -shl 16) + ([uint64]$o[2] -shl 8) + [uint64]$o[3])
}

function Add-LAStat {
    param([string]$Name, [int]$N = 1)
    $st = $script:LA
    if ($st.Stats.ContainsKey($Name)) { $st.Stats[$Name] += $N } else { $st.Stats[$Name] = $N }
    if ($null -ne $st.FileStats) {
        if ($st.FileStats.ContainsKey($Name)) { $st.FileStats[$Name] += $N } else { $st.FileStats[$Name] = $N }
    }
}

function Get-LANorm {
    param([string]$Type, [string]$Value)
    switch ($Type) {
        'IPV4'    { return $Value.Trim() }
        'IPV4NET' { return $Value.Trim() }
        'IPV6' {
            $ip = $null
            if ([System.Net.IPAddress]::TryParse(($Value -replace '%.*$', ''), [ref]$ip)) { return $ip.ToString().ToLowerInvariant() }
            return $Value.ToLowerInvariant()
        }
        'MAC'     { return ($Value -replace '[^0-9A-Fa-f]', '').ToLowerInvariant() }
        'SID'     { return $Value.Trim().ToUpperInvariant() }
        'SIDDOM'  { return $Value.Trim() }
        'PHONE'   { return '+' + ($Value -replace '\D', '') }
        default   { return $Value.Trim().ToLowerInvariant() }
    }
}

function Add-LADetection {
    param([string]$Type, [string]$Value, [string]$Norm)
    $st = $script:LA
    if (-not $Norm) { $Norm = Get-LANorm $Type $Value }
    if (-not $st.Detected.ContainsKey($Type)) { $st.Detected[$Type] = New-LASet @() }
    [void]$st.Detected[$Type].Add($Norm)
    if (-not $st.CtxNoSweep) { [void]$st.SweepOk.Add("$Type|$Norm") }
    Add-LAStat $Type
    if ($st.RecordDetections) {
        $st.Detections.Add([pscustomobject]@{ Type = $Type; Value = $Value; Norm = $Norm; Line = $st.CurrentLine })
    }
}

function Get-LARedaction {
    # Returns the redaction marker, or $null in detect-only mode (caller keeps the original).
    param([string]$Type, [string]$Value)
    if ($script:LA.DetectOnly) { Add-LADetection $Type $Value $Value; return $null }
    Add-LAStat $Type
    return "[REDACTED-$Type]"
}

# --------------------------------------------------------------------------- pseudonym generation

function Test-LAPrivateOctets {
    param([int]$A, [int]$B)
    return ($A -eq 10 -or ($A -eq 172 -and $B -ge 16 -and $B -le 31) -or ($A -eq 192 -and $B -eq 168) -or ($A -eq 100 -and $B -ge 64 -and $B -le 127) -or ($A -eq 169 -and $B -eq 254))
}

function New-LAPseudonymValue {
    param([string]$Type, [string]$Norm, [int]$Salt)
    $h = Get-LAHashBytes $Type $Norm $Salt
    $hex = Get-LAHex $h 4
    switch ($Type) {
        'USER'     { return "usr-$hex" }
        'HOST'     { return "host-$hex" }
        'PERSON'   { return "person-$hex" }
        'DIRNAME'  { return "cn-$hex" }
        'CUSTOM'   { return "id-$hex" }
        'SUBJECT'  { return "subj-$hex" }
        'PHONE'    { return "phone-$hex" }
        'DOMAIN'   { return "dom-$hex.invalid" }
        'NBDOMAIN' { return ('DOM-' + (Get-LAHex $h 3).ToUpperInvariant()) }
        'EMAIL' {
            $at = $Norm.LastIndexOf('@')
            return "mail-$hex@" + (Convert-LAEmailDomain $Norm.Substring($at + 1))
        }
        'IPV4NET' {
            $o = $Norm.Split('.')
            if (Test-LAPrivateOctets ([int]$o[0]) ([int]$o[1])) { return "10.$($h[0]).$($h[1])" }
            return "$(240 + ($h[0] % 15)).$($h[1]).$($h[2])"
        }
        'IPV4' {
            $o = $Norm.Split('.')
            if ($script:LA.Config.PreserveSubnet24) {
                $net = Get-LAPseudonym -Type 'IPV4NET' -Original "$($o[0]).$($o[1]).$($o[2])" -NoCount
                return "$net.$($o[3])"
            }
            if (Test-LAPrivateOctets ([int]$o[0]) ([int]$o[1])) { return "10.$($h[0]).$($h[1]).$($h[2])" }
            return "$(240 + ($h[0] % 15)).$($h[1]).$($h[2]).$($h[3])"
        }
        'IPV6' {
            $g = for ($i = 0; $i -lt 12; $i += 2) { '{0:x}' -f (([int]$h[$i] * 256) + [int]$h[$i + 1]) }
            return '2001:db8:' + ($g -join ':')
        }
        'MAC' {
            if ($script:LA.Config.KeepMacOui) { $hx = $Norm.Substring(0, 6) + (Get-LAHex $h 3) }
            else { $hx = '02' + (Get-LAHex $h 5) }
            return (($hx -split '(..)' | Where-Object { $_ }) -join ':')
        }
        'SIDDOM' {
            return ('{0}-{1}-{2}' -f [BitConverter]::ToUInt32($h, 0), [BitConverter]::ToUInt32($h, 4), [BitConverter]::ToUInt32($h, 8))
        }
        'SID' {
            $p = $Norm.Split('-')            # S 1 5 21 a b c rid
            $dom = Get-LAPseudonym -Type 'SIDDOM' -Original "$($p[4])-$($p[5])-$($p[6])" -NoCount
            $rid = [uint64]$p[7]
            if ($rid -ge 1000) { $rid = 1000 + ([BitConverter]::ToUInt32($h, 0) % 1000000000) }
            return "S-1-5-21-$dom-$rid"
        }
        default { return "id-$hex" }
    }
}

function Get-LAPseudonym {
    param([string]$Type, [string]$Original, [string]$Norm, [switch]$NoCount)
    $st = $script:LA
    if (-not $Norm) { $Norm = Get-LANorm $Type $Original }
    if ($st.DetectOnly) { Add-LADetection $Type $Original $Norm; return $Original }
    $k = "$Type|$Norm"
    $e = $st.Map[$k]
    if ($null -eq $e) {
        $p = $null
        for ($salt = 0; $salt -lt 50; $salt++) {
            $p = New-LAPseudonymValue $Type $Norm $salt
            $clash = $st.Rev.ContainsKey("$Type|$p")
            if (-not $clash -and $st.Known.ContainsKey($Type) -and $st.Known[$Type].Contains($p)) { $clash = $true }
            if (-not $clash -and $Type -eq 'IPV4NET' -and $st.KnownNets.Contains($p)) { $clash = $true }
            if (-not $clash) { break }
        }
        $e = [pscustomobject]@{ EntityType = $Type; Original = $Original.Trim(); Pseudonym = $p; Occurrences = 0; FirstSeenFileId = $st.CurrentFile }
        $st.Map[$k] = $e
        $st.Rev["$Type|$p"] = $Norm
    }
    $e.Occurrences++
    if (-not $NoCount) { Add-LAStat $Type }
    return $e.Pseudonym
}

function Test-LAKeepUser {
    param([string]$Value)
    $st = $script:LA
    if ($st.KeepUsers.Contains($Value) -or $st.KeepCN.Contains($Value)) { return $true }   # KeepCN: built-in group names
    foreach ($re in $st.KeepUserRes) { if ($re.IsMatch($Value)) { return $true } }
    return $false
}

function Test-LAInternalDomain {
    param([string]$Domain)
    $d = $Domain.ToLowerInvariant().Trim('.')
    foreach ($x in $script:LA.InternalDomains) { if ($d -eq $x -or $d.EndsWith('.' + $x)) { return $true } }
    foreach ($x in $script:LA.DefaultSuffixes) { if ($d -eq $x -or $d.EndsWith('.' + $x)) { return $true } }
    return $false
}

function Get-LADomainPseudonym {
    param([string]$Domain)
    $l = $Domain.ToLowerInvariant().Trim('.')
    if ($script:LA.DefaultSuffixes.Contains($l)) { return $Domain }
    if (-not $script:LA.Config.PseudonymizeInternalDomainNames) { return $Domain }
    return (Get-LAPseudonym 'DOMAIN' $l)
}

function Convert-LAEmailDomain {
    param([string]$Domain)
    $st = $script:LA
    if (Test-LAInternalDomain $Domain) { return (Get-LADomainPseudonym $Domain) }
    if ($st.Config.ExternalDomains -eq 'pseudonymize' -and -not $st.KeepDomains.Contains($Domain)) { return (Get-LAPseudonym 'DOMAIN' $Domain) }
    return $Domain
}

function Get-LAHostPseudonym {
    param([string]$Value)
    $st = $script:LA
    $v = $Value.Trim().TrimEnd('.')
    if ($v.Length -eq 0 -or $st.KeepHosts.Contains($v) -or (Test-LAPseudo $v) -or (Test-LAIP $v)) { return $Value }
    $i = $v.IndexOf('.')
    if ($i -lt 0) { return (Get-LAPseudonym 'HOST' $v) }
    $suffix = $v.Substring($i + 1)
    if ($suffix.ToLowerInvariant().EndsWith('.invalid')) { return $Value }
    if (-not (Test-LAInternalDomain $suffix)) {
        # External FQDN: kept by default (frequently an IOC). Optional pseudonymization.
        if ($st.Config.ExternalDomains -eq 'pseudonymize' -and -not $st.KeepDomains.Contains($suffix)) {
            return (Get-LAPseudonym 'HOST' $v.Substring(0, $i)) + '.' + (Get-LAPseudonym 'DOMAIN' $suffix)
        }
        return $Value
    }
    return (Get-LAPseudonym 'HOST' $v.Substring(0, $i)) + '.' + (Get-LADomainPseudonym $suffix)
}

function Convert-LASubject {
    param([string]$Value)
    $mode = $script:LA.Config.MailSubject
    if ($mode -eq 'keep' -or $Value.Trim().Length -eq 0 -or (Test-LAPseudo $Value) -or $Value.StartsWith('[REDACTED')) { return $Value }
    if ($mode -eq 'redact') {
        $r = Get-LARedaction 'SUBJECT' $Value
        if ($null -eq $r) { return $Value }
        return $r
    }
    return (Get-LAPseudonym 'SUBJECT' $Value)
}

function Convert-LAFieldValue {
    param([string]$Kind, [string]$Value)
    $st = $script:LA
    if ($null -eq $Value) { return $Value }
    $v = $Value.Trim().Trim('<', '>', '[', ']', '"', "'")
    if ($v.Length -eq 0 -or $v -match '^(-|n/?a|null|none|unknown|\(null\)|0x0|\?|\*|%%?\d+|%\{.*\})$') { return $Value }
    if ($v.StartsWith('[REDACTED') -or (Test-LAPseudo $v)) { return $Value }
    if ($v -match '^S-1-\d+(-\d+)+$' -or $v -match '^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$') { return $Value }   # SIDs (own rule) and GUIDs
    $new = $null
    switch ($Kind) {
        'SECRET' {
            $r = Get-LARedaction 'SECRET' $v
            if ($null -ne $r) { $new = $r }
        }
        'SUBJECT' { $new = Convert-LASubject $v }
        'PERSON' {
            if ($v -match '[@\\]' -or $v -match '^\d+$') { return $Value }
            $new = Get-LAPseudonym 'PERSON' $v
        }
        'USER' {
            if ($v -match '[@\\]' -or $v -match '^\d+$' -or (Test-LAIP $v)) { return $Value }
            if ($v.EndsWith('$')) { $new = (Get-LAHostPseudonym $v.Substring(0, $v.Length - 1)) + '$' }
            elseif (Test-LAKeepUser $v) { return $Value }
            else { $new = Get-LAPseudonym 'USER' $v }
        }
        'HOST' {
            if ($v -match '[@\\/]' -or (Test-LAIP $v)) { return $Value }
            $new = Get-LAHostPseudonym $v
        }
        'NBDOM' {
            if ($st.KeepNb.Contains($v)) { return $Value }
            if ($v.Contains('.')) {
                if (Test-LAInternalDomain $v) { $new = Get-LADomainPseudonym $v } else { return $Value }
            } else { $new = Get-LAPseudonym 'NBDOMAIN' $v }
        }
    }
    if ($null -eq $new -or $new -eq $v) { return $Value }
    return $Value.Replace($v, $new)
}

# --------------------------------------------------------------------------- rules

function Add-LARule {
    param($Rules, [string]$Name, [string]$Pattern, [scriptblock]$Eval, [switch]$CaseSensitive)
    $opt = $script:LA_RxOpt
    if ($CaseSensitive) { $opt = $script:LA_RxOptCs }
    $Rules.Add(@{ Name = $Name; Re = [regex]::new($Pattern, $opt); Eval = [System.Text.RegularExpressions.MatchEvaluator]$Eval })
}

function Get-LAKeyAlternation {
    param([string[]]$Keys)
    $ks = @($Keys | Where-Object { $_ } | Sort-Object { $_.Length } -Descending | ForEach-Object { [regex]::Escape($_) })
    return ($ks -join '|')
}

function Test-LALuhn {
    param([string]$Digits)
    $sum = 0; $alt = $false
    for ($i = $Digits.Length - 1; $i -ge 0; $i--) {
        $n = [int][string]$Digits[$i]
        if ($alt) { $n *= 2; if ($n -gt 9) { $n -= 9 } }
        $sum += $n; $alt = -not $alt
    }
    return ($sum % 10 -eq 0)
}

function Test-LAIban {
    param([string]$Value)
    $s = $Value.Replace(' ', '')
    if ($s.Length -lt 15 -or $s.Length -gt 34) { return $false }
    $r = $s.Substring(4) + $s.Substring(0, 4)
    $mod = 0
    foreach ($ch in $r.ToCharArray()) {
        if ([char]::IsDigit($ch)) { $mod = ($mod * 10 + [int][string]$ch) % 97 }
        else { $mod = ($mod * 100 + ([int]$ch - 55)) % 97 }
    }
    return ($mod -eq 1)
}

function Test-LAKeepIPv4 {
    param([string]$Ip)
    $st = $script:LA
    if ($st.KeepIPs.Contains($Ip)) { return $true }
    $o = $Ip.Split('.')
    $a = [int]$o[0]
    if ($a -eq 0 -or $a -eq 127 -or $a -ge 224 -or $Ip -eq '255.255.255.255') { return $true }  # special, multicast, 240/4 pseudonym space
    if ($st.KeepCidrs.Count -gt 0) {
        $n = ConvertTo-LAUInt32 $Ip
        foreach ($c in $st.KeepCidrs) { if (($n -band $c.Mask) -eq $c.Net) { return $true } }
    }
    return $false
}

function Convert-LAIPv4 {
    param([string]$Ip)
    if (Test-LAKeepIPv4 $Ip) { if (-not $script:LA.DetectOnly) { Add-LAStat 'IPV4-KEPT' }; return $Ip }
    return (Get-LAPseudonym 'IPV4' $Ip)
}

function New-LARules {
    $st = $script:LA
    $cfg = $st.Config
    $R = New-Object System.Collections.Generic.List[object]

    # ---- 1. secrets: always redacted, never mapped
    Add-LARule $R 'PRIVATE-KEY' '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----' {
        param($m) $r = Get-LARedaction 'PRIVATE-KEY' $m.Value; if ($null -eq $r) { return $m.Value }; return $r }
    Add-LARule $R 'HDR-SECRET' '^(?<p>\s*(?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token)\s*:\s*)(?<v>\S.*)$' {
        param($m) if ($m.Groups['v'].Value.StartsWith('[REDACTED')) { return $m.Value }
        $r = Get-LARedaction 'SECRET' $m.Groups['v'].Value; if ($null -eq $r) { return $m.Value }; return $m.Groups['p'].Value + $r }
    Add-LARule $R 'BEARER' '\b(?<p>(?:Bearer|Basic|Negotiate|NTLM)\s+)(?<v>(?=[A-Za-z0-9._~+/=-]*[0-9+/=])[A-Za-z0-9._~+/=-]{12,})' {
        param($m) $r = Get-LARedaction 'SECRET' $m.Groups['v'].Value; if ($null -eq $r) { return $m.Value }; return $m.Groups['p'].Value + $r }
    Add-LARule $R 'JWT' '\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}' {
        param($m) $r = Get-LARedaction 'SECRET' $m.Value; if ($null -eq $r) { return $m.Value }; return $r }
    Add-LARule $R 'CLOUD-KEY' '\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{20,})\b' {
        param($m) $r = Get-LARedaction 'SECRET' $m.Value; if ($null -eq $r) { return $m.Value }; return $r } -CaseSensitive
    Add-LARule $R 'URL-CRED' '\b(?<s>[a-z][a-z0-9+.-]{1,15}://)(?<u>[^:/\s@]+):(?<pw>[^@/\s]+)@' {
        param($m) $u = Convert-LAFieldValue 'USER' $m.Groups['u'].Value
        $r = Get-LARedaction 'SECRET' $m.Groups['pw'].Value; if ($null -eq $r) { return $m.Value }
        return $m.Groups['s'].Value + $u + ':' + $r + '@' }
    $secretKeys = 'password|passwd|pwd|pass|passwort|kennwort|passphrase|secret|client_secret|clientsecret|token|access_token|refresh_token|id_token|auth_token|authtoken|api[_-]?key|apikey|x-api-key|accesskey|access_key|secretkey|secret_key|private[_-]?key|accountkey|sharedaccesskey|session[_-]?id|sessionid|jsessionid|phpsessid|credential|credentials|cookie|sig|signature'
    Add-LARule $R 'KV-SECRET' ('(?<pre>(?<![\w-])["'']?(?<k>' + $secretKeys + ')["'']?\s*[:=]\s*)(?<q>["'']?)(?<v>[^"''\s&;,}<>]+)') {
        param($m) $v = $m.Groups['v'].Value
        if ($m.Groups['k'].Value -ceq 'PWD' -or $v.StartsWith('[REDACTED') -or $v -match '^(true|false|null|none|\*+|required|expired|changed|ok)$') { return $m.Value }
        $r = Get-LARedaction 'SECRET' $v; if ($null -eq $r) { return $m.Value }
        return Set-LAGroup $m $m.Groups['v'] $r }
    Add-LARule $R 'CMD-SECRET' '(?<p>\s(?:-{1,2}password|-pass|-pw|/password|/pwd|/p|--passwd)(?:\s*[:=]\s*|\s+))(?<v>"[^"]*"|''[^'']*''|[^\s"'']+)' {
        param($m) $v = $m.Groups['v'].Value
        if ($v.StartsWith('[REDACTED') -or $v.StartsWith('-') -or $v -match '^\d{1,5}$') { return $m.Value }
        $r = Get-LARedaction 'SECRET' $v; if ($null -eq $r) { return $m.Value }; return $m.Groups['p'].Value + $r }
    Add-LARule $R 'NET-USER' '(?<p>\bnet1?(?:\.exe)?\s+user\s+)(?<u>"[^"]+"|[^\s/"]+)(?<sp>\s+)(?<pw>"[^"]*"|[^\s/"]+)' {
        param($m) $u = Convert-LAFieldValue 'USER' $m.Groups['u'].Value
        $pw = $m.Groups['pw'].Value
        if ($pw -ne '*' -and -not $pw.StartsWith('[REDACTED')) { $r = Get-LARedaction 'SECRET' $pw; if ($null -ne $r) { $pw = $r } }
        return $m.Groups['p'].Value + $u + $m.Groups['sp'].Value + $pw }
    Add-LARule $R 'SECURESTRING' '(?<p>ConvertTo-SecureString\s+(?:-String\s+)?)(?<q>[''"])(?<v>.*?)\k<q>' {
        param($m) if ($m.Groups['v'].Value.StartsWith('[REDACTED')) { return $m.Value }
        $r = Get-LARedaction 'SECRET' $m.Groups['v'].Value; if ($null -eq $r) { return $m.Value }
        return $m.Groups['p'].Value + $m.Groups['q'].Value + $r + $m.Groups['q'].Value }
    Add-LARule $R 'NTLM-HASH' '\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b' {
        param($m) $r = Get-LARedaction 'HASH' $m.Value; if ($null -eq $r) { return $m.Value }; return $r }

    # ---- 2. financial identifiers: redacted
    Add-LARule $R 'CARD' '(?<![\d-])[2-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?![\d-])' {
        param($m) $d = $m.Value -replace '\D', ''
        if ($d.Length -lt 13 -or $d.Length -gt 19 -or -not (Test-LALuhn $d)) { return $m.Value }
        $r = Get-LARedaction 'CARD' $m.Value; if ($null -eq $r) { return $m.Value }; return $r }
    Add-LARule $R 'IBAN' '\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b' {
        param($m) if (-not (Test-LAIban $m.Value)) { return $m.Value }
        $r = Get-LARedaction 'IBAN' $m.Value; if ($null -eq $r) { return $m.Value }; return $r } -CaseSensitive

    # ---- 3. e-mail addresses and mail headers
    Add-LARule $R 'EMAIL' '(?<![\w.+-])(?<l>[a-z0-9._%+-]{1,64})@(?<d>[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24})(?![\w-])' {
        param($m) $l = $m.Groups['l'].Value; $d = $m.Groups['d'].Value
        if ($d.ToLowerInvariant().EndsWith('.invalid') -or (Test-LAPseudo "$l@$d")) { return $m.Value }
        if ($script:LA.KeepEmailLocal.Contains($l)) {
            if ($script:LA.DetectOnly) { return $m.Value }
            return $l + '@' + (Convert-LAEmailDomain $d)
        }
        return (Get-LAPseudonym 'EMAIL' "$l@$d") }
    Add-LARule $R 'MAIL-NAMES' '^(?<p>\s*(?:From|To|Cc|Bcc|Reply-To|Sender|Resent-From|Resent-To|X-Original-From|X-Sender|Delivered-To|Return-Path|Disposition-Notification-To)\s*:\s*)(?<v>.*)$' {
        param($m) $v = $m.Groups['v'].Value
        $v = [regex]::Replace($v, '"(?<n>[^"]+)"(?<t>\s*<)', [System.Text.RegularExpressions.MatchEvaluator]{
            param($x) $n = $x.Groups['n'].Value; if (Test-LAPseudo $n) { return $x.Value }
            return '"' + (Get-LAPseudonym 'PERSON' $n) + '"' + $x.Groups['t'].Value })
        $v = [regex]::Replace($v, '(?<h>^|,\s*)(?<n>[^",<>]*[A-Za-z][^",<>]*?)(?<t>\s*<)', [System.Text.RegularExpressions.MatchEvaluator]{
            param($x) $n = $x.Groups['n'].Value.Trim(); if ($n.Length -eq 0 -or (Test-LAPseudo $n)) { return $x.Value }
            return $x.Groups['h'].Value + (Get-LAPseudonym 'PERSON' $n) + $x.Groups['t'].Value })
        return $m.Groups['p'].Value + $v }
    Add-LARule $R 'MAIL-SUBJECT' '^(?<p>\s*(?:Subject|Thread-Topic)\s*:\s*)(?<v>\S.*)$' {
        param($m) return $m.Groups['p'].Value + (Convert-LASubject $m.Groups['v'].Value) }

    # ---- 4. directory names, SIDs, Windows accounts, paths
    Add-LARule $R 'DN-CN' '(?<![\w])CN=(?<v>(?:\\.|[^,=+<>#;"\\])+?)(?=\s*,\s*(?:CN|OU|DC|O|L|ST|C)=)' {
        param($m) $v = $m.Groups['v'].Value.Trim()
        if ($script:LA.KeepCN.Contains($v) -or (Test-LAPseudo $v)) { return $m.Value }
        if ($v.EndsWith('$')) { return 'CN=' + (Get-LAHostPseudonym $v.TrimEnd('$')) + '$' }
        return 'CN=' + (Get-LAPseudonym 'DIRNAME' $v) }
    Add-LARule $R 'DN-DC' '(?<![\w])(?<dcs>DC=[A-Za-z0-9-]+(?:\s*,\s*DC=[A-Za-z0-9-]+)+)' {
        param($m) $parts = @([regex]::Matches($m.Value, 'DC=([A-Za-z0-9-]+)', 'IgnoreCase') | ForEach-Object { $_.Groups[1].Value })
        $d = ($parts -join '.')
        if ($d.ToLowerInvariant().EndsWith('.invalid') -or -not (Test-LAInternalDomain $d)) { return $m.Value }
        $p = Get-LADomainPseudonym $d
        if ($p -eq $d) { return $m.Value }
        return (($p.Split('.') | ForEach-Object { "DC=$_" }) -join ',') }
    Add-LARule $R 'SID' '\bS-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}\b' {
        param($m) return (Get-LAPseudonym 'SID' $m.Value) }
    Add-LARule $R 'UNC-HOST' '(?<![\w\\:])(?<s>\\{4}|\\{2})(?<h>[A-Za-z0-9][A-Za-z0-9._-]*)(?=\\)' {
        param($m) $s = $m.Groups['s'].Value; $h = $m.Groups['h'].Value
        if ($script:LA.LineIsJson -and $s.Length -eq 2) { return $m.Value }          # JSON: \\ is one escaped backslash, UNC is \\\\
        if ($h -match '^(?i:device|globalroot|\?|localhost|wsl\$|tsclient)$') { return $m.Value }
        return $s + (Get-LAHostPseudonym $h) }
    Add-LARule $R 'NB-USER' '(?<![\\/:\w.%$-])(?<d>[A-Za-z][A-Za-z0-9._-]{0,30})(?<s>\\{1,2})(?<u>(?>[\p{L}\p{N}][\p{L}\p{N}._$-]{0,63}))(?![\\/\w])' {
        param($m) $st2 = $script:LA
        $d = $m.Groups['d'].Value; $s = $m.Groups['s'].Value; $u = $m.Groups['u'].Value
        if ($d.Length -eq 1 -or $u -match '[.-]$') { return $m.Value }
        # inside a Windows path that contains spaces (C:\Program Files\Vendor X\Sub\file) -> not an account
        $pre = $st2.CurText.Substring([Math]::Max(0, $m.Index - 260), [Math]::Min(260, $m.Index))
        if ($pre -match '(?:[A-Za-z]:|\\\\[\w.-]+)\\[^<>"''|\r\n=]*$') { return $m.Value }
        if ($d -match '^(?i:root|global|globalroot|sessions|basenamedobjects|knowndlls|driver|filesystem|mup|pipe|rpc control|callback|kernelobjects|objecttypes|nls|udfs|ntfs)$') { return $m.Value }
        if ($s.Length -eq 1 -and $st2.LineIsJson -and $u -cmatch '^[ntrbfu]') { return $m.Value }   # JSON escape like \n
        if ($d -match '^(?i:windows|system32|syswow64|winsxs|program files.*|programdata|users|temp|tmp|appdata|local|roaming|device|harddiskvolume\d*|software|system|microsoft|hklm|hkcu|hku|hkcr|hkey_\w+|registry|machine|sam|security|documents|desktop|downloads|inetpub|wwwroot|drivers|config|logs?|etc|var|bin|usr|opt|services|controlset\d*|currentcontrolset|policies|classes|wow6432node|sysvol|netlogon|c\$|admin\$|ipc\$)$') { return $m.Value }
        if ($u -match '(?i)\.(exe|dll|sys|log|txt|ps1|psm1|bat|cmd|vbs|js|ini|xml|json|evtx|dat|tmp|lnk|msi|zip|cab|config|db|reg)$') { return $m.Value }
        if ($st2.KeepNb.Contains($d)) { return $m.Value }
        if (Test-LAPseudo $d) { $dn = $d }
        elseif ($d.Contains('.')) { $dn = Get-LADomainPseudonym $d } else { $dn = Get-LAPseudonym 'NBDOMAIN' $d }
        if (Test-LAPseudo $u) { $un = $u }
        elseif ($u.EndsWith('$')) { $un = (Get-LAHostPseudonym $u.TrimEnd('$')) + '$' }
        elseif (Test-LAKeepUser $u) { $un = $u }
        else { $un = Get-LAPseudonym 'USER' $u }
        return $dn + $s + $un }
    Add-LARule $R 'PROFILE-PATH' '(?<p>(?:[A-Z]:)?\\{1,2}(?:Users|Documents and Settings)\\{1,2}|/Users/|/home/|/var/mail/|/var/spool/mail/|/var/spool/cron/crontabs/)(?<u>[^\\/\s"''<>:|*?,;]+)' {
        param($m) $u = $m.Groups['u'].Value
        if ($u -match '^(?i:public|default|default user|all users|shared|guest|\.localized|localservice|networkservice|systemprofile)$') { return $m.Value }
        return $m.Groups['p'].Value + (Convert-LAFieldValue 'USER' $u) }

    # ---- 5. structured fields (Windows EventData XML, XML elements, JSON, key=value)
    $keyAlt = Get-LAKeyAlternation (@($cfg.UserKeys) + @($cfg.HostKeys) + @($cfg.DomainKeys) + @($cfg.PersonKeys) + @($cfg.SubjectKeys))
    $fieldEval = {
        param($m) $kind = $script:LA.KeyKinds[(Get-LAKeyNorm $m.Groups['k'].Value)]
        if (-not $kind) { return $m.Value }
        foreach ($g in @('v','qv','sv')) {
            $grp = $m.Groups[$g]
            if ($grp.Success) {
                $new = Convert-LAFieldValue $kind $grp.Value
                if ($new -eq $grp.Value) { return $m.Value }
                return Set-LAGroup $m $grp $new
            }
        }
        return $m.Value }
    Add-LARule $R 'XML-DATA' ('<Data Name=(?<q>["''])(?<k>' + $keyAlt + ')\k<q>\s*>(?<v>[^<]*)</Data>') $fieldEval
    Add-LARule $R 'XML-ELEM' ('<(?<k>' + $keyAlt + ')>(?<v>[^<]*)</\k<k>>') $fieldEval
    Add-LARule $R 'JSON-FIELD' ('"(?<k>' + $keyAlt + ')"\s*:\s*"(?<v>(?:[^"\\]|\\.)*)"') $fieldEval
    Add-LARule $R 'KV-FIELD' ('(?<![\w.-])(?<k>' + $keyAlt + ')\s*=\s*(?:"(?<qv>[^"]*)"|''(?<sv>[^'']*)''|(?<v>[^\s",;&}\]\)]+))') $fieldEval

    # ---- 6. Linux / macOS / network-device phrases (sshd, sudo, su, pam, ASA ...)
    $phrases = @(
        @{ P = '\b(?:invalid|illegal)\s+user\s+(?<u>\S+?)(?=\s+from\b|\s+port\b|\s*$)'; NoSweep = $true },
        @{ P = '\bconnection (?:closed|reset) by (?:authenticating|invalid) user (?<u>\S+)'; NoSweep = $true },
        @{ P = '\bfailed (?:password|publickey|none|keyboard-interactive/pam) for (?!invalid user )(?<u>\S+) from\b'; NoSweep = $true },
        @{ P = '\baccepted (?:password|publickey|keyboard-interactive/pam|gssapi-with-mic|hostbased) for (?<u>\S+) from\b'; NoSweep = $false },
        @{ P = '\b(?:session (?:opened|closed)|authentication failure|password changed|changed password|check pass) for (?:user )?[''"]?(?<u>[A-Za-z0-9._@$-]+)'; NoSweep = $false },
        @{ P = '\bsudo(?:\[\d+\])?:\s+(?<u>[\p{L}\p{N}._-]+)\s*:'; NoSweep = $false },
        @{ P = '\bsu(?:\[\d+\])?:\s+\(to (?<t>[A-Za-z0-9._-]+)\) (?<u>[\p{L}\p{N}._-]+) on'; NoSweep = $false },
        @{ P = '\b(?:new user|delete user|add user|removed user|user)\s*:\s*name=[''"]?(?<u>[\p{L}\p{N}._-]+)'; NoSweep = $false },
        @{ P = '\buid=\d+\((?<u>[^)\s]+)\)'; NoSweep = $false },
        @{ P = '\b(?:for|of|by) user\s+[''"]?(?<u>[\p{L}\p{N}._$-]+)'; NoSweep = $false },
        @{ P = '\b(?:f??r|von|durch) (?:den )?(?:Benutzer|Benutzerkonto|Konto)\s+[''"]?(?<u>[\p{L}\p{N}._$-]+)'; NoSweep = $false },
        @{ P = '\b(?:Benutzer|Benutzername|Anmeldename)\s*[:=]\s*[''"]?(?<u>[\p{L}\p{N}._$-]+)'; NoSweep = $false },
        @{ P = '\buser\s+[''"](?<u>[^''"]+)[''"]'; NoSweep = $false },
        @{ P = '\b(?:logged in|login|logon|authenticated) (?:as|by)\s+[''"]?(?<u>[\p{L}\p{N}._$-]+)'; NoSweep = $false },
        @{ P = '\b(?:user|username)\s*:\s*[''"]?(?<u>[\p{L}\p{N}._$-]+)'; NoSweep = $false }
    )
    foreach ($ph in $phrases) {
        if ($ph.NoSweep) {
            $ev = {
                param($m) $script:LA.CtxNoSweep = $true
                try {
                    $out = $m.Value
                    foreach ($gn in @('u','t')) { }   # single group in these phrases
                    $g = $m.Groups['u']
                    if ($g.Success) { $new = Convert-LAFieldValue 'USER' $g.Value; if ($new -ne $g.Value) { $out = Set-LAGroup $m $g $new } }
                    return $out
                } finally { $script:LA.CtxNoSweep = $false } }
        } else {
            $ev = {
                param($m) $groups = @()
                foreach ($gn in @('u','t')) { $g = $m.Groups[$gn]; if ($g.Success) { $groups += $g } }
                $out = $m.Value
                foreach ($g in ($groups | Sort-Object Index -Descending)) {
                    $new = Convert-LAFieldValue 'USER' $g.Value
                    if ($new -ne $g.Value) {
                        $rel = $g.Index - $m.Index
                        $out = $out.Substring(0, $rel) + $new + $out.Substring($rel + $g.Length)
                    }
                }
                return $out }
        }
        Add-LARule $R 'PHRASE' $ph.P $ev
    }

    # ---- 6b. rendered Windows event messages (English + German labels, e.g. Event Viewer / SIEM CSV exports)
    $labelKinds = @{
        'account name' = 'USER'; 'user name' = 'USER'; 'logon account' = 'USER'; 'target account name' = 'USER'; 'new account name' = 'USER'
        'kontoname' = 'USER'; 'benutzername' = 'USER'; 'anmeldekonto' = 'USER'; 'zielkontoname' = 'USER'; 'neuer kontoname' = 'USER'
        'account domain' = 'NBDOM'; ('kontodom' + [char]0xE4 + 'ne') = 'NBDOM'; 'target domain' = 'NBDOM'
        'workstation name' = 'HOST'; 'source workstation' = 'HOST'; 'caller computer name' = 'HOST'; 'client name' = 'HOST'; 'computer name' = 'HOST'
        'arbeitsstationsname' = 'HOST'; 'quellarbeitsstation' = 'HOST'; 'aufrufender computername' = 'HOST'; 'clientname' = 'HOST'; 'computername' = 'HOST'
        'display name' = 'PERSON'; 'anzeigename' = 'PERSON'
    }
    $st.LabelKinds = $labelKinds
    $labelAlt = Get-LAKeyAlternation @($labelKinds.Keys)
    Add-LARule $R 'MSG-LABEL' ('(?<![\w-])(?<k>' + $labelAlt + ')\s*:[ \t]*(?<v>[^\s\t\r\n"<>,;|][^\t\r\n"<>,;|]*?)(?=[ ]{2,}|\t|\r|\n|"|<|,|;|\||\\[rnt]|$)') {
        param($m) $kind = $script:LA.LabelKinds[$m.Groups['k'].Value.ToLowerInvariant()]
        if (-not $kind) { return $m.Value }
        $g = $m.Groups['v']
        $new = Convert-LAFieldValue $kind $g.Value
        if ($new -eq $g.Value) { return $m.Value }
        return Set-LAGroup $m $g $new }

    # ---- 6c. cloud identities: AWS ARNs, SharePoint/OneDrive personal sites
    Add-LARule $R 'AWS-ARN' 'arn:aws[\w-]*:(?:iam|sts)::\d{12}:(?<kind>user|assumed-role|federated-user)/(?:[\w+=,.@-]+/)*?(?<u>[\w+=,.@-]+)(?=["\s,;}\]]|$)' {
        param($m) $g = $m.Groups['u']
        $new = $g.Value
        if ($new.Contains('@')) { return $m.Value }          # e-mail session names are handled by the EMAIL rule
        $new = Convert-LAFieldValue 'USER' $g.Value
        if ($new -eq $g.Value) { return $m.Value }
        return Set-LAGroup $m $g $new }
    Add-LARule $R 'SP-PERSONAL' '(?<p>/personal/)(?<u>[^/\s"''?#&]+)' {
        param($m) $g = $m.Groups['u']
        if (Test-LAPseudo $g.Value) { return $m.Value }
        return $m.Groups['p'].Value + (Get-LAPseudonym 'USER' $g.Value) }

    # ---- 7. syslog header host name (RFC 3164 / ISO / RFC 5424)
    Add-LARule $R 'SYSLOG-HOST' '^(?<p>(?:<\d{1,3}>)?(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+)(?<h>[A-Za-z0-9][A-Za-z0-9._-]*)(?=\s+(?:[^\s:]+?(?:\[\d+\])?\s?)?:)' {
        param($m) return $m.Groups['p'].Value + (Get-LAHostPseudonym $m.Groups['h'].Value) } -CaseSensitive
    Add-LARule $R 'SYSLOG5424-HOST' '^(?<p><\d{1,3}>1\s+\S+\s+)(?<h>[A-Za-z0-9][A-Za-z0-9._-]*)(?=\s)' {
        param($m) return $m.Groups['p'].Value + (Get-LAHostPseudonym $m.Groups['h'].Value) }

    # ---- 8. internal FQDNs anywhere in free text
    $doms = @($st.InternalDomains) + @($cfg.DefaultInternalSuffixes)
    $domAlt = Get-LAKeyAlternation $doms
    Add-LARule $R 'INTERNAL-FQDN' ('(?<![\w.@-])(?<f>(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:' + $domAlt + '))(?![\w-]|\.[a-z0-9])') {
        param($m) $f = $m.Groups['f'].Value
        if ($f.ToLowerInvariant().EndsWith('.invalid')) { return $m.Value }
        $p = Get-LAHostPseudonym $f
        if ($p -eq $f -and $script:LA.InternalDomains -contains $f.ToLowerInvariant()) { return Get-LADomainPseudonym $f }
        return $p }
    if ($st.InternalDomains.Count -gt 0) {
        Add-LARule $R 'INTERNAL-DOMAIN' ('(?<![\w.@-])(?<f>' + (Get-LAKeyAlternation $st.InternalDomains) + ')(?![\w-]|\.[a-z0-9])') {
            param($m) return Get-LADomainPseudonym $m.Groups['f'].Value }
    }

    # ---- 9. network identifiers
    Add-LARule $R 'IPV6' '(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3}|:?)(?:%[\w.]+)?(?![\w:.])' {
        param($m) $v = $m.Value
        $core = $v -replace '%.*$', ''
        if (-not ($core.Contains('::') -or ($core.Split(':').Count -ge 8))) { return $v }
        $ip = $null
        if (-not [System.Net.IPAddress]::TryParse($core, [ref]$ip)) { return $v }
        if ($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $v }
        $n = $ip.ToString().ToLowerInvariant()
        if ($n -eq '::' -or $n -eq '::1' -or $script:LA.KeepIPs.Contains($n) -or $n.StartsWith('2001:db8:') -or $n.StartsWith('ff')) { return $v }
        if ($ip.IsIPv4MappedToIPv6) {
            $v4 = $core.Substring($core.LastIndexOf(':') + 1)
            if (-not $script:LA_IPv4Re.IsMatch($v4)) { return $v }
            return '::ffff:' + (Convert-LAIPv4 $v4)
        }
        return (Get-LAPseudonym 'IPV6' $core) }
    Add-LARule $R 'IPV4' '(?<![\w.])(?<ip>(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?!\w|\.\d)' {
        param($m) return (Convert-LAIPv4 $m.Groups['ip'].Value) }
    Add-LARule $R 'MAC' '(?<![\w:-])[0-9A-Fa-f]{2}(?<s>[:-])(?:[0-9A-Fa-f]{2}\k<s>){4}[0-9A-Fa-f]{2}(?![\w:-])' {
        param($m) $v = $m.Value; $n = Get-LANorm 'MAC' $v
        if ($n -eq '000000000000' -or $n -eq 'ffffffffffff') { return $v }
        $p = Get-LAPseudonym 'MAC' $v $n
        if ($script:LA.DetectOnly) { return $v }
        $hx = $p.Replace(':', '')
        if ($v -cmatch '[A-F]') { $hx = $hx.ToUpperInvariant() }
        return (($hx -split '(..)' | Where-Object { $_ }) -join $m.Groups['s'].Value) }
    Add-LARule $R 'PHONE' '(?<![\w+])\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){5,13}\d(?!\w)' {
        param($m) $d = $m.Value -replace '\D', ''
        if ($d.Length -lt 8 -or $d.Length -gt 15) { return $m.Value }
        return (Get-LAPseudonym 'PHONE' $m.Value) }

    # ---- 10. optional time shift (ISO 8601 + RFC 3164)
    if ([int]$cfg.TimeShiftDays -ne 0) {
        Add-LARule $R 'TIME-ISO' '\b(?<d>\d{4}-\d{2}-\d{2})(?<sep>[T ])(?<t>\d{2}:\d{2}:\d{2})' {
            param($m) if ($script:LA.DetectOnly) { return $m.Value }
            $dt = [datetime]::MinValue
            if (-not [datetime]::TryParseExact($m.Groups['d'].Value + ' ' + $m.Groups['t'].Value, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$dt)) { return $m.Value }
            $dt = $dt.AddDays([int]$script:LA.Config.TimeShiftDays); Add-LAStat 'TIME-SHIFTED'
            return $dt.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) + $m.Groups['sep'].Value + $dt.ToString('HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }
        Add-LARule $R 'TIME-SYSLOG' '^(?<pri><\d{1,3}>)?(?<mo>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?<dd>\d{1,2})\s(?<t>\d{2}:\d{2}:\d{2})' {
            param($m) if ($script:LA.DetectOnly) { return $m.Value }
            $ci = [Globalization.CultureInfo]::InvariantCulture
            $dt = [datetime]::ParseExact(('{0} {1} {2} {3}' -f (Get-Date).Year, $m.Groups['mo'].Value, $m.Groups['dd'].Value, $m.Groups['t'].Value), 'yyyy MMM d HH:mm:ss', $ci)
            $dt = $dt.AddDays([int]$script:LA.Config.TimeShiftDays); Add-LAStat 'TIME-SHIFTED'
            return $m.Groups['pri'].Value + $dt.ToString('MMM', $ci) + ' ' + $dt.Day.ToString().PadLeft(2) + ' ' + $dt.ToString('HH:mm:ss', $ci) } -CaseSensitive
    }
    return ,$R
}

# --------------------------------------------------------------------------- free-text sweep of known identifiers

function Set-LASweep {
    <#
      Entries: list of @{ Type; Value }. Builds case-insensitive whole-token regexes
      (longest first). Mode 'transform' replaces with pseudonyms, 'leakcheck' records hits.
    #>
    param($Entries, [string]$Mode = 'transform')
    $st = $script:LA
    $min = [int]$st.Config.MinSweepLength
    $types = @{}
    foreach ($e in $Entries) {
        $v = ([string]$e.Value).Trim()
        if ($v.Length -lt $min -or $v -match '^\d+$' -or $st.SweepExclude.Contains($v) -or (Test-LAPseudo $v)) { continue }
        $k = $v.ToLowerInvariant()
        if (-not $types.ContainsKey($k)) { $types[$k] = $e.Type }
    }
    $st.SweepType = $types
    $st.SweepMode = $Mode
    $vals = @($types.Keys | Sort-Object { $_.Length } -Descending)
    $res = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $vals.Count; $i += 400) {
        $chunk = $vals[$i..([Math]::Min($i + 399, $vals.Count - 1))] | ForEach-Object { [regex]::Escape($_) }
        $res.Add([regex]::new('(?<![\p{L}\p{N}])(?:' + ($chunk -join '|') + ')(?![\p{L}\p{N}])', $script:LA_RxOpt))
    }
    $st.SweepRes = $res.ToArray()
    $st.SweepEval = [System.Text.RegularExpressions.MatchEvaluator]{
        param($m) $s = $script:LA
        $t = $s.SweepType[$m.Value.ToLowerInvariant()]
        if ($null -eq $t) { return $m.Value }
        if ($s.SweepMode -eq 'leakcheck') { Add-LADetection ('LITERAL-' + $t) $m.Value ($m.Value.ToLowerInvariant()); return $m.Value }
        Add-LAStat 'FREE-TEXT-HITS'
        if ($t -eq 'HOST') { return (Get-LAHostPseudonym $m.Value) }
        if ($t -eq 'EMAIL') { return (Get-LAPseudonym 'EMAIL' $m.Value) }
        return (Get-LAPseudonym $t $m.Value)
    }
    return $types.Count
}

function Import-LAKnownIdentifiers {
    param([string]$Path)
    $list = New-Object System.Collections.Generic.List[object]
    if (-not $Path) { return ,$list }
    if (-not (Test-Path -LiteralPath $Path)) { throw "KnownIdentifiersFile not found: $Path" }
    foreach ($row in (Import-Csv -LiteralPath $Path -Encoding UTF8)) {
        $t = ([string]$row.Type).Trim().ToUpperInvariant()
        if ($t -notin @('PERSON','USER','HOST','EMAIL','CUSTOM','DIRNAME')) { $t = 'CUSTOM' }
        if ($row.Value) { $list.Add(@{ Type = $t; Value = [string]$row.Value }) }
    }
    return ,$list
}

# --------------------------------------------------------------------------- line transform

function Convert-LALine {
    param([string]$Line)
    if ([string]::IsNullOrEmpty($Line)) { return $Line }
    $st = $script:LA
    $st.LineIsJson = $Line.Contains('":')
    $s = $Line
    foreach ($r in $st.Rules) { $st.CurText = $s; $s = $r.Re.Replace($s, $r.Eval) }
    foreach ($re in $st.SweepRes) { $s = $re.Replace($s, $st.SweepEval) }
    return $s
}

function Convert-LAColumns {
    param([string]$Line, [hashtable]$Cols, [string]$Delim)
    if ($Delim -eq ',') { $parts = $script:LA_CsvSplit.Split($Line) } else { $parts = $Line.Split(' ') }
    foreach ($idx in @($Cols.Keys)) {
        if ($idx -ge $parts.Length) { continue }
        $raw = $parts[$idx]
        $q = ($raw.Length -ge 2 -and $raw.StartsWith('"') -and $raw.EndsWith('"'))
        if ($q) { $val = $raw.Substring(1, $raw.Length - 2).Replace('""', '"') } else { $val = $raw }
        $new = Convert-LAFieldValue $Cols[$idx] $val
        if ($new -ne $val) {
            if ($q) { $parts[$idx] = '"' + $new.Replace('"', '""') + '"' } else { $parts[$idx] = $new }
        }
    }
    return [string]::Join($Delim, $parts)
}

function Get-LAColumnKinds {
    param([string[]]$Names)
    $cols = @{}
    for ($i = 0; $i -lt $Names.Count; $i++) {
        $n = Get-LAKeyNorm ($Names[$i].Trim().Trim('"'))
        $k = $script:LA.ColKinds[$n]
        if ($k) { $cols[$i] = $k }
    }
    return $cols
}

# --------------------------------------------------------------------------- file reading

function Resolve-LAFullPath {
    # Long, canonical path (8.3 short names expanded) so relative paths are computed correctly.
    param([string]$Path)
    return (Get-Item -LiteralPath $Path -Force).FullName.TrimEnd('\', '/')
}

function Get-LAInputFiles {
    param([string]$InputPath)
    $root = Resolve-LAFullPath $InputPath
    $list = New-Object System.Collections.Generic.List[object]
    if (Test-Path -LiteralPath $root -PathType Leaf) {
        $f = Get-Item -LiteralPath $root
        $list.Add([pscustomobject]@{ FullName = $f.FullName; Rel = $f.Name; Size = $f.Length; Ext = $f.Extension.ToLowerInvariant(); Skip = $null })
        return ,$list
    }
    $dirs = Get-ChildItem -LiteralPath $root -Recurse -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*.logarchive' }
    foreach ($d in $dirs) {
        $list.Add([pscustomobject]@{ FullName = $d.FullName; Rel = $d.FullName.Substring($root.Length).TrimStart('\', '/'); Size = 0; Ext = '.logarchive'; Skip = 'macOS log archive - export on a Mac: log show --archive X.logarchive --style ndjson > X.ndjson' })
    }
    $files = Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | Sort-Object FullName
    foreach ($f in $files) {
        if ($f.FullName -match '\.logarchive[\\/]') { continue }
        $ext = $f.Extension.ToLowerInvariant()
        $skip = $script:LA_SkipExt[$ext]
        $list.Add([pscustomobject]@{ FullName = $f.FullName; Rel = $f.FullName.Substring($root.Length).TrimStart('\', '/'); Size = $f.Length; Ext = $ext; Skip = $skip })
    }
    return ,$list
}

function Get-LATextEncoding {
    # Returns an Encoding, or $null for binary content.
    param([byte[]]$Head, [int]$Count)
    if ($Count -ge 3 -and $Head[0] -eq 0xEF -and $Head[1] -eq 0xBB -and $Head[2] -eq 0xBF) { return New-Object System.Text.UTF8Encoding($false) }
    if ($Count -ge 2 -and $Head[0] -eq 0xFF -and $Head[1] -eq 0xFE) { return [System.Text.Encoding]::Unicode }
    if ($Count -ge 2 -and $Head[0] -eq 0xFE -and $Head[1] -eq 0xFF) { return [System.Text.Encoding]::BigEndianUnicode }
    if ($Count -eq 0) { return New-Object System.Text.UTF8Encoding($false) }
    $zeroOdd = 0; $zeroEven = 0
    for ($i = 0; $i -lt $Count; $i++) { if ($Head[$i] -eq 0) { if ($i % 2) { $zeroOdd++ } else { $zeroEven++ } } }
    if ($zeroOdd -gt $Count * 0.3 -and $zeroEven -lt $Count * 0.05) { return [System.Text.Encoding]::Unicode }
    if ($zeroEven -gt $Count * 0.3 -and $zeroOdd -lt $Count * 0.05) { return [System.Text.Encoding]::BigEndianUnicode }
    if (($zeroOdd + $zeroEven) -gt 0) { return $null }
    $ctrl = 0
    for ($i = 0; $i -lt $Count; $i++) { $b = $Head[$i]; if ($b -lt 9 -or ($b -gt 13 -and $b -lt 32 -and $b -ne 27)) { $ctrl++ } }
    if ($ctrl -gt $Count * 0.1) { return $null }
    try {
        $n = [Math]::Max(0, $Count - 4)
        [void](New-Object System.Text.UTF8Encoding($false, $true)).GetString($Head, 0, $n)
        return New-Object System.Text.UTF8Encoding($false)
    } catch {
        return [System.Text.Encoding]::GetEncoding('iso-8859-1')
    }
}

function Open-LALineSource {
    param([string]$Path)
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($ext -eq '.evtx') {
        if (-not (Test-LAIsWindows)) { throw 'EVTX files can only be read on Windows.' }
        $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Path, [System.Diagnostics.Eventing.Reader.PathType]::FilePath)
        $r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
        return @{ Kind = 'evtx'; Reader = $r; Encoding = 'evtx'; Errors = 0; Stream = $null }
    }
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    if ($ext -eq '.gz') {
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
        $sr = New-Object System.IO.StreamReader($gz, (New-Object System.Text.UTF8Encoding($false)), $true)
        return @{ Kind = 'text'; Reader = $sr; Encoding = 'gzip/utf-8'; Errors = 0; Stream = $fs }
    }
    $head = New-Object byte[] 8192
    $n = $fs.Read($head, 0, $head.Length)
    [void]$fs.Seek(0, [System.IO.SeekOrigin]::Begin)
    $enc = Get-LATextEncoding $head $n
    if ($null -eq $enc) { $fs.Dispose(); return $null }
    $sr = New-Object System.IO.StreamReader($fs, $enc, $true)
    return @{ Kind = 'text'; Reader = $sr; Encoding = $enc.WebName; Errors = 0; Stream = $fs }
}

function Read-LANextLine {
    param($Src)
    if ($Src.Kind -eq 'evtx') {
        for ($try = 0; $try -lt 1000; $try++) {
            try {
                $ev = $Src.Reader.ReadEvent()
                if ($null -eq $ev) { return $null }
                try { return ($ev.ToXml() -replace "[\r\n]+", ' ') } finally { $ev.Dispose() }
            } catch { $Src.Errors++ }
        }
        return $null
    }
    return $Src.Reader.ReadLine()
}

function Close-LALineSource {
    param($Src)
    if ($null -eq $Src) { return }
    try { $Src.Reader.Dispose() } catch { }
    if ($Src.Stream) { try { $Src.Stream.Dispose() } catch { } }
}

function Get-LAHeadLines {
    param([string]$Path, [int]$Count = 40)
    $out = New-Object System.Collections.Generic.List[string]
    $src = $null
    try {
        $src = Open-LALineSource $Path
        if ($null -eq $src) { return ,$out }
        while ($out.Count -lt $Count) { $l = Read-LANextLine $src; if ($null -eq $l) { break }; $out.Add($l) }
    } catch { } finally { Close-LALineSource $src }
    return ,$out
}

function Invoke-LAProcessFile {
    <#
      Streams one file through the engine. Writer = $null -> no output (detect / validate).
      AfterLine: scriptblock run after every line (validator). KeyCollector: gets each raw line (inventory).
    #>
    param([string]$Path, $Writer, [scriptblock]$AfterLine, [scriptblock]$KeyCollector, [int]$MaxLines = 0)
    $st = $script:LA
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    $res = @{ LinesIn = 0; LinesOut = 0; Encoding = ''; Errors = 0; Status = 'ok' }
    $src = Open-LALineSource $Path
    if ($null -eq $src) { $res.Status = 'skipped-binary'; return $res }
    $res.Encoding = $src.Encoding
    $cols = $null; $delim = ','; $headerLine = 0
    $inPk = $false; $isEml = ($ext -eq '.eml'); $inBody = $false; $bodyNoted = $false
    $redactBody = ($st.Config.EmlBody -eq 'redact')
    try {
        while ($true) {
            if ($MaxLines -gt 0 -and $res.LinesIn -ge $MaxLines) { $res.Status = 'sampled'; break }
            $line = Read-LANextLine $src
            if ($null -eq $line) { break }
            $res.LinesIn++
            $st.CurrentLine = $res.LinesIn
            if ($KeyCollector) { & $KeyCollector $line }
            $out = $null
            if ($inPk) {
                if ($line -match '-----END [A-Z0-9 ]*PRIVATE KEY-----') { $inPk = $false }
                if ($AfterLine) { & $AfterLine }
                continue
            }
            if ($line -match '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' -and $line -notmatch '-----END [A-Z0-9 ]*PRIVATE KEY-----') {
                $inPk = $true
                $r = Get-LARedaction 'PRIVATE-KEY' 'BEGIN PRIVATE KEY'
                if ($null -eq $r) { $out = $line } else { $out = $r }
            }
            elseif ($isEml -and $inBody -and $redactBody -and -not $st.DetectOnly) {
                if ($bodyNoted) { if ($AfterLine) { & $AfterLine }; continue }
                $bodyNoted = $true; Add-LAStat 'MAIL-BODY'
                $out = '[REDACTED-MAIL-BODY]'
            }
            else {
                if ($isEml -and -not $inBody -and $line.Length -eq 0) { $inBody = $true }
                if ($null -eq $cols -and $res.LinesIn -le 30) {
                    if ($line.StartsWith('#Fields:')) {
                        $h = $line.Substring(8).Trim()
                        if ($h.Contains(',')) { $delim = ','; $names = $script:LA_CsvSplit.Split($h) } else { $delim = ' '; $names = $h -split '\s+' }
                        $c = Get-LAColumnKinds $names
                        if ($c.Count -gt 0) { $cols = $c; $headerLine = $res.LinesIn }
                    }
                    elseif ($res.LinesIn -eq 1 -and $line.Contains(',') -and -not $line.TrimStart().StartsWith('{') -and -not $line.TrimStart().StartsWith('<')) {
                        $c = Get-LAColumnKinds ($script:LA_CsvSplit.Split($line))
                        if ($c.Count -gt 0) { $cols = $c; $delim = ','; $headerLine = 1 }
                    }
                }
                $work = $line
                if ($null -ne $cols -and $res.LinesIn -gt $headerLine -and -not $line.StartsWith('#')) { $work = Convert-LAColumns $line $cols $delim }
                $out = Convert-LALine $work
            }
            if ($null -ne $Writer) { $Writer.WriteLine($out); $res.LinesOut++ }
            if ($AfterLine) { & $AfterLine }
        }
    } finally {
        $res.Errors = $src.Errors
        Close-LALineSource $src
    }
    return $res
}

function Get-LAFormatGuess {
    param([string]$Path, $Head)
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($ext -eq '.evtx') { return 'evtx' }
    $lines = @($Head | Where-Object { $_ -and $_.Trim() })
    if ($lines.Count -eq 0) { return 'empty' }
    $t = $lines -join "`n"
    $first = $lines[0].TrimStart()
    if ($t -match '<Event xmlns') { return 'windows-event-xml' }
    if (@($lines | Where-Object { $_.StartsWith('#Fields:') }).Count -gt 0) {
        if (($lines | Where-Object { $_.StartsWith('#Fields:') } | Select-Object -First 1).Contains(',')) { return 'w3c-csv (Exchange tracking)' }
        return 'w3c (IIS)'
    }
    if ($first.StartsWith('{')) { if (@($lines | Where-Object { $_.TrimStart().StartsWith('{') }).Count -gt 1) { return 'jsonl/ndjson' }; return 'json' }
    if ($first.StartsWith('[')) { return 'json' }
    if ($first -match '^<\?xml|^<[A-Za-z]') { return 'xml' }
    if ($t -match 'CEF:\d\|') { return 'cef' }
    if ($t -match 'LEEF:\d') { return 'leef' }
    if ($first -match '^<\d{1,3}>1 ') { return 'syslog-rfc5424' }
    if ($first -cmatch '^(<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d ') { return 'syslog-rfc3164' }
    if ($first -match '^type=\w+ msg=audit\(') { return 'linux-auditd' }
    if ($ext -eq '.eml' -or $t -match '(?m)^(Received|Return-Path|Message-ID|DKIM-Signature):') { return 'email-rfc822' }
    if ($ext -in @('.csv', '.tsv') -or (($first.ToCharArray() | Where-Object { $_ -eq ',' }).Count -ge 3)) { return 'csv' }
    if ($first -match '^\S+ \S+ \S+ \[[^\]]+\] "') { return 'web-access-log (common/combined)' }
    if ($t -match '\b[\w.-]+=\S+.*\b[\w.-]+=\S+') { return 'key-value' }
    return 'text'
}

function Get-LASourceGuess {
    param([string]$Path, $Head)
    $name = [System.IO.Path]::GetFileName($Path)
    $t = (@($Head) -join "`n")
    $score = [ordered]@{ windows = 0; linux = 0; macos = 0; firewall = 0; mail = 0; 'server/web' = 0 }
    if ($name -match '(?i)\.evtx$|security|sysmon|powershell|system\.evtx|application\.evtx') { $score.windows += 3 }
    if ($t -match '<Event xmlns|Microsoft-Windows-|EventID|S-1-5-21-') { $score.windows += 3 }
    if ($name -match '(?i)auth\.log|secure|syslog|messages|audit\.log|kern\.log|cron|journal|daemon\.log') { $score.linux += 3 }
    if ($t -match 'sshd\[|sudo:|pam_unix|systemd\[|type=\w+ msg=audit|CRON\[|_HOSTNAME') { $score.linux += 3 }
    if ($name -match '(?i)system\.log|install\.log|wifi\.log|unified|logarchive|\.ips$|asl') { $score.macos += 3 }
    if ($t -match 'com\.apple\.|loginwindow|kernel\[0\]|/Users/|opendirectoryd|launchd\[') { $score.macos += 3 }
    if ($name -match '(?i)fortigate|forti|paloalto|panos|asa|firewall|fw|pfsense|filterlog|checkpoint|sonicwall|sophos|ufw|iptables|pfirewall') { $score.firewall += 3 }
    if ($t -match 'devname=|type="?traffic|%ASA-|%FTD-|TRAFFIC,|THREAT,|filterlog|UFW BLOCK|IN=\S* OUT=|action=(allow|deny|drop)|policyid=') { $score.firewall += 3 }
    if ($name -match '(?i)mail|maillog|postfix|exim|dovecot|msgtrk|messagetracking|smtp|\.eml$') { $score.mail += 3 }
    if ($t -match 'postfix/|exim|dovecot|MSGTRK|sender-address|recipient-address|(?m)^(Received|Message-ID):|status=sent|sasl_username') { $score.mail += 3 }
    if ($name -match '(?i)access|error|nginx|apache|httpd|iis|u_ex|w3svc|tomcat|catalina') { $score['server/web'] += 3 }
    if ($t -match '"(GET|POST|PUT|DELETE|HEAD) /|#Fields: date time s-|HTTP/1\.[01]"|W3SVC') { $score['server/web'] += 3 }
    $best = 'unknown'; $max = 0
    foreach ($k in $score.Keys) { if ($score[$k] -gt $max) { $max = $score[$k]; $best = $k } }
    return $best
}

function Get-LACategoryInfo {
    return [ordered]@{
        'USER'        = @('direct identifier', 'pseudonymize (keyed HMAC token usr-...)')
        'PERSON'      = @('direct identifier', 'pseudonymize (person-...)')
        'EMAIL'       = @('direct identifier', 'pseudonymize local part; internal domain pseudonymized, external domain kept (IOC) by default')
        'SID'         = @('direct identifier (account id)', 'pseudonymize; well-known RIDs < 1000 kept')
        'DIRNAME'     = @('direct identifier (AD CN)', 'pseudonymize (cn-...)')
        'PHONE'       = @('direct identifier', 'pseudonymize (phone-...)')
        'HOST'        = @('indirect (often direct: named after users)', 'pseudonymize internal hosts; external FQDNs kept by default')
        'DOMAIN'      = @('indirect (organisation)', 'pseudonymize internal domains (dom-....invalid)')
        'NBDOMAIN'    = @('indirect (organisation / local machine)', 'pseudonymize (DOM-...)')
        'IPV4'        = @('indirect identifier (online identifier, Recital 30)', 'pseudonymize: private->10/8, public->240/4, /24 structure kept; IOC allowlist kept')
        'IPV6'        = @('indirect identifier', 'pseudonymize into 2001:db8::/32')
        'MAC'         = @('indirect identifier (device)', 'pseudonymize (locally administered 02:...)')
        'SUBJECT'     = @('content / may contain personal data', 'pseudonymize (campaign linkability) or redact')
        'SECRET'      = @('sensitive (credentials, tokens, cookies)', 'redact - never mapped')
        'PRIVATE-KEY' = @('sensitive', 'redact - never mapped')
        'HASH'        = @('sensitive (password hashes)', 'redact - never mapped')
        'CARD'        = @('sensitive financial', 'redact - never mapped')
        'IBAN'        = @('sensitive financial', 'redact - never mapped')
    }
}
