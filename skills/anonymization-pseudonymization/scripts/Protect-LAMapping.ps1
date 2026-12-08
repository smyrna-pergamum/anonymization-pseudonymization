#requires -Version 5.1
<#
.SYNOPSIS
  Encrypts / decrypts the mapping list (or any vault file) with a passphrase.
  AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC), key from PBKDF2-SHA256 (600 000 iterations).

.EXAMPLE
  # encrypt and delete the plaintext (run interactively, you are asked for the passphrase)
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Protect-LAMapping.ps1 -Path C:\IR\case42\vault\mapping-20261208-101500.csv -RemovePlaintext
  # decrypt for an authorised re-identification request
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Protect-LAMapping.ps1 -Path C:\IR\case42\vault\mapping-20261208-101500.csv.enc -Decrypt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [switch]$Decrypt,
    [string]$OutFile,
    [switch]$RemovePlaintext,
    [string]$PassphraseEnvVar   # automation only; interactive prompt is preferred
)
$ErrorActionPreference = 'Stop'
$magic = [System.Text.Encoding]::ASCII.GetBytes('LAENC1')
$iter = 600000

function Get-Passphrase([switch]$Confirm) {
    if ($PassphraseEnvVar) {
        $v = [Environment]::GetEnvironmentVariable($PassphraseEnvVar)
        if (-not $v) { throw "Environment variable $PassphraseEnvVar is empty." }
        return [System.Text.Encoding]::UTF8.GetBytes($v)
    }
    $s1 = Read-Host -AsSecureString 'Passphrase (min. 16 characters)'
    $p1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s1))
    if ($Confirm) {
        $s2 = Read-Host -AsSecureString 'Repeat passphrase'
        $p2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s2))
        if ($p1 -ne $p2) { throw 'Passphrases differ.' }
    }
    if ($p1.Length -lt 16) { throw 'Passphrase too short (min. 16 characters).' }
    return [System.Text.Encoding]::UTF8.GetBytes($p1)
}

function Get-Keys([byte[]]$Pw, [byte[]]$Salt) {
    $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($Pw, $Salt, $iter, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $km = $kdf.GetBytes(64); $kdf.Dispose()
    return ,$km
}

$full = (Resolve-Path -LiteralPath $Path).ProviderPath
if (-not $Decrypt) {
    if (-not $OutFile) { $OutFile = "$full.enc" }
    $pw = Get-Passphrase -Confirm
    $plain = [System.IO.File]::ReadAllBytes($full)
    $salt = New-Object byte[] 16; $iv = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($salt); $rng.GetBytes($iv); $rng.Dispose()
    $km = Get-Keys $pw $salt
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = [byte[]]$km[0..31]; $aes.IV = $iv; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
    $ct =$aes.CreateEncryptor().TransformFinalBlock($plain, 0, $plain.Length); $aes.Dispose()
    $body = [byte[]]($magic + $salt + $iv + $ct)
    $hm = [System.Security.Cryptography.HMACSHA256]::new([byte[]]$km[32..63])
    $tag = $hm.ComputeHash([byte[]]$body); $hm.Dispose()
    [System.IO.File]::WriteAllBytes($OutFile, [byte[]]($body + $tag))
    [Array]::Clear($plain, 0, $plain.Length); [Array]::Clear($km, 0, $km.Length); [Array]::Clear($pw, 0, $pw.Length)
    Write-Host "Encrypted -> $OutFile"
    if ($RemovePlaintext) {
        # overwrite once, then delete (not a guarantee on SSDs / snapshots / backups)
        $len = (Get-Item -LiteralPath $full).Length
        [System.IO.File]::WriteAllBytes($full, (New-Object byte[] $len))
        Remove-Item -LiteralPath $full -Force
        Write-Host 'Plaintext overwritten and deleted.'
    }
} else {
    if (-not $OutFile) { $OutFile = $full -replace '\.enc$', '' ; if ($OutFile -eq $full) { $OutFile = "$full.dec" } }
    if (Test-Path -LiteralPath $OutFile) { throw "Output exists: $OutFile" }
    $pw = Get-Passphrase
    $all = [System.IO.File]::ReadAllBytes($full)
    if ([System.Text.Encoding]::ASCII.GetString($all, 0, 6) -ne 'LAENC1') { throw 'Not a LAENC1 file.' }
    $salt = [byte[]]$all[6..21]; $iv = [byte[]]$all[22..37]
    $body = [byte[]]$all[0..($all.Length - 33)]; $tag = [byte[]]$all[($all.Length - 32)..($all.Length - 1)]
    $ct = [byte[]]$all[38..($all.Length - 33)]
    $km = Get-Keys $pw $salt
    $hm = [System.Security.Cryptography.HMACSHA256]::new([byte[]]$km[32..63])
    $calc = $hm.ComputeHash($body); $hm.Dispose()
    $diff = 0; for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($calc[$i] -bxor $tag[$i]) }
    if ($diff -ne 0) { throw 'Wrong passphrase or file modified (MAC check failed).' }
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = [byte[]]$km[0..31]; $aes.IV = $iv; $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
    $plain =$aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length); $aes.Dispose()
    [System.IO.File]::WriteAllBytes($OutFile, $plain)
    Write-Host "Decrypted -> $OutFile  (delete it again after use; log who requested re-identification and why)"
}
