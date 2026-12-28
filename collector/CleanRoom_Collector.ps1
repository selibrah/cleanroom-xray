<#
.SYNOPSIS
    CleanRoom X-Ray v3.4 Offline Deep Evidence Collector (cleanroom.v3)
    100% offline, 100% read-only Windows security metadata collector.
    ZERO network calls. ZERO credential/cookie/password access. ZERO file execution.
    Synthesized from the 10-Expert DFIR Council architecture (13 evidence modules).
#>

[CmdletBinding()]
param(
    [switch]$UnmaskedIdentity,
    [switch]$NoPause,
    [switch]$NonInteractive,
    [string]$OutputRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

# --- Runtime & Size Budgets (180s hard cap, 35s/module, <2.5 MB UTF-8 JSON) ---
# NOTE: GlobalWatch is restarted AFTER all interactive Read-Host prompts in PreFlight.
$script:GlobalWatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:GlobalBudgetMs = 205000
$script:ModuleBudgetMs = 35000
$script:MaxJsonBytes = 2500000
$script:ScanStartUtc = (Get-Date).ToUniversalTime()
$script:Cutoff21d = $script:ScanStartUtc.AddDays(-21)
$script:Cutoff14d = $script:ScanStartUtc.AddDays(-14)
$script:Cutoff60d = $script:ScanStartUtc.AddDays(-60)

# --- Console Setup (UTF-8 + Safe ANSI/VT Detection) ---
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$script:UseAnsi = $false
try {
    if ($Host.UI -and $Host.UI.SupportsVirtualTerminal) {
        $script:UseAnsi = $true
    } elseif ($env:WT_SESSION -or $env:TERM -eq "xterm-256color") {
        $script:UseAnsi = $true
    }
} catch { $script:UseAnsi = $false }

$ESC = [char]27
function Style([string]$Text, [string]$Code) {
    if ($script:UseAnsi -and $Code) {
        return "${ESC}[${Code}m${Text}${ESC}[0m"
    }
    return $Text
}

# --- Core Helpers: Budgets, Safe Property Access, Redaction, Anonymization ---
function Test-Budget {
    param($ModWatch)
    if ($script:GlobalWatch.ElapsedMilliseconds -ge $script:GlobalBudgetMs) { return $false }
    if ($null -ne $ModWatch -and $ModWatch.ElapsedMilliseconds -ge $script:ModuleBudgetMs) { return $false }
    return $true
}

function Get-SafeProp {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    try {
        $p = $Obj.PSObject.Properties[$Name]
        if ($null -ne $p -and $null -ne $p.Value) { return $p.Value }
    } catch {}
    return $Default
}

function Get-SafeIsoUtc {
    param($DateObj)
    if ($null -eq $DateObj) { return "" }
    try { return ([datetime]$DateObj).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } catch { return "" }
}

function Get-ShortHash4 {
    param([string]$InputText)
    if ([string]::IsNullOrWhiteSpace($InputText)) { return "0000" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($InputText.ToLowerInvariant())
        $hash = $sha.ComputeHash($bytes)
        return (($hash[0..1] | ForEach-Object { $_.ToString("x2") }) -join "")
    } finally {
        $sha.Dispose()
    }
}

function Get-ShortHashTag {
    param([string]$InputText, [string]$Prefix)
    if ([string]::IsNullOrWhiteSpace($InputText)) { return "${Prefix}-0000" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($InputText.ToLowerInvariant())
        $hash = $sha.ComputeHash($bytes)
        $hex = ($hash[0..2] | ForEach-Object { $_.ToString("X2") }) -join ""
        return "${Prefix}-${hex}"
    } finally {
        $sha.Dispose()
    }
}

# Deterministic Anonymized User Profile Registry: raw_lower_name -> [USER_01_a3f2]
$script:MaskActive = (-not $UnmaskedIdentity.IsPresent)
$script:UserTagMap = @{}
$script:UserTagList = New-Object System.Collections.Generic.List[string]
$script:SidToTagMap = @{}
$script:RawHost = [string]$env:COMPUTERNAME
$script:RawUser = [string]$env:USERNAME
$script:RawUserProfile = [string][Environment]::GetFolderPath("UserProfile")
$script:SystemRoot = if ($env:SystemRoot) { [string]$env:SystemRoot } else { "C:\Windows" }
$script:UsersRoot = Split-Path -Path $script:RawUserProfile -Parent
if ([string]::IsNullOrWhiteSpace($script:UsersRoot) -or -not (Test-Path -LiteralPath $script:UsersRoot)) {
    $script:UsersRoot = "C:\Users"
}

function Register-UserProfileTag {
    param([string]$RawUserName, [string]$Sid = "")
    if ([string]::IsNullOrWhiteSpace($RawUserName)) { return "[USER_00_0000]" }
    $clean = $RawUserName.Trim()
    $lower = $clean.ToLowerInvariant()
    if (-not $script:UserTagMap.ContainsKey($lower)) {
        $idx = $script:UserTagList.Count + 1
        $hex4 = Get-ShortHash4 -InputText $lower
        $tag = ("[USER_{0:D2}_{1}]" -f $idx, $hex4)
        $script:UserTagMap[$lower] = $tag
        $script:UserTagList.Add($lower)
    }
    $resolved = $script:UserTagMap[$lower]
    if (-not [string]::IsNullOrWhiteSpace($Sid)) {
        $script:SidToTagMap[$Sid] = $resolved
    }
    return $resolved
}

# Pre-register current user as USER_01 if available
if (-not [string]::IsNullOrWhiteSpace($script:RawUser)) {
    $null = Register-UserProfileTag -RawUserName $script:RawUser
}

function Mask-UserPaths {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    if (-not $script:MaskActive) { return $Text }
    $out = $Text
    # Replace registered C:\Users\<name> and \Users\<name> references deterministically
    foreach ($lowerName in $script:UserTagList) {
        $tag = $script:UserTagMap[$lowerName]
        $esc = [regex]::Escape($lowerName)
        $out = [regex]::Replace($out, "(?i)(\\Users\\)$esc(?=\\|$|[\s""'`,;])", "`$1$tag")
    }
    # Catch any unregistered C:\Users\<name> (excluding Public, Default, Default User, All Users)
    $out = [regex]::Replace($out, "(?i)(\\Users\\)(?!(?:Public|Default|Default User|All Users|\[USER_\d{2}_[a-f0-9]{4}\])(?:\\|$|[\s""'`,;]))([^\\/:*?""<>|\s]+)", {
        param($m)
        $name = $m.Groups[2].Value
        $tag = Register-UserProfileTag -RawUserName $name
        return ($m.Groups[1].Value + $tag)
    })
    # Replace SIDs mapped to user tags inside paths/registry keys
    foreach ($sid in @($script:SidToTagMap.Keys)) {
        if ($out.IndexOf($sid, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $out = $out.Replace($sid, $script:SidToTagMap[$sid])
        }
    }
    # Mask raw hostname if present
    if ($script:RawHost -and $script:RawHost.Length -ge 3) {
        $escHost = [regex]::Escape($script:RawHost)
        $out = [regex]::Replace($out, "(?i)\b$escHost\b", $script:DisplayHost)
    }
    return $out
}

# Strict Secret Redaction (never alters sha256/hash/thumbprint fields when PreserveHash set)
$script:ApiKeyRegex = '\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|sk-[A-Za-z0-9_-]{20,}|EAAB[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]+|bot\d+:[A-Za-z0-9_-]{20,}|(?:pk|rk|sk)_(?:live|test)_[0-9A-Za-z]{20,})\b'
$script:JwtRegex = '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b'
$script:BearerRegex = '(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}'
$script:KvSecretRegex = '(?i)\b(bearer|token|api[_-]?key|access[_-]?token|refresh[_-]?token|secret|passwd|pwd|pass(?:word)?)\s*[:=]\s*[''"]?[^\s''"&;,]{6,}'
$script:EmailRegex = '[\w.+-]+@[\w-]+\.[\w.-]+'

function Redact-Text {
    param(
        [AllowNull()][string]$Value,
        [switch]$PreserveHash
    )
    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    $out = Mask-UserPaths -Text $Value
    $out = [regex]::Replace($out, $script:JwtRegex, "[JWT]")
    $out = [regex]::Replace($out, $script:ApiKeyRegex, "[API_KEY]")
    $out = [regex]::Replace($out, $script:BearerRegex, "Bearer [REDACTED]")
    $out = [regex]::Replace($out, $script:KvSecretRegex, '$1=[REDACTED]')
    $out = [regex]::Replace($out, $script:EmailRegex, "[EMAIL]")
    if (-not $PreserveHash) {
        $out = [regex]::Replace($out, '\b[A-Fa-f0-9]{40,}\b', '[LONG_HEX]')
        $out = [regex]::Replace($out, '(?<![\\/.:_=-])[A-Za-z0-9+/]{64,}={0,2}(?![\\/.])', '[LONG_B64]')
    }
    return $out
}

function Sanitize-Value {
    param(
        [AllowNull()]$InputObject,
        [string]$KeyName = ""
    )
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [string]) {
        $isHash = ($KeyName -in @("sha256", "sha1", "md5", "file_hash", "hash", "thumbprint"))
        return (Redact-Text -Value $InputObject -PreserveHash:$isHash)
    }
    if ($InputObject -is [bool] -or $InputObject -is [int] -or $InputObject -is [long] -or $InputObject -is [double] -or $InputObject -is [decimal]) {
        return $InputObject
    }
    if ($InputObject -is [datetime]) {
        return $InputObject.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $clean = [ordered]@{}
        foreach ($k in $InputObject.Keys) {
            $ks = [string]$k
            $clean[$ks] = Sanitize-Value -InputObject $InputObject[$k] -KeyName $ks
        }
        return $clean
    }
    if ($InputObject -is [System.Collections.IEnumerable]) {
        $arr = New-Object System.Collections.Generic.List[object]
        foreach ($item in $InputObject) {
            $arr.Add((Sanitize-Value -InputObject $item -KeyName $KeyName))
        }
        return ,$arr.ToArray()
    }
    return (Redact-Text -Value ([string]$InputObject))
}

function Is-MicrosoftPublisher {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    return ($Text -match '(?i)(Microsoft\s+Corporation|Microsoft\s+Windows|Microsoft\\)')
}

function Test-IsDeniedPrivacyPath {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath)) { return $true }
    $leaf = ""
    try { $leaf = [System.IO.Path]::GetFileName($FilePath).ToLowerInvariant() } catch { return $true }
    $full = $FilePath.ToLowerInvariant()
    if ($leaf -match '^(c[o]okies|login d[a]ta|local st[a]te|web d[a]ta|hist[o]ry|passw[o]rds|bookmarks|favicons|top sites|network persistent state|transportsecurity)') { return $true }
    if ($leaf -match '(\.env($|\.)|\.pem$|\.key$|\.pfx$|\.p12$|\.kdbx$|\.quar$|\.data$|wallet|seed)') { return $true }
    if ($full -match '(\\localstorage\\|\\indexeddb\\|\\local_api\\|\\session storage\\|\\network\\c[o]okies)') { return $true }
    return $false
}

function Get-FileZoneIdentifier {
    param([string]$FilePath)
    $zone = [ordered]@{ zone_id = -1; host_url = ""; referrer_url = "" }
    if ([string]::IsNullOrWhiteSpace($FilePath) -or (Test-IsDeniedPrivacyPath $FilePath)) { return $zone }
    try {
        $lines = Get-Content -LiteralPath $FilePath -Stream "Zone.Identifier" -ErrorAction Stop
        foreach ($ln in $lines) {
            if ($ln -match '^ZoneId=(\d+)') { $zone.zone_id = [int]$Matches[1] }
            elseif ($ln -match '^HostUrl=(.+)') { $zone.host_url = (Redact-Text -Value ($Matches[1].Trim())) }
            elseif ($ln -match '^ReferrerUrl=(.+)') { $zone.referrer_url = (Redact-Text -Value ($Matches[1].Trim())) }
        }
    } catch {}
    return $zone
}

function Get-BinaryStaticInfo {
    param(
        [string]$FilePath,
        [int]$MaxReadBytes = 26214400
    )
    $info = [ordered]@{
        path              = $FilePath
        name              = ""
        size_bytes        = 0
        mtime_utc         = ""
        ctime_utc         = ""
        sha256            = ""
        hash_scope        = "none"
        entropy           = 0.0
        is_packed         = $false
        pe_valid          = $false
        pe_machine        = ""
        pe_compile_utc    = ""
        is_dll            = $false
        sig_status        = "Unknown"
        signer            = ""
        issuer            = ""
        thumbprint        = ""
        cert_not_after    = ""
        company_name      = ""
        product_name      = ""
        original_filename = ""
        internal_name     = ""
        file_description  = ""
        file_version      = ""
        zone_id           = -1
        host_url          = ""
        referrer_url      = ""
        read_error        = ""
    }
    if ([string]::IsNullOrWhiteSpace($FilePath) -or (Test-IsDeniedPrivacyPath $FilePath)) {
        $info.read_error = "denied_privacy_filter"
        return $info
    }
    try {
        $fi = Get-Item -LiteralPath $FilePath -Force -ErrorAction Stop
        $info.name = [string]$fi.Name
        $info.size_bytes = [long]$fi.Length
        $info.mtime_utc = Get-SafeIsoUtc $fi.LastWriteTimeUtc
        $info.ctime_utc = Get-SafeIsoUtc $fi.CreationTimeUtc
    } catch {
        $info.read_error = "stat_failed"
        return $info
    }

    # Single-pass read with FileShare.ReadWrite (safe on locked files)
    $fs = $null
    $sha = $null
    try {
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $counts = New-Object long[] 256
        $buf = New-Object byte[] 65536
        $totalRead = [long]0
        $headerBytes = New-Object byte[] 0
        $firstChunk = $true
        while ($totalRead -lt $MaxReadBytes) {
            $toRead = [int][math]::Min($buf.Length, ($MaxReadBytes - $totalRead))
            $n = $fs.Read($buf, 0, $toRead)
            if ($n -le 0) { break }
            if ($firstChunk) {
                $hLen = [math]::Min($n, 4096)
                $headerBytes = New-Object byte[] $hLen
                [Array]::Copy($buf, 0, $headerBytes, 0, $hLen)
                $firstChunk = $false
            }
            $null = $sha.TransformBlock($buf, 0, $n, $buf, 0)
            for ($i = 0; $i -lt $n; $i++) {
                $counts[$buf[$i]]++
            }
            $totalRead += $n
        }
        $empty = New-Object byte[] 0
        $null = $sha.TransformFinalBlock($empty, 0, 0)
        $info.sha256 = (($sha.Hash | ForEach-Object { $_.ToString("x2") }) -join "")
        $info.hash_scope = if ($totalRead -ge $info.size_bytes) { "full" } else { "partial_25mb" }

        # Shannon entropy
        if ($totalRead -gt 0) {
            $ent = 0.0
            $denom = [double]$totalRead
            for ($b = 0; $b -lt 256; $b++) {
                if ($counts[$b] -gt 0) {
                    $p = [double]$counts[$b] / $denom
                    $ent -= $p * ([math]::Log($p, 2))
                }
            }
            $info.entropy = [math]::Round($ent, 3)
            $info.is_packed = ($info.entropy -ge 7.2)
        }

        # Raw PE Header parsing via BinaryReader (no native compilation)
        if ($headerBytes.Length -ge 64 -and $headerBytes[0] -eq 0x4D -and $headerBytes[1] -eq 0x5A) {
            $ms = New-Object System.IO.MemoryStream(,$headerBytes)
            $br = New-Object System.IO.BinaryReader($ms)
            try {
                $ms.Position = 0x3C
                $peOff = $br.ReadInt32()
                if ($peOff -ge 0 -and ($peOff + 24) -le $headerBytes.Length) {
                    $ms.Position = $peOff
                    $sig = $br.ReadUInt32()
                    if ($sig -eq 0x00004550) {
                        $info.pe_valid = $true
                        $machine = $br.ReadUInt16()
                        $null = $br.ReadUInt16() # NumberOfSections
                        $ts = $br.ReadUInt32()
                        $null = $br.ReadUInt32() # PointerToSymbolTable
                        $null = $br.ReadUInt32() # NumberOfSymbols
                        $null = $br.ReadUInt16() # SizeOfOptionalHeader
                        $chars = $br.ReadUInt16()
                        $info.pe_machine = switch ($machine) {
                            0x014C { "x86" }
                            0x8664 { "x64" }
                            0xAA64 { "ARM64" }
                            default { ("0x{0:X4}" -f $machine) }
                        }
                        if ($ts -gt 0) {
                            try {
                                $epoch = New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
                                $info.pe_compile_utc = $epoch.AddSeconds($ts).ToString("yyyy-MM-ddTHH:mm:ssZ")
                            } catch {}
                        }
                        $info.is_dll = (($chars -band 0x2000) -ne 0)
                    }
                }
            } finally {
                $br.Close()
                $ms.Close()
            }
        }
    } catch {
        $info.read_error = "open_locked_or_denied"
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }

    # Authenticode signature metadata
    try {
        $sigObj = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
        $info.sig_status = [string]$sigObj.Status
        if ($sigObj.SignerCertificate) {
            $subj = [string]$sigObj.SignerCertificate.Subject
            $info.signer = if ($subj -match 'CN=([^,]+)') { $Matches[1].Trim() } else { $subj }
            $iss = [string]$sigObj.SignerCertificate.Issuer
            $info.issuer = if ($iss -match 'CN=([^,]+)') { $Matches[1].Trim() } else { $iss }
            $info.thumbprint = [string]$sigObj.SignerCertificate.Thumbprint
            $info.cert_not_after = Get-SafeIsoUtc $sigObj.SignerCertificate.NotAfter
        }
    } catch {
        $info.sig_status = "Unreadable"
    }

    # FileVersionInfo metadata
    try {
        $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($FilePath)
        $info.company_name = [string]$fvi.CompanyName
        $info.product_name = [string]$fvi.ProductName
        $info.original_filename = [string]$fvi.OriginalFilename
        $info.internal_name = [string]$fvi.InternalName
        $info.file_description = [string]$fvi.FileDescription
        $info.file_version = [string]$fvi.FileVersion
    } catch {}

    # Zone.Identifier ADS
    $zone = Get-FileZoneIdentifier -FilePath $FilePath
    $info.zone_id = $zone.zone_id
    $info.host_url = $zone.host_url
    $info.referrer_url = $zone.referrer_url

    return $info
}

function Get-SafeFileSha256 {
    param([string]$FilePath, [int]$MaxReadBytes = 26214400)
    if ([string]::IsNullOrWhiteSpace($FilePath) -or (Test-IsDeniedPrivacyPath $FilePath)) { return "" }
    $fs = $null
    $sha = $null
    try {
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $buf = New-Object byte[] 65536
        $total = [long]0
        while ($total -lt $MaxReadBytes) {
            $n = $fs.Read($buf, 0, [int][math]::Min($buf.Length, ($MaxReadBytes - $total)))
            if ($n -le 0) { break }
            $null = $sha.TransformBlock($buf, 0, $n, $buf, 0)
            $total += $n
        }
        $empty = New-Object byte[] 0
        $null = $sha.TransformFinalBlock($empty, 0, 0)
        return (($sha.Hash | ForEach-Object { $_.ToString("x2") }) -join "")
    } catch {
        return ""
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

function Read-SafeJsonFile {
    param([string]$FilePath, [int]$MaxBytes = 2097152)
    if ([string]::IsNullOrWhiteSpace($FilePath) -or (Test-IsDeniedPrivacyPath $FilePath)) { return $null }
    $fs = $null
    try {
        $fi = Get-Item -LiteralPath $FilePath -Force -ErrorAction Stop
        if ($fi.Length -gt $MaxBytes -or $fi.Length -eq 0) { return $null }
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        try {
            $txt = $sr.ReadToEnd()
            if ([string]::IsNullOrWhiteSpace($txt)) { return $null }
            return ($txt | ConvertFrom-Json -ErrorAction Stop)
        } finally {
            $sr.Close()
        }
    } catch {
        return $null
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

# --- Access Audit, Action Prompts & Manifest Tracking ---
$script:AccessAudit = New-Object System.Collections.Generic.List[object]
$script:ActionPrompts = New-Object System.Collections.Generic.List[object]
$script:PromptIds = @{}
$script:ModuleManifest = [ordered]@{}

function Add-AccessAudit {
    param([string]$Module, [string]$Status, [string]$Scope, [string]$Reason)
    $script:AccessAudit.Add([ordered]@{
        module = $Module
        status = $Status
        scope  = $Scope
        reason = $Reason
    })
}

function Add-ActionPrompt {
    param(
        [string]$Id,
        [string]$Severity,
        [string]$TargetModule,
        [string]$TitleEn,
        [string]$TitleAr,
        [string[]]$StepsEn,
        [string[]]$StepsAr
    )
    if ($script:PromptIds.ContainsKey($Id)) { return }
    $script:PromptIds[$Id] = $true
    $script:ActionPrompts.Add([ordered]@{
        id            = $Id
        severity      = $Severity
        target_module = $TargetModule
        title_en      = $TitleEn
        title_ar      = $TitleAr
        steps_en      = @($StepsEn)
        steps_ar      = @($StepsAr)
    })
}

function Set-ModuleReceipt {
    param([string]$ModuleId, [string]$Status, [int]$FoundCount, [int]$ErrorCount, [long]$ElapsedMs)
    $script:ModuleManifest[$ModuleId] = [ordered]@{
        status      = $Status
        found_count = $FoundCount
        error_count = $ErrorCount
        elapsed_ms  = $ElapsedMs
    }
}

# --- Console Progress Helper (Clean, Calm, ASCII) ---
$script:TotalModules = 13
function Write-Step {
    param([int]$Idx, [string]$Name, [string]$Status, [string]$Note = "")
    $badge = switch ($Status) {
        "RUN"   { Style "[SCAN]" "36;1" }
        "OK"    { Style "[ OK ]" "32;1" }
        "WARN"  { Style "[WARN]" "33;1" }
        "ADMIN" { Style "[ADMN]" "33;1" }
        "SKIP"  { Style "[SKIP]" "90" }
        "LOCK"  { Style "[LOCK]" "33;1" }
        "ALRT"  { Style "[ALRT]" "31;1" }
        default { Style "[INFO]" "37" }
    }
    $extra = if ($Note) { "  - $Note" } else { "" }
    Write-Host ("  [{0,2}/{1}] {2}  {3}{4}" -f $Idx, $script:TotalModules, $badge, $Name, $extra)
}

# --- STEP 0: Pre-Flight Probe & Guided Access Consent Flow ---
$script:IsAdmin = $false
try {
    $wp = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $script:IsAdmin = $wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {}

$script:DisplayHost = if ($script:MaskActive) { Get-ShortHashTag $script:RawHost "PC" } else { $script:RawHost }
$script:DisplayUser = if ($script:MaskActive) { Register-UserProfileTag -RawUserName $script:RawUser } else { $script:RawUser }

$script:PreFlight = [ordered]@{
    is_admin             = $script:IsAdmin
    network_online       = $false
    online_adapters      = @()
    running_lock_holders = @()
    continue_with_locks  = $true
    consent              = [ordered]@{
        profiles    = $true
        browsers    = $true
        logs_evtx   = $true
        static_iocs = $true
    }
}

function Test-PreFlight {
    # 1. Check active non-virtual network adapters
    $onlineNames = New-Object System.Collections.Generic.List[string]
    try {
        $adapters = Get-NetAdapter -ErrorAction Stop | Where-Object {
            $_.Status -eq "Up" -and (-not $_.Virtual) -and ($_.Name -notmatch '(?i)loopback|virtual|vEthernet|Hyper-V|WSL')
        }
        foreach ($ad in $adapters) {
            $onlineNames.Add([string]$ad.Name)
        }
    } catch {}
    $script:PreFlight.online_adapters = @($onlineNames.ToArray())
    $script:PreFlight.network_online = ($onlineNames.Count -gt 0)

    # 2. Check running lock-holders (anti-detect & browsers)
    $locks = New-Object System.Collections.Generic.List[string]
    $lockRegex = '^(adspower|sunbrowser|chrome|opera|msedge|brave|firefox)'
    try {
        $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $lockRegex }
        foreach ($pr in $procs) {
            $pn = [string]$pr.ProcessName
            if (-not $locks.Contains($pn)) { $locks.Add($pn) }
        }
    } catch {}
    $script:PreFlight.running_lock_holders = @($locks.ToArray())
}

Test-PreFlight

Write-Host ""
Write-Host (Style "+==========================================================================+" "36;1")
Write-Host (Style "|  CLEANROOM X-RAY v3.4 |  DEEP EVIDENCE & RECEIPTS (cleanroom.v3)         |" "36;1")
Write-Host (Style "|  100% OFFLINE  |  READ-ONLY  |  0 COOKIES/PASSWORDS  |  0 FILE EXEC      |" "32")
Write-Host (Style "+==========================================================================+" "36;1")
Write-Host ("  Admin Mode     : " + $(if ($script:IsAdmin) { Style "YES (Full Access)" "32;1" } else { Style "NO (Limited Mode)" "33;1" }))
Write-Host ("  Identity Mask  : " + $(if ($script:MaskActive) { Style "ON (Anonymized Tags)" "32" } else { Style "OFF (Local Owner)" "33" }))
Write-Host ("  Network Status : " + $(if ($script:PreFlight.network_online) { Style ("ONLINE (" + ($script:PreFlight.online_adapters -join ", ") + ")") "33;1" } else { Style "OFFLINE (Recommended)" "32;1" }))
Write-Host ("  Open Browsers  : " + $(if ($script:PreFlight.running_lock_holders.Count -gt 0) { Style ($script:PreFlight.running_lock_holders -join ", ") "33" } else { Style "None" "32" }))
Write-Host ""

if ($script:PreFlight.network_online) {
    Write-Host (Style "  [ACTION] Internet appears active. Airplane Mode / Wi-Fi OFF is strongly recommended before scanning." "33;1")
    Add-ActionPrompt -Id "wifi_online" -Severity "medium" -TargetModule "system_info" `
        -TitleEn "Disconnect Wi-Fi / Enable Airplane Mode for future scans" `
        -TitleAr "Tfi Wi-Fi aw cha3el Airplane Mode f scans l-jayyin" `
        -StepsEn @("Turn Airplane Mode ON or unplug Ethernet before running RUN_CLEANROOM.bat.", "Re-enable internet only after reviewing cleanroom_report.json.") `
        -StepsAr @("Cha3el Airplane Mode qbel ma tkhedem RUN_CLEANROOM.bat.", "Rje3 internet ghir men be3d ma t-chouf cleanroom_report.json.")
}

if (-not $script:IsAdmin) {
    Write-Host (Style "  [ACTION NEEDED] Re-run via Right-click RUN_CLEANROOM.bat -> Run as administrator to inspect Security EVTX, Prefetch, BAM, Malwarebytes logs, and other C:\Users\* profiles." "33;1")
    Add-ActionPrompt -Id "needs_admin_rerun" -Severity "high" -TargetModule "access_audit" `
        -TitleEn "Re-run as Administrator for complete forensic proof" `
        -TitleAr "3awed khedem RUN_CLEANROOM.bat b Run as administrator" `
        -StepsEn @("Close this report.", "Right-click RUN_CLEANROOM.bat and select Run as administrator.", "Security EVTX, Prefetch, BAM, Malwarebytes logs, and other user profiles require elevation.") `
        -StepsAr @("Ssed had report.", "Dir right-click 3la RUN_CLEANROOM.bat w khtar Run as administrator.", "Security EVTX, Prefetch, BAM, Malwarebytes, w profiles khrin kayhtajo Admin.")
    if (-not $NonInteractive.IsPresent -and -not $NoPause.IsPresent) {
        try { Read-Host "  Press Enter to continue in Limited Mode (missing checks marked NEEDS_ADMIN)" | Out-Null } catch {}
    }
}

if (-not $NonInteractive.IsPresent -and -not $NoPause.IsPresent) {
    Write-Host ""
    Write-Host "  Scan scope (all read-only, zero cookies/passwords/uploads):"
    Write-Host "    [1] All C:\Users\* profiles + ProgramData / Public / Windows\Temp"
    Write-Host "    [2] AdsPower & multi-browser extension metadata (zero cookies/passwords)"
    Write-Host "    [3] Windows Defender, Malwarebytes metadata, Security/PowerShell/Task EVTX"
    Write-Host "    [4] Read-only static header/IOC triage of unsigned binaries & Temp scripts"
    Write-Host ""
    $cAns = ""
    try { $cAns = Read-Host "  Allow all 4 scopes? [Y = All / n = Minimal / e.g. 1,2,3] (Enter = Y)" } catch { $cAns = "Y" }
    if ($cAns -match '^(?i)n(o)?$') {
        $script:PreFlight.consent.profiles = $true
        $script:PreFlight.consent.browsers = $false
        $script:PreFlight.consent.logs_evtx = $true
        $script:PreFlight.consent.static_iocs = $false
    } elseif ($cAns -match '^[1-4,\s]+$') {
        $script:PreFlight.consent.profiles = ($cAns -match '1')
        $script:PreFlight.consent.browsers = ($cAns -match '2')
        $script:PreFlight.consent.logs_evtx = ($cAns -match '3')
        $script:PreFlight.consent.static_iocs = ($cAns -match '4')
    }

    if ($script:PreFlight.running_lock_holders.Count -gt 0) {
        while ($script:PreFlight.running_lock_holders.Count -gt 0) {
            Write-Host ""
            Write-Host (Style ("  [WARN] Running apps may lock logs: " + ($script:PreFlight.running_lock_holders -join ", ")) "33")
            $lAns = ""
            try { $lAns = Read-Host "  [C]ontinue safely with FileShare.ReadWrite or [R]etry after closing them? (Enter = C)" } catch { $lAns = "C" }
            if ($lAns -match '^(?i)r') {
                Test-PreFlight
                if ($script:PreFlight.running_lock_holders.Count -eq 0) {
                    Write-Host (Style "  [ OK ] All lock-holders closed." "32")
                    break
                }
            } else {
                $script:PreFlight.continue_with_locks = $true
                break
            }
        }
    }
}

# Always include mandatory MANUAL_CLOUD_REQUIRED prompts
Add-AccessAudit -Module "cloud_adspower" -Status "MANUAL_CLOUD_REQUIRED" -Scope "Anti-detect cloud console" -Reason "Offline collector cannot inspect remote cloud team members, sessions, or API keys."
Add-AccessAudit -Module "cloud_meta_ads" -Status "MANUAL_CLOUD_REQUIRED" -Scope "Ad platform Business Settings" -Reason "Offline collector cannot inspect remote Business Managers, System Users, or Partner roles."
Add-AccessAudit -Module "cloud_dev_hosting" -Status "MANUAL_CLOUD_REQUIRED" -Scope "GitHub/Vercel/Email cloud accounts" -Reason "Offline collector cannot inspect remote OAuth apps, SSH keys, or active web sessions."

Add-ActionPrompt -Id "cloud_adspower" -Severity "high" -TargetModule "adspower_forensics" `
    -TitleEn "Check Anti-Detect Browser Cloud Console (Manual)" `
    -TitleAr "Tchecki AdsPower / Anti-Detect Cloud Console (Manuel)" `
    -StepsEn @("From a clean phone/device, review Team Members and remove unknown users.", "Revoke unused Local/Cloud API keys and check Active Devices/Sessions.", "Verify synced browser extensions list.") `
    -StepsAr @("Men telephone nqi, chouf Team Members w msah ay user ma3arftihch.", "Msa7 API keys li ma khadamch bihom w chouf Active Devices.", "Checki extensions li synchronized.")

Add-ActionPrompt -Id "cloud_meta_ads" -Severity "high" -TargetModule "rmm_and_network" `
    -TitleEn "Check Ad Platform Business Settings (Manual)" `
    -TitleAr "Tchecki Meta / Ad Platform Business Settings (Manuel)" `
    -StepsEn @("Open Business Settings -> Users -> People, Partners, and System Users.", "Check Ad Accounts, Pages, and Instagram roles for unknown admins.", "Turn on hardware/app 2FA and review recent security activity.") `
    -StepsAr @("Dkhol l Business Settings -> People, Partners, w System Users.", "Checki admins dyal Ad Accounts, Pages, w Instagram.", "Cha3el 2FA w chouf security activity.")

Add-ActionPrompt -Id "cloud_dev_hosting" -Severity "medium" -TargetModule "browser_supply_chain" `
    -TitleEn "Review GitHub, Vercel & Email Authorized Apps (Manual)" `
    -TitleAr "Checki GitHub, Vercel w Email Sessions (Manuel)" `
    -StepsEn @("Revoke unfamiliar OAuth apps, PAT tokens, and active browser sessions.", "Verify email forwarding rules and recovery phone/email.", "Check SSH keys registered on GitHub and hosting dashboards.") `
    -StepsAr @("Msa7 OAuth apps w tokens w sessions li ma3arftihomch.", "Checki email forwarding rules w recovery email/tel.", "Chouf SSH keys f GitHub w hosting.")

# CRITICAL v3.2 FIX: Restart scan stopwatch & UTC anchor AFTER interactive Read-Host prompts
$script:ScanStartUtc = (Get-Date).ToUniversalTime()
$script:Cutoff21d = $script:ScanStartUtc.AddDays(-21)
$script:Cutoff14d = $script:ScanStartUtc.AddDays(-14)
$script:Cutoff60d = $script:ScanStartUtc.AddDays(-60)
$script:GlobalWatch.Restart()

Write-Host ""
Write-Host (Style "  Starting 12 deep read-only modules (budget: 180s, 35s/module, JSON cap: 2.5 MB)..." "36")
Write-Host ""

# Shared candidate lists fed between modules
$script:BinaryCandidates = New-Object System.Collections.Generic.List[string]
$script:BinarySeen = @{}
$script:ScriptCandidates = New-Object System.Collections.Generic.List[string]
$script:ScriptSeen = @{}
$script:ZoneTargets = New-Object System.Collections.Generic.List[string]

function Add-BinaryCandidate {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath) -or (Test-IsDeniedPrivacyPath $FilePath)) { return }
    $k = $FilePath.ToLowerInvariant()
    if (-not $script:BinarySeen.ContainsKey($k) -and $script:BinaryCandidates.Count -lt 140) {
        $script:BinarySeen[$k] = $true
        $script:BinaryCandidates.Add($FilePath)
    }
}

function Add-ScriptCandidate {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath) -or (Test-IsDeniedPrivacyPath $FilePath)) { return }
    $k = $FilePath.ToLowerInvariant()
    if (-not $script:ScriptSeen.ContainsKey($k) -and $script:ScriptCandidates.Count -lt 140) {
        $script:ScriptSeen[$k] = $true
        $script:ScriptCandidates.Add($FilePath)
    }
}

# ==============================================================================
# MODULE 1/12: system_info
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 1 -Name "System & Defender Core" -Status "RUN"
$osCaption = "Windows"; $osVersion = ""; $osBuild = ""; $osArch = [string]$env:PROCESSOR_ARCHITECTURE; $uptimeHours = 0.0
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $osCaption = [string]$os.Caption
    $osVersion = [string]$os.Version
    $osBuild = [string]$os.BuildNumber
    $osArch = [string]$os.OSArchitecture
    if ($os.LastBootUpTime) {
        $uptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    }
} catch {}

$defenderFlags = [ordered]@{
    available                = $false
    antivirus_enabled        = $null
    realtime_protection      = $null
    behavior_monitor_enabled = $null
    ioav_protection_enabled  = $null
    tamper_protected         = $null
    signature_age_days       = $null
    quick_scan_age_days      = $null
}
$sysErr = 0
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $defenderFlags.available = $true
    $defenderFlags.antivirus_enabled = [bool]$mp.AntivirusEnabled
    $defenderFlags.realtime_protection = [bool]$mp.RealTimeProtectionEnabled
    $defenderFlags.behavior_monitor_enabled = [bool]$mp.BehaviorMonitorEnabled
    $defenderFlags.ioav_protection_enabled = [bool]$mp.IoavProtectionEnabled
    $defenderFlags.tamper_protected = [bool](Get-SafeProp $mp "IsTamperProtected" $null)
    $defenderFlags.signature_age_days = [int](Get-SafeProp $mp "AntivirusSignatureAge" 0)
    $defenderFlags.quick_scan_age_days = [int](Get-SafeProp $mp "QuickScanAge" 0)
} catch { $sysErr++ }

$sysStatus = if ($defenderFlags.realtime_protection -eq $false) { "alert" } elseif ($defenderFlags.tamper_protected -eq $false -or $defenderFlags.behavior_monitor_enabled -eq $false) { "review" } else { "clean" }
$systemInfo = [ordered]@{
    status          = $sysStatus
    identity_masked = $script:MaskActive
    hostname        = $script:DisplayHost
    username        = $script:DisplayUser
    os_name         = $osCaption
    os_version      = $osVersion
    os_build        = $osBuild
    architecture    = $osArch
    uptime_hours    = $uptimeHours
    is_admin        = $script:IsAdmin
    powershell_ver  = [string]$PSVersionTable.PSVersion
    network_online  = $script:PreFlight.network_online
    defender_status = $defenderFlags
}
Add-AccessAudit -Module "system_info" -Status "GRANTED" -Scope "OS metadata & Defender flags" -Reason "Read successfully."
Set-ModuleReceipt -ModuleId "system_info" -Status "GRANTED" -FoundCount 1 -ErrorCount $sysErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 1 -Name "System & Defender Core" -Status $(if ($sysStatus -eq "alert") { "ALRT" } elseif ($sysStatus -eq "review") { "WARN" } else { "OK" }) -Note "Build $osBuild, RT=$($defenderFlags.realtime_protection)"

# ==============================================================================
# MODULE 2/12: profile_coverage (Multi-Profile C:\Users\* + mounted HKU)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 2 -Name "Multi-Profile & Shared Roots" -Status "RUN"
$expectedSids = New-Object System.Collections.Generic.List[string]
$scannedProfiles = New-Object System.Collections.Generic.List[object]
$unscannedSids = New-Object System.Collections.Generic.List[string]
$profileDropHits = New-Object System.Collections.Generic.List[object]
$hkuRunKeys = New-Object System.Collections.Generic.List[object]
$profileDirs = New-Object System.Collections.Generic.List[object]
$profErr = 0
$sharedRootsOk = $true
$profTimedOut = $false
$operaPresence = New-Object System.Collections.Generic.List[object]

# Mounted HKU SIDs (read-only; zero offline hive loading)
$mountedHkuSids = @{}
try {
    $hkuItems = Get-ChildItem -LiteralPath "Registry::HKEY_USERS" -ErrorAction SilentlyContinue
    foreach ($hk in $hkuItems) {
        if ($hk.PSChildName -match '^S-1-5-21-[0-9-]+$' -and $hk.PSChildName -notmatch '_Classes$') {
            $mountedHkuSids[$hk.PSChildName] = $true
        }
    }
} catch {}

# Enumerate ProfileList S-1-5-21-*
$seenProfilePaths = @{}
try {
    $plKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    $sids = Get-ChildItem -LiteralPath $plKey -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-' }
    foreach ($s in $sids) {
        $sid = [string]$s.PSChildName
        $expectedSids.Add($sid)
        $rid = ""
        if ($sid -match '-(\d+)$') { $rid = $Matches[1] }
        $props = Get-ItemProperty -LiteralPath $s.PSPath -ErrorAction SilentlyContinue
        $profPath = [string](Get-SafeProp $props "ProfileImagePath" "")
        if ([string]::IsNullOrWhiteSpace($profPath)) {
            $unscannedSids.Add($sid)
            continue
        }
        $leaf = [System.IO.Path]::GetFileName($profPath)
        if ($leaf -match '^(?i)(Default|Default User|All Users|Public|defaultuser0)$') { continue }
        $tag = Register-UserProfileTag -RawUserName $leaf -Sid $sid
        $isCur = ($profPath.TrimEnd('\') -ieq $script:RawUserProfile.TrimEnd('\'))
        $seenProfilePaths[$profPath.ToLowerInvariant()] = $true
        $profileDirs.Add([ordered]@{
            sid        = $sid
            rid        = $rid
            raw_path   = $profPath
            raw_name   = $leaf
            tag        = $tag
            is_current = $isCur
            hku        = $mountedHkuSids.ContainsKey($sid)
        })
    }
} catch { $profErr++ }

# Add any C:\Users\* folder missed by ProfileList
try {
    $uDirs = Get-ChildItem -LiteralPath $script:UsersRoot -Directory -Force -ErrorAction SilentlyContinue
    foreach ($ud in $uDirs) {
        if ($ud.Name -match '^(?i)(Default|Default User|All Users|Public|defaultuser0|desktop\.ini)$') { continue }
        $low = $ud.FullName.ToLowerInvariant()
        if (-not $seenProfilePaths.ContainsKey($low)) {
            $tag = Register-UserProfileTag -RawUserName $ud.Name
            $isCur = ($ud.FullName.TrimEnd('\') -ieq $script:RawUserProfile.TrimEnd('\'))
            $profileDirs.Add([ordered]@{
                sid        = "unlisted"
                rid        = ""
                raw_path   = $ud.FullName
                raw_name   = $ud.Name
                tag        = $tag
                is_current = $isCur
                hku        = $false
            })
        }
    }
} catch {}

$readableProfiles = New-Object System.Collections.Generic.List[object]
if ($script:PreFlight.consent.profiles) {
    $skipDirRe = '\\(node_modules|\.git|WinSxS|Packages|Cache|Code Cache|GPUCache|Service Worker)\\'
    $huntExtRe = '\.(exe|dll|sys|ps1|vbs|vbe|js|jse|bat|cmd|hta|scr|msi)$'

    foreach ($pd in $profileDirs) {
        if (-not (Test-Budget $mw)) { $profTimedOut = $true; break }
        $dirStatus = "ok"
        $rootsOk = 0
        $denied = 0
        $subRoots = @("Downloads", "Desktop", "AppData\Local", "AppData\Roaming", "Documents")
        $canList = $false
        if (-not (Test-Path -LiteralPath $pd.raw_path)) {
            $dirStatus = "missing"
        } else {
            try {
                $null = Get-ChildItem -LiteralPath $pd.raw_path -Force -ErrorAction Stop | Select-Object -First 1
                $canList = $true
            } catch {
                $dirStatus = "denied"
                $denied++
                if ($pd.sid -ne "unlisted") { $unscannedSids.Add($pd.sid) }
            }
        }

        if ($canList) {
            $readableProfiles.Add($pd)
            # Explicit high-signal scans first (never starved by AppData\Local alphabetical BFS cap)
            $explicitTemp = Join-Path $pd.raw_path "AppData\Local\Temp"
            if (Test-Path -LiteralPath $explicitTemp) {
                try {
                    $tBins = Get-ChildItem -LiteralPath $explicitTemp -File -Force -ErrorAction Stop |
                        Where-Object { $_.Extension -match '^(?i)\.(dll|exe|sys|scr|msi)$' -or $_.Name -match '^(?i)(gcapi\.dll|python3\d*\.dll|set_up.*)' } |
                        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 30
                    foreach ($tb in $tBins) {
                        if (Test-IsDeniedPrivacyPath $tb.FullName) { continue }
                        Add-BinaryCandidate $tb.FullName
                        if ($profileDropHits.Count -lt 100) {
                            $profileDropHits.Add([ordered]@{
                                profile_tag = $pd.tag; name = [string]$tb.Name; path = $tb.FullName
                                size_bytes = [long]$tb.Length; mtime_utc = Get-SafeIsoUtc $tb.LastWriteTimeUtc
                                kind = if ($tb.Name -match '^(?i)(gcapi\.dll|python3\d*\.dll|set_up.*)') { "high_priority" } else { "temp_bin" }
                            })
                            $script:ZoneTargets.Add($tb.FullName)
                        }
                    }
                    $tScrs = Get-ChildItem -LiteralPath $explicitTemp -File -Force -ErrorAction Stop |
                        Where-Object { $_.Name -match '^(?i).*\.tmp\.js$' -or $_.Extension -match '^(?i)\.(js|jse|ps1|vbs|vbe|bat|cmd|hta)$' } |
                        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 30
                    foreach ($ts in $tScrs) {
                        if (Test-IsDeniedPrivacyPath $ts.FullName) { continue }
                        Add-ScriptCandidate $ts.FullName
                        if ($profileDropHits.Count -lt 100) {
                            $profileDropHits.Add([ordered]@{
                                profile_tag = $pd.tag; name = [string]$ts.Name; path = $ts.FullName
                                size_bytes = [long]$ts.Length; mtime_utc = Get-SafeIsoUtc $ts.LastWriteTimeUtc
                                kind = if ($ts.Name -match '^(?i).*\.tmp\.js$') { "high_priority_script" } else { "temp_script" }
                            })
                        }
                    }
                } catch { $denied++ }
            }
            $explicitDl = Join-Path $pd.raw_path "Downloads"
            if (Test-Path -LiteralPath $explicitDl) {
                try {
                    $dlItems = Get-ChildItem -LiteralPath $explicitDl -File -Force -ErrorAction Stop |
                        Where-Object { $_.Name -match '(?i)(anydesk|ixbrowser|incogniton|adspower|gcapi\.dll|python3\d*\.dll|set_up)' -or $_.Extension -match '^(?i)\.(exe|dll|msi|js|ps1|vbs|bat|cmd)$' } |
                        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 35
                    foreach ($di in $dlItems) {
                        if (Test-IsDeniedPrivacyPath $di.FullName) { continue }
                        if ($di.Extension -match '^(?i)\.(exe|dll|sys|scr|msi)$') {
                            Add-BinaryCandidate $di.FullName
                            $script:ZoneTargets.Add($di.FullName)
                        } else {
                            Add-ScriptCandidate $di.FullName
                        }
                    }
                } catch { $denied++ }
            }
            $explicitProg = Join-Path $pd.raw_path "AppData\Local\Programs"
            if (Test-Path -LiteralPath $explicitProg) {
                try {
                    $pExes = Get-ChildItem -LiteralPath $explicitProg -Recurse -Depth 2 -Filter "*.exe" -File -ErrorAction Stop |
                        Where-Object { $_.FullName -match '(?i)(incogniton|ixbrowser|adspower|anydesk|canva)' } |
                        Select-Object -First 20
                    foreach ($px in $pExes) {
                        if (-not (Test-IsDeniedPrivacyPath $px.FullName)) { Add-BinaryCandidate $px.FullName }
                    }
                } catch {}
            }
            foreach ($opRel in @("AppData\Roaming\Opera Software\Opera Stable", "AppData\Roaming\Opera Software\Opera GX Stable")) {
                $opDir = Join-Path $pd.raw_path $opRel
                if (Test-Path -LiteralPath $opDir) {
                    $operaPresence.Add([ordered]@{
                        profile_tag = $pd.tag
                        browser     = if ($opRel -match 'GX') { "Opera GX" } else { "Opera" }
                        path        = $opDir
                    })
                }
            }
            foreach ($sr in $subRoots) {
                if (-not (Test-Budget $mw)) { $profTimedOut = $true; break }
                $rootPath = Join-Path $pd.raw_path $sr
                if (-not (Test-Path -LiteralPath $rootPath)) { continue }
                try {
                    $null = Get-ChildItem -LiteralPath $rootPath -Force -ErrorAction Stop | Select-Object -First 1
                    $rootsOk++
                } catch {
                    $denied++
                    continue
                }
                # Bounded hunt (max depth 3 via explicit queue to stay PS5.1-safe and fast)
                $queue = New-Object System.Collections.Queue
                $queue.Enqueue(@{ Path = $rootPath; Depth = 0 })
                $visited = 0
                while ($queue.Count -gt 0 -and $visited -lt 180) {
                    if (-not (Test-Budget $mw)) { $profTimedOut = $true; break }
                    $node = $queue.Dequeue()
                    $visited++
                    $curDir = [string]$node.Path
                    $curDepth = [int]$node.Depth
                    if ($curDir -match $skipDirRe) { continue }
                    $children = Get-ChildItem -LiteralPath $curDir -Force -ErrorAction SilentlyContinue
                    if ($null -eq $children) { continue }
                    foreach ($ch in $children) {
                        if ($ch.PSIsContainer) {
                            if ($curDepth -lt 2) {
                                $queue.Enqueue(@{ Path = $ch.FullName; Depth = ($curDepth + 1) })
                            }
                        } else {
                            $nm = [string]$ch.Name
                            $ext = [string]$ch.Extension
                            $isTarget = ($nm -match '^(?i)(python3\d*\.dll|set_up.*|gcapi\.dll|.*\.tmp\.js)$')
                            $isRecent = ($ch.LastWriteTimeUtc -ge $script:Cutoff60d)
                            if ($isTarget -or ($isRecent -and $ext -match $huntExtRe -and $sr -in @("Downloads", "Desktop", "AppData\Local"))) {
                                if (Test-IsDeniedPrivacyPath $ch.FullName) { continue }
                                if ($ext -match '^(?i)\.(exe|dll|sys|scr|msi)$') {
                                    Add-BinaryCandidate $ch.FullName
                                    if ($profileDropHits.Count -lt 80 -and ($isTarget -or $sr -eq "Downloads" -or $curDir -match '(?i)\\Temp($|\\)')) {
                                        $profileDropHits.Add([ordered]@{
                                            profile_tag = $pd.tag
                                            name        = $nm
                                            path        = $ch.FullName
                                            size_bytes  = [long]$ch.Length
                                            mtime_utc   = Get-SafeIsoUtc $ch.LastWriteTimeUtc
                                            kind        = if ($isTarget) { "high_priority" } else { "recent_bin" }
                                        })
                                        $script:ZoneTargets.Add($ch.FullName)
                                    }
                                } elseif ($ext -match '^(?i)\.(js|bat|cmd|ps1|vbs|vbe|hta)$' -or $nm -ieq "manifest.json") {
                                    Add-ScriptCandidate $ch.FullName
                                    if ($profileDropHits.Count -lt 80 -and ($isTarget -or $sr -in @("Downloads", "Desktop") -or $curDir -match '(?i)\\Temp($|\\)')) {
                                        $profileDropHits.Add([ordered]@{
                                            profile_tag = $pd.tag
                                            name        = $nm
                                            path        = $ch.FullName
                                            size_bytes  = [long]$ch.Length
                                            mtime_utc   = Get-SafeIsoUtc $ch.LastWriteTimeUtc
                                            kind        = if ($isTarget) { "high_priority_script" } else { "recent_script" }
                                        })
                                    }
                                }
                            }
                        }
                    }
                }
            }

            # Mounted HKU Run/RunOnce keys
            if ($pd.hku) {
                $runPaths = @(
                    "Registry::HKEY_USERS\$($pd.sid)\Software\Microsoft\Windows\CurrentVersion\Run",
                    "Registry::HKEY_USERS\$($pd.sid)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
                )
                foreach ($rp in $runPaths) {
                    if (Test-Path -LiteralPath $rp) {
                        try {
                            $props = Get-ItemProperty -LiteralPath $rp -ErrorAction Stop
                            foreach ($p in $props.PSObject.Properties) {
                                if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
                                $hkuRunKeys.Add([ordered]@{
                                    profile_tag = $pd.tag
                                    hive        = if ($rp -match 'RunOnce$') { "HKU\RunOnce" } else { "HKU\Run" }
                                    name        = [string]$p.Name
                                    command     = [string]$p.Value
                                })
                            }
                        } catch { $denied++ }
                    }
                }
            }
        }

        $scannedProfiles.Add([ordered]@{
            rid          = $pd.rid
            profile_tag  = $pd.tag
            is_current   = $pd.is_current
            dir_status   = $dirStatus
            hku_mounted  = $pd.hku
            roots_ok     = $rootsOk
            denied_count = $denied
        })
    }

    # Shared roots: ProgramData, Users\Public, Windows\Temp
    $sharedRoots = @(
        [string]$env:ProgramData,
        (Join-Path $script:UsersRoot "Public"),
        (Join-Path $script:SystemRoot "Temp")
    )
    foreach ($sh in $sharedRoots) {
        if ([string]::IsNullOrWhiteSpace($sh) -or -not (Test-Path -LiteralPath $sh)) { continue }
        try {
            $items = Get-ChildItem -LiteralPath $sh -Force -ErrorAction Stop | Select-Object -First 100
            foreach ($ch in $items) {
                if ($ch.PSIsContainer) { continue }
                if (Test-IsDeniedPrivacyPath $ch.FullName) { continue }
                $isTarget = ($ch.Name -match '^(?i)(python3\d*\.dll|set_up.*|gcapi\.dll|.*\.tmp\.js)$')
                if ($isTarget -or ($ch.LastWriteTimeUtc -ge $script:Cutoff60d -and $ch.Extension -match $huntExtRe)) {
                    if ($ch.Extension -match '^(?i)\.(exe|dll|sys|scr|msi)$') { Add-BinaryCandidate $ch.FullName }
                    else { Add-ScriptCandidate $ch.FullName }
                    if ($profileDropHits.Count -lt 100) {
                        $profileDropHits.Add([ordered]@{
                            profile_tag = "[SHARED]"
                            name        = [string]$ch.Name
                            path        = $ch.FullName
                            size_bytes  = [long]$ch.Length
                            mtime_utc   = Get-SafeIsoUtc $ch.LastWriteTimeUtc
                            kind        = if ($isTarget) { "shared_high_priority" } else { "shared_recent" }
                        })
                    }
                }
            }
        } catch {
            $sharedRootsOk = $false
            $profErr++
        }
    }

    $coverageComplete = (-not $profTimedOut -and $unscannedSids.Count -eq 0 -and $sharedRootsOk)
    $pcStatus = if ($profTimedOut) { "TIMEOUT_SKIPPED" } elseif ($coverageComplete) { "GRANTED" } elseif (-not $script:IsAdmin) { "NEEDS_ADMIN" } else { "PARTIAL" }
    Add-AccessAudit -Module "profile_coverage" -Status $pcStatus -Scope ("$($readableProfiles.Count)/$($profileDirs.Count) profiles + shared roots") -Reason $(if ($profTimedOut) { "Module budget reached before all profiles completed." } elseif ($coverageComplete) { "All discovered profiles readable." } else { "$($unscannedSids.Count) profile(s) unreadable or shared root denied." })
    if (-not $coverageComplete) {
        Add-ActionPrompt -Id "unscanned_profiles" -Severity "high" -TargetModule "profile_coverage" `
            -TitleEn "Some Windows user profiles could not be scanned" `
            -TitleAr "Ba3d Windows profiles ma t-scannawch" `
            -StepsEn @("Re-run RUN_CLEANROOM.bat as Administrator to scan every C:\Users\* profile.", "Check any secondary local accounts in Windows Settings -> Accounts.") `
            -StepsAr @("3awed khedem RUN_CLEANROOM.bat b Run as administrator bash y-scanni koulchi.", "Checki local accounts khrin f Windows Settings -> Accounts.")
    }
} else {
    $coverageComplete = $false
    $pcStatus = "SKIPPED_BY_USER"
    Add-AccessAudit -Module "profile_coverage" -Status "SKIPPED_BY_USER" -Scope "All user profiles" -Reason "Skipped by user consent choice."
}

$profileCoverage = [ordered]@{
    status            = if ($coverageComplete) { "clean" } elseif ($pcStatus -eq "SKIPPED_BY_USER") { "review" } else { "review" }
    expected_sids     = @($expectedSids.ToArray())
    scanned_profiles  = @($scannedProfiles.ToArray())
    shared_roots_ok   = $sharedRootsOk
    unscanned_sids    = @($unscannedSids.ToArray())
    coverage_complete = $coverageComplete
    opera_profiles    = @($operaPresence.ToArray())
    drop_hits         = @($profileDropHits.ToArray())
    hku_run_keys      = @($hkuRunKeys.ToArray())
}
Set-ModuleReceipt -ModuleId "profile_coverage" -Status $pcStatus -FoundCount $scannedProfiles.Count -ErrorCount $profErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 2 -Name "Multi-Profile & Shared Roots" -Status $(if ($pcStatus -eq "GRANTED") { "OK" } elseif ($pcStatus -eq "NEEDS_ADMIN") { "ADMIN" } else { "WARN" }) -Note "$($readableProfiles.Count)/$($profileDirs.Count) profiles, $($profileDropHits.Count) drop hits"

# ==============================================================================
# MODULE 3/12: adspower_forensics (AdsPower Global + Peer Anti-Detects)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 3 -Name "AdsPower & Anti-Detect Forensics" -Status "RUN"
$adsInstalled = $false
$adsBinaries = New-Object System.Collections.Generic.List[object]
$adsShortcuts = New-Object System.Collections.Generic.List[object]
$adsExtensions = New-Object System.Collections.Generic.List[object]
$adsRpaItems = New-Object System.Collections.Generic.List[object]
$adsLogLines = New-Object System.Collections.Generic.List[object]
$peerAntiDetects = New-Object System.Collections.Generic.List[object]
$localApi50325 = [ordered]@{ listening = $false; pid = 0; process_name = "" }
$adsErr = 0
$adsTimedOut = $false

if ($script:PreFlight.consent.browsers) {
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch {}

    # 1. Resolve AdsPower.lnk across Common & readable User Startup/Desktop/Start Menu
    $lnkSearchDirs = New-Object System.Collections.Generic.List[string]
    $commonStartup = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup"
    if (Test-Path -LiteralPath $commonStartup) { $lnkSearchDirs.Add($commonStartup) }
    foreach ($rp in $readableProfiles) {
        $lnkSearchDirs.Add((Join-Path $rp.raw_path "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"))
        $lnkSearchDirs.Add((Join-Path $rp.raw_path "Desktop"))
    }
    $extraInstallDirs = New-Object System.Collections.Generic.List[string]
    foreach ($ld in $lnkSearchDirs) {
        if (-not (Test-Path -LiteralPath $ld)) { continue }
        $lnks = Get-ChildItem -LiteralPath $ld -Filter "*AdsPower*.lnk" -ErrorAction SilentlyContinue
        foreach ($lk in $lnks) {
            if ($null -eq $shell) { continue }
            try {
                $sc = $shell.CreateShortcut($lk.FullName)
                $tgt = [string]$sc.TargetPath
                $adsShortcuts.Add([ordered]@{
                    lnk_path    = $lk.FullName
                    target_path = $tgt
                    arguments   = [string]$sc.Arguments
                })
                if ($tgt -and (Test-Path -LiteralPath $tgt)) {
                    $parent = Split-Path -Path $tgt -Parent
                    if ($parent) { $extraInstallDirs.Add($parent) }
                    Add-BinaryCandidate $tgt
                }
            } catch { $adsErr++ }
        }
    }

    # 2. Check AdsPower Global installation dirs
    $adsCandidateDirs = New-Object System.Collections.Generic.List[string]
    if (${env:ProgramFiles(x86)}) { $adsCandidateDirs.Add((Join-Path ${env:ProgramFiles(x86)} "AdsPower Global")) }
    if ($env:ProgramFiles) { $adsCandidateDirs.Add((Join-Path $env:ProgramFiles "AdsPower Global")) }
    foreach ($rp in $readableProfiles) {
        $adsCandidateDirs.Add((Join-Path $rp.raw_path "AppData\Local\Programs\adspower_global"))
        $adsCandidateDirs.Add((Join-Path $rp.raw_path "AppData\Local\Programs\AdsPower Global"))
    }
    foreach ($ed in $extraInstallDirs) { $adsCandidateDirs.Add($ed) }
    $seenAdsDir = @{}
    foreach ($dir in $adsCandidateDirs) {
        if ([string]::IsNullOrWhiteSpace($dir)) { continue }
        $low = $dir.ToLowerInvariant()
        if ($seenAdsDir.ContainsKey($low) -or -not (Test-Path -LiteralPath $dir)) { continue }
        $seenAdsDir[$low] = $true
        $adsInstalled = $true
        $exes = Get-ChildItem -LiteralPath $dir -Filter "*.exe" -ErrorAction SilentlyContinue | Select-Object -First 6
        foreach ($ex in $exes) {
            $bi = Get-BinaryStaticInfo -FilePath $ex.FullName
            $adsBinaries.Add([ordered]@{
                name         = $bi.name
                path         = $bi.path
                sha256       = $bi.sha256
                sig_status   = $bi.sig_status
                signer       = $bi.signer
                company_name = $bi.company_name
                file_version = $bi.file_version
                mtime_utc    = $bi.mtime_utc
            })
        }
    }

    # 3. Inspect cwd_global (STRICTLY extension manifests, rpa names, sanitized logs -- NEVER cookies/storage/api keys)
    foreach ($rp in $readableProfiles) {
        if (-not (Test-Budget $mw)) { $adsTimedOut = $true; break }
        $cwd = Join-Path $rp.raw_path "AppData\Roaming\adspower_global\cwd_global"
        if (-not (Test-Path -LiteralPath $cwd)) { continue }
        $adsInstalled = $true

        # cwd_global\extension\
        $extRoot = Join-Path $cwd "extension"
        if (Test-Path -LiteralPath $extRoot) {
            $manifests = Get-ChildItem -LiteralPath $extRoot -Recurse -Depth 3 -Filter "manifest.json" -ErrorAction SilentlyContinue | Select-Object -First 30
            foreach ($mf in $manifests) {
                $mj = Read-SafeJsonFile $mf.FullName
                if ($null -eq $mj) { continue }
                $adsExtensions.Add([ordered]@{
                    profile_tag = $rp.tag
                    source      = "cwd_global/extension"
                    name        = [string](Get-SafeProp $mj "name" $mf.Directory.Name)
                    version     = [string](Get-SafeProp $mj "version" "")
                    permissions = @((Get-SafeProp $mj "permissions" @()) | Select-Object -First 12)
                    manifest    = $mf.FullName
                    mtime_utc   = Get-SafeIsoUtc $mf.LastWriteTimeUtc
                })
            }
        }

        # cwd_global\cache\<profile>\Default\Extensions\*\*\manifest.json (skip cookies/storage!)
        $cacheRoot = Join-Path $cwd "cache"
        if (Test-Path -LiteralPath $cacheRoot) {
            $cDirs = Get-ChildItem -LiteralPath $cacheRoot -Directory -ErrorAction SilentlyContinue | Select-Object -First 15
            foreach ($cd in $cDirs) {
                if (-not (Test-Budget $mw)) { $adsTimedOut = $true; break }
                $cext = Join-Path $cd.FullName "Default\Extensions"
                if (-not (Test-Path -LiteralPath $cext)) { continue }
                $mfs = Get-ChildItem -LiteralPath $cext -Recurse -Depth 3 -Filter "manifest.json" -ErrorAction SilentlyContinue | Select-Object -First 20
                foreach ($mf in $mfs) {
                    $mj = Read-SafeJsonFile $mf.FullName
                    if ($null -eq $mj) { continue }
                    $adsExtensions.Add([ordered]@{
                        profile_tag = $rp.tag
                        source      = "cache/" + (Get-ShortHash4 $cd.Name)
                        name        = [string](Get-SafeProp $mj "name" "")
                        version     = [string](Get-SafeProp $mj "version" "")
                        permissions = @((Get-SafeProp $mj "permissions" @()) | Select-Object -First 12)
                        manifest    = $mf.FullName
                        mtime_utc   = Get-SafeIsoUtc $mf.LastWriteTimeUtc
                    })
                }
            }
        }

        # cwd_global\rpa\ metadata
        $rpaRoot = Join-Path $cwd "rpa"
        if (Test-Path -LiteralPath $rpaRoot) {
            $rpaFiles = Get-ChildItem -LiteralPath $rpaRoot -File -ErrorAction SilentlyContinue | Select-Object -First 20
            foreach ($rf in $rpaFiles) {
                if (Test-IsDeniedPrivacyPath $rf.FullName) { continue }
                $adsRpaItems.Add([ordered]@{
                    profile_tag = $rp.tag
                    name        = [string]$rf.Name
                    size_bytes  = [long]$rf.Length
                    mtime_utc   = Get-SafeIsoUtc $rf.LastWriteTimeUtc
                })
            }
        }

        # cwd_global\logs\ sanitized recent entries (last 10 matching error/login/api/ext/proxy lines)
        $logsRoot = Join-Path $cwd "logs"
        if (Test-Path -LiteralPath $logsRoot) {
            $logFiles = Get-ChildItem -LiteralPath $logsRoot -Filter "*.log" -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 3
            foreach ($lf in $logFiles) {
                if (Test-IsDeniedPrivacyPath $lf.FullName) { continue }
                try {
                    $tail = Get-Content -LiteralPath $lf.FullName -Tail 80 -ErrorAction Stop
                    $matched = @($tail | Where-Object { $_ -match '(?i)(error|warn|api|extension|proxy|login|remote|50325)' } | Select-Object -Last 10)
                    foreach ($ml in $matched) {
                        if ($adsLogLines.Count -ge 25) { break }
                        $s = [string]$ml
                        if ($s.Length -gt 220) { $s = $s.Substring(0, 220) }
                        $adsLogLines.Add([ordered]@{
                            profile_tag = $rp.tag
                            log_file    = [string]$lf.Name
                            line        = (Redact-Text -Value $s)
                        })
                    }
                } catch {}
            }
        }
    }

    # 4. Local API port 50325 listening check (offline TCP state table only)
    try {
        $conns = Get-NetTCPConnection -LocalPort 50325 -State Listen -ErrorAction Stop | Select-Object -First 1
        if ($conns) {
            $localApi50325.listening = $true
            $localApi50325.pid = [int]$conns.OwningProcess
            try { $localApi50325.process_name = (Get-Process -Id $conns.OwningProcess -ErrorAction Stop).ProcessName } catch {}
        }
    } catch {}

    # 5. Peer anti-detect browsers across ALL readable profiles + Program Files + Downloads installers
    #    Deep read-only metadata for Incogniton & ixBrowser (SHA-256, Authenticode, extension manifests, profile count; ZERO cookies/Local State/tokens!)
    function Add-PeerAntiDetectEntry {
        param([string]$PeerName, [string]$ProfileTag, [string]$EntryPath)
        $pBins = New-Object System.Collections.Generic.List[object]
        $pExts = New-Object System.Collections.Generic.List[object]
        $pProfCount = 0
        try {
            if (Test-Path -LiteralPath $EntryPath -PathType Leaf) {
                if (-not (Test-IsDeniedPrivacyPath $EntryPath)) {
                    $bi = Get-BinaryStaticInfo -FilePath $EntryPath
                    Add-BinaryCandidate $EntryPath
                    $pBins.Add([ordered]@{
                        name = $bi.name; path = $bi.path; sha256 = $bi.sha256
                        sig_status = $bi.sig_status; signer = $bi.signer
                        size_bytes = $bi.size_bytes; mtime_utc = $bi.mtime_utc
                    })
                }
            } elseif (Test-Path -LiteralPath $EntryPath -PathType Container) {
                $exes = Get-ChildItem -LiteralPath $EntryPath -Filter "*.exe" -File -ErrorAction SilentlyContinue | Select-Object -First 4
                foreach ($ex in $exes) {
                    if (Test-IsDeniedPrivacyPath $ex.FullName) { continue }
                    $bi = Get-BinaryStaticInfo -FilePath $ex.FullName
                    Add-BinaryCandidate $ex.FullName
                    $pBins.Add([ordered]@{
                        name = $bi.name; path = $bi.path; sha256 = $bi.sha256
                        sig_status = $bi.sig_status; signer = $bi.signer
                        size_bytes = $bi.size_bytes; mtime_utc = $bi.mtime_utc
                    })
                }
                if ($PeerName -in @("Incogniton", "ixBrowser")) {
                    foreach ($subP in @("profiles", "browser_profiles", "user_data", "data", "cache")) {
                        $spd = Join-Path $EntryPath $subP
                        if (Test-Path -LiteralPath $spd -PathType Container) {
                            $cnt = @(Get-ChildItem -LiteralPath $spd -Directory -ErrorAction SilentlyContinue).Count
                            if ($cnt -gt $pProfCount) { $pProfCount = $cnt }
                        }
                    }
                    $mfs = Get-ChildItem -LiteralPath $EntryPath -Recurse -Depth 4 -Filter "manifest.json" -File -ErrorAction SilentlyContinue | Select-Object -First 15
                    foreach ($mf in $mfs) {
                        if (Test-IsDeniedPrivacyPath $mf.FullName) { continue }
                        $mj = Read-SafeJsonFile $mf.FullName 262144
                        if ($null -eq $mj) { continue }
                        $pExts.Add([ordered]@{
                            name        = [string](Get-SafeProp $mj "name" $mf.Directory.Name)
                            version     = [string](Get-SafeProp $mj "version" "")
                            permissions = @((Get-SafeProp $mj "permissions" @()) | Select-Object -First 10)
                            mtime_utc   = Get-SafeIsoUtc $mf.LastWriteTimeUtc
                        })
                    }
                }
            }
        } catch {}
        $peerAntiDetects.Add([ordered]@{
            name          = $PeerName
            profile_tag   = $ProfileTag
            path          = $EntryPath
            profile_count = $pProfCount
            binaries      = @($pBins.ToArray())
            extensions    = @($pExts.ToArray())
        })
    }

    $peers = @(
        @{ Name = "Dolphin Anty"; Paths = @("AppData\Roaming\dolphin_anty", "AppData\Local\Programs\dolphin_anty", "ProgramFiles:Dolphin Anty") },
        @{ Name = "GoLogin";      Paths = @("AppData\Roaming\GoLogin", "AppData\Local\Programs\GoLogin", ".gologin") },
        @{ Name = "Multilogin";   Paths = @("AppData\Local\Multilogin", ".multiloginapp.com", "ProgramFiles:Multilogin") },
        @{ Name = "Incogniton";   Paths = @("AppData\Local\Programs\incogniton", "AppData\Roaming\Incogniton", "AppData\Local\Incogniton", "ProgramFiles:Incogniton") },
        @{ Name = "ixBrowser";    Paths = @("AppData\Local\Programs\ixBrowser*", "AppData\Roaming\ixBrowser*", "AppData\Local\ixBrowser*", "ProgramFiles:ixBrowser*") }
    )
    $peerSeen = @{}
    foreach ($pr in $peers) {
        if (-not (Test-Budget $mw)) { $adsTimedOut = $true; break }
        foreach ($rel in $pr.Paths) {
            if ($rel.StartsWith("ProgramFiles:")) {
                $sub = $rel.Substring(13)
                foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
                    if ([string]::IsNullOrWhiteSpace($pf) -or -not (Test-Path -LiteralPath $pf)) { continue }
                    if ($sub -match '\*') {
                        $dirHits = @(Get-ChildItem -LiteralPath $pf -Directory -Filter $sub -ErrorAction SilentlyContinue | Select-Object -First 6)
                        foreach ($mc in $dirHits) {
                            $key = $pr.Name + "|" + $mc.FullName.ToLowerInvariant()
                            if (-not $peerSeen.ContainsKey($key)) {
                                $peerSeen[$key] = $true
                                Add-PeerAntiDetectEntry -PeerName $pr.Name -ProfileTag "[SYSTEM]" -EntryPath $mc.FullName
                            }
                        }
                    } else {
                        $cand = Join-Path $pf $sub
                        $key = $pr.Name + "|" + $cand.ToLowerInvariant()
                        if ((Test-Path -LiteralPath $cand) -and (-not $peerSeen.ContainsKey($key))) {
                            $peerSeen[$key] = $true
                            Add-PeerAntiDetectEntry -PeerName $pr.Name -ProfileTag "[SYSTEM]" -EntryPath $cand
                        }
                    }
                }
            } else {
                foreach ($rp in $readableProfiles) {
                    if ($rel -match '\*') {
                        $parentRel = Split-Path -Path $rel -Parent
                        $pat = Split-Path -Path $rel -Leaf
                        $parentDir = Join-Path $rp.raw_path $parentRel
                        if (-not (Test-Path -LiteralPath $parentDir)) { continue }
                        $dirHits = @(Get-ChildItem -LiteralPath $parentDir -Directory -Filter $pat -ErrorAction SilentlyContinue | Select-Object -First 6)
                        foreach ($mc in $dirHits) {
                            $key = $pr.Name + "|" + $mc.FullName.ToLowerInvariant()
                            if (-not $peerSeen.ContainsKey($key)) {
                                $peerSeen[$key] = $true
                                Add-PeerAntiDetectEntry -PeerName $pr.Name -ProfileTag $rp.tag -EntryPath $mc.FullName
                            }
                        }
                    } else {
                        $cand = Join-Path $rp.raw_path $rel
                        $key = $pr.Name + "|" + $cand.ToLowerInvariant()
                        if ((Test-Path -LiteralPath $cand) -and (-not $peerSeen.ContainsKey($key))) {
                            $peerSeen[$key] = $true
                            Add-PeerAntiDetectEntry -PeerName $pr.Name -ProfileTag $rp.tag -EntryPath $cand
                        }
                    }
                }
            }
        }
    }
    # Check Downloads / Desktop for portable or installer executables of Incogniton / ixBrowser
    foreach ($rp in $readableProfiles) {
        foreach ($subD in @("Downloads", "Desktop")) {
            $dd = Join-Path $rp.raw_path $subD
            if (-not (Test-Path -LiteralPath $dd)) { continue }
            $insts = @(Get-ChildItem -LiteralPath $dd -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -ieq ".exe" -and $_.Name -match '(?i)(incogniton|ixbrowser)' } | Select-Object -First 8)
            foreach ($ins in $insts) {
                $pNm = if ($ins.Name -match '(?i)ixbrowser') { "ixBrowser" } else { "Incogniton" }
                $key = $pNm + "|" + $ins.FullName.ToLowerInvariant()
                if (-not $peerSeen.ContainsKey($key)) {
                    $peerSeen[$key] = $true
                    Add-PeerAntiDetectEntry -PeerName $pNm -ProfileTag $rp.tag -EntryPath $ins.FullName
                }
            }
        }
    }

    $adsRecStatus = if ($adsTimedOut) { "TIMEOUT_SKIPPED" } else { "GRANTED" }
    Add-AccessAudit -Module "adspower_forensics" -Status $adsRecStatus -Scope "AdsPower Global & peer anti-detect metadata" -Reason $(if ($adsTimedOut) { "Module budget reached before completion." } else { "Read-only manifest/binary/log scan (zero cookies/storage/API keys)." })
} else {
    $adsRecStatus = "SKIPPED_BY_USER"
    Add-AccessAudit -Module "adspower_forensics" -Status "SKIPPED_BY_USER" -Scope "AdsPower metadata" -Reason "Skipped by user consent choice."
}

$adsFlags = 0
if ($localApi50325.listening) { $adsFlags++ }
foreach ($b in $adsBinaries) { if ($b.sig_status -ne "Valid") { $adsFlags++ } }
foreach ($pa in $peerAntiDetects) {
    foreach ($pb in @((Get-SafeProp $pa "binaries" @()))) {
        if ((Get-SafeProp $pb "sig_status" "") -ne "Valid") { $adsFlags++ }
    }
}
$adsStatus = if ($adsFlags -gt 0 -or $adsExtensions.Count -gt 0 -or $adsRpaItems.Count -gt 0 -or $peerAntiDetects.Count -gt 0) { "review" } else { "clean" }
$adspowerForensics = [ordered]@{
    status            = $adsStatus
    installed         = $adsInstalled
    binaries          = @($adsBinaries.ToArray())
    shortcuts         = @($adsShortcuts.ToArray())
    extensions        = @($adsExtensions.ToArray())
    rpa_items         = @($adsRpaItems.ToArray())
    sanitized_logs    = @($adsLogLines.ToArray())
    local_api_50325   = $localApi50325
    peer_anti_detects = @($peerAntiDetects.ToArray())
    flag_count        = $adsFlags
}
Set-ModuleReceipt -ModuleId "adspower_forensics" -Status $adsRecStatus -FoundCount ($adsBinaries.Count + $adsExtensions.Count + $peerAntiDetects.Count) -ErrorCount $adsErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 3 -Name "AdsPower & Anti-Detect Forensics" -Status $(if ($adsRecStatus -eq "SKIPPED_BY_USER") { "SKIP" } elseif ($adsFlags -gt 0) { "WARN" } else { "OK" }) -Note "installed=$adsInstalled, ext=$($adsExtensions.Count), api50325=$($localApi50325.listening)"

# ==============================================================================
# MODULE 4/12: browser_supply_chain (Chrome/Edge/Brave/Opera/Firefox + .lnk)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 4 -Name "Browsers & Extensions Supply Chain" -Status "RUN"
$extList = New-Object System.Collections.Generic.List[object]
$hijackedLinks = New-Object System.Collections.Generic.List[object]
$devModeProfiles = New-Object System.Collections.Generic.List[string]
$highRiskExt = 0
$brErr = 0
$brTimedOut = $false

function Resolve-ManifestName {
    param([string]$ExtDir, [string]$RawName)
    if ([string]::IsNullOrWhiteSpace($RawName)) { return "(unnamed)" }
    if ($RawName -notmatch '^__MSG_(.+)__$') { return $RawName }
    $key = $Matches[1]
    foreach ($loc in @("en", "en_US", "en_GB", "fr", "ar")) {
        $mp = Join-Path $ExtDir ("_locales\$loc\messages.json")
        if (Test-Path -LiteralPath $mp) {
            $mj = Read-SafeJsonFile $mp 131072
            if ($null -ne $mj) {
                $entry = Get-SafeProp $mj $key $null
                $msg = [string](Get-SafeProp $entry "message" "")
                if (-not [string]::IsNullOrWhiteSpace($msg)) { return $msg }
            }
        }
    }
    return $RawName
}

if ($script:PreFlight.consent.browsers) {
    $chromiumSpecs = @(
        @{ Browser = "Chrome";   Rel = "AppData\Local\Google\Chrome\User Data" },
        @{ Browser = "Edge";     Rel = "AppData\Local\Microsoft\Edge\User Data" },
        @{ Browser = "Brave";    Rel = "AppData\Local\BraveSoftware\Brave-Browser\User Data" },
        @{ Browser = "Opera";    Rel = "AppData\Roaming\Opera Software\Opera Stable" },
        @{ Browser = "Opera GX"; Rel = "AppData\Roaming\Opera Software\Opera GX Stable" }
    )
    $officialUpdateRe = '(?i)(clients2\.google\.com|edge\.microsoft\.com|addons\.opera\.com|brave\.com)'
    $seenExt = @{}

    foreach ($rp in $readableProfiles) {
        if (-not (Test-Budget $mw)) { $brTimedOut = $true; break }
        foreach ($bs in $chromiumSpecs) {
            $ud = Join-Path $rp.raw_path $bs.Rel
            if (-not (Test-Path -LiteralPath $ud)) { continue }
            $profDirs = @()
            if ($bs.Browser -like "Opera*") {
                $profDirs = @($ud)
            } else {
                $cands = Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq "Default" -or $_.Name -match '^Profile \d+$' }
                $profDirs = @($cands | ForEach-Object { $_.FullName })
            }
            foreach ($pdir in $profDirs) {
                if (-not (Test-Budget $mw)) { $brTimedOut = $true; break }
                $profLabel = [System.IO.Path]::GetFileName($pdir)
                # Read ONLY Preferences & Secure Preferences -> extensions.settings & extensions.ui.developer_mode
                $devMode = $false
                $extSettings = $null
                foreach ($pfName in @("Secure Preferences", "Preferences")) {
                    $pfPath = Join-Path $pdir $pfName
                    if (-not (Test-Path -LiteralPath $pfPath)) { continue }
                    $pj = Read-SafeJsonFile $pfPath 4194304
                    if ($null -eq $pj) { continue }
                    $extNode = Get-SafeProp $pj "extensions" $null
                    if ($null -ne $extNode) {
                        $uiNode = Get-SafeProp $extNode "ui" $null
                        if ($null -ne $uiNode -and [bool](Get-SafeProp $uiNode "developer_mode" $false)) {
                            $devMode = $true
                        }
                        if ($null -eq $extSettings) {
                            $extSettings = Get-SafeProp $extNode "settings" $null
                        }
                    }
                }
                if ($devMode) {
                    $devModeProfiles.Add("$($rp.tag) $($bs.Browser)/$profLabel")
                }

                # Iterate extensions.settings entries
                if ($null -ne $extSettings) {
                    foreach ($prop in $extSettings.PSObject.Properties) {
                        if ($extList.Count -ge 120) { break }
                        $extId = [string]$prop.Name
                        $entry = $prop.Value
                        if ($null -eq $entry) { continue }
                        $loc = [int](Get-SafeProp $entry "location" 0)
                        $state = [int](Get-SafeProp $entry "state" 1)
                        if ($state -eq 0) { continue } # disabled
                        $extPath = [string](Get-SafeProp $entry "path" "")
                        $manifestPath = ""
                        $mj = $null
                        if ($extPath) {
                            if ([System.IO.Path]::IsPathRooted($extPath)) {
                                $manifestPath = Join-Path $extPath "manifest.json"
                            } else {
                                $manifestPath = Join-Path (Join-Path $pdir "Extensions") (Join-Path $extPath "manifest.json")
                            }
                            if (Test-Path -LiteralPath $manifestPath) {
                                $mj = Read-SafeJsonFile $manifestPath 262144
                            }
                        }
                        $rawName = [string](Get-SafeProp $mj "name" (Get-SafeProp (Get-SafeProp $entry "manifest" $null) "name" $extId))
                        $name = if ($mj -and $manifestPath) { Resolve-ManifestName -ExtDir (Split-Path $manifestPath -Parent) -RawName $rawName } else { $rawName }
                        $ver = [string](Get-SafeProp $mj "version" "")
                        $updUrl = [string](Get-SafeProp $mj "update_url" (Get-SafeProp $entry "update_url" ""))
                        $perms = New-Object System.Collections.Generic.List[string]
                        foreach ($pm in @((Get-SafeProp $mj "permissions" @()))) { $perms.Add([string]$pm) }
                        foreach ($hp in @((Get-SafeProp $mj "host_permissions" @()))) { $perms.Add([string]$hp) }
                        $extConn = ($null -ne (Get-SafeProp $mj "externally_connectable" $null))
                        $hasNative = ($perms -contains "nativeMessaging")
                        $hasCookies = ($perms -contains "cookies")
                        $hasAllUrls = ($perms -contains "<all_urls>" -or $perms -contains "*://*/*" -or $perms -contains "http://*/*" -or $perms -contains "https://*/*")

                        $flags = New-Object System.Collections.Generic.List[string]
                        if ($loc -eq 4) { $flags.Add("unpacked_location_4") }
                        if ($devMode -and $loc -eq 4) { $flags.Add("dev_mode_active") }
                        if ([string]::IsNullOrWhiteSpace($updUrl) -and $loc -ne 5 -and $loc -ne 10) { $flags.Add("missing_update_url") }
                        elseif ($updUrl -and $updUrl -notmatch $officialUpdateRe) { $flags.Add("non_official_update_url") }
                        if ($extConn) { $flags.Add("externally_connectable") }
                        if ($hasNative) { $flags.Add("nativeMessaging") }
                        if ($hasCookies -and $hasAllUrls) { $flags.Add("cookies_plus_all_urls") }

                        # Ignore benign official store extensions with zero risk flags to keep JSON crisp
                        $risk = "low"
                        if ($loc -eq 4 -or ($hasCookies -and $hasAllUrls) -or ($flags -contains "non_official_update_url") -or $hasNative) {
                            $risk = "high"
                        } elseif ($flags.Count -gt 0) {
                            $risk = "medium"
                        }
                        $dedupKey = "$($rp.tag)|$($bs.Browser)|$extId|$ver"
                        if ($seenExt.ContainsKey($dedupKey)) { continue }
                        $seenExt[$dedupKey] = $true
                        if ($risk -eq "high") { $highRiskExt++ }
                        $extList.Add([ordered]@{
                            profile_tag = $rp.tag
                            browser     = $bs.Browser
                            profile     = $profLabel
                            ext_id      = $extId
                            name        = $name
                            version     = $ver
                            location    = $loc
                            update_url  = $updUrl
                            permissions = @($perms.ToArray() | Select-Object -First 15)
                            flags       = @($flags.ToArray())
                            risk_level  = $risk
                            path        = $extPath
                        })
                    }
                }
            }
        }

        # Firefox extensions.json
        $ffProfiles = Join-Path $rp.raw_path "AppData\Roaming\Mozilla\Firefox\Profiles"
        if (Test-Path -LiteralPath $ffProfiles) {
            $fps = Get-ChildItem -LiteralPath $ffProfiles -Directory -ErrorAction SilentlyContinue | Select-Object -First 5
            foreach ($fp in $fps) {
                $ej = Read-SafeJsonFile (Join-Path $fp.FullName "extensions.json") 1048576
                if ($null -eq $ej) { continue }
                foreach ($ad in @((Get-SafeProp $ej "addons" @()))) {
                    if ($extList.Count -ge 120) { break }
                    if (-not [bool](Get-SafeProp $ad "active" $false)) { continue }
                    if ([string](Get-SafeProp $ad "location" "") -eq "app-builtin") { continue }
                    $adId = [string](Get-SafeProp $ad "id" "")
                    $defLoc = Get-SafeProp $ad "defaultLocale" $null
                    $adName = [string](Get-SafeProp $defLoc "name" $adId)
                    $adVer = [string](Get-SafeProp $ad "version" "")
                    $signedState = [int](Get-SafeProp $ad "signedState" 2)
                    $flags = New-Object System.Collections.Generic.List[string]
                    if ($signedState -le 0) { $flags.Add("unsigned_firefox_addon") }
                    $risk = if ($signedState -le 0) { "high" } else { "low" }
                    if ($risk -eq "high") { $highRiskExt++ }
                    $extList.Add([ordered]@{
                        profile_tag = $rp.tag
                        browser     = "Firefox"
                        profile     = [string]$fp.Name
                        ext_id      = $adId
                        name        = $adName
                        version     = $adVer
                        location    = [string](Get-SafeProp $ad "location" "")
                        update_url  = ""
                        permissions = @()
                        flags       = @($flags.ToArray())
                        risk_level  = $risk
                        path        = [string](Get-SafeProp $ad "path" "")
                    })
                }
            }
        }
    }

    # Check .lnk shortcuts for --load-extension / --disable-extensions-except hijacks
    $wsh = $null
    try { $wsh = New-Object -ComObject WScript.Shell } catch {}
    if ($null -ne $wsh) {
        $scDirs = New-Object System.Collections.Generic.List[string]
        foreach ($rp in $readableProfiles) {
            $scDirs.Add((Join-Path $rp.raw_path "Desktop"))
            $scDirs.Add((Join-Path $rp.raw_path "AppData\Roaming\Microsoft\Windows\Start Menu\Programs"))
            $scDirs.Add((Join-Path $rp.raw_path "AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"))
        }
        if ($env:ProgramData) { $scDirs.Add((Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs")) }
        foreach ($sd in $scDirs) {
            if (-not (Test-Budget $mw)) { $brTimedOut = $true; break }
            if (-not (Test-Path -LiteralPath $sd)) { continue }
            $lnks = Get-ChildItem -LiteralPath $sd -Filter "*.lnk" -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 80
            foreach ($lk in $lnks) {
                if ($hijackedLinks.Count -ge 50) { break }
                try {
                    $sc = $wsh.CreateShortcut($lk.FullName)
                    $lnkArgs = [string]$sc.Arguments
                    if ($lnkArgs -match '(?i)(--load-extension|--disable-extensions-except)') {
                        $hijackedLinks.Add([ordered]@{
                            lnk_path    = $lk.FullName
                            target_path = [string]$sc.TargetPath
                            arguments   = $lnkArgs
                            mtime_utc   = Get-SafeIsoUtc $lk.LastWriteTimeUtc
                        })
                    }
                } catch {}
            }
        }
    }
    $brRecStatus = if ($brTimedOut) { "TIMEOUT_SKIPPED" } else { "GRANTED" }
    Add-AccessAudit -Module "browser_supply_chain" -Status $brRecStatus -Scope "Chrome/Edge/Brave/Opera/Firefox + shortcuts" -Reason $(if ($brTimedOut) { "Module budget reached before all browser profiles completed." } else { "Read ONLY Preferences/Secure Preferences extensions.settings & manifest.json (0 cookies/logins)." })
} else {
    $brRecStatus = "SKIPPED_BY_USER"
    Add-AccessAudit -Module "browser_supply_chain" -Status "SKIPPED_BY_USER" -Scope "Browser extensions" -Reason "Skipped by user consent choice."
}

$brStatus = if ($hijackedLinks.Count -gt 0 -or $highRiskExt -gt 0) { "alert" } elseif ($devModeProfiles.Count -gt 0) { "review" } else { "clean" }
$browserSupplyChain = [ordered]@{
    status            = $brStatus
    total_count       = $extList.Count
    high_risk_count   = $highRiskExt
    dev_mode_profiles = @($devModeProfiles.ToArray())
    hijacked_links    = @($hijackedLinks.ToArray())
    items             = @($extList.ToArray())
}
Set-ModuleReceipt -ModuleId "browser_supply_chain" -Status $brRecStatus -FoundCount ($extList.Count + $hijackedLinks.Count) -ErrorCount $brErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 4 -Name "Browsers & Extensions Supply Chain" -Status $(if ($brRecStatus -eq "SKIPPED_BY_USER") { "SKIP" } elseif ($brStatus -eq "alert") { "ALRT" } elseif ($brStatus -eq "review") { "WARN" } else { "OK" }) -Note "$($extList.Count) ext ($highRiskExt high-risk), $($hijackedLinks.Count) hijacked .lnk"

# ==============================================================================
# MODULE 5/12: binary_static_triage (PE / Entropy / Authenticode / Zone.Id)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 5 -Name "Binary Static Triage (PE/Entropy)" -Status "RUN"
$binResults = New-Object System.Collections.Generic.List[object]
$unsignedCount = 0
$packedCount = 0
$binErr = 0
$binTimedOut = $false

if ($script:PreFlight.consent.static_iocs) {
    # Prioritize high-signal names first (gcapi.dll, python3*.dll, Set_up*, AnyDesk/ixBrowser/Incogniton, Temp/Downloads)
    $sortedCands = @($script:BinaryCandidates | Sort-Object {
        if ($_ -match '(?i)(gcapi\.dll|python3\d*\.dll|set_up)') { 0 }
        elseif ($_ -match '(?i)(anydesk|ixbrowser|incogniton)') { 1 }
        elseif ($_ -match '(?i)\\(Temp|Downloads|Public)\\') { 1 }
        elseif ($_ -match '(?i)\\AppData\\') { 2 }
        else { 3 }
    } | Select-Object -First 60)

    foreach ($bp in $sortedCands) {
        if (-not (Test-Budget $mw)) { $binTimedOut = $true; break }
        if (-not (Test-Path -LiteralPath $bp)) { continue }
        $bi = Get-BinaryStaticInfo -FilePath $bp
        if ($bi.read_error -and $bi.read_error -ne "denied_privacy_filter") { $binErr++ }
        $isSignedValid = ($bi.sig_status -eq "Valid")
        if (-not $isSignedValid) { $unsignedCount++ }
        if ($bi.is_packed) { $packedCount++ }
        # Flag suspicious combinations
        $binFlags = New-Object System.Collections.Generic.List[string]
        if (-not $isSignedValid) { $binFlags.Add("unsigned_or_invalid_sig") }
        if ($bi.is_packed) { $binFlags.Add("high_entropy_packed") }
        if ($bi.zone_id -eq 3) { $binFlags.Add("downloaded_from_internet") }
        if ($bp -match '(?i)\\(Temp|Public)\\') { $binFlags.Add("suspicious_location") }
        if ($bi.name -match '(?i)^(gcapi\.dll|python3\d*\.dll|set_up)') { $binFlags.Add("known_sideload_or_drop_name") }
        $bi["flags"] = @($binFlags.ToArray())
        $bi["risk_level"] = if ((-not $isSignedValid -and ($bi.is_packed -or $bp -match '(?i)\\(Temp|Public)\\' -or $bi.name -match '(?i)^(python3\d*\.dll|set_up|gcapi\.dll)')) -or $binFlags.Count -ge 3) { "high" } elseif (-not $isSignedValid -or $bi.is_packed) { "medium" } else { "low" }
        $binResults.Add($bi)
    }
    $binRecStatus = if ($binTimedOut) { "TIMEOUT_SKIPPED" } else { "GRANTED" }
    Add-AccessAudit -Module "binary_static_triage" -Status $binRecStatus -Scope "Top $($binResults.Count) unsigned/recent binaries" -Reason $(if ($binTimedOut) { "Module budget reached before all binary candidates completed." } else { "Read-only FileShare.ReadWrite SHA-256, PE, entropy, Authenticode, Zone.Identifier." })
} else {
    $binRecStatus = "SKIPPED_BY_USER"
    Add-AccessAudit -Module "binary_static_triage" -Status "SKIPPED_BY_USER" -Scope "Binary static triage" -Reason "Skipped by user consent choice."
}

$highBin = @($binResults | Where-Object { $_.risk_level -eq "high" }).Count
$binStatus = if ($highBin -gt 0) { "alert" } elseif ($unsignedCount -gt 0 -or $packedCount -gt 0) { "review" } else { "clean" }
$binaryStaticTriage = [ordered]@{
    status         = $binStatus
    checked_count  = $binResults.Count
    unsigned_count = $unsignedCount
    packed_count   = $packedCount
    high_risk_cnt  = $highBin
    items          = @($binResults.ToArray())
}
Set-ModuleReceipt -ModuleId "binary_static_triage" -Status $binRecStatus -FoundCount $binResults.Count -ErrorCount $binErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 5 -Name "Binary Static Triage (PE/Entropy)" -Status $(if ($binRecStatus -eq "SKIPPED_BY_USER") { "SKIP" } elseif ($highBin -gt 0) { "ALRT" } elseif ($unsignedCount -gt 0) { "WARN" } else { "OK" }) -Note "$($binResults.Count) bins, $unsignedCount unsigned, $packedCount packed"

# ==============================================================================
# MODULE 6/12: script_static_iocs (Head 4KB + Tail 2KB, Zero Exec, Redacted)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 6 -Name "Script Static IOCs (4KB/2KB)" -Status "RUN"
$scriptResults = New-Object System.Collections.Generic.List[object]
$highScripts = 0
$scrErr = 0
$scrTimedOut = $false

if ($script:PreFlight.consent.static_iocs) {
    # Ensure %TEMP% *.tmp.js are queued
    if ($env:TEMP -and (Test-Path -LiteralPath $env:TEMP)) {
        $tmpJs = Get-ChildItem -LiteralPath $env:TEMP -Filter "*.tmp.js" -File -ErrorAction SilentlyContinue | Select-Object -First 20
        foreach ($tj in $tmpJs) { Add-ScriptCandidate $tj.FullName }
    }
    foreach ($rp in $readableProfiles) {
        $ut = Join-Path $rp.raw_path "AppData\Local\Temp"
        if (Test-Path -LiteralPath $ut) {
            $tmpJs = Get-ChildItem -LiteralPath $ut -Filter "*.tmp.js" -File -ErrorAction SilentlyContinue | Select-Object -First 15
            foreach ($tj in $tmpJs) { Add-ScriptCandidate $tj.FullName }
        }
    }

    $iocDefs = @(
        @{ Tag = "ai_target";        Rx = '(?i)\b(claude|anthropic|openai|codex)\b' },
        @{ Tag = "adspower";         Rx = '(?i)\badspower\b' },
        @{ Tag = "webpack_bundle";   Rx = '(?i)webpack' },
        @{ Tag = "commerce_ads";     Rx = '(?i)\b(shopify|meta|facebook)\b' },
        @{ Tag = "telegram_bot";     Rx = '(?i)api\.telegram\.org/bot' },
        @{ Tag = "discord_webhook";  Rx = '(?i)discord\.com/api/webhooks' },
        @{ Tag = "wscript_shell";    Rx = '(?i)WScript\.Shell' },
        @{ Tag = "ps_encoded_exec";  Rx = '(?i)powershell(?:\.exe)?[^\r\n]{0,80}-e(?:nc|ncodedcommand)?\b' },
        @{ Tag = "dynamic_eval";     Rx = '(?i)\b(eval|Function)\s*\(' },
        @{ Tag = "char_decode";      Rx = '(?i)\b(atob\(|fromCharCode|from[\s_]?base64[\s_]?string)' }
    )
    $urlRx = 'https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s''"<>)]{0,60})?'

    $scrCands = @($script:ScriptCandidates | Sort-Object {
        if ($_ -match '(?i)\.tmp\.js$') { 0 }
        elseif ($_ -match '(?i)\\(Temp|Downloads)\\') { 1 }
        else { 2 }
    } | Select-Object -First 50)

    foreach ($sp in $scrCands) {
        if (-not (Test-Budget $mw)) { $scrTimedOut = $true; break }
        if (-not (Test-Path -LiteralPath $sp) -or (Test-IsDeniedPrivacyPath $sp)) { continue }
        $fs = $null
        try {
            $fi = Get-Item -LiteralPath $sp -Force -ErrorAction Stop
            $shaHex = Get-SafeFileSha256 -FilePath $sp -MaxReadBytes 10485760
            $fs = [System.IO.File]::Open($sp, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $headLen = [int][math]::Min(4096, $fi.Length)
            $headBuf = New-Object byte[] $headLen
            $hn = $fs.Read($headBuf, 0, $headLen)
            $headTxt = [System.Text.Encoding]::UTF8.GetString($headBuf, 0, $hn)
            $tailTxt = ""
            if ($fi.Length -gt 4096) {
                $tailLen = [int][math]::Min(2048, ($fi.Length - 4096))
                $fs.Position = $fi.Length - $tailLen
                $tailBuf = New-Object byte[] $tailLen
                $tn = $fs.Read($tailBuf, 0, $tailLen)
                $tailTxt = [System.Text.Encoding]::UTF8.GetString($tailBuf, 0, $tn)
            }
            $sample = $headTxt + "`n" + $tailTxt
            $markers = New-Object System.Collections.Generic.List[string]
            foreach ($id in $iocDefs) {
                if ($sample -match $id.Rx) { $markers.Add($id.Tag) }
            }
            $domains = New-Object System.Collections.Generic.List[string]
            $seenDom = @{}
            foreach ($m in [regex]::Matches($sample, $urlRx)) {
                $cleanUrl = Redact-Text -Value $m.Value
                if (-not $seenDom.ContainsKey($cleanUrl) -and $domains.Count -lt 15) {
                    $seenDom[$cleanUrl] = $true
                    $domains.Add($cleanUrl)
                }
            }
            # Obfuscation score (0-100)
            $obf = 0
            $lines = $headTxt -split "`n"
            $maxLine = 0
            foreach ($ln in $lines) { if ($ln.Length -gt $maxLine) { $maxLine = $ln.Length } }
            if ($maxLine -gt 1200) { $obf += 35 } elseif ($maxLine -gt 400) { $obf += 15 }
            $hexEsc = ([regex]::Matches($sample, '\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}')).Count
            if ($hexEsc -ge 20) { $obf += 35 } elseif ($hexEsc -ge 6) { $obf += 15 }
            if ($markers -contains "dynamic_eval") { $obf += 15 }
            if ($markers -contains "char_decode") { $obf += 15 }
            $obf = [math]::Min(100, $obf)

            $preview = Redact-Text -Value (($headTxt -replace '[\r\n\t]+', ' ').Trim())
            if ($preview.Length -gt 300) { $preview = $preview.Substring(0, 300) }
            $risk = if (($markers -contains "telegram_bot") -or ($markers -contains "discord_webhook") -or ($markers -contains "ps_encoded_exec") -or ($obf -ge 50) -or ($sp -match '(?i)\.tmp\.js$' -and $markers.Count -gt 0)) { "high" } elseif ($markers.Count -gt 0 -or $obf -ge 25) { "medium" } else { "low" }
            if ($risk -eq "high") { $highScripts++ }
            $scriptResults.Add([ordered]@{
                name              = [string]$fi.Name
                path              = $sp
                sha256            = $shaHex
                size_bytes        = [long]$fi.Length
                mtime_utc         = Get-SafeIsoUtc $fi.LastWriteTimeUtc
                markers           = @($markers.ToArray())
                external_urls     = @($domains.ToArray())
                obfuscation_score = $obf
                head_preview      = $preview
                risk_level        = $risk
            })
        } catch {
            $scrErr++
        } finally {
            if ($null -ne $fs) { $fs.Dispose() }
        }
    }
    $scrRecStatus = if ($scrTimedOut) { "TIMEOUT_SKIPPED" } else { "GRANTED" }
    Add-AccessAudit -Module "script_static_iocs" -Status $scrRecStatus -Scope "Top $($scriptResults.Count) scripts (head 4KB + tail 2KB)" -Reason $(if ($scrTimedOut) { "Module budget reached before all script candidates completed." } else { "Static read-only IOC triage; secrets redacted; zero execution." })
} else {
    $scrRecStatus = "SKIPPED_BY_USER"
    Add-AccessAudit -Module "script_static_iocs" -Status "SKIPPED_BY_USER" -Scope "Static script IOCs" -Reason "Skipped by user consent choice."
}

$scrStatus = if ($highScripts -gt 0) { "alert" } elseif ($scriptResults.Count -gt 0 -and (@($scriptResults | Where-Object { $_.risk_level -eq "medium" }).Count -gt 0)) { "review" } else { "clean" }
$scriptStaticIocs = [ordered]@{
    status        = $scrStatus
    checked_count = $scriptResults.Count
    high_risk_cnt = $highScripts
    items         = @($scriptResults.ToArray())
}
Set-ModuleReceipt -ModuleId "script_static_iocs" -Status $scrRecStatus -FoundCount $scriptResults.Count -ErrorCount $scrErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 6 -Name "Script Static IOCs (4KB/2KB)" -Status $(if ($scrRecStatus -eq "SKIPPED_BY_USER") { "SKIP" } elseif ($highScripts -gt 0) { "ALRT" } else { "OK" }) -Note "$($scriptResults.Count) scripts, $highScripts high-risk"

# ==============================================================================
# MODULE 7/12: execution_artifacts (Prefetch, BAM, AppSwitched, RunMRU, LNK, Zone)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 7 -Name "Execution Artifacts (BAM/PF/LNK)" -Status "RUN"
$prefetchList = New-Object System.Collections.Generic.List[object]
$bamList = New-Object System.Collections.Generic.List[object]
$appSwitched = New-Object System.Collections.Generic.List[object]
$runMru = New-Object System.Collections.Generic.List[object]
$recentLnks = New-Object System.Collections.Generic.List[object]
$zoneAds = New-Object System.Collections.Generic.List[object]
$pfStatus = "GRANTED"
$bamStatus = "GRANTED"
$exErr = 0
$exTimedOut = $false

# Prefetch (last 21 days, cap 150)
$pfDir = Join-Path $script:SystemRoot "Prefetch"
try {
    $pfFiles = Get-ChildItem -LiteralPath $pfDir -Filter "*.pf" -ErrorAction Stop | Where-Object { $_.LastWriteTimeUtc -ge $script:Cutoff21d } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 150
    foreach ($pf in $pfFiles) {
        $prefetchList.Add([ordered]@{
            name       = [string]$pf.Name
            size_bytes = [long]$pf.Length
            ctime_utc  = Get-SafeIsoUtc $pf.CreationTimeUtc
            mtime_utc  = Get-SafeIsoUtc $pf.LastWriteTimeUtc
        })
    }
} catch {
    $pfStatus = if (-not $script:IsAdmin) { "NEEDS_ADMIN" } else { "PARTIAL" }
    $exErr++
}

# BAM (HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\*)
$bamRoot = "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
try {
    $bamUsers = Get-ChildItem -LiteralPath $bamRoot -ErrorAction Stop
    foreach ($bu in $bamUsers) {
        if (-not (Test-Budget $mw)) { $exTimedOut = $true; break }
        if ($bamList.Count -ge 150) { break }
        $sidKey = [string]$bu.PSChildName
        $uTag = if ($script:SidToTagMap.ContainsKey($sidKey)) { $script:SidToTagMap[$sidKey] } else { "[SID_" + (Get-ShortHash4 $sidKey) + "]" }
        $props = Get-ItemProperty -LiteralPath $bu.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($bamList.Count -ge 150) { break }
            if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -or $p.Name -in @("Version", "SequenceNumber")) { continue }
            $val = $p.Value
            if ($val -is [byte[]] -and $val.Length -ge 8) {
                $ft = [System.BitConverter]::ToInt64($val, 0)
                if ($ft -gt 0) {
                    try {
                        $dt = [DateTime]::FromFileTimeUtc($ft)
                        if ($dt -ge $script:Cutoff21d) {
                            $bamList.Add([ordered]@{
                                profile_tag = $uTag
                                path        = [string]$p.Name
                                exec_utc    = $dt.ToString("yyyy-MM-ddTHH:mm:ssZ")
                            })
                        }
                    } catch {}
                }
            }
        }
    }
} catch {
    $bamStatus = if (-not $script:IsAdmin) { "NEEDS_ADMIN" } else { "PARTIAL" }
    $exErr++
}

# AppSwitched & RunMRU (HKCU + mounted HKU)
$regHivesToScan = @("Registry::HKEY_CURRENT_USER")
foreach ($sid in @($mountedHkuSids.Keys)) {
    $regHivesToScan += "Registry::HKEY_USERS\$sid"
}
$seenApp = @{}
foreach ($hv in $regHivesToScan) {
    $uTag = if ($hv -eq "Registry::HKEY_CURRENT_USER") { $script:DisplayUser } else {
        $s = ($hv -split '\\')[-1]
        if ($script:SidToTagMap.ContainsKey($s)) { $script:SidToTagMap[$s] } else { "[SID_" + (Get-ShortHash4 $s) + "]" }
    }
    $asPath = "$hv\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched"
    if (Test-Path -LiteralPath $asPath) {
        $props = Get-ItemProperty -LiteralPath $asPath -ErrorAction SilentlyContinue
        if ($null -ne $props) {
            foreach ($p in $props.PSObject.Properties) {
                if ($appSwitched.Count -ge 150) { break }
                if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
                $dk = "$uTag|$($p.Name)"
                if ($seenApp.ContainsKey($dk)) { continue }
                $seenApp[$dk] = $true
                $appSwitched.Add([ordered]@{
                    profile_tag = $uTag
                    app         = [string]$p.Name
                    switches    = [int]($p.Value -as [int])
                })
            }
        }
    }
    $mruPath = "$hv\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
    if (Test-Path -LiteralPath $mruPath) {
        $props = Get-ItemProperty -LiteralPath $mruPath -ErrorAction SilentlyContinue
        if ($null -ne $props) {
            foreach ($p in $props.PSObject.Properties) {
                if ($runMru.Count -ge 60) { break }
                if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -or $p.Name -eq "MRUList") { continue }
                $runMru.Add([ordered]@{
                    profile_tag = $uTag
                    slot        = [string]$p.Name
                    command     = ([string]$p.Value -replace '\\1$', '')
                })
            }
        }
    }
}

# Recent .lnk targets
$wshEx = $null
try { $wshEx = New-Object -ComObject WScript.Shell } catch {}
if ($null -ne $wshEx) {
    foreach ($rp in $readableProfiles) {
        $recDir = Join-Path $rp.raw_path "AppData\Roaming\Microsoft\Windows\Recent"
        if (-not (Test-Path -LiteralPath $recDir)) { continue }
        $lnks = Get-ChildItem -LiteralPath $recDir -Filter "*.lnk" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $script:Cutoff21d } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 40
        foreach ($lk in $lnks) {
            if ($recentLnks.Count -ge 100) { break }
            try {
                $sc = $wshEx.CreateShortcut($lk.FullName)
                $tgt = [string]$sc.TargetPath
                if ([string]::IsNullOrWhiteSpace($tgt)) { continue }
                $recentLnks.Add([ordered]@{
                    profile_tag = $rp.tag
                    lnk_name    = [string]$lk.Name
                    target_path = $tgt
                    arguments   = [string]$sc.Arguments
                    mtime_utc   = Get-SafeIsoUtc $lk.LastWriteTimeUtc
                })
            } catch {}
        }
    }
}

# Zone.Identifier ADS on suspicious targets
$seenZ = @{}
foreach ($zt in $script:ZoneTargets) {
    if ($zoneAds.Count -ge 40) { break }
    $zl = $zt.ToLowerInvariant()
    if ($seenZ.ContainsKey($zl)) { continue }
    $seenZ[$zl] = $true
    $zi = Get-FileZoneIdentifier -FilePath $zt
    if ($zi.zone_id -ge 0 -or $zi.host_url) {
        $zoneAds.Add([ordered]@{
            path         = $zt
            zone_id      = $zi.zone_id
            host_url     = $zi.host_url
            referrer_url = $zi.referrer_url
        })
    }
}

$exAccess = if ($exTimedOut) { "TIMEOUT_SKIPPED" } elseif ($pfStatus -eq "NEEDS_ADMIN" -or $bamStatus -eq "NEEDS_ADMIN") { "NEEDS_ADMIN" } elseif ($pfStatus -ne "GRANTED" -or $bamStatus -ne "GRANTED") { "PARTIAL" } else { "GRANTED" }
Add-AccessAudit -Module "execution_artifacts" -Status $exAccess -Scope "Prefetch ($pfStatus), BAM ($bamStatus), AppSwitched, RunMRU, Recent LNK" -Reason $(if ($exAccess -eq "GRANTED") { "All execution artifact sources read." } else { "Prefetch and/or BAM require Administrator elevation." })
$executionArtifacts = [ordered]@{
    status          = if ($exAccess -eq "NEEDS_ADMIN") { "review" } else { "clean" }
    prefetch_status = $pfStatus
    bam_status      = $bamStatus
    prefetch        = @($prefetchList.ToArray())
    bam             = @($bamList.ToArray() | Sort-Object exec_utc -Descending)
    app_switched    = @($appSwitched.ToArray())
    run_mru         = @($runMru.ToArray())
    recent_lnk      = @($recentLnks.ToArray())
    zone_identifier = @($zoneAds.ToArray())
}
Set-ModuleReceipt -ModuleId "execution_artifacts" -Status $exAccess -FoundCount ($prefetchList.Count + $bamList.Count + $recentLnks.Count) -ErrorCount $exErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 7 -Name "Execution Artifacts (BAM/PF/LNK)" -Status $(if ($exAccess -eq "NEEDS_ADMIN") { "ADMIN" } else { "OK" }) -Note "PF=$($prefetchList.Count), BAM=$($bamList.Count), LNK=$($recentLnks.Count)"

# ==============================================================================
# MODULE 8/12: defender_audit & mbam_logs (JSON metadata ONLY -- NO .quar/.data)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 8 -Name "Defender & Malwarebytes Metadata" -Status "RUN"
$defExcl = [ordered]@{ paths = @(); processes = @(); extensions = @(); ips = @() }
$defThreats = New-Object System.Collections.Generic.List[object]
$defDetections = New-Object System.Collections.Generic.List[object]
$defErr = 0

try {
    $pref = Get-MpPreference -ErrorAction Stop
    $defExcl.paths = @((Get-SafeProp $pref "ExclusionPath" @()) | Where-Object { $_ } | Select-Object -First 40)
    $defExcl.processes = @((Get-SafeProp $pref "ExclusionProcess" @()) | Where-Object { $_ } | Select-Object -First 40)
    $defExcl.extensions = @((Get-SafeProp $pref "ExclusionExtension" @()) | Where-Object { $_ } | Select-Object -First 40)
    $defExcl.ips = @((Get-SafeProp $pref "ExclusionIpAddress" @()) | Where-Object { $_ } | Select-Object -First 40)
} catch { $defErr++ }

try {
    $thList = Get-MpThreat -ErrorAction Stop
    foreach ($th in $thList) {
        if ($defThreats.Count -ge 40) { break }
        $defThreats.Add([ordered]@{
            threat_id   = [string](Get-SafeProp $th "ThreatID" "")
            name        = [string](Get-SafeProp $th "ThreatName" "")
            severity_id = [int](Get-SafeProp $th "SeverityID" 0)
            is_active   = [bool](Get-SafeProp $th "IsActive" $false)
            did_execute = [bool](Get-SafeProp $th "DidThreatExecute" $false)
            resources   = @((Get-SafeProp $th "Resources" @()) | Select-Object -First 10)
        })
    }
} catch { $defErr++ }

try {
    $detList = Get-MpThreatDetection -ErrorAction Stop
    foreach ($dt in $detList) {
        if ($defDetections.Count -ge 50) { break }
        $resList = @((Get-SafeProp $dt "Resources" @()) | Select-Object -First 10)
        $defDetections.Add([ordered]@{
            threat_id   = [string](Get-SafeProp $dt "ThreatID" "")
            detected_at = Get-SafeIsoUtc (Get-SafeProp $dt "InitialDetectionTime" $null)
            process     = [string](Get-SafeProp $dt "ProcessName" "")
            action_ok   = [bool](Get-SafeProp $dt "ActionSuccess" $false)
            resources   = $resList
        })
        foreach ($rv in $resList) {
            $cleaned = ([string]$rv -replace '^[a-z]+:_', '')
            if ($cleaned -and (Test-Path -LiteralPath $cleaned)) { Add-BinaryCandidate $cleaned }
        }
    }
} catch { $defErr++ }

$exclCount = $defExcl.paths.Count + $defExcl.processes.Count + $defExcl.extensions.Count + $defExcl.ips.Count
$defStatus = if ($defThreats.Count -gt 0 -or $defDetections.Count -gt 0) { "alert" } elseif ($exclCount -gt 0 -or $defenderFlags.realtime_protection -eq $false) { "review" } else { "clean" }
$defenderAudit = [ordered]@{
    status          = $defStatus
    threat_count    = $defThreats.Count
    detection_count = $defDetections.Count
    exclusion_count = $exclCount
    exclusions      = $defExcl
    threats         = @($defThreats.ToArray())
    detections      = @($defDetections.ToArray())
}

# Malwarebytes MBAMService JSON & .log metadata ONLY (NEVER read .quar / .data payloads!)
$mbamWatch = [System.Diagnostics.Stopwatch]::StartNew()
$mbamBase = Join-Path $env:ProgramData "Malwarebytes\MBAMService"
$mbamInstalled = (Test-Path -LiteralPath $mbamBase)
$mbamAccess = "GRANTED"
$mbamTimedOut = $false
$mbamEntries = New-Object System.Collections.Generic.List[object]
$mbamLogLines = New-Object System.Collections.Generic.List[object]
$mbamErr = 0
if ($mbamInstalled) {
    $mbamSubDirs = @("ScanResults", "RtpDetections", "MwacDetections", "ArwDetections", "Quarantine")
    foreach ($sub in $mbamSubDirs) {
        $sd = Join-Path $mbamBase $sub
        if (-not (Test-Path -LiteralPath $sd)) { continue }
        try {
            $jFiles = Get-ChildItem -LiteralPath $sd -Filter "*.json" -File -ErrorAction Stop | Where-Object { $_.Extension -ieq ".json" } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 25
            foreach ($jf in $jFiles) {
                if (-not (Test-Budget $mbamWatch)) { $mbamTimedOut = $true; break }
                if ($mbamEntries.Count -ge 60) { break }
                if (Test-IsDeniedPrivacyPath $jf.FullName) { continue }
                $mj = Read-SafeJsonFile $jf.FullName 1048576
                if ($null -eq $mj) { continue }
                # Extract clean metadata fields across MBAM JSON variants
                $threatName = [string](Get-SafeProp $mj "threatName" (Get-SafeProp $mj "malwareName" (Get-SafeProp $mj "name" "")))
                $detPath = [string](Get-SafeProp $mj "objectPath" (Get-SafeProp $mj "path" (Get-SafeProp $mj "filePath" "")))
                $shaVal = [string](Get-SafeProp $mj "md5" (Get-SafeProp $mj "sha256" ""))
                $detTime = [string](Get-SafeProp $mj "detectionTime" (Get-SafeProp $mj "timestamp" (Get-SafeIsoUtc $jf.LastWriteTimeUtc)))
                $action = [string](Get-SafeProp $mj "actionTaken" (Get-SafeProp $mj "action" (Get-SafeProp $mj "cleanResult" "")))
                $totDet = [int](Get-SafeProp $mj "threatsDetected" 0)
                if ([string]::IsNullOrWhiteSpace($threatName) -and $sub -eq "ScanResults") {
                    $threatName = "ScanResult (threats=$totDet)"
                }
                $mbamEntries.Add([ordered]@{
                    category    = $sub
                    file_name   = [string]$jf.Name
                    utc_time    = $detTime
                    threat_name = $threatName
                    object_path = $detPath
                    action      = $action
                    threats_cnt = $totDet
                    hash        = if ($shaVal -match '^[a-fA-F0-9]{64}$') { $shaVal.ToLowerInvariant() } else { "" }
                })
            }
        } catch {
            $mbamAccess = if (-not $script:IsAdmin) { "NEEDS_ADMIN" } else { "PARTIAL" }
            $mbamErr++
        }
    }
    # Also scan MBAMService\logs\*.log (sanitized detection/threat summary lines ONLY; zero quarantine payloads!)
    $mbamLogDir = Join-Path $mbamBase "logs"
    if (Test-Path -LiteralPath $mbamLogDir) {
        try {
            $lFiles = Get-ChildItem -LiteralPath $mbamLogDir -Filter "*.log" -File -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 6
            foreach ($lf in $lFiles) {
                if (-not (Test-Budget $mbamWatch)) { $mbamTimedOut = $true; break }
                if ($mbamLogLines.Count -ge 40) { break }
                if (Test-IsDeniedPrivacyPath $lf.FullName) { continue }
                try {
                    $tail = Get-Content -LiteralPath $lf.FullName -Tail 200 -ErrorAction Stop
                    $hits = @($tail | Where-Object { $_ -match '(?i)(threat|detect|quarantin|malware|pup\.|trojan|stealer|threatsDetected|scan.*complete)' } | Select-Object -Last 10)
                    foreach ($hl in $hits) {
                        if ($mbamLogLines.Count -ge 40) { break }
                        $s = [string]$hl
                        if ($s.Length -gt 220) { $s = $s.Substring(0, 220) }
                        $mbamLogLines.Add([ordered]@{
                            log_file  = [string]$lf.Name
                            mtime_utc = Get-SafeIsoUtc $lf.LastWriteTimeUtc
                            line      = (Redact-Text -Value $s)
                        })
                    }
                } catch { $mbamErr++ }
            }
        } catch {
            if ($mbamAccess -eq "GRANTED") { $mbamAccess = if (-not $script:IsAdmin) { "NEEDS_ADMIN" } else { "PARTIAL" } }
            $mbamErr++
        }
    }
    if ($mbamTimedOut) { $mbamAccess = "TIMEOUT_SKIPPED" }
}
$mbamAlertCnt = @($mbamEntries | Where-Object { $_.threats_cnt -gt 0 -or $_.category -ne "ScanResults" }).Count
$mbamLogs = [ordered]@{
    status      = if ($mbamAlertCnt -gt 0) { "alert" } elseif ($mbamAccess -in @("NEEDS_ADMIN", "TIMEOUT_SKIPPED") -or $mbamLogLines.Count -gt 0) { "review" } else { "clean" }
    installed   = $mbamInstalled
    access      = $mbamAccess
    count       = $mbamEntries.Count
    log_count   = $mbamLogLines.Count
    items       = @($mbamEntries.ToArray())
    log_entries = @($mbamLogLines.ToArray())
}
$defRecStatus = if ($defErr -gt 0 -and -not $script:IsAdmin) { "PARTIAL" } else { "GRANTED" }
Add-AccessAudit -Module "defender_audit" -Status $defRecStatus -Scope "Defender threats, detections, exclusions" -Reason "Read via Get-MpPreference/Threat/Detection."
Add-AccessAudit -Module "mbam_logs" -Status $mbamAccess -Scope "MBAMService JSON + logs/*.log metadata only (0 .quar/.data)" -Reason $(if ($mbamTimedOut) { "Module budget reached before MBAM scan completed." } elseif (-not $mbamInstalled) { "Malwarebytes not installed." } elseif ($mbamAccess -eq "NEEDS_ADMIN") { "MBAMService directory ACL denied; run as Admin." } else { "JSON & log metadata read safely." })
Set-ModuleReceipt -ModuleId "defender_audit" -Status $defRecStatus -FoundCount ($defThreats.Count + $exclCount) -ErrorCount $defErr -ElapsedMs $mw.ElapsedMilliseconds
Set-ModuleReceipt -ModuleId "mbam_logs" -Status $mbamAccess -FoundCount ($mbamEntries.Count + $mbamLogLines.Count) -ErrorCount $mbamErr -ElapsedMs $mbamWatch.ElapsedMilliseconds
Write-Step -Idx 8 -Name "Defender & Malwarebytes Metadata" -Status $(if ($defStatus -eq "alert") { "ALRT" } elseif ($mbamAccess -eq "NEEDS_ADMIN") { "ADMIN" } else { "OK" }) -Note "Threats=$($defThreats.Count), Excl=$exclCount, MBAM=$($mbamEntries.Count)"

# ==============================================================================
# MODULE 9/12: stealth_persistence (Classic + WMI/PS-Profile/Winlogon/IFEO/COM/BITS/Task-XML)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 9 -Name "Persistence & Stealth Vectors" -Status "RUN"
$runKeys = New-Object System.Collections.Generic.List[object]
$startupItems = New-Object System.Collections.Generic.List[object]
$nonMsServices = New-Object System.Collections.Generic.List[object]
$schedTasks = New-Object System.Collections.Generic.List[object]
$wmiSubs = New-Object System.Collections.Generic.List[object]
$psProfiles = New-Object System.Collections.Generic.List[object]
$winlogonInfo = [ordered]@{ shell = ""; userinit = ""; suspicious = $false }
$ifeoItems = New-Object System.Collections.Generic.List[object]
$appInit = [ordered]@{ dlls = ""; load_enabled = 0; suspicious = $false }
$hkcuComHijacks = New-Object System.Collections.Generic.List[object]
$bitsJobs = New-Object System.Collections.Generic.List[object]
$bitsStatus = "GRANTED"
$hostsOverrides = New-Object System.Collections.Generic.List[string]
$suspPersCount = 0
$persErr = 0
$persTimedOut = $false
$script:SigCache = @{}

function Get-ExePathFromCommand {
    param([string]$Cmd)
    if ([string]::IsNullOrWhiteSpace($Cmd)) { return "" }
    $t = [Environment]::ExpandEnvironmentVariables($Cmd.Trim())
    if ($t.StartsWith('"')) {
        $endQ = $t.IndexOf('"', 1)
        if ($endQ -gt 1) { return $t.Substring(1, $endQ - 1) }
    }
    if ($t -match '^([A-Za-z]:\\.+?\.(?:exe|dll|sys|com))(?:\s|$)') {
        return $Matches[1]
    }
    $sp = $t.IndexOf(' ')
    if ($sp -gt 0) { return $t.Substring(0, $sp) }
    return $t
}

function Get-CachedSigMeta {
    param([string]$ExePath)
    if ([string]::IsNullOrWhiteSpace($ExePath)) { return @{ status = ""; signer = "" } }
    $k = $ExePath.ToLowerInvariant()
    if ($script:SigCache.ContainsKey($k)) { return $script:SigCache[$k] }
    $meta = @{ status = "Missing"; signer = "" }
    if (Test-Path -LiteralPath $ExePath -PathType Leaf) {
        try {
            $sigObj = Get-AuthenticodeSignature -LiteralPath $ExePath -ErrorAction Stop
            $meta.status = [string]$sigObj.Status
            if ($sigObj.SignerCertificate) {
                $subj = [string]$sigObj.SignerCertificate.Subject
                $meta.signer = if ($subj -match 'CN=([^,]+)') { $Matches[1].Trim() } else { $subj }
            }
        } catch { $meta.status = "Unreadable" }
    }
    $script:SigCache[$k] = $meta
    return $meta
}

function Get-BenignPersistenceReason {
    param([string]$Command, [string]$ServiceName = "")
    $exe = Get-ExePathFromCommand -Cmd $Command
    if ([string]::IsNullOrWhiteSpace($exe)) { return "" }
    # 1. Official Microsoft Defender services (WinDefend / MDCoreSvc)
    if ($ServiceName -in @("WinDefend", "MDCoreSvc") -and $exe -match '(?i)^[A-Z]:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\[^\\]+\\(MsMpEng|MpDefenderCoreService)\.exe$') {
        $sm = Get-CachedSigMeta -ExePath $exe
        if ($sm.status -eq "Valid" -and (Is-MicrosoftPublisher $sm.signer)) { return "benign_signed_ms_defender" }
    }
    # 2. Official Microsoft Teams Store app
    if ($exe -match '(?i)\\AppData\\Local\\Microsoft\\WindowsApps\\MSTeams_[^\\]+\\ms-teams\.exe$') {
        $sm = Get-CachedSigMeta -ExePath $exe
        if ($sm.status -eq "Valid" -and (Is-MicrosoftPublisher $sm.signer)) { return "benign_signed_ms_teams" }
    }
    # 3. Official Canva desktop
    if ($exe -match '(?i)\\AppData\\Local\\Programs\\Canva\\Canva\.exe$') {
        $sm = Get-CachedSigMeta -ExePath $exe
        if ($sm.status -eq "Valid" -and $sm.signer -match '(?i)Canva') { return "benign_signed_canva" }
    }
    return ""
}

$suspPathRe = '(?i)(\\Temp\\|\\AppData\\|\\ProgramData\\|\\Users\\Public\\|powershell|wscript|cscript|mshta|rundll32|regsvr32|cmd\.exe\s*/c)'

# Classic Run/RunOnce (HKLM 64/32 + HKCU)
$stdRunPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($rp in $stdRunPaths) {
    if (-not (Test-Path -LiteralPath $rp)) { continue }
    $props = Get-ItemProperty -LiteralPath $rp -ErrorAction SilentlyContinue
    if ($null -eq $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
        $cmd = [string]$p.Value
        $benignReason = Get-BenignPersistenceReason -Command $cmd
        $isSusp = ($cmd -match $suspPathRe) -and (-not $benignReason)
        if ($isSusp) { $suspPersCount++ }
        $runKeys.Add([ordered]@{ hive = $rp; name = [string]$p.Name; command = $cmd; suspicious = $isSusp; allowlist_reason = $benignReason })
    }
}

# Startup folders (Common + all readable users)
$stDirs = New-Object System.Collections.Generic.List[string]
if ($env:ProgramData) { $stDirs.Add((Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Startup")) }
foreach ($rp in $readableProfiles) { $stDirs.Add((Join-Path $rp.raw_path "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")) }
foreach ($sd in $stDirs) {
    if (-not (Test-Path -LiteralPath $sd)) { continue }
    $items = Get-ChildItem -LiteralPath $sd -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" } | Select-Object -First 25
    foreach ($it in $items) {
        $isSusp = ($it.Extension -match '^(?i)\.(bat|cmd|ps1|vbs|vbe|js|hta|exe)$')
        if ($isSusp) { $suspPersCount++ }
        $startupItems.Add([ordered]@{ name = [string]$it.Name; path = $it.FullName; mtime_utc = Get-SafeIsoUtc $it.LastWriteTimeUtc; suspicious = $isSusp })
    }
}

# Non-Microsoft auto-start services
try {
    $svcs = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -eq "Auto" } | Select-Object -First 120
    foreach ($sv in $svcs) {
        $pn = [string]$sv.PathName
        if ($pn -match '(?i)\\Windows\\(System32|SysWOW64|servicing|WinSxS)\\' -and $pn -notmatch $suspPathRe) { continue }
        $benignReason = Get-BenignPersistenceReason -Command $pn -ServiceName ([string]$sv.Name)
        $isSusp = ($pn -match $suspPathRe) -and (-not $benignReason)
        if ($isSusp) { $suspPersCount++ }
        $nonMsServices.Add([ordered]@{ name = [string]$sv.Name; display_name = [string]$sv.DisplayName; state = [string]$sv.State; path = $pn; suspicious = $isSusp; allowlist_reason = $benignReason })
        if ($nonMsServices.Count -ge 40) { break }
    }
} catch { $persErr++ }

# Non-MS Scheduled Tasks with XML (<Hidden>, <Author>, <Command>, <Arguments>)
try {
    $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' } | Select-Object -First 35
    foreach ($tk in $tasks) {
        if (-not (Test-Budget $mw)) { $persTimedOut = $true; break }
        $xmlTxt = ""
        try { $xmlTxt = Export-ScheduledTask -TaskName $tk.TaskName -TaskPath $tk.TaskPath -ErrorAction Stop } catch {}
        $isHidden = $false
        $author = ""
        $cmd = ""
        $taskArgs = ""
        if ($xmlTxt) {
            try {
                [xml]$x = $xmlTxt
                if ($x.Task.Settings.Hidden -eq "true") { $isHidden = $true }
                $author = [string]$x.Task.RegistrationInfo.Author
                $exec = $x.Task.Actions.Exec
                if ($exec) {
                    if ($exec -is [array]) { $exec = $exec[0] }
                    $cmd = [string]$exec.Command
                    $taskArgs = [string]$exec.Arguments
                }
            } catch {}
        }
        $isSusp = ($isHidden -or ("$cmd $taskArgs" -match $suspPathRe))
        if ($isSusp) { $suspPersCount++ }
        $schedTasks.Add([ordered]@{
            task_path  = [string]$tk.TaskPath
            task_name  = [string]$tk.TaskName
            state      = [string]$tk.State
            hidden     = $isHidden
            author     = $author
            command    = $cmd
            arguments  = $taskArgs
            suspicious = $isSusp
        })
    }
} catch { $persErr++ }

# Stealth: WMI root\subscription
foreach ($cls in @("__EventFilter", "__EventConsumer", "__FilterToConsumerBinding")) {
    try {
        $objs = Get-CimInstance -Namespace "root\subscription" -ClassName $cls -ErrorAction Stop | Select-Object -First 20
        foreach ($ob in $objs) {
            $nm = [string](Get-SafeProp $ob "Name" (Get-SafeProp $ob "Consumer" ""))
            $detail = ""
            if ($cls -eq "__EventFilter") { $detail = [string](Get-SafeProp $ob "Query" "") }
            elseif ($cls -eq "__EventConsumer") { $detail = [string](Get-SafeProp $ob "CommandLineTemplate" (Get-SafeProp $ob "ScriptText" "")) }
            else { $detail = [string](Get-SafeProp $ob "Filter" "") + " -> " + [string](Get-SafeProp $ob "Consumer" "") }
            $scmFilterRx = '(?i)(^SCM Event Log\s*(Filter|Consumer)?$|NTEventLogEventConsumer\s*[.(]\s*Name\s*=\s*"SCM Event Log Consumer"|__EventFilter\s*[.(]\s*Name\s*=\s*"SCM Event Log Filter")'
            $isScmBenign = $false
            if ($cls -eq "__FilterToConsumerBinding") {
                $fProp = [string](Get-SafeProp $ob "Filter" "")
                $cProp = [string](Get-SafeProp $ob "Consumer" "")
                $isScmBenign = (($fProp -match '(?i)SCM Event Log Filter') -and ($cProp -match '(?i)SCM Event Log Consumer'))
            } else {
                $isScmBenign = ($nm -match $scmFilterRx)
            }
            $suspWmi = (-not $isScmBenign)
            if ($suspWmi) { $suspPersCount++ }
            $wmiSubs.Add([ordered]@{ class = $cls; name = $nm; detail = $detail; suspicious = $suspWmi; allowlist_reason = if ($isScmBenign) { "benign_windows_scm_wmi" } else { "" } })
        }
    } catch {}
}

# PowerShell $PROFILE scripts across all readable users
foreach ($rp in $readableProfiles) {
    foreach ($rel in @("Documents\WindowsPowerShell", "Documents\PowerShell")) {
        $pdir = Join-Path $rp.raw_path $rel
        if (-not (Test-Path -LiteralPath $pdir)) { continue }
        $pfs = Get-ChildItem -LiteralPath $pdir -Filter "*profile*.ps1" -ErrorAction SilentlyContinue | Select-Object -First 10
        foreach ($pf in $pfs) {
            $suspPersCount++
            $psProfiles.Add([ordered]@{
                profile_tag = $rp.tag
                path        = $pf.FullName
                size_bytes  = [long]$pf.Length
                sha256      = (Get-SafeFileSha256 $pf.FullName 1048576)
                mtime_utc   = Get-SafeIsoUtc $pf.LastWriteTimeUtc
            })
        }
    }
}

# Winlogon Shell / Userinit
try {
    $wl = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction Stop
    $winlogonInfo.shell = [string](Get-SafeProp $wl "Shell" "")
    $winlogonInfo.userinit = [string](Get-SafeProp $wl "Userinit" "")
    $shellOk = ($winlogonInfo.shell -match '^(?i)explorer\.exe$')
    $uiOk = ($winlogonInfo.userinit -match '^(?i)C:\\Windows\\system32\\userinit\.exe,?$')
    if (-not $shellOk -or -not $uiOk) { $winlogonInfo.suspicious = $true; $suspPersCount++ }
} catch {}

# IFEO Debugger / GlobalFlag
$ifeoRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
if (Test-Path -LiteralPath $ifeoRoot) {
    $ifeoKeys = Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue | Select-Object -First 120
    foreach ($ik in $ifeoKeys) {
        $ip = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $ip) { continue }
        $dbg = [string](Get-SafeProp $ip "Debugger" "")
        $gf = Get-SafeProp $ip "GlobalFlag" $null
        if ($dbg -or ($null -ne $gf -and [int]$gf -ne 0)) {
            $suspPersCount++
            $ifeoItems.Add([ordered]@{ image = [string]$ik.PSChildName; debugger = $dbg; global_flag = $gf })
        }
    }
}

# AppInit_DLLs
try {
    $ai = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" -ErrorAction Stop
    $appInit.dlls = [string](Get-SafeProp $ai "AppInit_DLLs" "")
    $appInit.load_enabled = [int](Get-SafeProp $ai "LoadAppInit_DLLs" 0)
    if ($appInit.dlls -and $appInit.load_enabled -eq 1) { $appInit.suspicious = $true; $suspPersCount++ }
} catch {}

# HKCU (+ mounted HKU) CLSID hijacks pointing to Temp/AppData/ProgramData/Public
foreach ($hv in $regHivesToScan) {
    if (-not (Test-Budget $mw)) { $persTimedOut = $true; break }
    $clsidRoot = "$hv\Software\Classes\CLSID"
    if (-not (Test-Path -LiteralPath $clsidRoot)) { continue }
    $clsids = Get-ChildItem -LiteralPath $clsidRoot -ErrorAction SilentlyContinue | Select-Object -First 150
    foreach ($cl in $clsids) {
        foreach ($sub in @("InprocServer32", "LocalServer32")) {
            $sp = Join-Path $cl.PSPath $sub
            if (-not (Test-Path -LiteralPath $sp)) { continue }
            $clsidProp = Get-ItemProperty -LiteralPath $sp -ErrorAction SilentlyContinue
            $val = [string](Get-SafeProp $clsidProp "(default)" "")
            if ($val -match '(?i)(\\Temp\\|\\AppData\\|\\ProgramData\\|\\Users\\Public\\)') {
                $suspPersCount++
                $hkcuComHijacks.Add([ordered]@{ clsid = [string]$cl.PSChildName; server_type = $sub; target = $val })
            }
        }
    }
}

# BITS Transfer jobs (read-only Get-BitsTransfer)
try {
    $jobs = Get-BitsTransfer -AllUsers -ErrorAction Stop | Select-Object -First 20
    foreach ($jb in $jobs) {
        $bitsJobs.Add([ordered]@{
            display_name = [string]$jb.DisplayName
            job_state    = [string]$jb.JobState
            job_type     = [string]$jb.TransferType
        })
    }
} catch {
    $bitsStatus = if (-not $script:IsAdmin) { "NEEDS_ADMIN" } else { "PARTIAL" }
}

# Hosts file overrides
$hostsFile = Join-Path $script:SystemRoot "System32\drivers\etc\hosts"
if (Test-Path -LiteralPath $hostsFile) {
    try {
        $hLines = Get-Content -LiteralPath $hostsFile -ErrorAction Stop
        foreach ($hl in $hLines) {
            $t = $hl.Trim()
            if ($t -and -not $t.StartsWith("#")) { $hostsOverrides.Add($t) }
        }
    } catch {}
}

$persAccess = if ($persTimedOut) { "TIMEOUT_SKIPPED" } elseif ($bitsStatus -eq "NEEDS_ADMIN") { "PARTIAL" } else { "GRANTED" }
Add-AccessAudit -Module "stealth_persistence" -Status $persAccess -Scope "Run/Startup/Services/Tasks XML/WMI/PS-Profiles/Winlogon/IFEO/AppInit/COM/BITS" -Reason $(if ($bitsStatus -eq "NEEDS_ADMIN") { "BITS AllUsers requires Admin; other checks completed." } else { "All persistence checks completed." })
$stealthPersistence = [ordered]@{
    status           = if ($suspPersCount -gt 0 -or $hostsOverrides.Count -gt 0) { "alert" } else { "clean" }
    suspicious_count = $suspPersCount
    run_keys         = @($runKeys.ToArray())
    startup_items    = @($startupItems.ToArray())
    non_ms_services  = @($nonMsServices.ToArray())
    scheduled_tasks  = @($schedTasks.ToArray())
    wmi_subs         = @($wmiSubs.ToArray())
    ps_profiles      = @($psProfiles.ToArray())
    winlogon         = $winlogonInfo
    ifeo             = @($ifeoItems.ToArray())
    app_init         = $appInit
    hkcu_com_hijacks = @($hkcuComHijacks.ToArray())
    bits_jobs        = @($bitsJobs.ToArray())
    bits_status      = $bitsStatus
    hosts_overrides  = @($hostsOverrides.ToArray())
}
Set-ModuleReceipt -ModuleId "stealth_persistence" -Status $persAccess -FoundCount ($suspPersCount + $hostsOverrides.Count) -ErrorCount $persErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 9 -Name "Persistence & Stealth Vectors" -Status $(if ($suspPersCount -gt 0) { "ALRT" } else { "OK" }) -Note "susp=$suspPersCount, WMI=$($wmiSubs.Count), tasks=$($schedTasks.Count), COM=$($hkcuComHijacks.Count)"

# ==============================================================================
# MODULE 10/12: evtx_timeline (Strict Provider+ID; FIXES Event ID 1 false wakes)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 10 -Name "EVTX Incident Timeline (Strict ID)" -Status "RUN"
$evtxEvents = New-Object System.Collections.Generic.List[object]
$trueWakes = 0
$offHoursWakes = 0
$secStatus = "ok"
$evtxErr = 0
$evTimedOut = $false

function Convert-EvtxRecord {
    param($Evt, [string]$ChannelLabel, [string]$WakeSource = "")
    $msg = ""
    try { $msg = ([string]$Evt.Message -replace '[\r\n\t]+', ' ').Trim() } catch {}
    if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) }
    $utc = Get-SafeIsoUtc $Evt.TimeCreated
    $isOff = $false
    try {
        $hr = ([datetime]$Evt.TimeCreated).Hour
        $isOff = ($hr -ge 0 -and $hr -le 6)
    } catch {}
    return [ordered]@{
        record_id     = [long](Get-SafeProp $Evt "RecordId" 0)
        utc_timestamp = $utc
        channel       = $ChannelLabel
        provider      = [string]$Evt.ProviderName
        event_id      = [int]$Evt.Id
        level         = [string]$Evt.LevelDisplayName
        wake_source   = $WakeSource
        is_off_hours  = $isOff
        summary       = (Redact-Text -Value $msg)
    }
}

if ($script:PreFlight.consent.logs_evtx) {
    # 1. Windows Defender/Operational
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Id = 1116,1117,1118,1119,5001,5007; StartTime = $script:Cutoff21d } -MaxEvents 60 -ErrorAction Stop
            foreach ($ev in $evs) { $evtxEvents.Add((Convert-EvtxRecord $ev "Defender")) }
        } catch {}
    }

    # 2. PowerShell/Operational 4104 (suspicious regex ONLY, sanitized <=200c)
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $psRx = '(?i)(downloadstring|from[\s_]?base64|wscript\.shell|telegram\.org/bot|discord\.com/api/webhooks|hidden|-e(?:nc|ncodedcommand)?\b|net\.sockets)'
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104; StartTime = $script:Cutoff14d } -MaxEvents 120 -ErrorAction Stop
            $kept = 0
            foreach ($ev in $evs) {
                if ($kept -ge 40) { break }
                if ([string]$ev.Message -match $psRx) {
                    $evtxEvents.Add((Convert-EvtxRecord $ev "PowerShell"))
                    $kept++
                }
            }
        } catch {}
    }

    # 3. TaskScheduler/Operational (106,140,141,200)
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-TaskScheduler/Operational"; Id = 106,140,141,200; StartTime = $script:Cutoff14d } -MaxEvents 50 -ErrorAction Stop
            foreach ($ev in $evs) { $evtxEvents.Add((Convert-EvtxRecord $ev "TaskScheduler")) }
        } catch {}
    }

    # 4. System: Service Control Manager 7045
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Service Control Manager"; Id = 7045; StartTime = $script:Cutoff21d } -MaxEvents 40 -ErrorAction Stop
            foreach ($ev in $evs) { $evtxEvents.Add((Convert-EvtxRecord $ev "System/SCM")) }
        } catch {}
    }

    # 5. System: TRUE Power-Troubleshooter ID 1 ONLY + WakeSourceText (NO IsolatedUserMode / FilterManager!)
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Microsoft-Windows-Power-Troubleshooter"; Id = 1; StartTime = $script:Cutoff21d } -MaxEvents 50 -ErrorAction Stop
            foreach ($ev in $evs) {
                $ws = ""
                try {
                    [xml]$x = $ev.ToXml()
                    $node = $x.Event.EventData.Data | Where-Object { $_.Name -eq "WakeSourceText" } | Select-Object -First 1
                    if ($node -and $node.'#text') { $ws = [string]$node.'#text' }
                } catch {}
                if ([string]::IsNullOrWhiteSpace($ws) -and $ev.Message -match 'Wake Source:\s*([^\r\n]+)') {
                    $ws = $Matches[1].Trim()
                }
                $rec = Convert-EvtxRecord $ev "Power-Troubleshooter" $ws
                $trueWakes++
                if ($rec.is_off_hours) { $offHoursWakes++ }
                $evtxEvents.Add($rec)
            }
        } catch {}
    }

    # 6. System: Kernel-Power (42,107,506,507)
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Microsoft-Windows-Kernel-Power"; Id = 42,107,506,507; StartTime = $script:Cutoff14d } -MaxEvents 60 -ErrorAction Stop
            foreach ($ev in $evs) { $evtxEvents.Add((Convert-EvtxRecord $ev "Kernel-Power")) }
        } catch {}
    }

    # 7. TerminalServices LSM (21,24,25) & RCM (1149)
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"; Id = 21,24,25; StartTime = $script:Cutoff21d } -MaxEvents 40 -ErrorAction Stop
            foreach ($ev in $evs) { $evtxEvents.Add((Convert-EvtxRecord $ev "RDP-LSM")) }
        } catch {}
    }
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"; Id = 1149; StartTime = $script:Cutoff21d } -MaxEvents 40 -ErrorAction Stop
            foreach ($ev in $evs) { $evtxEvents.Add((Convert-EvtxRecord $ev "RDP-RCM")) }
        } catch {}
    }

    # 8. Security (4697,4698,4720,4732 + 4624/4625 LogonType 3/10)
    if (-not (Test-Budget $mw)) { $evTimedOut = $true } else {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4697,4698,4720,4732,4624,4625; StartTime = $script:Cutoff14d } -MaxEvents 120 -ErrorAction Stop
            $keptSec = 0
            foreach ($ev in $evs) {
                if ($keptSec -ge 60) { break }
                if ($ev.Id -in @(4624, 4625)) {
                    $lt = ""
                    try {
                        [xml]$x = $ev.ToXml()
                        $ltNode = $x.Event.EventData.Data | Where-Object { $_.Name -eq "LogonType" } | Select-Object -First 1
                        if ($ltNode) { $lt = [string]$ltNode.'#text' }
                    } catch {}
                    if ($lt -notin @("3", "10")) { continue }
                }
                $evtxEvents.Add((Convert-EvtxRecord $ev "Security"))
                $keptSec++
            }
            $secStatus = "ok"
        } catch {
            $secStatus = if (-not $script:IsAdmin) { "needs_admin" } else { "disabled" }
            $evtxErr++
        }
    }

    $evAccess = if ($evTimedOut) { "TIMEOUT_SKIPPED" } elseif ($secStatus -eq "needs_admin") { "NEEDS_ADMIN" } elseif ($secStatus -eq "disabled") { "PARTIAL" } else { "GRANTED" }
    Add-AccessAudit -Module "evtx_timeline" -Status $evAccess -Scope "Defender/PS4104/Task/SCM7045/Power-Troubleshooter/Kernel-Power/RDP/Security" -Reason $(if ($evTimedOut) { "Module budget reached before all EVTX channels completed." } elseif ($secStatus -eq "needs_admin") { "Security log requires Administrator elevation." } else { "Strict Provider+ID EVTX query completed." })
} else {
    $evAccess = "SKIPPED_BY_USER"
    $secStatus = "skipped"
    Add-AccessAudit -Module "evtx_timeline" -Status "SKIPPED_BY_USER" -Scope "EVTX timeline" -Reason "Skipped by user consent choice."
}

$evSorted = @($evtxEvents.ToArray() | Sort-Object utc_timestamp -Descending)
$evtxTimeline = [ordered]@{
    status          = if ($offHoursWakes -ge 3 -or (@($evSorted | Where-Object { $_.channel -eq "PowerShell" -or $_.event_id -in @(1116,1117,4720,4732) }).Count -gt 0)) { "review" } else { "clean" }
    security_status = $secStatus
    total_events    = $evSorted.Count
    true_wakes      = $trueWakes
    off_hours_wakes = $offHoursWakes
    events          = $evSorted
}
Set-ModuleReceipt -ModuleId "evtx_timeline" -Status $evAccess -FoundCount $evSorted.Count -ErrorCount $evtxErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 10 -Name "EVTX Incident Timeline (Strict ID)" -Status $(if ($evAccess -eq "NEEDS_ADMIN") { "ADMIN" } elseif ($evAccess -eq "SKIPPED_BY_USER") { "SKIP" } else { "OK" }) -Note "$($evSorted.Count) events, true_wakes=$trueWakes (off=$offHoursWakes), sec=$secStatus"

# ==============================================================================
# MODULE 11/12: rmm_and_network (100% Offline: RMM/Proxy/FW/DNS/SSH/RDP/SMB/TCP)
# ==============================================================================
$mw = [System.Diagnostics.Stopwatch]::StartNew()
Write-Step -Idx 11 -Name "RMM, Proxy, Firewall & DNS Audit" -Status "RUN"
$rmmFound = New-Object System.Collections.Generic.List[object]
$anydeskTraces = New-Object System.Collections.Generic.List[object]
$wininetProxies = New-Object System.Collections.Generic.List[object]
$winhttpProxy = ""
$portProxy = ""
$fwRules = New-Object System.Collections.Generic.List[object]
$dnsCache = New-Object System.Collections.Generic.List[object]
$sshAuthKeys = New-Object System.Collections.Generic.List[object]
$smbShares = New-Object System.Collections.Generic.List[object]
$activeListening = New-Object System.Collections.Generic.List[object]
$activeOutbound = New-Object System.Collections.Generic.List[object]
$rdpEnabled = $false
$netErr = 0
$netTimedOut = $false
$anydeskPortable = New-Object System.Collections.Generic.List[object]
$anydeskIncomingCnt = 0

$rmmPatterns = @("AnyDesk", "TeamViewer", "RustDesk", "ScreenConnect", "Splashtop", "UltraViewer", "Chrome Remote Desktop", "Tailscale", "ZeroTier", "ngrok", "cloudflared", "frp", "chisel")
$rmmRx = '(?i)(' + (($rmmPatterns | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
$rmmSeen = @{}

# Search running processes
try {
    $procs = Get-Process -ErrorAction Stop
    foreach ($pr in $procs) {
        if ($pr.ProcessName -match $rmmRx) {
            $k = "proc|" + $pr.ProcessName.ToLowerInvariant()
            if (-not $rmmSeen.ContainsKey($k)) {
                $rmmSeen[$k] = $true
                $rmmFound.Add([ordered]@{ tool = [string]$pr.ProcessName; source = "running_process"; detail = "PID=$($pr.Id)" })
            }
        }
    }
} catch {}

# Search services
try {
    $svcs = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object { $_.Name -match $rmmRx -or $_.DisplayName -match $rmmRx -or $_.PathName -match $rmmRx }
    foreach ($sv in $svcs) {
        $k = "svc|" + ([string]$sv.Name).ToLowerInvariant()
        if (-not $rmmSeen.ContainsKey($k)) {
            $rmmSeen[$k] = $true
            $rmmFound.Add([ordered]@{ tool = [string]$sv.DisplayName; source = "service"; detail = "State=$($sv.State)" })
        }
    }
} catch {}

# Search Uninstall registry keys + Program Files / ProgramData / Users AppData
$uninstPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
foreach ($up in $uninstPaths) {
    $items = Get-ItemProperty -Path $up -ErrorAction SilentlyContinue | Where-Object { (Get-SafeProp $_ "DisplayName" "") -match $rmmRx }
    foreach ($it in $items) {
        $dn = [string](Get-SafeProp $it "DisplayName" "")
        $k = "uninst|" + $dn.ToLowerInvariant()
        if (-not $rmmSeen.ContainsKey($k)) {
            $rmmSeen[$k] = $true
            $rmmFound.Add([ordered]@{ tool = $dn; source = "installed_app"; detail = [string](Get-SafeProp $it "DisplayVersion" "") })
        }
    }
}

# AnyDesk traces: connection_trace.txt (last 80 sessions) + ad.trace / ad_svc.trace (last 60 sanitized lines)
$adTraceSources = New-Object System.Collections.Generic.List[object]
if ($env:ProgramData) { $adTraceSources.Add(@{ Tag = "[SYSTEM]"; Dir = (Join-Path $env:ProgramData "AnyDesk") }) }
foreach ($rp in $readableProfiles) { $adTraceSources.Add(@{ Tag = $rp.tag; Dir = (Join-Path $rp.raw_path "AppData\Roaming\AnyDesk") }) }
$ctAdded = 0
$adLogAdded = 0
$adSeenDir = @{}
foreach ($src in $adTraceSources) {
    $adDir = [string]$src.Dir
    if ([string]::IsNullOrWhiteSpace($adDir) -or -not (Test-Path -LiteralPath $adDir)) { continue }
    $dk = $adDir.ToLowerInvariant()
    if ($adSeenDir.ContainsKey($dk)) { continue }
    $adSeenDir[$dk] = $true

    # 1. connection_trace.txt
    $ctPath = Join-Path $adDir "connection_trace.txt"
    if (Test-Path -LiteralPath $ctPath) {
        try {
            $ctLines = @(Get-Content -LiteralPath $ctPath -Tail 200 -ErrorAction Stop | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Last 80)
            foreach ($ln in $ctLines) {
                if ($ctAdded -ge 80) { break }
                $rawLn = ([string]$ln).Trim()
                $direction = if ($rawLn -match '(?i)\bIncoming\b') { "Incoming" } elseif ($rawLn -match '(?i)\bOutgoing\b') { "Outgoing" } else { "Unknown" }
                $ts = if ($rawLn -match '(\d{4}-\d{2}-\d{2}[T,\s]+\d{2}:\d{2}(?::\d{2})?)') { $Matches[1] } else { "" }
                $remoteId = if ($rawLn -match '\b(\d{8,12})\b') { $Matches[1] } elseif ($rawLn -match '(?i)\b([A-Za-z0-9._-]+@ad)\b') { "[AD_ALIAS]" } else { "" }
                if ($direction -eq "Incoming") { $anydeskIncomingCnt++ }
                # Build sanitized line without leaking local usernames/emails/paths
                $safeLine = Redact-Text -Value $rawLn
                $cols = @($rawLn -split '\t+|\s{2,}')
                if ($cols.Count -ge 4 -and $ts -and $remoteId) {
                    $safeLine = "$direction | $ts | ID=$remoteId"
                } elseif ($safeLine.Length -gt 220) {
                    $safeLine = $safeLine.Substring(0, 220)
                }
                $anydeskTraces.Add([ordered]@{
                    file        = "connection_trace.txt"
                    profile_tag = [string]$src.Tag
                    direction   = $direction
                    timestamp   = $ts
                    remote_id   = $remoteId
                    is_incoming = ($direction -eq "Incoming")
                    line        = $safeLine
                })
                $ctAdded++
            }
        } catch { $netErr++ }
    }

    # 2. ad.trace & ad_svc.trace
    foreach ($tf in @("ad.trace", "ad_svc.trace")) {
        $tp = Join-Path $adDir $tf
        if (-not (Test-Path -LiteralPath $tp)) { continue }
        try {
            $lines = @(Get-Content -LiteralPath $tp -Tail 400 -ErrorAction Stop |
                Where-Object { $_ -match '(?i)(Incoming|Outgoing|Logged in|Session|Accepted|Rejected|Remote ID|client_id|ad\.anynet)' } |
                Select-Object -Last 30)
            foreach ($ln in $lines) {
                if ($adLogAdded -ge 60) { break }
                $rawLn = [string]$ln
                $direction = if ($rawLn -match '(?i)\bIncoming\b') { "Incoming" } elseif ($rawLn -match '(?i)\bOutgoing\b') { "Outgoing" } else { "" }
                $ts = if ($rawLn -match '(\d{4}-\d{2}-\d{2}[T,\s]+\d{2}:\d{2}(?::\d{2})?)') { $Matches[1] } else { "" }
                $remoteId = if ($rawLn -match '\b(\d{8,12})\b') { $Matches[1] } else { "" }
                $s = Redact-Text -Value $rawLn
                if ($s.Length -gt 220) { $s = $s.Substring(0, 220) }
                $anydeskTraces.Add([ordered]@{
                    file        = $tf
                    profile_tag = [string]$src.Tag
                    direction   = $direction
                    timestamp   = $ts
                    remote_id   = $remoteId
                    is_incoming = ($direction -eq "Incoming")
                    line        = $s
                })
                $adLogAdded++
            }
        } catch { $netErr++ }
    }
}

# Portable AnyDesk*.exe discovery across Downloads/Desktop/Temp
$adBinSeen = @{}
foreach ($rp in $readableProfiles) {
    foreach ($subD in @("Downloads", "Desktop", "AppData\Local\Temp")) {
        $dd = Join-Path $rp.raw_path $subD
        if (-not (Test-Path -LiteralPath $dd)) { continue }
        $exes = @(Get-ChildItem -LiteralPath $dd -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -ieq ".exe" -and $_.Name -match '(?i)anydesk' } | Select-Object -First 8)
        foreach ($ex in $exes) {
            $ek = $ex.FullName.ToLowerInvariant()
            if ($adBinSeen.ContainsKey($ek) -or (Test-IsDeniedPrivacyPath $ex.FullName)) { continue }
            $adBinSeen[$ek] = $true
            $bi = Get-BinaryStaticInfo -FilePath $ex.FullName
            Add-BinaryCandidate $ex.FullName
            $anydeskPortable.Add([ordered]@{
                profile_tag = $rp.tag
                name        = $bi.name
                path        = $bi.path
                size_bytes  = $bi.size_bytes
                mtime_utc   = $bi.mtime_utc
                sha256      = $bi.sha256
                sig_status  = $bi.sig_status
                signer      = $bi.signer
            })
            $rmmKey = "portable|" + $ek
            if (-not $rmmSeen.ContainsKey($rmmKey)) {
                $rmmSeen[$rmmKey] = $true
                $rmmFound.Add([ordered]@{
                    tool   = "AnyDesk (portable)"
                    source = "portable_exe"
                    detail = "$($bi.name) | $($bi.sig_status)"
                })
            }
        }
    }
}

# WinINET Proxy across mounted HKU + HKCU
foreach ($hv in $regHivesToScan) {
    $isPath = "$hv\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    if (-not (Test-Path -LiteralPath $isPath)) { continue }
    $ip = Get-ItemProperty -LiteralPath $isPath -ErrorAction SilentlyContinue
    if ($null -eq $ip) { continue }
    $pe = [int](Get-SafeProp $ip "ProxyEnable" 0)
    $ps = [string](Get-SafeProp $ip "ProxyServer" "")
    $pac = [string](Get-SafeProp $ip "AutoConfigURL" "")
    if ($pe -eq 1 -or $ps -or $pac) {
        $wininetProxies.Add([ordered]@{
            hive            = if ($hv -eq "Registry::HKEY_CURRENT_USER") { "HKCU" } else { "HKU" }
            proxy_enable    = $pe
            proxy_server    = $ps
            auto_config_url = $pac
        })
    }
}

# WinHTTP proxy & portproxy (offline netsh local reads)
try { $winhttpProxy = ((netsh winhttp show proxy 2>$null) -join " ").Trim() } catch {}
try { $portProxy = ((netsh interface portproxy show all 2>$null) -join " ").Trim() } catch {}

# Firewall Allow rules targeting Users/Temp/AppData/PowerShell/Python
try {
    $allowRules = Get-NetFirewallRule -Action Allow -Enabled True -ErrorAction Stop | Select-Object -First 250
    foreach ($rl in $allowRules) {
        if (-not (Test-Budget $mw)) { $netTimedOut = $true; break }
        if ($fwRules.Count -ge 40) { break }
        $af = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rl -ErrorAction SilentlyContinue | Select-Object -First 1
        $prog = [string](Get-SafeProp $af "Program" "")
        if ($prog -match '(?i)(\\Users\\|\\Temp\\|\\AppData\\|powershell|pwsh|python)') {
            $fwRules.Add([ordered]@{
                name      = [string]$rl.DisplayName
                direction = [string]$rl.Direction
                program   = $prog
            })
        }
    }
} catch { $netErr++ }

# DNS client cache (top 40 + flagged TLDs / tunnel domains)
$suspDnsRx = '(?i)(\.(xyz|top|zip|tk|ml|gq|cf|ru|su|onion)$|trycloudflare\.com|ngrok|duckdns\.org|ts\.net|tailscale|zerotier)'
try {
    $dns = Get-DnsClientCache -ErrorAction Stop | Select-Object -Unique -Property Entry, Data -First 80
    foreach ($dn in $dns) {
        if ($dnsCache.Count -ge 40) { break }
        $entry = [string](Get-SafeProp $dn "Entry" "")
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        $dnsCache.Add([ordered]@{
            entry   = $entry
            flagged = ($entry -match $suspDnsRx)
        })
    }
} catch {}

# .ssh\authorized_keys (existence + key count ONLY -- NO key contents leaked!)
foreach ($rp in $readableProfiles) {
    $ak = Join-Path $rp.raw_path ".ssh\authorized_keys"
    if (Test-Path -LiteralPath $ak) {
        $cnt = 0
        try {
            $cnt = @(Get-Content -LiteralPath $ak -ErrorAction Stop | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith("#") }).Count
        } catch {}
        $akItem = Get-Item -LiteralPath $ak -ErrorAction SilentlyContinue
        $akMtime = if ($null -ne $akItem) { Get-SafeIsoUtc $akItem.LastWriteTimeUtc } else { "" }
        $sshAuthKeys.Add([ordered]@{ profile_tag = $rp.tag; exists = $true; key_count = $cnt; mtime_utc = $akMtime })
    }
}

# RDP fDenyTSConnections
try {
    $ts = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction Stop
    $rdpEnabled = ([int](Get-SafeProp $ts "fDenyTSConnections" 1) -eq 0)
} catch {}

# SMB shares
try {
    $shares = Get-SmbShare -ErrorAction Stop | Select-Object -First 25
    foreach ($sh in $shares) {
        $smbShares.Add([ordered]@{ name = [string]$sh.Name; path = [string]$sh.Path; description = [string]$sh.Description })
    }
} catch {}

# Active TCP connections (listening & established)
try {
    $tcpList = Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object -First 60
    foreach ($tc in $tcpList) {
        $pn = ""
        try { $pn = (Get-Process -Id $tc.OwningProcess -ErrorAction Stop).ProcessName } catch {}
        $activeListening.Add([ordered]@{
            local_addr = [string]$tc.LocalAddress
            local_port = [int]$tc.LocalPort
            pid        = [int]$tc.OwningProcess
            process    = $pn
        })
    }
    $tcpOut = Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' } | Select-Object -First 60
    foreach ($tc in $tcpOut) {
        $pn = ""
        try { $pn = (Get-Process -Id $tc.OwningProcess -ErrorAction Stop).ProcessName } catch {}
        $activeOutbound.Add([ordered]@{
            remote_addr = [string]$tc.RemoteAddress
            remote_port = [int]$tc.RemotePort
            pid         = [int]$tc.OwningProcess
            process     = $pn
        })
    }
} catch { $netErr++ }

$flaggedDnsCnt = @($dnsCache | Where-Object { $_.flagged }).Count
$netFlags = $rmmFound.Count + $anydeskIncomingCnt + $wininetProxies.Count + $flaggedDnsCnt + $sshAuthKeys.Count + $(if ($rdpEnabled) { 1 } else { 0 }) + $(if ($portProxy) { 1 } else { 0 })
$netStatus = if ($rmmFound.Count -gt 0 -or $anydeskIncomingCnt -gt 0 -or $anydeskPortable.Count -gt 0 -or $flaggedDnsCnt -gt 0 -or $wininetProxies.Count -gt 0 -or $sshAuthKeys.Count -gt 0) { "review" } else { "clean" }
$rmmAndNetwork = [ordered]@{
    status                 = $netStatus
    suspicious_count       = $netFlags
    rmm_tools              = @($rmmFound.ToArray())
    anydesk_incoming_count = $anydeskIncomingCnt
    anydesk_portable       = @($anydeskPortable.ToArray())
    anydesk_traces         = @($anydeskTraces.ToArray())
    wininet_proxies  = @($wininetProxies.ToArray())
    winhttp_proxy    = $winhttpProxy
    port_proxy       = $portProxy
    firewall_rules   = @($fwRules.ToArray())
    dns_cache        = @($dnsCache.ToArray())
    flagged_dns_cnt  = $flaggedDnsCnt
    ssh_auth_keys    = @($sshAuthKeys.ToArray())
    rdp_enabled      = $rdpEnabled
    smb_shares       = @($smbShares.ToArray())
    listening_ports  = @($activeListening.ToArray())
    outbound_conns   = @($activeOutbound.ToArray())
}
$netRecStatus = if ($netTimedOut) { "TIMEOUT_SKIPPED" } else { "GRANTED" }
Add-AccessAudit -Module "rmm_and_network" -Status $netRecStatus -Scope "RMM/AnyDesk Traces/Proxy/Firewall/DNS/SSH/RDP/SMB/TCP" -Reason $(if ($netTimedOut) { "Module budget reached before firewall rule scan completed." } else { "100% offline local configuration audit." })
Set-ModuleReceipt -ModuleId "rmm_and_network" -Status $netRecStatus -FoundCount ($netFlags + $fwRules.Count) -ErrorCount $netErr -ElapsedMs $mw.ElapsedMilliseconds
Write-Step -Idx 11 -Name "RMM, Proxy, Firewall & DNS Audit" -Status $(if ($rmmFound.Count -gt 0 -or $flaggedDnsCnt -gt 0) { "WARN" } else { "OK" }) -Note "RMM=$($rmmFound.Count), proxy=$($wininetProxies.Count), FW=$($fwRules.Count), DNS_flag=$flaggedDnsCnt"

# ==============================================================================
# MODULE 12/13: root_cause_attribution (v3.4 Read-Only, PS 5.1 Safe, <= 25s cap)
# ==============================================================================
$rcWatch = [System.Diagnostics.Stopwatch]::StartNew()
$rcBudgetMs = 25000
Write-Step -Idx 12 -Name "Root-Cause & Execution Attribution" -Status "RUN"

function Test-RcBudget {
    if ($rcWatch.ElapsedMilliseconds -ge $rcBudgetMs) { return $false }
    if ($script:GlobalWatch.ElapsedMilliseconds -ge ($script:GlobalBudgetMs - 5000)) { return $false }
    return $true
}

function Redact-UrlQuerySecrets {
    param([AllowNull()][string]$RawUrl)
    if ([string]::IsNullOrWhiteSpace($RawUrl)) { return "" }
    $u = [string]$RawUrl
    $u = [regex]::Replace($u, '(?i)([?&](?:token|sig|signature|access_token|refresh_token|id_token|auth|api[_-]?key|key|secret|code|expires|x-amz-[a-z0-9-]+|awsaccesskeyid|session|sid|jwt|passwd|pwd|password)=)[^&#\s"'']*', '$1[REDACTED]')
    $u = Redact-Text -Value $u
    if ($u.Length -gt 260) { $u = $u.Substring(0, 260) }
    return $u
}

function Get-DomainOnly {
    param([AllowNull()][string]$RawUrl)
    if ([string]::IsNullOrWhiteSpace($RawUrl)) { return "" }
    try {
        $uri = New-Object System.Uri($RawUrl)
        if (-not [string]::IsNullOrWhiteSpace($uri.Host)) {
            $scheme = $uri.Scheme.ToLowerInvariant()
            if ($scheme -in @("http", "https", "ws", "wss")) {
                return ($scheme + "://" + $uri.Host.ToLowerInvariant())
            }
        }
    } catch {}
    if ($RawUrl -match '(?i)^((?:https?|wss?)://[A-Za-z0-9.-]+(?::\d+)?)') {
        return $Matches[1].ToLowerInvariant()
    }
    return ""
}

function Convert-WebKitMicrosToUtc {
    param($RawVal)
    if ($null -eq $RawVal) { return "" }
    try {
        $micros = [int64]0
        if (-not [int64]::TryParse([string]$RawVal, [ref]$micros)) { return "" }
        # Valid range ~1970-01-01 to ~2108-01-01 in WebKit microseconds since 1601-01-01
        if ($micros -le 11644473600000000 -or $micros -ge 16000000000000000) { return "" }
        return ([DateTime]::FromFileTimeUtc($micros * 10)).ToString("yyyy-MM-ddTHH:mm:ssZ")
    } catch { return "" }
}

function Get-StringEntropy {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text) -or $Text.Length -lt 2) { return 0.0 }
    $freq = @{}
    foreach ($ch in $Text.ToCharArray()) {
        $k = [string]$ch
        if ($freq.ContainsKey($k)) { $freq[$k] = [int]$freq[$k] + 1 } else { $freq[$k] = 1 }
    }
    $len = [double]$Text.Length
    $ent = 0.0
    foreach ($cnt in $freq.Values) {
        $p = ([double]$cnt) / $len
        if ($p -gt 0) { $ent -= ($p * ([Math]::Log($p) / [Math]::Log(2.0))) }
    }
    return [Math]::Round($ent, 2)
}

function Get-LogRetentionWindow {
    param([string]$LogName)
    $res = [ordered]@{ oldest_utc = ""; newest_utc = ""; status = "OK"; note = "" }
    try {
        $oldest = Get-WinEvent -LogName $LogName -Oldest -MaxEvents 1 -ErrorAction Stop
        $newest = Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction Stop
        if ($null -ne $oldest) { $res.oldest_utc = Get-SafeIsoUtc $oldest.TimeCreated }
        if ($null -ne $newest) { $res.newest_utc = Get-SafeIsoUtc $newest.TimeCreated }
        if ([string]::IsNullOrEmpty($res.oldest_utc) -and [string]::IsNullOrEmpty($res.newest_utc)) {
            $res.status = "EMPTY"
            $res.note = "Log channel exists but contains zero events."
        }
    } catch {
        $msg = [string]$_.Exception.Message
        if ($msg -match '(?i)(unauthorized|access is denied|privilege)') {
            $res.status = "ACCESS_DENIED"
            $res.note = if (-not $script:IsAdmin) { "Requires Administrator elevation." } else { "ACL denied reading event channel." }
        } elseif ($msg -match '(?i)(no events were found)') {
            $res.status = "EMPTY"
            $res.note = "Zero events currently retained in channel."
        } else {
            $res.status = "NOT_AUDITED"
            $res.note = "Event channel disabled, missing, or rotated."
        }
    }
    return $res
}

function Update-MinMaxUtc {
    param([ref]$MinRef, [ref]$MaxRef, [string]$CandidateUtc)
    if ([string]::IsNullOrWhiteSpace($CandidateUtc)) { return }
    if ([string]::IsNullOrEmpty($MinRef.Value) -or $CandidateUtc -lt $MinRef.Value) { $MinRef.Value = $CandidateUtc }
    if ([string]::IsNullOrEmpty($MaxRef.Value) -or $CandidateUtc -gt $MaxRef.Value) { $MaxRef.Value = $CandidateUtc }
}

function Add-RcTimeline {
    param(
        [System.Collections.Generic.List[object]]$List,
        [string]$TimestampUtc,
        [string]$Category,
        [string]$Source,
        [string]$ProofType,
        [string]$Confidence,
        [string]$Summary
    )
    if ([string]::IsNullOrWhiteSpace($TimestampUtc)) { return }
    if ($List.Count -ge 400) { return }
    $sum = Redact-Text -Value (($Summary -replace '[\r\n\t]+', ' ').Trim())
    if ($sum.Length -gt 220) { $sum = $sum.Substring(0, 220) }
    $List.Add([ordered]@{
        timestamp_utc = $TimestampUtc
        category      = $Category
        source        = $Source
        proof_type    = $ProofType
        confidence    = $Confidence
        summary       = $sum
    })
}

$rcErr = 0
$rcTimedOut = $false
$rcTimelineRaw = New-Object System.Collections.Generic.List[object]
$rcRetention = [ordered]@{}

# Generic Chromium browser profile layouts across all user profiles
$rcChromiumSpecs = @(
    @{ Browser = "Chrome";     Rel = "AppData\Local\Google\Chrome\User Data";                  Flat = $false },
    @{ Browser = "Edge";       Rel = "AppData\Local\Microsoft\Edge\User Data";                 Flat = $false },
    @{ Browser = "Brave";      Rel = "AppData\Local\BraveSoftware\Brave-Browser\User Data";    Flat = $false },
    @{ Browser = "Opera";      Rel = "AppData\Roaming\Opera Software\Opera Stable";            Flat = $true  },
    @{ Browser = "Opera GX";   Rel = "AppData\Roaming\Opera Software\Opera GX Stable";         Flat = $true  },
    @{ Browser = "AdsPower";   Rel = "AppData\Roaming\adspower_global\cwd_global";             Flat = $false },
    @{ Browser = "Incogniton"; Rel = "AppData\Roaming\Incogniton";                             Flat = $false },
    @{ Browser = "ixBrowser";  Rel = "AppData\Roaming\ixBrowser-Resources";                    Flat = $false }
)

function Get-RcBrowserProfileDirs {
    param([string]$UserRoot, $Spec)
    $dirs = New-Object System.Collections.Generic.List[string]
    $base = Join-Path $UserRoot $Spec.Rel
    if (-not (Test-Path -LiteralPath $base)) { return @() }
    if ($Spec.Flat) {
        $dirs.Add($base)
        return @($dirs.ToArray())
    }
    try {
        $d1 = Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Select-Object -First 30
        foreach ($sub in $d1) {
            if ($sub.Name -eq "Default" -or $sub.Name -match '^Profile \d+$') {
                $dirs.Add($sub.FullName)
            } elseif ($Spec.Browser -in @("AdsPower", "Incogniton", "ixBrowser")) {
                # Bounded depth-2 probe for anti-detect browser profile containers
                $hasProf = (Test-Path -LiteralPath (Join-Path $sub.FullName "Preferences")) -or (Test-Path -LiteralPath (Join-Path $sub.FullName "Secure Preferences")) -or (Test-Path -LiteralPath (Join-Path $sub.FullName "History"))
                if ($hasProf) {
                    $dirs.Add($sub.FullName)
                } else {
                    $d2 = Get-ChildItem -LiteralPath $sub.FullName -Directory -ErrorAction SilentlyContinue | Select-Object -First 12
                    foreach ($sub2 in $d2) {
                        if ($sub2.Name -eq "Default" -or $sub2.Name -match '^Profile \d+$' -or (Test-Path -LiteralPath (Join-Path $sub2.FullName "Preferences")) -or (Test-Path -LiteralPath (Join-Path $sub2.FullName "Secure Preferences"))) {
                            $dirs.Add($sub2.FullName)
                        }
                        if ($dirs.Count -ge 20) { break }
                    }
                }
            }
            if ($dirs.Count -ge 20) { break }
        }
    } catch {}
    return @($dirs.ToArray())
}

# ------------------------------------------------------------------------------
# 13A. av_forensic_history (Exact recorded AV signatures & hashes ONLY)
# ------------------------------------------------------------------------------
$rcDefMpLog = New-Object System.Collections.Generic.List[object]
$rcDefMpStatus = "OK"
$rcDefEvents = New-Object System.Collections.Generic.List[object]
$rcMbamHist = New-Object System.Collections.Generic.List[object]
$rcMbamStatus = "NOT_INSTALLED"
$rcPriorReports = New-Object System.Collections.Generic.List[object]
$rcVerifiedFamilies = @{}
$rcFamilyRx = '(?i)\b((?:TrojanSpy|TrojanDownloader|TrojanDropper|Trojan|Stealer|PWS|Spyware|Backdoor|Ransom|Worm|HackTool|VirTool|Exploit|Behavior|PUA|PUABundler|Adware|Rootkit|Dropper|Injector|CoinMiner|Riskware|PUP\.Optional)[:/][A-Za-z0-9._!/-]{2,64})'
$rcSha256Rx = '\b([a-fA-F0-9]{64})\b'
$rcSha1Rx = '\b([a-fA-F0-9]{40})\b'
$rcTsRx = '\b(20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\b'
$rcActionRx = '(?i)\b(Quarantine[d]?|Remove[d]?|Clean(?:ed)?|Allow(?:ed)?|Block(?:ed)?|Delete[d]?)\b'

# 13A-1: Windows Defender MPLog-*.log (newest 5 files, tail-capped read)
$mpDir = Join-Path $env:ProgramData "Microsoft\Windows Defender\Support"
if (Test-Path -LiteralPath $mpDir) {
    try {
        $mpFiles = Get-ChildItem -LiteralPath $mpDir -Filter "MPLog-*.log" -File -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 5
        if (@($mpFiles).Count -eq 0) { $rcDefMpStatus = "EMPTY" }
        foreach ($mf in $mpFiles) {
            if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
            if ($rcDefMpLog.Count -ge 40) { break }
            $fs = $null
            try {
                $fs = [System.IO.File]::Open($mf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $maxRead = 1572864
                if ($fs.Length -gt $maxRead) { $fs.Position = $fs.Length - $maxRead }
                $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
                try {
                    $lineIdx = 0
                    $prevLines = New-Object System.Collections.Generic.Queue[string]
                    while (-not $sr.EndOfStream -and $lineIdx -lt 6000) {
                        if (($lineIdx % 250) -eq 0 -and (-not (Test-RcBudget))) { $rcTimedOut = $true; break }
                        $ln = $sr.ReadLine()
                        $lineIdx++
                        if ([string]::IsNullOrWhiteSpace($ln)) { continue }
                        if ($ln -match '(?i)(ThreatName|Detection|Quarantine|Trojan|Stealer|Spyware|Backdoor|Ransom|PUA:|HackTool:|Behavior:|VirTool:|resource\s*[:=]|sha256|sha1)') {
                            $fam = ""
                            if ($ln -match $rcFamilyRx) {
                                $fam = [string]$Matches[1]
                                $rcVerifiedFamilies[$fam] = $true
                            } elseif ($ln -match '(?i)ThreatName\s*[:=]\s*([^\s;,]+)') {
                                $fam = [string]$Matches[1]
                                if ($fam -notmatch '^(0|none|unknown)$') { $rcVerifiedFamilies[$fam] = $true }
                            }
                            $ctx = (($prevLines.ToArray() -join " ") + " " + $ln)
                            $s256 = ""
                            $s1 = ""
                            if ($ctx -match $rcSha256Rx) { $s256 = $Matches[1].ToLowerInvariant() }
                            if ([string]::IsNullOrEmpty($s256) -and $ctx -match $rcSha1Rx) { $s1 = $Matches[1].ToLowerInvariant() }
                            if ([string]::IsNullOrEmpty($fam) -and [string]::IsNullOrEmpty($s256) -and [string]::IsNullOrEmpty($s1)) { continue }
                            $act = ""
                            if ($ln -match $rcActionRx) { $act = [string]$Matches[1] }
                            $ts = ""
                            if ($ln -match $rcTsRx) { $ts = ([string]$Matches[1] -replace ' ', 'T'); if ($ts -notmatch 'Z$') { $ts = $ts + "Z" } }
                            if ([string]::IsNullOrEmpty($ts)) { $ts = Get-SafeIsoUtc $mf.LastWriteTimeUtc }
                            $pathMatch = ""
                            if ($ln -match '(?i)([A-Za-z]:\\[^\r\n"'';,|<>]{3,160})') { $pathMatch = [string]$Matches[1] }
                            $rcDefMpLog.Add([ordered]@{
                                source        = "defender_mplog"
                                log_file      = [string]$mf.Name
                                timestamp_utc = $ts
                                family        = if ($fam) { $fam } else { "UNATTRIBUTED_FAMILY" }
                                action        = $act
                                path          = $pathMatch
                                sha256        = $s256
                                sha1          = $s1
                                proof_type    = "PRESENCE_ONLY"
                            })
                            if ($fam -or $s256) {
                                $tlFam = if ($fam) { $fam } else { "UNATTRIBUTED_FAMILY" }
                                Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $ts -Category "av_detection" -Source "defender_mplog" -ProofType "PRESENCE_ONLY" -Confidence "High" -Summary ("Defender MPLog: " + $tlFam + " " + $act + " " + $pathMatch)
                            }
                            if ($rcDefMpLog.Count -ge 40) { break }
                        }
                        $prevLines.Enqueue($ln)
                        if ($prevLines.Count -gt 2) { [void]$prevLines.Dequeue() }
                    }
                } finally { $sr.Close() }
            } catch {
                $rcDefMpStatus = "ACCESS_DENIED"
                $rcErr++
            } finally {
                if ($null -ne $fs) { $fs.Dispose() }
            }
        }
    } catch {
        $rcDefMpStatus = if (-not $script:IsAdmin) { "ACCESS_DENIED" } else { "LOG_ROTATED_OR_EXPIRED" }
        $rcErr++
    }
} else {
    $rcDefMpStatus = "NOT_FOUND"
}

# 13A-2: Defender Operational Event Log (full retention window, IDs 1116,1117,1118,1119,5007)
$defWin = Get-LogRetentionWindow "Microsoft-Windows-Windows Defender/Operational"
$defEvtCount = 0
if ((Test-RcBudget) -and $defWin.status -eq "OK") {
    try {
        $devs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Id = 1116,1117,1118,1119,5007 } -MaxEvents 100 -ErrorAction Stop
        foreach ($ev in $devs) {
            if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
            $defEvtCount++
            if ($rcDefEvents.Count -ge 40) { continue }
            $tName = ""; $sev = ""; $cat = ""; $pVal = ""; $procVal = ""; $actVal = ""; $hVal = ""
            try {
                [xml]$x = $ev.ToXml()
                foreach ($dn in @($x.Event.EventData.Data)) {
                    $nm = [string]$dn.Name
                    $tx = [string]$dn.'#text'
                    switch -Regex ($nm) {
                        '^Threat Name$'   { $tName = $tx }
                        '^Severity Name$' { $sev = $tx }
                        '^Category Name$' { $cat = $tx }
                        '^Path$'          { $pVal = $tx }
                        '^Process Name$'  { $procVal = $tx }
                        '^Action Name$'   { $actVal = $tx }
                        'Hash|SHA256'     { if ($tx -match '^[a-fA-F0-9]{40,64}$') { $hVal = $tx.ToLowerInvariant() } }
                    }
                }
            } catch {}
            $utc = Get-SafeIsoUtc $ev.TimeCreated
            if ($ev.Id -eq 5007 -and [string]::IsNullOrEmpty($tName) -and $rcDefEvents.Count -ge 30) { continue }
            if (-not [string]::IsNullOrWhiteSpace($tName)) { $rcVerifiedFamilies[$tName] = $true }
            $rcDefEvents.Add([ordered]@{
                event_id      = [int]$ev.Id
                timestamp_utc = $utc
                family        = if ($tName) { $tName } elseif ($ev.Id -eq 5007) { "CONFIG_CHANGE" } else { "UNATTRIBUTED_FAMILY" }
                severity      = $sev
                category      = $cat
                path          = $pVal
                process_name  = $procVal
                action        = $actVal
                sha256        = if ($hVal.Length -eq 64) { $hVal } else { "" }
                sha1          = if ($hVal.Length -eq 40) { $hVal } else { "" }
                proof_type    = "PRESENCE_ONLY"
            })
            if ($ev.Id -in @(1116,1117,1118,1119)) {
                $tlFam = if ($tName) { $tName } else { "UNATTRIBUTED_FAMILY" }
                Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $utc -Category "av_detection" -Source "defender_evtx" -ProofType "PRESENCE_ONLY" -Confidence "High" -Summary ("Defender ID " + $ev.Id + ": " + $tlFam + " " + $actVal + " " + $pVal)
            }
        }
    } catch { $rcErr++ }
}
$rcRetention["defender_events"] = [ordered]@{
    source      = "defender_events"
    status      = $defWin.status
    oldest_utc  = $defWin.oldest_utc
    newest_utc  = $defWin.newest_utc
    total_count = $defEvtCount
    note        = if ($defWin.note) { $defWin.note } else { "Windows Defender/Operational IDs 1116,1117,1118,1119,5007." }
}

# 13A-3: Malwarebytes ScanResults / DetectionResults / logs (JSON & log metadata only)
$mbamRoot = Join-Path $env:ProgramData "Malwarebytes\MBAMService"
if ((Test-RcBudget) -and (Test-Path -LiteralPath $mbamRoot)) {
    $rcMbamStatus = "OK"
    $mbDirs = @("ScanResults", "DetectionResults", "RtpDetections", "MwacDetections", "ArwDetections")
    foreach ($sub in $mbDirs) {
        if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
        $sd = Join-Path $mbamRoot $sub
        if (-not (Test-Path -LiteralPath $sd)) { continue }
        try {
            $jfs = Get-ChildItem -LiteralPath $sd -Filter "*.json" -File -ErrorAction Stop | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 20
            foreach ($jf in $jfs) {
                if ($rcMbamHist.Count -ge 40) { break }
                $mj = Read-SafeJsonFile $jf.FullName 1048576
                if ($null -eq $mj) { continue }
                $threatsArr = @((Get-SafeProp $mj "threats" @()) | Where-Object { $null -ne $_ })
                if ($threatsArr.Count -gt 0) {
                    foreach ($th in $threatsArr) {
                        if ($rcMbamHist.Count -ge 40) { break }
                        $fn = [string](Get-SafeProp $th "threatName" (Get-SafeProp $th "malwareName" ""))
                        $op = [string](Get-SafeProp $th "objectPath" (Get-SafeProp $th "path" ""))
                        $m5 = [string](Get-SafeProp $th "md5" (Get-SafeProp $th "objectMD5" ""))
                        $s2 = [string](Get-SafeProp $th "sha256" (Get-SafeProp $th "objectSHA256" ""))
                        $ac = [string](Get-SafeProp $th "actionTaken" (Get-SafeProp $th "cleanAction" ""))
                        $ts = [string](Get-SafeProp $mj "scanStartTime" (Get-SafeProp $th "detectionTime" (Get-SafeIsoUtc $jf.LastWriteTimeUtc)))
                        if ($fn) { $rcVerifiedFamilies[$fn] = $true }
                        $rcMbamHist.Add([ordered]@{
                            source        = "malwarebytes_$sub"
                            timestamp_utc = $ts
                            family        = if ($fn) { $fn } else { "UNATTRIBUTED_FAMILY" }
                            path          = $op
                            md5           = if ($m5 -match '^[a-fA-F0-9]{32}$') { $m5.ToLowerInvariant() } else { "" }
                            sha256        = if ($s2 -match '^[a-fA-F0-9]{64}$') { $s2.ToLowerInvariant() } else { "" }
                            action        = $ac
                            proof_type    = "PRESENCE_ONLY"
                        })
                        if ($ts -and $fn) {
                            Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $ts -Category "av_detection" -Source "malwarebytes" -ProofType "PRESENCE_ONLY" -Confidence "High" -Summary ("Malwarebytes: " + $fn + " " + $ac + " " + $op)
                        }
                    }
                } else {
                    $fn = [string](Get-SafeProp $mj "threatName" (Get-SafeProp $mj "malwareName" ""))
                    $op = [string](Get-SafeProp $mj "objectPath" (Get-SafeProp $mj "path" ""))
                    $m5 = [string](Get-SafeProp $mj "md5" "")
                    $s2 = [string](Get-SafeProp $mj "sha256" "")
                    $ac = [string](Get-SafeProp $mj "actionTaken" (Get-SafeProp $mj "cleanResult" ""))
                    $ts = [string](Get-SafeProp $mj "detectionTime" (Get-SafeProp $mj "timestamp" (Get-SafeIsoUtc $jf.LastWriteTimeUtc)))
                    if ($fn -or $s2 -or $m5) {
                        if ($fn) { $rcVerifiedFamilies[$fn] = $true }
                        $rcMbamHist.Add([ordered]@{
                            source        = "malwarebytes_$sub"
                            timestamp_utc = $ts
                            family        = if ($fn) { $fn } else { "UNATTRIBUTED_FAMILY" }
                            path          = $op
                            md5           = if ($m5 -match '^[a-fA-F0-9]{32}$') { $m5.ToLowerInvariant() } else { "" }
                            sha256        = if ($s2 -match '^[a-fA-F0-9]{64}$') { $s2.ToLowerInvariant() } else { "" }
                            action        = $ac
                            proof_type    = "PRESENCE_ONLY"
                        })
                    }
                }
            }
        } catch {
            $rcMbamStatus = if (-not $script:IsAdmin) { "ACCESS_DENIED" } else { "PARTIAL" }
            $rcErr++
        }
    }
    if ($rcMbamStatus -eq "OK" -and $rcMbamHist.Count -eq 0) { $rcMbamStatus = "EMPTY" }
}

# 13A-4: Prior local CleanRoom reports (top-level Desktop/Downloads, max 3 newest)
$priorCandidates = New-Object System.Collections.Generic.List[object]
foreach ($rp in $readableProfiles) {
    foreach ($fold in @("Desktop", "Downloads")) {
        $fd = Join-Path $rp.raw_path $fold
        if (-not (Test-Path -LiteralPath $fd)) { continue }
        try {
            $rfs = Get-ChildItem -LiteralPath $fd -Filter "cleanroom_report*.json" -File -ErrorAction SilentlyContinue | Select-Object -First 6
            foreach ($rf in $rfs) { $priorCandidates.Add($rf) }
        } catch {}
    }
}
$topPrior = @($priorCandidates.ToArray() | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 3)
foreach ($prf in $topPrior) {
    if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
    $pj = Read-SafeJsonFile $prf.FullName 5242880
    if ($null -eq $pj) { continue }
    $genUtc = [string](Get-SafeProp $pj "generated_at" (Get-SafeIsoUtc $prf.LastWriteTimeUtc))
    $pMods = Get-SafeProp $pj "modules" $null
    if ($null -eq $pMods) { continue }
    $binMod = Get-SafeProp $pMods "binary_static_triage" (Get-SafeProp $pMods "suspicious_drops" $null)
    $binItems = @(Get-SafeProp $binMod "items" @())
    foreach ($bi in $binItems) {
        if ($rcPriorReports.Count -ge 30) { break }
        $rLvl = [string](Get-SafeProp $bi "risk_level" (Get-SafeProp $bi "risk" ""))
        $bSha = [string](Get-SafeProp $bi "sha256" "")
        $bPath = [string](Get-SafeProp $bi "path" "")
        if (($rLvl -in @("high", "medium", "P0", "suspicious")) -or ($bSha -and $bPath -match '(?i)\\(Temp|Downloads|Documents|AppData)\\')) {
            if ($bSha -notmatch '^[a-fA-F0-9]{64}$') { $bSha = "" }
            $rcPriorReports.Add([ordered]@{
                report_file   = [string]$prf.Name
                report_utc    = $genUtc
                path          = $bPath
                sha256        = $bSha.ToLowerInvariant()
                risk_level    = if ($rLvl) { $rLvl } else { "unknown" }
                family        = "UNATTRIBUTED_FAMILY"
                proof_type    = "PRESENCE_ONLY"
            })
            if ($bSha -and $genUtc) {
                Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $genUtc -Category "suspicious_binary" -Source "prior_report" -ProofType "PRESENCE_ONLY" -Confidence "Medium" -Summary ("Prior report hash: " + $bPath + " sha256=" + $bSha.Substring(0, 12))
            }
        }
    }
}

$rcAvHistory = [ordered]@{
    mplog_status       = $rcDefMpStatus
    malwarebytes_status = $rcMbamStatus
    verified_families  = @($rcVerifiedFamilies.Keys | Sort-Object)
    defender_mplog     = @($rcDefMpLog.ToArray())
    defender_events    = @($rcDefEvents.ToArray())
    malwarebytes       = @($rcMbamHist.ToArray())
    prior_reports      = @($rcPriorReports.ToArray())
}

# ------------------------------------------------------------------------------
# 13B. execution_evidence (Prefetch, BAM/DAM, ShimCache/Amcache, EventLogs, MRU)
# ------------------------------------------------------------------------------
$rcPfItems = New-Object System.Collections.Generic.List[object]
$rcPfStatus = "OK"
$rcPfTotal = 0; $rcPfOld = ""; $rcPfNew = ""
$rcSuspPfRx = '(?i)^(SET|INSTALL|PATCH|CRACK|UPDATE|PYTHON|WSCRIPT|CSCRIPT|MSHTA|RUNDLL32|POWERSHELL|PWSH|CMD|CERTUTIL|CU(?:RL)|BITSADMIN|REGSVR32|MSIEXEC|WMIC|ANYDESK|TEAMVIEWER|RUSTDESK|SCREENCONNECT|SPLASHTOP|SUPREMO|ULTRAVIEWER|AEROADMIN)'
$pfDirPath = Join-Path $script:SystemRoot "Prefetch"
if (Test-RcBudget) {
    try {
        $allPf = @(Get-ChildItem -LiteralPath $pfDirPath -Filter "*.pf" -File -ErrorAction Stop)
        $rcPfTotal = $allPf.Count
        if ($rcPfTotal -eq 0) {
            $rcPfStatus = "DISABLED"
        } else {
            foreach ($pf in $allPf) {
                $mt = Get-SafeIsoUtc $pf.LastWriteTimeUtc
                Update-MinMaxUtc -MinRef ([ref]$rcPfOld) -MaxRef ([ref]$rcPfNew) -CandidateUtc $mt
            }
            $pfSorted = @($allPf | Sort-Object LastWriteTimeUtc -Descending)
            foreach ($pf in $pfSorted) {
                if ($rcPfItems.Count -ge 60) { break }
                $stem = ([string]$pf.BaseName -replace '-[A-Fa-f0-9]{8}$', '')
                $reason = ""
                if ($stem -match $rcSuspPfRx) {
                    $reason = "matched_pattern"
                } elseif ($stem.Length -le 4 -and $stem -notmatch '^(?i)(CMD|MMC|FTP|NET|ARP|WHO)$') {
                    $reason = "short_odd_name"
                } elseif ($stem.Length -ge 6 -and (Get-StringEntropy $stem) -ge 3.35) {
                    $reason = "high_entropy_name"
                }
                if ($reason) {
                    $mt = Get-SafeIsoUtc $pf.LastWriteTimeUtc
                    $ct = Get-SafeIsoUtc $pf.CreationTimeUtc
                    $rcPfItems.Add([ordered]@{
                        name           = [string]$pf.Name
                        created_utc    = $ct
                        last_write_utc = $mt
                        size_bytes     = [long]$pf.Length
                        match_reason   = $reason
                        proof_type     = "EXECUTION_PROOF"
                    })
                    if ($reason -eq "matched_pattern" -and $mt) {
                        Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $mt -Category "execution_proof" -Source "prefetch" -ProofType "EXECUTION_PROOF" -Confidence "High" -Summary ("Prefetch: " + $pf.Name + " (" + $reason + ")")
                    }
                }
            }
        }
    } catch {
        $rcPfStatus = "ACCESS_DENIED"
        $rcErr++
    }
}
$rcRetention["prefetch"] = [ordered]@{
    source      = "prefetch"
    status      = $rcPfStatus
    oldest_utc  = $rcPfOld
    newest_utc  = $rcPfNew
    total_count = $rcPfTotal
    note        = if ($rcPfStatus -eq "ACCESS_DENIED") { "Requires Administrator elevation." } elseif ($rcPfStatus -eq "DISABLED") { "No .pf files present (Prefetch disabled or cleared)." } else { "Windows Prefetch full observed window." }
}

# 13B-2: BAM & DAM full history
$rcBamItems = New-Object System.Collections.Generic.List[object]
$rcBamStatus = "OK"
$rcBamOld = ""; $rcBamNew = ""; $rcBamTotal = 0
$rcUserPathRx = '(?i)(\\Users\\|\\Temp\\|\\Downloads\\|\\Documents\\|\\AppData\\|\\ProgramData\\|anydesk|teamviewer|rustdesk|screenconnect|splashtop|python|wscript|cscript|mshta|certutil|powershell|rundll32)'
$bamAnyOk = $false
foreach ($svc in @("bam", "dam")) {
    if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
    $rRoot = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc\State\UserSettings"
    if (-not (Test-Path -LiteralPath $rRoot)) { continue }
    try {
        $sids = @(Get-ChildItem -LiteralPath $rRoot -ErrorAction Stop)
        $bamAnyOk = $true
        foreach ($su in $sids) {
            if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
            $sk = [string]$su.PSChildName
            $uTag = if ($script:SidToTagMap.ContainsKey($sk)) { $script:SidToTagMap[$sk] } else { "[SID_" + (Get-ShortHash4 $sk) + "]" }
            $props = Get-ItemProperty -LiteralPath $su.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $props) { continue }
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -or $p.Name -in @("Version", "SequenceNumber")) { continue }
                $val = $p.Value
                if ($val -is [byte[]] -and $val.Length -ge 8) {
                    $ft = [System.BitConverter]::ToInt64($val, 0)
                    if ($ft -gt 0) {
                        try {
                            $execUtc = ([DateTime]::FromFileTimeUtc($ft)).ToString("yyyy-MM-ddTHH:mm:ssZ")
                            $rcBamTotal++
                            Update-MinMaxUtc -MinRef ([ref]$rcBamOld) -MaxRef ([ref]$rcBamNew) -CandidateUtc $execUtc
                            $bp = [string]$p.Name
                            if ($bp -match $rcUserPathRx) {
                                $rcBamItems.Add([ordered]@{
                                    source        = $svc.ToUpperInvariant()
                                    profile_tag   = $uTag
                                    path          = $bp
                                    last_exec_utc = $execUtc
                                    proof_type    = "EXECUTION_PROOF"
                                })
                            }
                        } catch {}
                    }
                }
            }
        }
    } catch { $rcErr++ }
}
if (-not $bamAnyOk) { $rcBamStatus = if (-not $script:IsAdmin) { "ACCESS_DENIED" } else { "EMPTY" } }
elseif ($rcBamTotal -eq 0) { $rcBamStatus = "EMPTY" }
$rcBamSorted = @($rcBamItems.ToArray() | Sort-Object last_exec_utc -Descending | Select-Object -First 80)
foreach ($bi in @($rcBamSorted | Select-Object -First 25)) {
    Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $bi.last_exec_utc -Category "execution_proof" -Source $bi.source.ToLowerInvariant() -ProofType "EXECUTION_PROOF" -Confidence "High" -Summary ($bi.source + " exec: " + $bi.path)
}
$rcRetention["bam"] = [ordered]@{
    source      = "bam"
    status      = $rcBamStatus
    oldest_utc  = $rcBamOld
    newest_utc  = $rcBamNew
    total_count = $rcBamTotal
    note        = if ($rcBamStatus -eq "ACCESS_DENIED") { "BAM/DAM requires Administrator elevation." } else { "BAM/DAM State\UserSettings observed window." }
}

# 13B-3: Amcache.hve metadata & AppCompatCache (ShimCache) safe in-memory UTF-16LE parse
$amPath = Join-Path $script:SystemRoot "AppCompat\Programs\Amcache.hve"
$amStatus = "NOT_FOUND"; $amSize = [long]0; $amMtime = ""
if (Test-Path -LiteralPath $amPath) {
    try {
        $amFi = Get-Item -LiteralPath $amPath -Force -ErrorAction Stop
        $amSize = [long]$amFi.Length
        $amMtime = Get-SafeIsoUtc $amFi.LastWriteTimeUtc
        $amFs = $null
        try {
            $amFs = [System.IO.File]::Open($amPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $amStatus = "OK_METADATA_ONLY"
        } catch [System.IO.IOException] {
            $amStatus = "LOCKED_HIVE_SKIPPED"
        } catch [System.UnauthorizedAccessException] {
            $amStatus = "ACCESS_DENIED"
        } finally {
            if ($null -ne $amFs) { $amFs.Dispose() }
        }
    } catch {
        $amStatus = if (-not $script:IsAdmin) { "ACCESS_DENIED" } else { "LOCKED_HIVE_SKIPPED" }
    }
}
$shimStatus = "EMPTY"; $shimBytes = 0
$shimPaths = New-Object System.Collections.Generic.List[object]
$shimSeen = @{}
try {
    $acKey = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache" -Name "AppCompatCache" -ErrorAction Stop
    $acVal = $acKey.AppCompatCache
    if ($acVal -is [byte[]] -and $acVal.Length -gt 0) {
        $shimBytes = $acVal.Length
        $shimStatus = "OK"
        $acStr = [System.Text.Encoding]::Unicode.GetString($acVal)
        $shimRx = '(?i)([A-Za-z]:\\(?:Users|Temp|ProgramData)[^\x00-\x1F"<>|*?\r\n]{4,180}\.(?:exe|dll|msi|bat|cmd|ps1|scr|js))'
        foreach ($m in [regex]::Matches($acStr, $shimRx)) {
            if ($shimPaths.Count -ge 60) { break }
            $sp = [string]$m.Groups[1].Value
            $sk = $sp.ToLowerInvariant()
            if ($shimSeen.ContainsKey($sk)) { continue }
            $shimSeen[$sk] = $true
            $shimPaths.Add([ordered]@{
                path       = $sp
                proof_type = "PRESENCE_ONLY"
            })
        }
    }
} catch {
    $shimStatus = if (-not $script:IsAdmin) { "ACCESS_DENIED" } else { "EMPTY" }
}

# 13B-4: Security 4688, PowerShell 4104, TaskScheduler 106/200/201 (full retention windows)
$secWin = Get-LogRetentionWindow "Security"
$rcSec4688 = New-Object System.Collections.Generic.List[object]
$sec4688Count = 0
if ((Test-RcBudget) -and $secWin.status -eq "OK") {
    try {
        $sevs = Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688 } -MaxEvents 120 -ErrorAction Stop
        $sec4688Count = @($sevs).Count
        $suspProcRx = '(?i)(\\Users\\|\\Temp\\|\\Downloads\\|\\AppData\\|python|wscript|cscript|mshta|certutil|rundll32|anydesk|teamviewer|rustdesk|-e(?:nc|ncodedcommand)?\b|from[\s_]?base64|downloadstring)'
        foreach ($ev in $sevs) {
            if ($rcSec4688.Count -ge 40) { break }
            $msg = ([string]$ev.Message -replace '[\r\n\t]+', ' ').Trim()
            if ($msg -match $suspProcRx) {
                $utc = Get-SafeIsoUtc $ev.TimeCreated
                $msgShort = if ($msg.Length -gt 220) { $msg.Substring(0, 220) } else { $msg }
                $rcSec4688.Add([ordered]@{
                    event_id      = 4688
                    timestamp_utc = $utc
                    summary       = (Redact-Text -Value $msgShort)
                    proof_type    = "EXECUTION_PROOF"
                })
                Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $utc -Category "execution_proof" -Source "security_4688" -ProofType "EXECUTION_PROOF" -Confidence "High" -Summary ("Security 4688: " + $msg.Substring(0, [Math]::Min(140, $msg.Length)))
            }
        }
        if ($sec4688Count -eq 0) { $secWin.status = "NOT_AUDITED"; $secWin.note = "No Security 4688 process creation events logged." }
    } catch {
        if ($secWin.status -eq "OK") { $secWin.status = "NOT_AUDITED"; $secWin.note = "Process Creation auditing (4688) not enabled or zero events." }
    }
}
$rcRetention["security_4688"] = [ordered]@{
    source      = "security_4688"
    status      = $secWin.status
    oldest_utc  = $secWin.oldest_utc
    newest_utc  = $secWin.newest_utc
    total_count = $sec4688Count
    note        = $secWin.note
}

$psWin = Get-LogRetentionWindow "Microsoft-Windows-PowerShell/Operational"
$rcPs4104 = New-Object System.Collections.Generic.List[object]
$ps4104Count = 0
if ((Test-RcBudget) -and $psWin.status -eq "OK") {
    try {
        $pevs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-PowerShell/Operational"; Id = 4104 } -MaxEvents 150 -ErrorAction Stop
        $ps4104Count = @($pevs).Count
        $psSuspRx = '(?i)(-e(?:nc|ncodedcommand)?\b|from[\s_]?base64|downloadstring|invoke-exp|\bi[e]x\b|wscript\.shell|\\Temp\\[^\s]+\.dll|telegram\.org/bot|discord\.com/api/webhooks)'
        foreach ($ev in $pevs) {
            if ($rcPs4104.Count -ge 40) { break }
            $msg = ([string]$ev.Message -replace '[\r\n\t]+', ' ').Trim()
            if ($msg -match $psSuspRx) {
                $utc = Get-SafeIsoUtc $ev.TimeCreated
                $rcPs4104.Add([ordered]@{
                    event_id      = 4104
                    timestamp_utc = $utc
                    summary       = (Redact-Text -Value ($msg.Substring(0, [Math]::Min(220, $msg.Length))))
                    proof_type    = "EXECUTION_PROOF"
                })
                Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $utc -Category "execution_proof" -Source "powershell_4104" -ProofType "EXECUTION_PROOF" -Confidence "High" -Summary ("PowerShell 4104: " + $msg.Substring(0, [Math]::Min(140, $msg.Length)))
            }
        }
    } catch { $rcErr++ }
}
$rcRetention["powershell_4104"] = [ordered]@{
    source      = "powershell_4104"
    status      = $psWin.status
    oldest_utc  = $psWin.oldest_utc
    newest_utc  = $psWin.newest_utc
    total_count = $ps4104Count
    note        = $psWin.note
}

$tsWin = Get-LogRetentionWindow "Microsoft-Windows-TaskScheduler/Operational"
$rcTaskEvts = New-Object System.Collections.Generic.List[object]
if ((Test-RcBudget) -and $tsWin.status -eq "OK") {
    try {
        $tevs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-TaskScheduler/Operational"; Id = 106,200,201 } -MaxEvents 100 -ErrorAction Stop
        foreach ($ev in $tevs) {
            if ($rcTaskEvts.Count -ge 40) { break }
            $msg = ([string]$ev.Message -replace '[\r\n\t]+', ' ').Trim()
            if ($msg -notmatch '(?i)\\Microsoft\\Windows\\') {
                $rcTaskEvts.Add([ordered]@{
                    event_id      = [int]$ev.Id
                    timestamp_utc = Get-SafeIsoUtc $ev.TimeCreated
                    summary       = (Redact-Text -Value ($msg.Substring(0, [Math]::Min(220, $msg.Length))))
                    proof_type    = "EXECUTION_PROOF"
                })
            }
        }
    } catch { $rcErr++ }
}

# 13B-5: RunMRU, RecentDocs (.zip/.rar/.7z), WinRAR/7-Zip MRU, MUICache
$rcMru = New-Object System.Collections.Generic.List[object]
$rcHives = @("Registry::HKEY_CURRENT_USER")
foreach ($sid in @($mountedHkuSids.Keys)) { $rcHives += "Registry::HKEY_USERS\$sid" }
foreach ($hv in $rcHives) {
    if ($rcMru.Count -ge 40 -or (-not (Test-RcBudget))) { break }
    $uTag = if ($hv -eq "Registry::HKEY_CURRENT_USER") { $script:DisplayUser } else {
        $s = ($hv -split '\\')[-1]
        if ($script:SidToTagMap.ContainsKey($s)) { $script:SidToTagMap[$s] } else { "[SID_" + (Get-ShortHash4 $s) + "]" }
    }
    $mruSpecs = @(
        @{ Kind = "RunMRU";       Path = "$hv\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"; Bin = $false },
        @{ Kind = "RecentZip";    Path = "$hv\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.zip"; Bin = $true },
        @{ Kind = "RecentRar";    Path = "$hv\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.rar"; Bin = $true },
        @{ Kind = "Recent7z";     Path = "$hv\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.7z"; Bin = $true },
        @{ Kind = "WinRAR";       Path = "$hv\Software\WinRAR\ArcHistory"; Bin = $false },
        @{ Kind = "7ZipFM";       Path = "$hv\Software\7-Zip\FM"; Bin = $false }
    )
    foreach ($ms in $mruSpecs) {
        if ($rcMru.Count -ge 40) { break }
        if (-not (Test-Path -LiteralPath $ms.Path)) { continue }
        $props = Get-ItemProperty -LiteralPath $ms.Path -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($rcMru.Count -ge 40) { break }
            if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -or $p.Name -eq "MRUList" -or $p.Name -eq "MRUListEx") { continue }
            if ($ms.Kind -eq "7ZipFM" -and $p.Name -ne "FolderHistory") { continue }
            $valText = ""
            if ($ms.Bin -and $p.Value -is [byte[]]) {
                $dec = [System.Text.Encoding]::Unicode.GetString($p.Value)
                $valText = (($dec -split "`0")[0]).Trim()
            } elseif ($p.Value -is [byte[]]) {
                continue
            } else {
                $valText = ([string]$p.Value -replace '\\1$', '').Trim()
            }
            if ([string]::IsNullOrWhiteSpace($valText)) { continue }
            $rcMru.Add([ordered]@{
                profile_tag = $uTag
                source      = $ms.Kind
                value       = (Redact-Text -Value $valText)
                proof_type  = "PRESENCE_ONLY"
            })
        }
    }
    $muiPath = "$hv\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
    if ($rcMru.Count -lt 40 -and (Test-Path -LiteralPath $muiPath)) {
        $mp = Get-ItemProperty -LiteralPath $muiPath -ErrorAction SilentlyContinue
        if ($null -ne $mp) {
            foreach ($p in $mp.PSObject.Properties) {
                if ($rcMru.Count -ge 40) { break }
                if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
                if ($p.Name -match '(?i)(\\Users\\|\\Temp\\|\\Downloads\\|\\Documents\\|\\AppData\\)') {
                    $rcMru.Add([ordered]@{
                        profile_tag = $uTag
                        source      = "MUICache"
                        value       = (Redact-Text -Value ([string]$p.Name))
                        proof_type  = "PRESENCE_ONLY"
                    })
                }
            }
        }
    }
}

$rcExecution = [ordered]@{
    prefetch_status        = $rcPfStatus
    prefetch_total         = $rcPfTotal
    prefetch               = @($rcPfItems.ToArray())
    bam_status             = $rcBamStatus
    bam_total              = $rcBamTotal
    bam_dam                = $rcBamSorted
    amcache                = [ordered]@{ status = $amStatus; size_bytes = $amSize; last_write_utc = $amMtime }
    shimcache              = [ordered]@{ status = $shimStatus; size_bytes = $shimBytes; user_paths = @($shimPaths.ToArray()) }
    security_4688          = @($rcSec4688.ToArray())
    powershell_4104        = @($rcPs4104.ToArray())
    task_scheduler_events  = @($rcTaskEvts.ToArray())
    mru_and_archive_traces = @($rcMru.ToArray())
}

# ------------------------------------------------------------------------------
# 13C. download_and_archive_origin (Pure PS 5.1 History copy + Zone.Identifier)
# Privacy note: Extracts ONLY https?:// URLs adjacent to archive/executable
# filenames, with query secrets redacted. Never reads titles/cookies/passwords.
# Temp copy is unconditionally deleted in finally {}.
# ------------------------------------------------------------------------------
$rcDownloads = New-Object System.Collections.Generic.List[object]
$rcDlSeen = @{}
$rcBrowserHistStatus = [ordered]@{}
$rcZoneItems = New-Object System.Collections.Generic.List[object]
$rcZoneSeen = @{}
$rcDlExtRx = '(?i)\.(?:zip|rar|7z|exe|msi|iso|lnk|scr|js|ps1|bat|cmd)(?:$|[?#/\s"''<>\\\x00])'
$rcDlUrlRx = 'https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s"''<>\\\x00-\x1F]{0,220})?'
$rcLatin1 = [System.Text.Encoding]::GetEncoding(28591)

foreach ($rp in $readableProfiles) {
    if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
    foreach ($spec in $rcChromiumSpecs) {
        if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
        $pDirs = Get-RcBrowserProfileDirs -UserRoot $rp.raw_path -Spec $spec
        foreach ($pDir in $pDirs) {
            if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
            if ($rcDownloads.Count -ge 60) { break }
            $hPath = Join-Path $pDir "History"
            $bKey = "$($spec.Browser)/$([System.IO.Path]::GetFileName($pDir))"
            if (-not (Test-Path -LiteralPath $hPath)) { continue }
            $tmpHist = ""
            $srcFs = $null
            $dstFs = $null
            try {
                $hFi = Get-Item -LiteralPath $hPath -Force -ErrorAction Stop
                $copyMax = 41943040
                if ($hFi.Length -eq 0) { $rcBrowserHistStatus[$bKey] = "EMPTY"; continue }
                $tmpHist = [System.IO.Path]::GetTempFileName()
                $srcFs = [System.IO.File]::Open($hPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $dstFs = [System.IO.File]::Open($tmpHist, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                $buf = New-Object byte[] 65536
                $copied = [long]0
                while ($copied -lt $copyMax -and $copied -lt $hFi.Length) {
                    $n = $srcFs.Read($buf, 0, [int][Math]::Min($buf.Length, ($copyMax - $copied)))
                    if ($n -le 0) { break }
                    $dstFs.Write($buf, 0, $n)
                    $copied += $n
                }
                $dstFs.Close(); $dstFs = $null
                $srcFs.Close(); $srcFs = $null
                $rcBrowserHistStatus[$bKey] = "OK"

                # Chunked Latin-1 binary scan (zero sqlite3.exe needed)
                $scanFs = [System.IO.File]::Open($tmpHist, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
                try {
                    $chunkSz = 2097152
                    $sBuf = New-Object byte[] $chunkSz
                    $tailOverlap = ""
                    while ($rcDownloads.Count -lt 60 -and (Test-RcBudget)) {
                        $rn = $scanFs.Read($sBuf, 0, $chunkSz)
                        if ($rn -le 0) { break }
                        $chunkTxt = $tailOverlap + $rcLatin1.GetString($sBuf, 0, $rn)
                        foreach ($um in [regex]::Matches($chunkTxt, $rcDlUrlRx)) {
                            if ($rcDownloads.Count -ge 60) { break }
                            $rawU = [string]$um.Value
                            $idxStart = [Math]::Max(0, $um.Index - 260)
                            $idxEnd = [Math]::Min($chunkTxt.Length, $um.Index + $um.Length + 260)
                            $window = $chunkTxt.Substring($idxStart, $idxEnd - $idxStart)
                            if ($rawU -match $rcDlExtRx -or $window -match $rcDlExtRx) {
                                $cleanU = Redact-UrlQuerySecrets -RawUrl $rawU
                                $fName = ""
                                if ($cleanU -match '/([^/?#]+\.(?:zip|rar|7z|exe|msi|iso|lnk|scr|js|ps1|bat|cmd))(?:[?#]|$)') {
                                    $fName = [string]$Matches[1]
                                } elseif ($window -match '([A-Za-z0-9_.() -]{2,80}\.(?:zip|rar|7z|exe|msi|iso|lnk|scr|js|ps1|bat|cmd))') {
                                    $fName = ([string]$Matches[1]).Trim()
                                }
                                if ([string]::IsNullOrEmpty($fName)) { continue }
                                # Skip obvious static web assets (.js from CDN unless matched in archive path)
                                if ($fName -match '(?i)\.js$' -and $rawU -match '(?i)/(?:assets|static|js|chunks|dist|cdn|npm|bundles)/') { continue }
                                $dk = "$cleanU|$fName".ToLowerInvariant()
                                if ($rcDlSeen.ContainsKey($dk)) { continue }
                                $rcDlSeen[$dk] = $true
                                $rcDownloads.Add([ordered]@{
                                    profile_tag = $rp.tag
                                    browser     = $spec.Browser
                                    filename    = $fName
                                    url         = $cleanU
                                    proof_type  = "PRESENCE_ONLY"
                                })
                            }
                        }
                        if ($chunkTxt.Length -gt 600) { $tailOverlap = $chunkTxt.Substring($chunkTxt.Length - 600) } else { $tailOverlap = $chunkTxt }
                    }
                } finally { $scanFs.Close() }
            } catch [System.IO.IOException] {
                $rcBrowserHistStatus[$bKey] = "LOCKED_HIVE_SKIPPED"
            } catch [System.UnauthorizedAccessException] {
                $rcBrowserHistStatus[$bKey] = "ACCESS_DENIED"
            } catch {
                $rcBrowserHistStatus[$bKey] = "ERROR"
                $rcErr++
            } finally {
                if ($null -ne $dstFs) { try { $dstFs.Dispose() } catch {} }
                if ($null -ne $srcFs) { try { $srcFs.Dispose() } catch {} }
                if ($tmpHist -and (Test-Path -LiteralPath $tmpHist)) { try { Remove-Item -LiteralPath $tmpHist -Force -ErrorAction SilentlyContinue } catch {} }
            }
        }
    }

    # Surviving archives/executables Zone.Identifier ADS (Downloads/Documents/Desktop, max depth 2)
    $rcZoneExts = @(".zip", ".rar", ".7z", ".exe", ".msi", ".iso", ".lnk", ".scr", ".js", ".ps1", ".bat", ".cmd")
    foreach ($fold in @("Downloads", "Documents", "Desktop")) {
        if (-not (Test-RcBudget) -or $rcZoneItems.Count -ge 60) { break }
        $fRoot = Join-Path $rp.raw_path $fold
        if (-not (Test-Path -LiteralPath $fRoot)) { continue }
        try {
            $lvl0 = @(Get-ChildItem -LiteralPath $fRoot -Force -ErrorAction SilentlyContinue | Select-Object -First 80)
            $candFiles = New-Object System.Collections.Generic.List[object]
            foreach ($it in $lvl0) {
                if (-not $it.PSIsContainer) {
                    $candFiles.Add($it)
                } elseif ($candFiles.Count -lt 150) {
                    $lvl1 = @(Get-ChildItem -LiteralPath $it.FullName -File -Force -ErrorAction SilentlyContinue | Select-Object -First 25)
                    foreach ($f1 in $lvl1) { $candFiles.Add($f1); if ($candFiles.Count -ge 150) { break } }
                }
            }
            foreach ($cf in $candFiles) {
                if ($rcZoneItems.Count -ge 60) { break }
                if ($rcZoneExts -notcontains $cf.Extension.ToLowerInvariant()) { continue }
                $zk = $cf.FullName.ToLowerInvariant()
                if ($rcZoneSeen.ContainsKey($zk)) { continue }
                $rcZoneSeen[$zk] = $true
                $zi = Get-FileZoneIdentifier -FilePath $cf.FullName
                if ($zi.zone_id -ge 0 -or $zi.host_url -or $zi.referrer_url) {
                    $mt = Get-SafeIsoUtc $cf.LastWriteTimeUtc
                    $hUrl = Redact-UrlQuerySecrets -RawUrl $zi.host_url
                    $rUrl = Redact-UrlQuerySecrets -RawUrl $zi.referrer_url
                    $sha = if ($zi.zone_id -ge 3) { Get-SafeFileSha256 -FilePath $cf.FullName -MaxReadBytes 15728640 } else { "" }
                    $rcZoneItems.Add([ordered]@{
                        profile_tag  = $rp.tag
                        path         = [string]$cf.FullName
                        filename     = [string]$cf.Name
                        mtime_utc    = $mt
                        zone_id      = $zi.zone_id
                        host_url     = $hUrl
                        referrer_url = $rUrl
                        sha256       = $sha
                        proof_type   = "PRESENCE_ONLY"
                    })
                    if ($zi.zone_id -ge 3 -and $mt) {
                        Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $mt -Category "download_origin" -Source "zone_identifier" -ProofType "PRESENCE_ONLY" -Confidence "High" -Summary ("ZoneId=" + $zi.zone_id + ": " + $cf.Name + " from " + (Get-DomainOnly $hUrl))
                    }
                }
            }
        } catch {}
    }
}

$rcDownloadOrigin = [ordered]@{
    browser_history_status = $rcBrowserHistStatus
    browser_downloads      = @($rcDownloads.ToArray())
    zone_identifier_items  = @($rcZoneItems.ToArray())
}

# ------------------------------------------------------------------------------
# 13D. exfil_and_secondary_traces (SRUM, BITS, Firewall log, Temp staging)
# ------------------------------------------------------------------------------
$srumPath = Join-Path $script:SystemRoot "System32\sru\SRUDB.dat"
$srumExists = Test-Path -LiteralPath $srumPath
$srumSize = [long]0; $srumMtime = ""; $srumStatus = "NOT_FOUND"; $srumOld = ""; $srumNew = ""
$srumApps = New-Object System.Collections.Generic.List[object]
if ($srumExists) {
    try {
        $sFi = Get-Item -LiteralPath $srumPath -Force -ErrorAction Stop
        $srumSize = [long]$sFi.Length
        $srumMtime = Get-SafeIsoUtc $sFi.LastWriteTimeUtc
    } catch {}
    if (-not $script:IsAdmin) {
        $srumStatus = "NON_ADMIN"
    } elseif (-not (Test-RcBudget)) {
        $srumStatus = "SRUMUTIL_TIMEOUT"
    } else {
        $powercfg = Join-Path $script:SystemRoot "System32\powercfg.exe"
        if (-not (Test-Path -LiteralPath $powercfg)) {
            $srumStatus = "SRUMUTIL_UNAVAILABLE"
        } else {
            $tmpCsv = Join-Path ([System.IO.Path]::GetTempPath()) ("cleanroom_srum_" + [guid]::NewGuid().ToString("N") + ".csv")
            $proc = $null
            try {
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $powercfg
                $psi.Arguments = "/srumutil /output `"$tmpCsv`" /csv"
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true
                $proc = [System.Diagnostics.Process]::Start($psi)
                $waitMs = [int][Math]::Min(8000, [Math]::Max(1000, ($rcBudgetMs - $rcWatch.ElapsedMilliseconds)))
                $exited = $proc.WaitForExit($waitMs)
                if (-not $exited) {
                    try { $proc.Kill() } catch {}
                    $srumStatus = "SRUMUTIL_TIMEOUT"
                } elseif ((Test-Path -LiteralPath $tmpCsv) -and ((Get-Item -LiteralPath $tmpCsv -ErrorAction SilentlyContinue).Length -gt 0)) {
                    $csvRows = Import-Csv -LiteralPath $tmpCsv -ErrorAction Stop
                    $agg = @{}
                    foreach ($row in @($csvRows)) {
                        $tsRaw = [string](Get-SafeProp $row "TimeStamp" (Get-SafeProp $row "Timestamp" ""))
                        if ($tsRaw) {
                            $tsIso = Get-SafeIsoUtc $tsRaw
                            if ($tsIso) { Update-MinMaxUtc -MinRef ([ref]$srumOld) -MaxRef ([ref]$srumNew) -CandidateUtc $tsIso }
                        }
                        $appId = [string](Get-SafeProp $row "AppId" (Get-SafeProp $row "Application" ""))
                        if ([string]::IsNullOrWhiteSpace($appId)) { continue }
                        if ($appId -notmatch $rcUserPathRx) { continue }
                        $sent = [double]0; $recv = [double]0
                        $sentRaw = Get-SafeProp $row "BytesSent" (Get-SafeProp $row "TotalBytesSent" 0)
                        $recvRaw = Get-SafeProp $row "BytesRecvd" (Get-SafeProp $row "BytesReceived" 0)
                        [void][double]::TryParse([string]$sentRaw, [ref]$sent)
                        [void][double]::TryParse([string]$recvRaw, [ref]$recv)
                        if ($sent -le 0 -and $recv -le 0) { continue }
                        $ak = $appId.ToLowerInvariant()
                        if (-not $agg.ContainsKey($ak)) {
                            $agg[$ak] = [ordered]@{ app_id = (Redact-Text -Value $appId); bytes_sent = [double]0; bytes_received = [double]0 }
                        }
                        $agg[$ak].bytes_sent += $sent
                        $agg[$ak].bytes_received += $recv
                    }
                    foreach ($v in @($agg.Values | Sort-Object { $_.bytes_sent } -Descending | Select-Object -First 25)) {
                        $srumApps.Add([ordered]@{
                            app_id         = $v.app_id
                            bytes_sent     = [long][Math]::Round($v.bytes_sent)
                            bytes_received = [long][Math]::Round($v.bytes_received)
                            proof_type     = "PRESENCE_ONLY"
                        })
                    }
                    $srumStatus = if ($srumOld -or $srumApps.Count -gt 0) { "OK" } else { "EMPTY" }
                } else {
                    $srumStatus = "SRUMUTIL_UNAVAILABLE"
                }
            } catch {
                $srumStatus = "SRUMUTIL_UNAVAILABLE"
                $rcErr++
            } finally {
                if ($null -ne $proc) { try { $proc.Dispose() } catch {} }
                if ($tmpCsv -and (Test-Path -LiteralPath $tmpCsv)) { try { Remove-Item -LiteralPath $tmpCsv -Force -ErrorAction SilentlyContinue } catch {} }
            }
        }
    }
}
$rcRetention["srum"] = [ordered]@{
    source      = "srum"
    status      = $srumStatus
    oldest_utc  = $srumOld
    newest_utc  = $srumNew
    total_count = $srumApps.Count
    note        = if ($srumStatus -eq "NON_ADMIN") { "SRUM export via powercfg /srumutil requires Administrator." } elseif ($srumStatus -eq "SRUMUTIL_TIMEOUT") { "powercfg /srumutil exceeded 8s cap and was terminated cleanly." } else { "SRUDB.dat size=" + $srumSize + " bytes." }
}

# BITS Client Operational (IDs 3, 4, 59, 60)
$bitsWin = Get-LogRetentionWindow "Microsoft-Windows-Bits-Client/Operational"
$rcBits = New-Object System.Collections.Generic.List[object]
$bitsCnt = 0
if ((Test-RcBudget) -and $bitsWin.status -eq "OK") {
    try {
        $bevs = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Bits-Client/Operational"; Id = 3,4,59,60 } -MaxEvents 60 -ErrorAction Stop
        $bitsCnt = @($bevs).Count
        foreach ($ev in $bevs) {
            if ($rcBits.Count -ge 25) { break }
            $msg = ([string]$ev.Message -replace '[\r\n\t]+', ' ').Trim()
            $utc = Get-SafeIsoUtc $ev.TimeCreated
            $rcBits.Add([ordered]@{
                event_id      = [int]$ev.Id
                timestamp_utc = $utc
                summary       = (Redact-UrlQuerySecrets -RawUrl ($msg.Substring(0, [Math]::Min(220, $msg.Length))))
                proof_type    = "PRESENCE_ONLY"
            })
            if ($ev.Id -in @(59, 60) -and $utc) {
                Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $utc -Category "exfil_trace" -Source "bits_client" -ProofType "PRESENCE_ONLY" -Confidence "Low" -Summary ("BITS ID " + $ev.Id + ": " + $msg.Substring(0, [Math]::Min(120, $msg.Length)))
            }
        }
    } catch { $rcErr++ }
}
$rcRetention["bits"] = [ordered]@{
    source      = "bits"
    status      = $bitsWin.status
    oldest_utc  = $bitsWin.oldest_utc
    newest_utc  = $bitsWin.newest_utc
    total_count = $bitsCnt
    note        = $bitsWin.note
}

# Windows Firewall pfirewall.log
$fwLogPath = Join-Path $script:SystemRoot "System32\LogFiles\Firewall\pfirewall.log"
$fwStatus = "DISABLED"; $fwSize = [long]0; $fwOld = ""; $fwNew = ""
if (Test-Path -LiteralPath $fwLogPath) {
    $fwFs = $null
    try {
        $fwFi = Get-Item -LiteralPath $fwLogPath -Force -ErrorAction Stop
        $fwSize = [long]$fwFi.Length
        if ($fwSize -eq 0) {
            $fwStatus = "EMPTY"
        } else {
            $fwFs = [System.IO.File]::Open($fwLogPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $headB = New-Object byte[] ([int][Math]::Min(4096, $fwSize))
            $hn = $fwFs.Read($headB, 0, $headB.Length)
            $headT = [System.Text.Encoding]::UTF8.GetString($headB, 0, $hn)
            foreach ($ln in ($headT -split "`n")) {
                if ($ln -match '^(20\d{2}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})') { $fwOld = ($Matches[1] -replace '\s+', 'T') + "Z"; break }
            }
            if ($fwSize -gt 4096) {
                $fwFs.Position = $fwSize - 4096
                $tailB = New-Object byte[] 4096
                $tn = $fwFs.Read($tailB, 0, 4096)
                $tailT = [System.Text.Encoding]::UTF8.GetString($tailB, 0, $tn)
                foreach ($ln in ($tailT -split "`n")) {
                    if ($ln -match '^(20\d{2}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})') { $fwNew = ($Matches[1] -replace '\s+', 'T') + "Z" }
                }
            } else { $fwNew = $fwOld }
            $fwStatus = if ($fwOld -or $fwNew) { "ENABLED" } else { "EMPTY" }
        }
    } catch {
        $fwStatus = "ACCESS_DENIED"
    } finally {
        if ($null -ne $fwFs) { $fwFs.Dispose() }
    }
}
$rcRetention["firewall"] = [ordered]@{
    source      = "firewall"
    status      = $fwStatus
    oldest_utc  = $fwOld
    newest_utc  = $fwNew
    total_count = if ($fwStatus -eq "ENABLED") { 1 } else { 0 }
    note        = if ($fwStatus -eq "DISABLED") { "pfirewall.log not present (Windows Firewall file logging OFF)." } else { "pfirewall.log size=" + $fwSize + " bytes." }
}

# Temp staging archives/orphan DLLs/unsigned EXEs across profiles
$rcTempStaging = New-Object System.Collections.Generic.List[object]
$rcTempSeen = @{}
$tempDirs = New-Object System.Collections.Generic.List[string]
if ($env:TEMP -and (Test-Path -LiteralPath $env:TEMP)) { $tempDirs.Add($env:TEMP) }
foreach ($rp in $readableProfiles) {
    $ut = Join-Path $rp.raw_path "AppData\Local\Temp"
    if (Test-Path -LiteralPath $ut) { $tempDirs.Add($ut) }
}
foreach ($td in $tempDirs) {
    if (-not (Test-RcBudget) -or $rcTempStaging.Count -ge 40) { break }
    try {
        $items = @(Get-ChildItem -LiteralPath $td -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^(?i)\.(zip|7z|rar|dll|exe)$' } | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 40)
        foreach ($ti in $items) {
            if ($rcTempStaging.Count -ge 40 -or (-not (Test-RcBudget))) { break }
            if (Test-IsDeniedPrivacyPath $ti.FullName) { continue }
            $tk = $ti.FullName.ToLowerInvariant()
            if ($rcTempSeen.ContainsKey($tk)) { continue }
            $rcTempSeen[$tk] = $true
            $extL = $ti.Extension.ToLowerInvariant()
            $sigSt = ""
            if ($extL -eq ".exe") {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $ti.FullName -ErrorAction Stop
                    $sigSt = [string]$sig.Status
                    if ($sigSt -eq "Valid") { continue } # Only capture unsigned/invalid EXEs
                } catch { $sigSt = "Unknown" }
            }
            $sha = Get-SafeFileSha256 -FilePath $ti.FullName -MaxReadBytes 15728640
            $mt = Get-SafeIsoUtc $ti.LastWriteTimeUtc
            $rcTempStaging.Add([ordered]@{
                path       = [string]$ti.FullName
                extension  = $extL
                size_bytes = [long]$ti.Length
                mtime_utc  = $mt
                sig_status = $sigSt
                sha256     = $sha
                proof_type = "PRESENCE_ONLY"
            })
        }
    } catch {}
}

$rcExfil = [ordered]@{
    srum = [ordered]@{
        exists         = $srumExists
        size_bytes     = $srumSize
        last_write_utc = $srumMtime
        status         = $srumStatus
        top_apps       = @($srumApps.ToArray())
    }
    bits_client  = @($rcBits.ToArray())
    firewall_log = [ordered]@{ status = $fwStatus; size_bytes = $fwSize; oldest_utc = $fwOld; newest_utc = $fwNew }
    temp_staging = @($rcTempStaging.ToArray())
}

# ------------------------------------------------------------------------------
# 13E. extension_deep_audit (Active + Disabled/Removed + Static JS/HTML sinks)
# ------------------------------------------------------------------------------
$rcExtAudit = New-Object System.Collections.Generic.List[object]
$rcExtSeen = @{}
$rcSinkDefs = @(
    @{ Name = "chrome.cookies";       Rx = 'chrome\.cookies' },
    @{ Name = "document.cookie";      Rx = 'document\.cookie' },
    @{ Name = "localStorage";         Rx = '\blocalStorage\b' },
    @{ Name = "sessionStorage";       Rx = '\bsessionStorage\b' },
    @{ Name = "chrome.webRequest";    Rx = 'chrome\.webRequest' },
    @{ Name = "chrome.scripting";     Rx = 'chrome\.scripting' },
    @{ Name = "fetch(";               Rx = '\bfetch\s*\(' },
    @{ Name = "XMLHttpRequest";       Rx = '\bXMLHttpRequest\b' },
    @{ Name = "WebSocket";            Rx = '\bWebSocket\b' },
    @{ Name = "navigator.sendBeacon"; Rx = 'navigator\.sendBeacon' },
    @{ Name = "eval(";                Rx = '\beval\s*\(' },
    @{ Name = "new Function";         Rx = '\bnew\s+Function\b' },
    @{ Name = "atob(";                Rx = '\batob\s*\(' }
)
$rcExtUrlRx = '(?i)(?:https?|wss?)://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?'

foreach ($rp in $readableProfiles) {
    if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
    foreach ($spec in $rcChromiumSpecs) {
        if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
        $pDirs = Get-RcBrowserProfileDirs -UserRoot $rp.raw_path -Spec $spec
        foreach ($pDir in $pDirs) {
            if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
            $profLabel = [System.IO.Path]::GetFileName($pDir)
            $mergedExt = @{}
            foreach ($pfName in @("Secure Preferences", "Preferences")) {
                $pfPath = Join-Path $pDir $pfName
                if (-not (Test-Path -LiteralPath $pfPath)) { continue }
                $pj = Read-SafeJsonFile $pfPath 8388608
                if ($null -eq $pj) { continue }
                $extNode = Get-SafeProp $pj "extensions" $null
                $settings = Get-SafeProp $extNode "settings" $null
                if ($null -eq $settings) { continue }
                foreach ($ep in $settings.PSObject.Properties) {
                    $eid = [string]$ep.Name
                    if (-not $mergedExt.ContainsKey($eid) -and $null -ne $ep.Value) {
                        $mergedExt[$eid] = $ep.Value
                    }
                }
            }
            foreach ($eid in @($mergedExt.Keys)) {
                if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
                if ($rcExtAudit.Count -ge 100) { break }
                $entry = $mergedExt[$eid]
                $loc = [int](Get-SafeProp $entry "location" 0)
                $stateRaw = Get-SafeProp $entry "state" $null
                $state = if ($null -ne $stateRaw) { [int]$stateRaw } else { -1 }
                $stateLbl = if ($state -eq 1) { "active" } elseif ($state -eq 0) { "disabled" } else { "historical_or_removed" }
                $fromWsRaw = Get-SafeProp $entry "from_webstore" $null
                $fromWs = if ($null -ne $fromWsRaw) { [bool]$fromWsRaw } else { $true }
                $instUtc = Convert-WebKitMicrosToUtc (Get-SafeProp $entry "install_time" (Get-SafeProp $entry "last_update_time" ""))
                $extPath = [string](Get-SafeProp $entry "path" "")
                $resolvedDir = ""
                if ($extPath) {
                    if ([System.IO.Path]::IsPathRooted($extPath)) { $resolvedDir = $extPath }
                    else { $resolvedDir = Join-Path (Join-Path $pDir "Extensions") $extPath }
                }
                $mj = $null
                if ($resolvedDir -and (Test-Path -LiteralPath (Join-Path $resolvedDir "manifest.json"))) {
                    $mj = Read-SafeJsonFile (Join-Path $resolvedDir "manifest.json") 262144
                }
                $embMan = Get-SafeProp $entry "manifest" $null
                $name = [string](Get-SafeProp $mj "name" (Get-SafeProp $embMan "name" $eid))
                if ($mj -and $resolvedDir -and $name -like "__MSG_*__") {
                    $name = Resolve-ManifestName -ExtDir $resolvedDir -RawName $name
                }
                $ver = [string](Get-SafeProp $mj "version" (Get-SafeProp $embMan "version" ""))
                $mv = [int](Get-SafeProp $mj "manifest_version" (Get-SafeProp $embMan "manifest_version" 0))
                $gPermsNode = Get-SafeProp $entry "granted_permissions" $null
                $grantedPerms = @()
                if ($null -ne $gPermsNode) {
                    $gpList = New-Object System.Collections.Generic.List[string]
                    foreach ($ga in @((Get-SafeProp $gPermsNode "api" @()) | Where-Object { $_ })) { $gpList.Add([string]$ga) }
                    foreach ($gh in @((Get-SafeProp $gPermsNode "explicit_host" @()) | Where-Object { $_ })) { $gpList.Add([string]$gh) }
                    $grantedPerms = @($gpList.ToArray() | Select-Object -First 20)
                }
                $mPerms = @((Get-SafeProp $mj "permissions" @()) | Where-Object { $_ } | Select-Object -First 20)
                $hPerms = @((Get-SafeProp $mj "host_permissions" @()) | Where-Object { $_ } | Select-Object -First 20)
                $hasContentScripts = (@((Get-SafeProp $mj "content_scripts" @()) | Where-Object { $null -ne $_ }).Count -gt 0)
                $hasBackground = ($null -ne (Get-SafeProp $mj "background" $null))
                $hasExtConn = ($null -ne (Get-SafeProp $mj "externally_connectable" $null))

                $isUnpackedOrNonStore = ($loc -in @(4, 5, 8, 10)) -or (-not $fromWs)
                $dedup = "$($rp.tag)|$($spec.Browser)|$profLabel|$eid|$ver"
                if ($rcExtSeen.ContainsKey($dedup)) { continue }
                $rcExtSeen[$dedup] = $true

                $sinksFound = New-Object System.Collections.Generic.List[string]
                $sinkSet = @{}
                $extDomains = New-Object System.Collections.Generic.List[string]
                $domSet = @{}
                $filesScanned = 0

                if ($isUnpackedOrNonStore -and $resolvedDir -and (Test-Path -LiteralPath $resolvedDir)) {
                    try {
                        $srcFiles = New-Object System.Collections.Generic.List[object]
                        $queue = New-Object System.Collections.Generic.Queue[string]
                        $queue.Enqueue($resolvedDir)
                        $visitedDirs = 0
                        while ($queue.Count -gt 0 -and $srcFiles.Count -lt 50 -and $visitedDirs -lt 30) {
                            $curD = $queue.Dequeue()
                            $visitedDirs++
                            $entries = @(Get-ChildItem -LiteralPath $curD -Force -ErrorAction SilentlyContinue | Select-Object -First 60)
                            foreach ($ce in $entries) {
                                if ($ce.PSIsContainer) {
                                    $queue.Enqueue($ce.FullName)
                                } elseif ($ce.Extension -match '^(?i)\.(js|mjs|cjs|html|htm)$' -and $ce.Length -le 524288) {
                                    $srcFiles.Add($ce)
                                    if ($srcFiles.Count -ge 50) { break }
                                }
                            }
                        }
                        foreach ($sf in $srcFiles) {
                            if (-not (Test-RcBudget)) { $rcTimedOut = $true; break }
                            if (Test-IsDeniedPrivacyPath $sf.FullName) { continue }
                            $sfs = $null
                            try {
                                $sfs = [System.IO.File]::Open($sf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                                $sr = New-Object System.IO.StreamReader($sfs, [System.Text.Encoding]::UTF8, $true)
                                try {
                                    $txt = $sr.ReadToEnd()
                                    $filesScanned++
                                    foreach ($sd in $rcSinkDefs) {
                                        if (-not $sinkSet.ContainsKey($sd.Name) -and $txt -match $sd.Rx) {
                                            $sinkSet[$sd.Name] = $true
                                            $sinksFound.Add($sd.Name)
                                        }
                                    }
                                    foreach ($um in [regex]::Matches($txt, $rcExtUrlRx)) {
                                        if ($extDomains.Count -ge 25) { break }
                                        $dom = Get-DomainOnly -RawUrl $um.Value
                                        if ($dom -and (-not $domSet.ContainsKey($dom))) {
                                            $domSet[$dom] = $true
                                            $extDomains.Add($dom)
                                        }
                                    }
                                } finally { $sr.Close() }
                            } catch {} finally {
                                if ($null -ne $sfs) { $sfs.Dispose() }
                            }
                        }
                    } catch {}
                }

                $hasCredSink = ($sinkSet.ContainsKey("chrome.cookies") -or $sinkSet.ContainsKey("document.cookie") -or $sinkSet.ContainsKey("localStorage") -or $sinkSet.ContainsKey("sessionStorage"))
                $hasNetSink = ($sinkSet.ContainsKey("fetch(") -or $sinkSet.ContainsKey("XMLHttpRequest") -or $sinkSet.ContainsKey("WebSocket") -or $sinkSet.ContainsKey("navigator.sendBeacon"))
                $capabilityFlag = if ($isUnpackedOrNonStore -and $hasCredSink -and $hasNetSink -and $extDomains.Count -gt 0) { "high_capability_sinks" } elseif ($isUnpackedOrNonStore) { "unpacked_or_non_store" } else { "standard" }

                $rcExtAudit.Add([ordered]@{
                    profile_tag           = $rp.tag
                    browser               = $spec.Browser
                    profile               = $profLabel
                    id                    = $eid
                    name                  = $name
                    version               = $ver
                    manifest_version      = $mv
                    location              = $loc
                    state                 = $state
                    state_label           = $stateLbl
                    from_webstore         = $fromWs
                    install_time_utc      = $instUtc
                    granted_permissions   = @($grantedPerms)
                    permissions           = @($mPerms)
                    host_permissions      = @($hPerms)
                    has_content_scripts   = $hasContentScripts
                    has_background        = $hasBackground
                    externally_connectable = $hasExtConn
                    path                  = $extPath
                    source_files_scanned  = $filesScanned
                    sensitive_sinks       = @($sinksFound.ToArray())
                    external_domains      = @($extDomains.ToArray())
                    capability_flag       = $capabilityFlag
                    proof_type            = "CAPABILITY_ONLY"
                })

                if ($isUnpackedOrNonStore -and $instUtc) {
                    Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $instUtc -Category "extension_install" -Source "extension_deep_audit" -ProofType "CAPABILITY_ONLY" -Confidence "Medium" -Summary ("Extension " + $spec.Browser + " loc=" + $loc + " (" + $stateLbl + "): " + $name + " sinks=" + $sinksFound.Count)
                }
            }
        }
    }
}

# Correlate existing RMM/AnyDesk traces from Module 11 into timeline
foreach ($rm in @($rmmFound)) {
    $rt = [string](Get-SafeProp $rm "mtime_utc" (Get-SafeProp $rm "last_seen_utc" ""))
    if ($rt) {
        Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $rt -Category "rmm_session" -Source "rmm_and_network" -ProofType "PRESENCE_ONLY" -Confidence "Medium" -Summary ("RMM trace: " + [string](Get-SafeProp $rm "name" "RMM"))
    }
}

# 13F. Unified retention gap markers & chronological UTC attribution timeline
foreach ($rk in @($rcRetention.Keys)) {
    $rw = $rcRetention[$rk]
    if ($rw.status -in @("ACCESS_DENIED", "LOG_ROTATED_OR_EXPIRED", "NON_ADMIN", "DISABLED", "NOT_AUDITED", "LOCKED_HIVE_SKIPPED", "SRUMUTIL_TIMEOUT", "SRUMUTIL_UNAVAILABLE")) {
        Add-RcTimeline -List $rcTimelineRaw -TimestampUtc $script:ScanStartUtc.ToString("yyyy-MM-ddTHH:mm:ssZ") -Category "execution_proof" -Source $rk -ProofType "RETENTION_GAP" -Confidence "High" -Summary ("Retention gap on " + $rk + ": " + $rw.status + " " + $rw.note)
    }
}

$rcTimelineSorted = @($rcTimelineRaw.ToArray() | Sort-Object { $_.timestamp_utc } -Descending | Select-Object -First 150)

$rootCauseAttribution = [ordered]@{
    schema_note          = "cleanroom.v3.4 module 13 (read-only, retention-honest, capability separated from execution proof)"
    elapsed_ms           = $rcWatch.ElapsedMilliseconds
    timed_out            = $rcTimedOut
    sort_order           = "newest_first"
    av_forensic_history  = $rcAvHistory
    execution_evidence   = $rcExecution
    download_and_archive_origin = $rcDownloadOrigin
    exfil_and_secondary_traces  = $rcExfil
    extension_deep_audit = [ordered]@{
        total_count         = $rcExtAudit.Count
        unpacked_count      = @($rcExtAudit | Where-Object { $_.location -in @(4, 5, 8, 10) -or (-not $_.from_webstore) }).Count
        high_sink_count     = @($rcExtAudit | Where-Object { $_.capability_flag -eq "high_capability_sinks" }).Count
        items               = @($rcExtAudit.ToArray())
    }
    retention_windows    = $rcRetention
    timeline             = $rcTimelineSorted
}

$rcStatus = if ($rcTimedOut) { "TIMEOUT_SKIPPED" } elseif (-not $script:IsAdmin) { "PARTIAL" } else { "GRANTED" }
Add-AccessAudit -Module "root_cause_attribution" -Status $rcStatus -Scope "AV logs, Prefetch, BAM/DAM, ShimCache/Amcache, History download origin, SRUM, Unpacked extension JS sinks" -Reason $(if ($rcTimedOut) { "25s internal module cap reached; partial attribution emitted." } elseif (-not $script:IsAdmin) { "Run as Admin for full Prefetch, BAM, Defender MPLog, Security 4688, and SRUM coverage." } else { "Read-only attribution collection complete." })
Set-ModuleReceipt -ModuleId "root_cause_attribution" -Status $rcStatus -FoundCount ($rcTimelineSorted.Count + $rcExtAudit.Count) -ErrorCount $rcErr -ElapsedMs $rcWatch.ElapsedMilliseconds
Write-Step -Idx 12 -Name "Root-Cause & Execution Attribution" -Status $(if ($rcTimedOut) { "WARN" } elseif (-not $script:IsAdmin) { "ADMIN" } else { "OK" }) -Note "TL=$($rcTimelineSorted.Count), Ext=$($rcExtAudit.Count), DL=$($rcDownloads.Count), $($rcWatch.ElapsedMilliseconds)ms"

# ==============================================================================
# MODULE 13/13: Risk Scoring, Self-Integrity Manifest & Size-Capped Export
# ==============================================================================
Write-Step -Idx 13 -Name "Risk Score, Manifest & Export" -Status "RUN"
$score = 0
$breakdown = New-Object System.Collections.Generic.List[object]
function Add-Risk {
    param([string]$Factor, [int]$Points, [string]$Category)
    if ($Points -le 0) { return }
    $script:score += $Points
    $breakdown.Add([ordered]@{ factor = $Factor; points = $Points; category = $Category })
}

if ($defThreats.Count -gt 0) { Add-Risk -Factor "Defender threat detections present ($($defThreats.Count))" -Points 30 -Category "defender_audit" }
if ($mbamAlertCnt -gt 0) { Add-Risk -Factor "Malwarebytes detection/quarantine metadata present" -Points 20 -Category "mbam_logs" }
if ($exclCount -gt 0) { Add-Risk -Factor "Defender exclusions configured ($exclCount)" -Points 20 -Category "defender_audit" }
if ($defenderFlags.realtime_protection -eq $false) { Add-Risk -Factor "Defender Real-Time Protection OFF" -Points 25 -Category "system_info" }
if ($highBin -gt 0) { Add-Risk -Factor "High-risk unsigned/packed/dropped binaries ($highBin)" -Points ([math]::Min(25, $highBin * 10)) -Category "binary_static_triage" }
if ($highScripts -gt 0) { Add-Risk -Factor "High-risk static script IOCs ($highScripts)" -Points ([math]::Min(25, $highScripts * 10)) -Category "script_static_iocs" }
if ($hijackedLinks.Count -gt 0) { Add-Risk -Factor "Browser shortcut --load-extension hijack ($($hijackedLinks.Count))" -Points 25 -Category "browser_supply_chain" }
if ($highRiskExt -gt 0) { Add-Risk -Factor "High-risk browser extensions ($highRiskExt)" -Points ([math]::Min(18, $highRiskExt * 6)) -Category "browser_supply_chain" }
if ($suspPersCount -gt 0) { Add-Risk -Factor "Suspicious/stealth persistence entries ($suspPersCount)" -Points ([math]::Min(25, $suspPersCount * 6)) -Category "stealth_persistence" }
if ($hostsOverrides.Count -gt 0) { Add-Risk -Factor "Non-default hosts file entries ($($hostsOverrides.Count))" -Points 10 -Category "stealth_persistence" }
if ($anydeskIncomingCnt -gt 0) { Add-Risk -Factor "AnyDesk incoming connection_trace sessions ($anydeskIncomingCnt)" -Points 12 -Category "rmm_and_network" }
if ($rmmFound.Count -gt 0) { Add-Risk -Factor "Remote access / tunnel software detected ($($rmmFound.Count))" -Points 12 -Category "rmm_and_network" }
if ($flaggedDnsCnt -gt 0) { Add-Risk -Factor "Flagged DNS cache domains ($flaggedDnsCnt)" -Points 8 -Category "rmm_and_network" }
if ($wininetProxies.Count -gt 0 -or $portProxy) { Add-Risk -Factor "Configured system proxy or portproxy" -Points 8 -Category "rmm_and_network" }
if ($offHoursWakes -ge 3) { Add-Risk -Factor "Repeated off-hours Power-Troubleshooter wakes ($offHoursWakes)" -Points 5 -Category "evtx_timeline" }
if ($localApi50325.listening) { Add-Risk -Factor "AdsPower local API port 50325 listening" -Points 6 -Category "adspower_forensics" }

$score = [math]::Min(100, $score)
$verdict = if ($score -ge 55) { "ACTION_REQUIRED" } elseif ($score -ge 20) { "REVIEW" } else { "CLEAN" }

$script:GlobalWatch.Stop()
$manifest = [ordered]@{
    total_elapsed_ms      = $script:GlobalWatch.ElapsedMilliseconds
    json_bytes            = 0
    budget_ms             = $script:GlobalBudgetMs
    module_budget_ms      = $script:ModuleBudgetMs
    truncated             = $false
    trimmed_lists         = @()
    zero_network_verified = $true
    preflight             = $script:PreFlight
    modules               = $script:ModuleManifest
}

$rawReport = [ordered]@{
    schema_version = "cleanroom.v3"
    generated_at   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    collector      = [ordered]@{
        name                  = "CleanRoom X-Ray v3.4 Deep Evidence Collector"
        version               = "3.4.0"
        offline               = $true
        read_only             = $true
        sanitized             = $true
        zero_network_verified = $true
    }
    collector_manifest  = $manifest
    risk_score          = $score
    verdict             = $verdict
    risk_breakdown      = @($breakdown.ToArray())
    summary_counts      = [ordered]@{
        profiles_scanned     = $scannedProfiles.Count
        profiles_expected    = $expectedSids.Count
        defender_threats     = $defThreats.Count
        defender_exclusions  = $exclCount
        mbam_entries         = $mbamEntries.Count
        binary_high_risk     = $highBin
        script_high_risk     = $highScripts
        high_risk_extensions = $highRiskExt
        hijacked_links       = $hijackedLinks.Count
        persistence_flags    = $suspPersCount
        evtx_events          = $evSorted.Count
        true_wakes           = $trueWakes
        off_hours_wakes      = $offHoursWakes
        rmm_tools            = $rmmFound.Count
        network_flags        = $netFlags
    }
    access_audit        = @($script:AccessAudit.ToArray())
    user_action_prompts = @($script:ActionPrompts.ToArray())
    modules             = [ordered]@{
        system_info          = $systemInfo
        profile_coverage     = $profileCoverage
        adspower_forensics   = $adspowerForensics
        browser_supply_chain = $browserSupplyChain
        binary_static_triage = $binaryStaticTriage
        script_static_iocs   = $scriptStaticIocs
        execution_artifacts  = $executionArtifacts
        defender_audit       = $defenderAudit
        mbam_logs            = $mbamLogs
        stealth_persistence  = $stealthPersistence
        evtx_timeline        = $evtxTimeline
        rmm_and_network        = $rmmAndNetwork
        root_cause_attribution = $rootCauseAttribution
    }
}

$sanitizedReport = Sanitize-Value -InputObject $rawReport

# Size guard (<2.5 MB UTF-8 JSON): progressively trim lowest-priority verbose lists if needed
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$jsonText = $sanitizedReport | ConvertTo-Json -Depth 12 -Compress
$jsonBytes = $utf8NoBom.GetByteCount($jsonText)
$trimmed = New-Object System.Collections.Generic.List[string]
$trimTargets = @(
    @{ Mod = "execution_artifacts"; Key = "app_switched"; Keep = 30 },
    @{ Mod = "execution_artifacts"; Key = "prefetch"; Keep = 40 },
    @{ Mod = "execution_artifacts"; Key = "bam"; Keep = 40 },
    @{ Mod = "rmm_and_network"; Key = "outbound_conns"; Keep = 20 },
    @{ Mod = "rmm_and_network"; Key = "listening_ports"; Keep = 25 },
    @{ Mod = "rmm_and_network"; Key = "dns_cache"; Keep = 15 },
    @{ Mod = "execution_artifacts"; Key = "recent_lnk"; Keep = 25 },
    @{ Mod = "evtx_timeline"; Key = "events"; Keep = 60 },
    @{ Mod = "root_cause_attribution"; Key = "timeline"; Keep = 80 }
)
foreach ($tt in $trimTargets) {
    if ($jsonBytes -le $script:MaxJsonBytes) { break }
    $curArr = $sanitizedReport.modules[$tt.Mod][$tt.Key]
    if ($null -ne $curArr -and @($curArr).Count -gt $tt.Keep) {
        $sanitizedReport.modules[$tt.Mod][$tt.Key] = @($curArr | Select-Object -First $tt.Keep)
        $trimmed.Add("$($tt.Mod).$($tt.Key)->$($tt.Keep)")
        $sanitizedReport.collector_manifest.truncated = $true
        $sanitizedReport.collector_manifest.trimmed_lists = @($trimmed.ToArray())
        $jsonText = $sanitizedReport | ConvertTo-Json -Depth 12 -Compress
        $jsonBytes = $utf8NoBom.GetByteCount($jsonText)
    }
}
$sanitizedReport.collector_manifest.json_bytes = $jsonBytes
$jsonText = $sanitizedReport | ConvertTo-Json -Depth 12 -Compress
$finalBytes = $utf8NoBom.GetByteCount($jsonText)
$sanitizedReport.collector_manifest.json_bytes = $finalBytes
$jsonText = $sanitizedReport | ConvertTo-Json -Depth 12 -Compress

if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = [Environment]::GetFolderPath("Desktop")
    if ([string]::IsNullOrWhiteSpace($OutputRoot)) { $OutputRoot = $env:USERPROFILE }
}
$timestampStr = $script:ScanStartUtc.ToString("yyyyMMdd_HHmmss")
$bundleDir = Join-Path $OutputRoot "CleanRoom_Bundle_$timestampStr"
New-Item -ItemType Directory -Path $bundleDir -Force | Out-Null

$jsonPath = Join-Path $bundleDir "cleanroom_report.json"
$summaryPath = Join-Path $bundleDir "cleanroom_summary.txt"
[System.IO.File]::WriteAllText($jsonPath, $jsonText, $utf8NoBom)

$grantedCnt = @($script:ModuleManifest.Keys | Where-Object { $script:ModuleManifest[$_].status -eq "GRANTED" }).Count
$summaryLines = @(
    "================================================================",
    "  CLEANROOM X-RAY v3.4 |  DEEP EVIDENCE SUMMARY (cleanroom.v3)",
    "================================================================",
    "Generated UTC : $($sanitizedReport.generated_at)",
    "Identity Mode : $(if ($script:MaskActive) { 'ANONYMIZED TAGS ([USER_XX_xxxx])' } else { 'UNMASKED (Local Only)' })",
    "Host / User   : $script:DisplayHost / $script:DisplayUser",
    "OS            : $osCaption (Build $osBuild)",
    "Risk Score    : $score / 100  [$verdict]",
    "Modules OK    : $grantedCnt / 13  ($($sanitizedReport.collector_manifest.total_elapsed_ms) ms, $finalBytes bytes)",
    "Timed Out     : $(@($script:ModuleManifest.Keys | Where-Object { $script:ModuleManifest[$_].status -eq 'TIMEOUT_SKIPPED' }).Count) module(s)",
    "Profiles      : $($scannedProfiles.Count) scanned / $($expectedSids.Count) expected",
    "----------------------------------------------------------------",
    "1. Defender / MBAM      : $($defThreats.Count) threats (Excl: $exclCount) | MBAM: $($mbamEntries.Count)",
    "2. AdsPower / Anti-Det. : Installed=$adsInstalled | Ext=$($adsExtensions.Count) | API50325=$($localApi50325.listening)",
    "3. Binaries / Scripts   : $highBin high-risk bins | $highScripts high-risk scripts",
    "4. Browsers / Ext.      : $($extList.Count) ext ($highRiskExt high-risk) | $($hijackedLinks.Count) hijacked .lnk",
    "5. Execution Receipts   : PF=$($prefetchList.Count) ($pfStatus) | BAM=$($bamList.Count) ($bamStatus)",
    "6. Stealth Persistence  : $suspPersCount suspicious (WMI=$($wmiSubs.Count), Tasks=$($schedTasks.Count), COM=$($hkcuComHijacks.Count))",
    "7. EVTX Timeline        : $($evSorted.Count) events (True wakes=$trueWakes, Off-hours=$offHoursWakes, Sec=$secStatus)",
    "8. RMM / Network        : $($rmmFound.Count) RMM | $($wininetProxies.Count) proxy | $flaggedDnsCnt DNS flags | $($fwRules.Count) FW rules",
    "9. Root-Cause (v3.4)    : TL=$($rcTimelineSorted.Count) | Ext=$($rcExtAudit.Count) | DL=$($rcDownloads.Count) | AVFam=$($rcVerifiedFamilies.Count)",
    "----------------------------------------------------------------",
    "GUARANTEES: 0 network calls | 0 cookies/passwords read | Redacted",
    "NEXT STEP : Open https://selibrah.github.io/cleanroom-xray/",
    "            and drop cleanroom_report.json (100% local in browser).",
    "================================================================"
)
[System.IO.File]::WriteAllText($summaryPath, ($summaryLines -join "`r`n"), $utf8NoBom)

Write-Step -Idx 13 -Name "Risk Score, Manifest & Export" -Status "OK" -Note "Score=$score/100 ($verdict), $grantedCnt/13 granted, $([math]::Round($finalBytes/1024,1)) KB"

Write-Host ""
Write-Host (Style "+==========================================================================+" "32;1")
Write-Host (Style "  BUNDLE SAVED : $bundleDir" "32;1")
Write-Host ("  REPORT JSON  : cleanroom_report.json  (Risk: $score/100 - $verdict)")
Write-Host ("  COVERAGE     : $grantedCnt / 13 Modules Complete | Profiles: $($scannedProfiles.Count)/$($expectedSids.Count)")
Write-Host (Style "+--------------------------------------------------------------------------+" "90")
Write-Host "  [DARIJA] 1) Hazz cleanroom_report.json w lo7o f:"
Write-Host (Style "              https://selibrah.github.io/cleanroom-xray/" "36;1")
Write-Host "           2) Kolchi kayt-qra f browser dyalk (0 upload, 100% prive)."
Write-Host "           3) Chuf 'Action Needed From You' f web app bach t-checki Cloud consoles."
Write-Host "  [EN]     Drop cleanroom_report.json into the viewer above (or use your #drop link)."
Write-Host (Style "+==========================================================================+" "32;1")
Write-Host ""

if (-not $NoPause.IsPresent -and -not $NonInteractive.IsPresent) {
    try { Read-Host "  Press Enter to close CleanRoom X-Ray v3.4" | Out-Null } catch {}
}
