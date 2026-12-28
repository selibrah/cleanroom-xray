<#
.SYNOPSIS
    CleanRoom X-Ray Offline Collector (cleanroom.v1)
    100% offline, 100% read-only Windows security metadata collector.
    ZERO network calls. ZERO credential/cookie/password access. ZERO file execution.
#>

[CmdletBinding()]
param(
    [switch]$UnmaskedIdentity,
    [switch]$NoPause,
    [string]$OutputRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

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

# --- Auto-Sanitizer (Strips Secrets/Tokens, Preserves SHA-256 File Hashes) ---
$script:SecretPatterns = @(
    @{ Name = "JWT";        Regex = '\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b' },
    @{ Name = "BEARER";     Regex = '(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}' },
    @{ Name = "GH_TOKEN";   Regex = '(?i)\bgh[pousr]_[A-Za-z0-9_]{20,}\b' },
    @{ Name = "GH_FINE";    Regex = '\bgithub_pat_[A-Za-z0-9_]{22,}\b' },
    @{ Name = "SK_KEY";     Regex = '\bsk-[A-Za-z0-9_-]{20,}\b' },
    @{ Name = "AWS_KEY";    Regex = '\bAKIA[0-9A-Z]{16}\b' },
    @{ Name = "G_API_KEY";  Regex = '\bAIza[0-9A-Za-z_-]{30,}\b' },
    @{ Name = "STRIPE_KEY"; Regex = '\b(pk|rk|sk)_(live|test)_[0-9A-Za-z]{20,}\b' },
    @{ Name = "KV_SECRET";  Regex = '(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token)\s*[:=]\s*["'']?[^\s"'',;]{6,}' }
)

function Redact-Text {
    param(
        [AllowNull()][string]$Value,
        [switch]$PreserveHash
    )
    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    $out = $Value
    foreach ($p in $script:SecretPatterns) {
        if ($p.Name -eq "KV_SECRET") {
            $out = [regex]::Replace($out, $p.Regex, '$1=[REDACTED]')
        } else {
            $out = [regex]::Replace($out, $p.Regex, "[REDACTED:$($p.Name)]")
        }
    }
    if (-not $PreserveHash) {
        $out = [regex]::Replace($out, '\b[A-Fa-f0-9]{40,}\b', '[REDACTED:LONG_HEX]')
        $out = [regex]::Replace($out, '(?<![\\/.])[A-Za-z0-9+/]{48,}={0,2}(?![\\/.])', '[REDACTED:LONG_TOKEN]')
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
        $isHash = ($KeyName -in @("sha256", "file_hash", "hash"))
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

function Mask-UserPath {
    param([AllowNull()][string]$PathText)
    if ([string]::IsNullOrEmpty($PathText)) { return $PathText }
    if ($script:MaskActive -and -not [string]::IsNullOrEmpty($script:RawUserProfile)) {
        $escaped = [regex]::Escape($script:RawUserProfile)
        return [regex]::Replace($PathText, "(?i)^$escaped", "%USERPROFILE%")
    }
    return $PathText
}

function Get-SafeIsoUtc {
    param($DateObj)
    if ($null -eq $DateObj) { return "" }
    try { return ([datetime]$DateObj).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } catch { return "" }
}

function Is-MicrosoftPublisher {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    return ($Text -match '(?i)(Microsoft\s+Corporation|Microsoft\s+Windows|Microsoft\\)')
}

function Get-FileSignatureInfo {
    param([string]$FilePath)
    $result = [ordered]@{
        status = "Unknown"
        signer = ""
    }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $FilePath -ErrorAction Stop
        $result.status = [string]$sig.Status
        if ($sig.SignerCertificate -and $sig.SignerCertificate.Subject) {
            if ($sig.SignerCertificate.Subject -match 'CN=([^,]+)') {
                $result.signer = $Matches[1].Trim()
            } else {
                $result.signer = $sig.SignerCertificate.Subject
            }
        }
    } catch {
        $result.status = "Unreadable"
    }
    return $result
}

function Get-SafeFileSha256 {
    param([string]$FilePath)
    try {
        $h = Get-FileHash -Path $FilePath -Algorithm SHA256 -ErrorAction Stop
        return ([string]$h.Hash).ToLowerInvariant()
    } catch {
        return ""
    }
}

# --- Retro 3D Isometric ASCII / ANSI Voxel Scanner HUD ---
$script:HudStatuses = [ordered]@{
    system_info        = @{ idx = 1; label = "System & Defender Core"; status = "PEND"; note = "" }
    defender_audit     = @{ idx = 2; label = "Defender Audit/Excl.  "; status = "PEND"; note = "" }
    suspicious_drops   = @{ idx = 3; label = "Suspicious Drops Scan "; status = "PEND"; note = "" }
    power_timeline     = @{ idx = 4; label = "Power / Sleep Timeline"; status = "PEND"; note = "" }
    persistence        = @{ idx = 5; label = "Persistence Vectors   "; status = "PEND"; note = "" }
    network_snapshot   = @{ idx = 6; label = "Network Ports & Procs "; status = "PEND"; note = "" }
    browser_extensions = @{ idx = 7; label = "Browser Ext. Manifests"; status = "PEND"; note = "" }
}

function Format-HudBadge([string]$Status) {
    switch ($Status) {
        "RUN"   { return (Style "[SCAN]" "36;1") }
        "OK"    { return (Style "[ OK ]" "32;1") }
        "WARN"  { return (Style "[WARN]" "33;1") }
        "ALERT" { return (Style "[ALRT]" "31;1") }
        default { return (Style "[ .. ]" "90") }
    }
}

function Draw-Hud {
    param(
        [int]$StepDone = 0,
        [string]$ActiveLine = "Initializing read-only scanner..."
    )
    $filled = [math]::Min(21, [math]::Max(0, [int][math]::Round(($StepDone / 7.0) * 21)))
    $bar = ("#" * $filled) + ("-" * (21 - $filled))
    $pct = [int][math]::Round(($StepDone / 7.0) * 100)

    try { Clear-Host } catch {}
    Write-Host (Style "+==========================================================================+" "36;1")
    Write-Host (Style "|   CLEANROOM X-RAY  //  OFFLINE PC FORENSIC COLLECTOR  (cleanroom.v1)     |" "36;1")
    Write-Host (Style "|   ZERO NETWORK  |  READ-ONLY  |  ZERO PASSWORDS/COOKIES  |  NO EXEC      |" "32")
    Write-Host (Style "+==========================================================================+" "36;1")

    $art = @(
        "      +------------+       ",
        "     /  [X-RAY]   /|       ",
        "    +------------+ |       ",
        "    |  [::][::]  | |       ",
        "    |   ______   | |       ",
        "    |  |__##__|  | +       ",
        "    |  |______|  |/        ",
        "    +------------+         "
    )

    $keys = @($script:HudStatuses.Keys)
    for ($i = 0; $i -lt 8; $i++) {
        $left = Style $art[$i] "36"
        if ($i -lt $keys.Count) {
            $m = $script:HudStatuses[$keys[$i]]
            $badge = Format-HudBadge $m.status
            $noteTxt = if ($m.note) { "  " + $m.note } else { "" }
            $right = "[$($m.idx)/7] $($m.label) $badge$noteTxt"
        } else {
            $right = (Style "Progress: [$bar] $pct%" "37;1")
        }
        Write-Host ("  " + $left + $right)
    }

    Write-Host (Style "+--------------------------------------------------------------------------+" "90")
    $modeTxt = if ($script:MaskActive) { "MASKED (privacy ON)" } else { "UNMASKED (local owner)" }
    Write-Host ("  Identity Mode : " + (Style $modeTxt "33") + "   |   Admin : " + (Style ([string]$script:IsAdmin) "37;1"))
    Write-Host ("  Status        : " + (Style $ActiveLine "36"))
    Write-Host (Style "+==========================================================================+" "36;1")
}

function Set-HudModule {
    param([string]$Key, [string]$Status, [string]$Note = "", [int]$StepDone = 0, [string]$Line = "")
    if ($script:HudStatuses.Contains($Key)) {
        $script:HudStatuses[$Key].status = $Status
        $script:HudStatuses[$Key].note = $Note
    }
    Draw-Hud -StepDone $StepDone -ActiveLine $Line
}

# --- Initialize Context ---
$script:MaskActive = (-not $UnmaskedIdentity.IsPresent)
$script:RawUserProfile = [Environment]::GetFolderPath("UserProfile")
$script:IsAdmin = $false
try {
    $wp = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $script:IsAdmin = $wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {}

if (-not $NoPause.IsPresent -and -not $UnmaskedIdentity.IsPresent) {
    Draw-Hud -StepDone 0 -ActiveLine "Privacy check: Identity masking is ON by default."
    Write-Host ""
    Write-Host "  [DARIJA] Wax bghiti tkhbbi smit PC o username (recommended qbel share)?"
    Write-Host "  [FR/EN]  Mask hostname & username in report? [Y = Mask / N = Keep local] (Enter = Y)"
    $ans = ""
    try { $ans = Read-Host "  Choice [Y/n]" } catch { $ans = "Y" }
    if ($ans -match '^(?i)n(o)?$') {
        $script:MaskActive = $false
    }
}

$scanStart = Get-Date
$timestampStr = $scanStart.ToString("yyyyMMdd_HHmmss")
$rawHost = $env:COMPUTERNAME
$rawUser = $env:USERNAME
$displayHost = if ($script:MaskActive) { Get-ShortHashTag $rawHost "PC" } else { $rawHost }
$displayUser = if ($script:MaskActive) { Get-ShortHashTag $rawUser "USER" } else { $rawUser }

$osVersion = ""
$osCaption = "Windows"
$osBuild = ""
$uptimeHours = 0.0
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $osCaption = [string]$os.Caption
    $osVersion = [string]$os.Version
    $osBuild = [string]$os.BuildNumber
    if ($os.LastBootUpTime) {
        $uptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    }
} catch {}

# ==============================================================================
# MODULE 1/7: system_info
# ==============================================================================
Set-HudModule -Key "system_info" -Status "RUN" -StepDone 0 -Line "Reading OS metadata & Defender protection flags..."

$mpStatus = $null
try { $mpStatus = Get-MpComputerStatus -ErrorAction Stop } catch {}

function Get-SafeProp {
    param([AllowNull()]$Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    try {
        $p = $Obj.PSObject.Properties[$Name]
        if ($null -ne $p -and $null -ne $p.Value) { return $p.Value }
    } catch {}
    return $Default
}

$defenderFlags = [ordered]@{
    available                = ($null -ne $mpStatus)
    antivirus_enabled        = if ($mpStatus) { $v = Get-SafeProp $mpStatus "AntivirusEnabled"; if ($null -ne $v) { [bool]$v } else { $null } } else { $null }
    realtime_protection      = if ($mpStatus) { $v = Get-SafeProp $mpStatus "RealTimeProtectionEnabled"; if ($null -ne $v) { [bool]$v } else { $null } } else { $null }
    behavior_monitor_enabled = if ($mpStatus) { $v = Get-SafeProp $mpStatus "BehaviorMonitorEnabled"; if ($null -ne $v) { [bool]$v } else { $null } } else { $null }
    ioav_protection_enabled  = if ($mpStatus) { $v = Get-SafeProp $mpStatus "IoavProtectionEnabled"; if ($null -ne $v) { [bool]$v } else { $null } } else { $null }
    tamper_protected         = if ($mpStatus) { $v = Get-SafeProp $mpStatus "IsTamperProtected"; if ($null -ne $v) { [bool]$v } else { $null } } else { $null }
    signature_age_days       = if ($mpStatus) { $v = Get-SafeProp $mpStatus "AntivirusSignatureAge"; if ($null -ne $v) { [int]$v } else { $null } } else { $null }
    quick_scan_age_days      = if ($mpStatus) { $v = Get-SafeProp $mpStatus "QuickScanAge"; if ($null -ne $v) { [int]$v } else { $null } } else { $null }
}

$sysStatus = "OK"
$sysIssues = 0
if ($mpStatus) {
    $rtp = $defenderFlags.realtime_protection
    $av = $defenderFlags.antivirus_enabled
    $bm = $defenderFlags.behavior_monitor_enabled
    $sigAge = $defenderFlags.signature_age_days
    if ($rtp -eq $false -or $av -eq $false) {
        $sysStatus = "ALERT"; $sysIssues++
    } elseif ($bm -eq $false -or ($null -ne $sigAge -and $sigAge -gt 7)) {
        $sysStatus = "WARN"; $sysIssues++
    }
} else {
    $sysStatus = "WARN"; $sysIssues++
}

$systemInfo = [ordered]@{
    status            = if ($sysStatus -eq "ALERT") { "alert" } elseif ($sysStatus -eq "WARN") { "review" } else { "clean" }
    identity_masked   = $script:MaskActive
    hostname          = $displayHost
    username          = $displayUser
    os_name           = $osCaption
    os_version        = $osVersion
    os_build          = $osBuild
    architecture      = $env:PROCESSOR_ARCHITECTURE
    uptime_hours      = $uptimeHours
    is_admin          = $script:IsAdmin
    powershell_ver    = [string]$PSVersionTable.PSVersion
    defender_status   = $defenderFlags
}
Set-HudModule -Key "system_info" -Status $sysStatus -Note "RTP=$($defenderFlags.realtime_protection)" -StepDone 1 -Line "System core captured."

# ==============================================================================
# MODULE 2/7: defender_audit (Threats + Critical Exclusions!)
# ==============================================================================
Set-HudModule -Key "defender_audit" -Status "RUN" -StepDone 1 -Line "Auditing Defender detections & exclusions..."

$threatsList = New-Object System.Collections.Generic.List[object]
$detectionsList = New-Object System.Collections.Generic.List[object]
$exclusions = [ordered]@{
    paths      = @()
    processes  = @()
    extensions = @()
    ips        = @()
}

$defenderErr = ""
try {
    $prefs = Get-MpPreference -ErrorAction Stop
    $exPath = Get-SafeProp $prefs "ExclusionPath"
    $exProc = Get-SafeProp $prefs "ExclusionProcess"
    $exExt  = Get-SafeProp $prefs "ExclusionExtension"
    $exIp   = Get-SafeProp $prefs "ExclusionIpAddress"
    if ($exPath) {
        $exclusions.paths = @($exPath | ForEach-Object { Mask-UserPath ([string]$_) })
    }
    if ($exProc) {
        $exclusions.processes = @($exProc | ForEach-Object { Mask-UserPath ([string]$_) })
    }
    if ($exExt) {
        $exclusions.extensions = @($exExt | ForEach-Object { [string]$_ })
    }
    if ($exIp) {
        $exclusions.ips = @($exIp | ForEach-Object { [string]$_ })
    }
} catch {
    $defenderErr = "Exclusion list requires Admin privileges or Defender cmdlets unavailable."
}

try {
    $rawThreats = @(Get-MpThreat -ErrorAction Stop | Select-Object -First 50)
    foreach ($t in $rawThreats) {
        $resources = @()
        if ($t.Resources) {
            $resources = @($t.Resources | Select-Object -First 5 | ForEach-Object { Mask-UserPath ([string]$_) })
        }
        $threatsList.Add([ordered]@{
            threat_id   = [string]$t.ThreatID
            name        = [string]$t.ThreatName
            severity_id = [int]$t.SeverityID
            is_active   = [bool]$t.IsActive
            did_execute = [bool]$t.DidThreatExecute
            resources   = $resources
        })
    }
} catch {}

try {
    $rawDet = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object -Property InitialDetectionTime -Descending | Select-Object -First 50)
    foreach ($d in $rawDet) {
        $res = @()
        if ($d.Resources) {
            $res = @($d.Resources | Select-Object -First 5 | ForEach-Object { Mask-UserPath ([string]$_) })
        }
        $detectionsList.Add([ordered]@{
            threat_id   = [string]$d.ThreatID
            detected_at = Get-SafeIsoUtc $d.InitialDetectionTime
            process     = Mask-UserPath ([string]$d.ProcessName)
            action_ok   = [bool]$d.ActionSuccess
            resources   = $res
        })
    }
} catch {}

$exclTotal = $exclusions.paths.Count + $exclusions.processes.Count + $exclusions.extensions.Count + $exclusions.ips.Count
$defStatus = "OK"
$defState = "clean"
if ($threatsList.Count -gt 0 -or $detectionsList.Count -gt 0 -or $exclusions.paths.Count -gt 0 -or $exclusions.extensions.Count -gt 0) {
    $activeThreat = @($threatsList | Where-Object { $_.is_active -or $_.did_execute }).Count
    if ($activeThreat -gt 0 -or $exclusions.paths.Count -gt 0 -or $exclusions.extensions.Count -gt 0) {
        $defStatus = "ALERT"; $defState = "alert"
    } else {
        $defStatus = "WARN"; $defState = "review"
    }
} elseif ($exclTotal -gt 0 -or $defenderErr) {
    $defStatus = "WARN"; $defState = "review"
}

$defenderAudit = [ordered]@{
    status          = $defState
    threat_count    = $threatsList.Count
    detection_count = $detectionsList.Count
    exclusion_count = $exclTotal
    note            = $defenderErr
    exclusions      = $exclusions
    threats         = $threatsList.ToArray()
    detections      = $detectionsList.ToArray()
}
Set-HudModule -Key "defender_audit" -Status $defStatus -Note "T=$($threatsList.Count) E=$exclTotal" -StepDone 2 -Line "Defender audit complete."

# ==============================================================================
# MODULE 3/7: suspicious_drops (Metadata + SHA-256 + Authenticode ONLY)
# ==============================================================================
Set-HudModule -Key "suspicious_drops" -Status "RUN" -StepDone 2 -Line "Inspecting common drop folders (hash only, no exec)..."

$targetExts = @(".exe", ".dll", ".ps1", ".vbs", ".js", ".hta", ".bat", ".scr")
$scanRoots = @(
    @{ label = "%TEMP%";        path = $env:TEMP },
    @{ label = "%LOCALAPPDATA%";path = $env:LOCALAPPDATA },
    @{ label = "%APPDATA%";     path = $env:APPDATA },
    @{ label = "Downloads";     path = (Join-Path $script:RawUserProfile "Downloads") },
    @{ label = "ProgramData";   path = $env:ProgramData }
)

$recentCutoff = (Get-Date).AddDays(-30)
$candidates = New-Object System.Collections.Generic.List[object]
$maxDrops = 100
$maxPerRoot = 400
$examined = 0

foreach ($root in $scanRoots) {
    if ($candidates.Count -ge $maxDrops) { break }
    if ([string]::IsNullOrWhiteSpace($root.path) -or -not (Test-Path -LiteralPath $root.path)) { continue }

    $rootFiles = @()
    try {
        # Safe shallow enumeration (top level + 1 level deep) to stay fast and avoid huge caches
        $topFiles = @(Get-ChildItem -LiteralPath $root.path -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $targetExts -contains $_.Extension.ToLowerInvariant() } |
            Select-Object -First 200)
        $subFiles = @()
        $subDirs = @(Get-ChildItem -LiteralPath $root.path -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @("Microsoft", "Google", "Mozilla", "BraveSoftware", "Packages", "WindowsApps", "Package Cache", "node_modules", "Temp") } |
            Select-Object -First 60)
        foreach ($sd in $subDirs) {
            if ($subFiles.Count -ge 200) { break }
            $found = @(Get-ChildItem -LiteralPath $sd.FullName -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $targetExts -contains $_.Extension.ToLowerInvariant() } |
                Select-Object -First 30)
            if ($found.Count -gt 0) { $subFiles += $found }
        }
        $rootFiles = @($topFiles + $subFiles | Sort-Object LastWriteTime -Descending | Select-Object -First $maxPerRoot)
    } catch { $rootFiles = @() }

    foreach ($f in $rootFiles) {
        if ($candidates.Count -ge $maxDrops) { break }
        $examined++
        $ext = $f.Extension.ToLowerInvariant()
        $isRecent = ($f.LastWriteTime -ge $recentCutoff)
        $sig = Get-FileSignatureInfo -FilePath $f.FullName
        $isUnsigned = ($sig.status -ne "Valid")

        # Keep unsigned items OR recent scripts/executables in high-risk folders
        if (-not $isUnsigned -and -not ($isRecent -and $ext -in @(".ps1", ".vbs", ".hta", ".bat", ".scr"))) {
            continue
        }

        $sha256 = Get-SafeFileSha256 -FilePath $f.FullName
        $risk = "low"
        if ($isUnsigned -and $isRecent -and $ext -in @(".exe", ".dll", ".ps1", ".vbs", ".hta", ".scr")) {
            $risk = "high"
        } elseif ($isUnsigned) {
            $risk = "medium"
        }

        $candidates.Add([ordered]@{
            name        = $f.Name
            location    = $root.label
            path        = Mask-UserPath $f.FullName
            extension   = $ext
            size_kb     = [math]::Round($f.Length / 1KB, 1)
            modified_at = Get-SafeIsoUtc $f.LastWriteTime
            created_at  = Get-SafeIsoUtc $f.CreationTime
            recent_30d  = $isRecent
            sig_status  = $sig.status
            signer      = $sig.signer
            sha256      = $sha256
            risk        = $risk
        })
    }
}

$highDrops = @($candidates | Where-Object { $_.risk -eq "high" }).Count
$medDrops = @($candidates | Where-Object { $_.risk -eq "medium" }).Count
$dropStatus = "OK"; $dropState = "clean"
if ($highDrops -gt 0) { $dropStatus = "ALERT"; $dropState = "alert" }
elseif ($medDrops -gt 0 -or $candidates.Count -gt 0) { $dropStatus = "WARN"; $dropState = "review" }

$suspiciousDrops = [ordered]@{
    status         = $dropState
    files_checked  = $examined
    flagged_count  = $candidates.Count
    high_risk_cnt  = $highDrops
    items          = $candidates.ToArray()
}
Set-HudModule -Key "suspicious_drops" -Status $dropStatus -Note "Flag=$($candidates.Count) Hi=$highDrops" -StepDone 3 -Line "Drop folder hash scan complete."

# ==============================================================================
# MODULE 4/7: power_timeline (Sleep/Wake Event IDs 42, 1, 107, 506, 507)
# ==============================================================================
Set-HudModule -Key "power_timeline" -Status "RUN" -StepDone 3 -Line "Reading 30-day Sleep/Wake System event log..."

$powerEvents = New-Object System.Collections.Generic.List[object]
$powerIds = @(42, 1, 107, 506, 507)
$eventSince = (Get-Date).AddDays(-30)
$eventLabelMap = @{
    42  = "Sleep (Entering)"
    1   = "Wake (Power-Troubleshooter)"
    107 = "Wake (Kernel-Power Resume)"
    506 = "Modern Standby (Entering)"
    507 = "Modern Standby (Exit/Wake)"
}

try {
    $rawEv = @(Get-WinEvent -FilterHashtable @{
        LogName   = "System"
        Id        = $powerIds
        StartTime = $eventSince
    } -MaxEvents 200 -ErrorAction Stop)

    foreach ($ev in $rawEv) {
        $localDt = $ev.TimeCreated
        $hour = $localDt.Hour
        $offHours = ($hour -ge 0 -and $hour -lt 6 -and ($ev.Id -in @(1, 107, 507)))
        $msg = ""
        if ($ev.Message) {
            $firstLine = ($ev.Message -split "`r?`n")[0].Trim()
            if ($firstLine.Length -gt 140) { $firstLine = $firstLine.Substring(0, 140) + "..." }
            $msg = $firstLine
        }
        $powerEvents.Add([ordered]@{
            event_id   = [int]$ev.Id
            event_type = if ($eventLabelMap.ContainsKey([int]$ev.Id)) { $eventLabelMap[[int]$ev.Id] } else { "Power Event" }
            provider   = [string]$ev.ProviderName
            time_utc   = Get-SafeIsoUtc $localDt
            local_hour = $hour
            off_hours  = $offHours
            summary    = $msg
        })
    }
} catch {}

$offHourCnt = @($powerEvents | Where-Object { $_.off_hours }).Count
$pwrStatus = "OK"; $pwrState = "clean"
if ($offHourCnt -ge 3) { $pwrStatus = "WARN"; $pwrState = "review" }

$powerTimeline = [ordered]@{
    status          = $pwrState
    window_days     = 30
    total_events    = $powerEvents.Count
    off_hours_wakes = $offHourCnt
    events          = $powerEvents.ToArray()
}
Set-HudModule -Key "power_timeline" -Status $pwrStatus -Note "Ev=$($powerEvents.Count) Night=$offHourCnt" -StepDone 4 -Line "Power/Sleep timeline indexed."

# ==============================================================================
# MODULE 5/7: persistence (Startup, Run Keys, Tasks, Services, hosts)
# ==============================================================================
Set-HudModule -Key "persistence" -Status "RUN" -StepDone 4 -Line "Checking Run keys, Startup, Tasks, Services, hosts..."

$runEntries = New-Object System.Collections.Generic.List[object]
$startupItems = New-Object System.Collections.Generic.List[object]
$tasksList = New-Object System.Collections.Generic.List[object]
$servicesList = New-Object System.Collections.Generic.List[object]
$hostsLines = New-Object System.Collections.Generic.List[string]

$runPaths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($rp in $runPaths) {
    if (-not (Test-Path $rp)) { continue }
    try {
        $props = Get-ItemProperty -Path $rp -ErrorAction Stop
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like "PS*") { continue }
            $val = Mask-UserPath ([string]$p.Value)
            $suspicious = ($val -match '(?i)(powershell|wscript|cscript|mshta|cmd\.exe|rundll32|regsvr32|\\temp\\|\\appdata\\|\\programdata\\)')
            $runEntries.Add([ordered]@{
                hive       = $rp
                name       = [string]$p.Name
                command    = $val
                suspicious = [bool]$suspicious
            })
        }
    } catch {}
}

$startupDirs = @(
    @{ scope = "User";   path = [Environment]::GetFolderPath("Startup") },
    @{ scope = "Common"; path = [Environment]::GetFolderPath("CommonStartup") }
)
foreach ($sd in $startupDirs) {
    if ([string]::IsNullOrWhiteSpace($sd.path) -or -not (Test-Path -LiteralPath $sd.path)) { continue }
    try {
        $items = @(Get-ChildItem -LiteralPath $sd.path -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" })
        foreach ($it in $items) {
            $startupItems.Add([ordered]@{
                scope       = $sd.scope
                name        = $it.Name
                path        = Mask-UserPath $it.FullName
                modified_at = Get-SafeIsoUtc $it.LastWriteTime
            })
        }
    } catch {}
}

try {
    $rawTasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
        $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled"
    } | Select-Object -First 80)
    foreach ($tk in $rawTasks) {
        $actStr = ""
        try {
            $acts = @($tk.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() })
            $actStr = Mask-UserPath ($acts -join " | ")
        } catch {}
        $susp = ($actStr -match '(?i)(powershell|mshta|wscript|cscript|encodedcommand|-enc|\\temp\\|\\appdata\\|\\downloads\\)')
        $tasksList.Add([ordered]@{
            name       = [string]$tk.TaskName
            path       = [string]$tk.TaskPath
            state      = [string]$tk.State
            action     = $actStr
            suspicious = [bool]$susp
        })
    }
} catch {}

try {
    $rawSvcs = @(Get-CimInstance -ClassName Win32_Service -Filter "StartMode='Auto'" -ErrorAction Stop | Select-Object -First 200)
    foreach ($sv in $rawSvcs) {
        $pn = [string]$sv.PathName
        if ($pn -match '(?i)\\Windows\\system32\\|\\Windows\\SysWOW64\\|\\Windows\\WinSxS\\') { continue }
        if (Is-MicrosoftPublisher $pn) { continue }
        $susp = ($pn -match '(?i)(\\temp\\|\\appdata\\|\\users\\|\\programdata\\)')
        $servicesList.Add([ordered]@{
            name       = [string]$sv.Name
            display    = [string]$sv.DisplayName
            state      = [string]$sv.State
            path       = Mask-UserPath $pn
            suspicious = [bool]$susp
        })
        if ($servicesList.Count -ge 60) { break }
    }
} catch {}

$hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
if (Test-Path -LiteralPath $hostsPath) {
    try {
        foreach ($ln in (Get-Content -LiteralPath $hostsPath -ErrorAction Stop)) {
            $trim = $ln.Trim()
            if ([string]::IsNullOrWhiteSpace($trim) -or $trim.StartsWith("#")) { continue }
            $hostsLines.Add($trim)
        }
    } catch {}
}

$persSusp = @($runEntries | Where-Object { $_.suspicious }).Count +
            @($tasksList | Where-Object { $_.suspicious }).Count +
            @($servicesList | Where-Object { $_.suspicious }).Count +
            $hostsLines.Count
$persStatus = "OK"; $persState = "clean"
if ($persSusp -ge 2 -or $hostsLines.Count -gt 0) { $persStatus = "ALERT"; $persState = "alert" }
elseif ($persSusp -eq 1 -or $startupItems.Count -gt 0 -or $runEntries.Count -gt 0) { $persStatus = "WARN"; $persState = "review" }

$persistence = [ordered]@{
    status            = $persState
    suspicious_count  = $persSusp
    run_keys          = $runEntries.ToArray()
    startup_items     = $startupItems.ToArray()
    scheduled_tasks   = $tasksList.ToArray()
    auto_services     = $servicesList.ToArray()
    hosts_overrides   = $hostsLines.ToArray()
}
Set-HudModule -Key "persistence" -Status $persStatus -Note "Susp=$persSusp Hosts=$($hostsLines.Count)" -StepDone 5 -Line "Persistence vectors scanned."

# ==============================================================================
# MODULE 6/7: network_snapshot (Listening + Outbound TCP joined to Process)
# ==============================================================================
Set-HudModule -Key "network_snapshot" -Status "RUN" -StepDone 5 -Line "Mapping listening TCP ports & outbound processes..."

$procMap = @{}
try {
    foreach ($pr in (Get-Process -ErrorAction SilentlyContinue)) {
        $pPath = ""
        try { if ($pr.Path) { $pPath = Mask-UserPath ([string]$pr.Path) } } catch {}
        $procMap[[int]$pr.Id] = [ordered]@{
            name = [string]$pr.ProcessName
            path = $pPath
        }
    }
} catch {}

function Is-PrivateOrLoopbackIp([string]$Ip) {
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $true }
    if ($Ip -in @("0.0.0.0", "::", "::1") -or $Ip -like "127.*" -or $Ip -like "10.*" -or $Ip -like "192.168.*" -or $Ip -like "fe80:*") {
        return $true
    }
    if ($Ip -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') { return $true }
    return $false
}

$listening = New-Object System.Collections.Generic.List[object]
$outbound = New-Object System.Collections.Generic.List[object]
$suspNetCnt = 0

try {
    $conns = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.State -in @("Listen", "Established") })
    foreach ($c in $conns) {
        $procId = [int]$c.OwningProcess
        $pInfo = if ($procMap.ContainsKey($procId)) { $procMap[$procId] } else { @{ name = "PID-$procId"; path = "" } }
        $isSusp = ($pInfo.path -match '(?i)(\\temp\\|\\appdata\\local\\temp|\\downloads\\|\\programdata\\)')
        if ($c.State -eq "Listen" -and $listening.Count -lt 60) {
            if ($isSusp) { $suspNetCnt++ }
            $listening.Add([ordered]@{
                local_ip   = [string]$c.LocalAddress
                local_port = [int]$c.LocalPort
                pid        = $procId
                process    = $pInfo.name
                path       = $pInfo.path
                suspicious = [bool]$isSusp
            })
        } elseif ($c.State -eq "Established" -and -not (Is-PrivateOrLoopbackIp ([string]$c.RemoteAddress)) -and $outbound.Count -lt 80) {
            if ($isSusp) { $suspNetCnt++ }
            $outbound.Add([ordered]@{
                local_ip    = [string]$c.LocalAddress
                local_port  = [int]$c.LocalPort
                remote_ip   = [string]$c.RemoteAddress
                remote_port = [int]$c.RemotePort
                pid         = $procId
                process     = $pInfo.name
                path        = $pInfo.path
                suspicious  = [bool]$isSusp
            })
        }
    }
} catch {}

$netStatus = "OK"; $netState = "clean"
if ($suspNetCnt -gt 0) { $netStatus = "ALERT"; $netState = "alert" }
elseif ($outbound.Count -gt 20 -or $listening.Count -gt 25) { $netStatus = "WARN"; $netState = "review" }

$networkSnapshot = [ordered]@{
    status            = $netState
    listening_count   = $listening.Count
    outbound_count    = $outbound.Count
    suspicious_count  = $suspNetCnt
    listening         = $listening.ToArray()
    outbound          = $outbound.ToArray()
}
Set-HudModule -Key "network_snapshot" -Status $netStatus -Note "L=$($listening.Count) Out=$($outbound.Count)" -StepDone 6 -Line "Network snapshot captured."

# ==============================================================================
# MODULE 7/7: browser_extensions (manifest.json metadata ONLY)
# ==============================================================================
Set-HudModule -Key "browser_extensions" -Status "RUN" -StepDone 6 -Line "Enumerating browser extension manifest.json files ONLY..."

# Permission keywords checked strictly against declared manifest.json arrays
$highRiskPerms = @(
    "cookies", "webRequest", "webRequestBlocking", "declarativeNetRequestWithHostAccess",
    "clipboardRead", "proxy", "nativeMessaging", "debugger", "scripting",
    "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "management"
)

$browserPaths = @(
    @{ browser = "Chrome"; path = (Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data") },
    @{ browser = "Edge";   path = (Join-Path $env:LOCALAPPDATA "Microsoft\Edge\User Data") },
    @{ browser = "Brave";  path = (Join-Path $env:LOCALAPPDATA "BraveSoftware\Brave-Browser\User Data") }
)

function Resolve-ManifestName {
    param([string]$RawName, [string]$ExtVersionDir)
    if ([string]::IsNullOrWhiteSpace($RawName)) { return "Unknown Extension" }
    if ($RawName -match '^__MSG_(.+)__$') {
        $msgKey = $Matches[1]
        foreach ($loc in @("en", "en_US", "fr", "ar")) {
            $locFile = Join-Path $ExtVersionDir "_locales\$loc\messages.json"
            if (Test-Path -LiteralPath $locFile) {
                try {
                    $json = Get-Content -LiteralPath $locFile -Raw -ErrorAction Stop | ConvertFrom-Json
                    if ($json.PSObject.Properties.Name -contains $msgKey) {
                        $resolved = [string]$json.$msgKey.message
                        if (-not [string]::IsNullOrWhiteSpace($resolved)) { return $resolved }
                    }
                } catch {}
            }
        }
    }
    return $RawName
}

$extensionsList = New-Object System.Collections.Generic.List[object]
$highRiskExtCnt = 0

foreach ($bp in $browserPaths) {
    if (-not (Test-Path -LiteralPath $bp.path)) { continue }
    $profiles = @(Get-ChildItem -LiteralPath $bp.path -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" })

    foreach ($prof in $profiles) {
        $extRoot = Join-Path $prof.FullName "Extensions"
        if (-not (Test-Path -LiteralPath $extRoot)) { continue }
        $extIds = @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue | Select-Object -First 60)

        foreach ($eid in $extIds) {
            $verDirs = @(Get-ChildItem -LiteralPath $eid.FullName -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
            foreach ($vd in $verDirs) {
                $manifestPath = Join-Path $vd.FullName "manifest.json"
                if (-not (Test-Path -LiteralPath $manifestPath)) { continue }
                try {
                    $mf = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
                    $allPerms = New-Object System.Collections.Generic.List[string]
                    if ($mf.PSObject.Properties.Name -contains "permissions" -and $mf.permissions) {
                        foreach ($pm in @($mf.permissions)) { $allPerms.Add([string]$pm) }
                    }
                    if ($mf.PSObject.Properties.Name -contains "host_permissions" -and $mf.host_permissions) {
                        foreach ($pm in @($mf.host_permissions)) { $allPerms.Add([string]$pm) }
                    }
                    $flagged = @($allPerms | Where-Object { $highRiskPerms -contains $_ } | Select-Object -Unique)
                    $riskLvl = if ($flagged.Count -ge 3) { "high" } elseif ($flagged.Count -ge 1) { "medium" } else { "low" }
                    if ($riskLvl -eq "high") { $highRiskExtCnt++ }

                    $extName = Resolve-ManifestName -RawName ([string]$mf.name) -ExtVersionDir $vd.FullName
                    $extensionsList.Add([ordered]@{
                        browser               = $bp.browser
                        profile               = $prof.Name
                        id                    = $eid.Name
                        name                  = $extName
                        version               = [string]$mf.version
                        high_risk_permissions = $flagged
                        permission_count      = $allPerms.Count
                        risk                  = $riskLvl
                    })
                } catch {}
            }
        }
    }
}

$extStatus = "OK"; $extState = "clean"
if ($highRiskExtCnt -gt 0) { $extStatus = "ALERT"; $extState = "alert" }
elseif (@($extensionsList | Where-Object { $_.risk -eq "medium" }).Count -gt 0) { $extStatus = "WARN"; $extState = "review" }

$browserExtensions = [ordered]@{
    status          = $extState
    total_count     = $extensionsList.Count
    high_risk_count = $highRiskExtCnt
    items           = $extensionsList.ToArray()
}
Set-HudModule -Key "browser_extensions" -Status $extStatus -Note "Ext=$($extensionsList.Count) Hi=$highRiskExtCnt" -StepDone 7 -Line "All 7 offline modules complete. Sanitizing bundle..."

# ==============================================================================
# RISK SCORE & FINAL BUNDLE EXPORT
# ==============================================================================
$score = 0
if ($defenderAudit.threats.Count -gt 0) { $score += 35 }
if ($defenderAudit.exclusions.paths.Count -gt 0 -or $defenderAudit.exclusions.extensions.Count -gt 0) { $score += 25 }
if ($defenderFlags.realtime_protection -eq $false) { $score += 20 }
if ($suspiciousDrops.high_risk_cnt -gt 0) { $score += [math]::Min(25, $suspiciousDrops.high_risk_cnt * 10) }
elseif ($suspiciousDrops.flagged_count -gt 0) { $score += 8 }
if ($persistence.suspicious_count -gt 0) { $score += [math]::Min(20, $persistence.suspicious_count * 8) }
if ($persistence.hosts_overrides.Count -gt 0) { $score += 12 }
if ($networkSnapshot.suspicious_count -gt 0) { $score += 15 }
if ($browserExtensions.high_risk_count -gt 0) { $score += [math]::Min(15, $browserExtensions.high_risk_count * 6) }
if ($powerTimeline.off_hours_wakes -ge 3) { $score += 5 }
$score = [math]::Min(100, $score)

$verdict = if ($score -ge 55) { "ALERT" } elseif ($score -ge 20) { "REVIEW" } else { "CLEAN" }

$rawReport = [ordered]@{
    schema_version = "cleanroom.v1"
    generated_at   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    collector      = [ordered]@{
        name        = "CleanRoom X-Ray Offline Collector"
        version     = "1.0.0"
        offline     = $true
        read_only   = $true
        sanitized   = $true
    }
    risk_score     = $score
    verdict        = $verdict
    summary_counts = [ordered]@{
        defender_threats      = $defenderAudit.threat_count
        defender_exclusions   = $defenderAudit.exclusion_count
        suspicious_drops_high = $suspiciousDrops.high_risk_cnt
        persistence_flags     = $persistence.suspicious_count
        network_flags         = $networkSnapshot.suspicious_count
        high_risk_extensions  = $browserExtensions.high_risk_count
        off_hours_wakes       = $powerTimeline.off_hours_wakes
    }
    modules        = [ordered]@{
        system_info        = $systemInfo
        defender_audit     = $defenderAudit
        suspicious_drops   = $suspiciousDrops
        power_timeline     = $powerTimeline
        persistence        = $persistence
        network_snapshot   = $networkSnapshot
        browser_extensions = $browserExtensions
    }
}

$sanitizedReport = Sanitize-Value -InputObject $rawReport

if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = [Environment]::GetFolderPath("Desktop")
    if ([string]::IsNullOrWhiteSpace($OutputRoot)) { $OutputRoot = $env:USERPROFILE }
}
$bundleDir = Join-Path $OutputRoot "CleanRoom_Bundle_$timestampStr"
New-Item -ItemType Directory -Path $bundleDir -Force | Out-Null

$jsonPath = Join-Path $bundleDir "cleanroom_report.json"
$summaryPath = Join-Path $bundleDir "cleanroom_summary.txt"

$jsonText = $sanitizedReport | ConvertTo-Json -Depth 12
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($jsonPath, $jsonText, $utf8NoBom)

$summaryLines = @(
    "================================================================",
    "  CLEANROOM X-RAY  |  OFFLINE DIAGNOSTIC SUMMARY (cleanroom.v1)",
    "================================================================",
    "Generated UTC : $($sanitizedReport.generated_at)",
    "Identity Mode : $(if ($script:MaskActive) { 'MASKED (Safe for Review)' } else { 'UNMASKED (Local Only)' })",
    "Host / User   : $displayHost / $displayUser",
    "OS            : $osCaption (Build $osBuild)",
    "Risk Score    : $score / 100  [$verdict]",
    "----------------------------------------------------------------",
    "1. Defender Threats     : $($defenderAudit.threat_count) (Exclusions: $($defenderAudit.exclusion_count))",
    "2. Suspicious Drops     : $($suspiciousDrops.flagged_count) flagged ($($suspiciousDrops.high_risk_cnt) high-risk)",
    "3. Persistence Flags    : $($persistence.suspicious_count) suspicious (hosts lines: $($persistence.hosts_overrides.Count))",
    "4. Network Flags        : $($networkSnapshot.suspicious_count) suspicious ($($networkSnapshot.listening_count) listen / $($networkSnapshot.outbound_count) out)",
    "5. Browser Extensions   : $($browserExtensions.total_count) total ($($browserExtensions.high_risk_count) high-risk perms)",
    "6. Power/Sleep Timeline : $($powerTimeline.total_events) events ($($powerTimeline.off_hours_wakes) off-hours wakes)",
    "----------------------------------------------------------------",
    "GUARANTEES: 0 network calls | 0 cookies/passwords read | Auto-sanitized",
    "VISUALIZE : Open https://selibrah.github.io/cleanroom-xray/",
    "            and drop cleanroom_report.json (100% local in browser).",
    "================================================================"
)
[System.IO.File]::WriteAllText($summaryPath, ($summaryLines -join "`r`n"), $utf8NoBom)

Write-Host ""
Write-Host (Style "+==========================================================================+" "32;1")
Write-Host (Style "  BUNDLE SAVED : $bundleDir" "32;1")
Write-Host ("  REPORT JSON  : cleanroom_report.json  (Risk: $score/100 - $verdict)")
Write-Host ("  SUMMARY TXT  : cleanroom_summary.txt")
Write-Host (Style "+--------------------------------------------------------------------------+" "90")
Write-Host "  [DARIJA] 1) Hazz cleanroom_report.json o lo7o f:"
Write-Host (Style "              https://selibrah.github.io/cleanroom-xray/" "36;1")
Write-Host "           2) Kolchi kayt-qra f browser dyalk (0 upload, 100% prive)."
Write-Host "           3) Ila bghiti tsifto l chi wa7d f WhatsApp/Telegram mn telephone nqi,"
Write-Host "              rah auto-sanitized (bla tokens/passwords)."
Write-Host "  [FR/EN]  Drop cleanroom_report.json into the web X-Ray viewer above."
Write-Host (Style "+==========================================================================+" "32;1")
Write-Host ""

if (-not $NoPause.IsPresent) {
    try { Read-Host "  Press Enter to close CleanRoom X-Ray" | Out-Null } catch {}
}
