<#
    CleanRoom X-Ray v3.3 - Opt-In Safe Auto-Cleaner (100% Offline)
    Preview First | Quarantine-First (.disabled) | Zero Network | Zero Secrets Logged
    Compatible with Windows PowerShell 5.1+ under Set-StrictMode -Version Latest.

    6 Generic Forensic Cleanup Modules:
      1. Generic DLL-sideloading trap detector (Documents/Downloads/Desktop + matching archives)
      2. Plaintext secret/API token script scanner (Downloads/Desktop top-level <= 512 KB)
      3. Portable remote-access binary cleanup (AnyDesk*.exe in Downloads/Desktop/TEMP)
      4. Safe %TEMP% artifact cleanup (orphan DLLs, temp JS, unsigned old root EXE/DLL)
      5. Chromium Developer Mode & unpacked (location=4) extension audit + guided fix
      6. Windows Defender Quick/Full Scan + Malwarebytes reminder + receipt & rotation guide
#>

param(
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$Script:Version = "3.3.0"
$Script:Stamp = [DateTime]::Now.ToString("yyyyMMdd_HHmmss")
$Script:Findings = New-Object System.Collections.Generic.List[object]
$Script:FindingKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$Script:FlaggedTrapDirs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$Script:FlaggedTrapDllNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$Script:AnyDeskTraceItems = New-Object System.Collections.Generic.List[object]
$Script:BrowserFindings = New-Object System.Collections.Generic.List[object]
$Script:SecretAlertCount = 0
$Script:ActionResults = New-Object System.Collections.Generic.List[object]
$Script:DefenderStatus = "Not run"
$Script:RecycleBinStatus = "Not emptied"
$Script:QuarantineRoot = ""
$Script:ModeChosen = "PreviewOnly"

$Script:DisableExts = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
@(".exe", ".dll", ".pyd", ".sys", ".scr", ".com", ".msi", ".msp", ".hta", ".vbs", ".vbe", ".js", ".jse", ".ts", ".wsf", ".wsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".pyw", ".zip", ".env", ".json", ".txt") | ForEach-Object {
    [void]$Script:DisableExts.Add($_)
}

$Script:ExecExts = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
@(".exe", ".dll", ".pyd", ".sys", ".scr", ".com", ".msi", ".msp", ".hta", ".vbs", ".vbe", ".js", ".jse", ".ts", ".wsf", ".wsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".pyw") | ForEach-Object {
    [void]$Script:ExecExts.Add($_)
}

function Get-SafeProp {
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    try {
        $prop = $Obj.PSObject.Properties[$Name]
        if ($null -ne $prop -and $null -ne $prop.Value) { return $prop.Value }
    } catch {}
    return $Default
}

function Test-IsReparsePoint {
    param($Item)
    if ($null -eq $Item) { return $false }
    try {
        $attrs = $Item.Attributes
        return (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    } catch {
        return $false
    }
}

function Test-IsAdmin {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Format-ByteSize {
    param([long]$Bytes)
    if ($Bytes -lt 1024) { return ("{0} B" -f $Bytes) }
    if ($Bytes -lt 1048576) { return ("{0:N1} KB" -f ($Bytes / 1024.0)) }
    if ($Bytes -lt 1073741824) { return ("{0:N2} MB" -f ($Bytes / 1048576.0)) }
    return ("{0:N2} GB" -f ($Bytes / 1073741824.0))
}

function Get-SafeFileSha256 {
    param([string]$FilePath, [long]$MaxBytes = 104857600)
    if ([string]::IsNullOrWhiteSpace($FilePath)) { return "" }
    $fs = $null
    $sha = $null
    try {
        $fi = Get-Item -LiteralPath $FilePath -Force -ErrorAction Stop
        if ($fi.PSIsContainer -or (Test-IsReparsePoint $fi)) { return "" }
        if ($fi.Length -gt $MaxBytes) { return "SKIPPED_OVER_100MB" }
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $buf = New-Object byte[] 65536
        while ($true) {
            $read = $fs.Read($buf, 0, $buf.Length)
            if ($read -le 0) { break }
            $null = $sha.TransformBlock($buf, 0, $read, $buf, 0)
        }
        $empty = New-Object byte[] 0
        $null = $sha.TransformFinalBlock($empty, 0, 0)
        $hashBytes = $sha.Hash
        $sb = New-Object System.Text.StringBuilder
        for ($i = 0; $i -lt $hashBytes.Length; $i++) {
            [void]$sb.Append($hashBytes[$i].ToString("x2"))
        }
        return $sb.ToString()
    } catch {
        return "UNREADABLE"
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

function Get-FolderStats {
    param([string]$FolderPath, [int]$MaxItems = 2000)
    $bytes = [long]0
    $files = 0
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($FolderPath)
    $seen = 0
    while ($queue.Count -gt 0 -and $seen -lt $MaxItems) {
        $dir = $queue.Dequeue()
        $children = @()
        try {
            $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)
        } catch {
            continue
        }
        foreach ($c in $children) {
            if ($null -eq $c) { continue }
            if (Test-IsReparsePoint $c) { continue }
            $seen++
            if ($c.PSIsContainer) {
                $queue.Enqueue($c.FullName)
            } else {
                $files++
                try { $bytes += [long]$c.Length } catch {}
            }
            if ($seen -ge $MaxItems) { break }
        }
    }
    return [PSCustomObject]@{
        FileCount = $files
        TotalBytes = $bytes
        Truncated = ($seen -ge $MaxItems)
    }
}

function Test-IsExcludedDirName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $true }
    $lower = $Name.ToLowerInvariant()
    $exact = @(".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "site-packages", "windowsapps", "__pycache__", "dist", "build", "target", "obj", "bin", ".cache", ".npm", ".cargo", ".gradle", ".vscode")
    if ($exact -contains $lower) { return $true }
    if ($lower.StartsWith("cleanroom_")) { return $true }
    if ($lower.StartsWith("python")) { return $true }
    return $false
}

function Test-IsInsideFlaggedTrapDir {
    param([string]$CandidatePath)
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) { return $false }
    $norm = $CandidatePath.TrimEnd('\').ToLowerInvariant()
    foreach ($trap in $Script:FlaggedTrapDirs) {
        $t = $trap.TrimEnd('\').ToLowerInvariant()
        if ($norm.StartsWith($t + "\")) { return $true }
    }
    return $false
}

function Test-IsSafeTargetPath {
    param([string]$TargetPath)
    if ([string]::IsNullOrWhiteSpace($TargetPath)) { return $false }
    try {
        $full = [System.IO.Path]::GetFullPath($TargetPath).TrimEnd('\')
        if ($full.Length -le 3) { return $false }
        $winDir = $env:SystemRoot
        if (-not [string]::IsNullOrWhiteSpace($winDir)) {
            $w = [System.IO.Path]::GetFullPath($winDir).TrimEnd('\')
            if ($full.Equals($w, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
            if ($full.StartsWith($w + "\", [System.StringComparison]::OrdinalIgnoreCase)) {
                $winTemp = [System.IO.Path]::Combine($w, "Temp")
                if (-not $full.StartsWith($winTemp + "\", [System.StringComparison]::OrdinalIgnoreCase)) {
                    return $false
                }
            }
        }
        $pfDirs = @($env:ProgramFiles, ${env:ProgramFiles(x86)})
        foreach ($pf in $pfDirs) {
            if ([string]::IsNullOrWhiteSpace($pf)) { continue }
            $p = [System.IO.Path]::GetFullPath($pf).TrimEnd('\')
            if ($full.Equals($p, [System.StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($p + "\", [System.StringComparison]::OrdinalIgnoreCase)) {
                return $false
            }
        }
        $usersRoot = Split-Path -Parent $env:USERPROFILE
        if (-not [string]::IsNullOrWhiteSpace($usersRoot)) {
            $ur = [System.IO.Path]::GetFullPath($usersRoot).TrimEnd('\')
            if ($full.Equals($ur, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
            $parent = [System.IO.Path]::GetDirectoryName($full)
            if ($null -ne $parent -and $parent.TrimEnd('\').Equals($ur, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $false
            }
            $leaf = Split-Path -Leaf $full
            $grand = if ($null -ne $parent) { [System.IO.Path]::GetDirectoryName($parent) } else { "" }
            if (-not [string]::IsNullOrWhiteSpace($grand) -and $grand.TrimEnd('\').Equals($ur, [System.StringComparison]::OrdinalIgnoreCase)) {
                if (@("Documents", "Downloads", "Desktop", "AppData", "Pictures", "Videos", "Music") -contains $leaf) {
                    return $false
                }
            }
        }
        return $true
    } catch {
        return $false
    }
}

function Get-ReadableUserProfiles {
    $profiles = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $skip = @("all users", "default user", "default", "public")

    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE) -and (Test-Path -LiteralPath $env:USERPROFILE)) {
        $norm = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
        if ($seen.Add($norm)) { [void]$profiles.Add($norm) }
    }

    try {
        $usersRoot = Split-Path -Parent $env:USERPROFILE
        if (-not [string]::IsNullOrWhiteSpace($usersRoot) -and (Test-Path -LiteralPath $usersRoot)) {
            $dirs = @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue)
            foreach ($d in $dirs) {
                if ($null -eq $d -or (Test-IsReparsePoint $d)) { continue }
                if ($skip -contains $d.Name.ToLowerInvariant()) { continue }
                try {
                    $null = @(Get-ChildItem -LiteralPath $d.FullName -Force -ErrorAction Stop | Select-Object -First 1)
                    $norm = [System.IO.Path]::GetFullPath($d.FullName).TrimEnd('\')
                    if ($seen.Add($norm)) { [void]$profiles.Add($norm) }
                } catch {}
            }
        }
    } catch {}
    return $profiles.ToArray()
}

function Get-TempRoots {
    param([string[]]$Profiles)
    $roots = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) { [void]$candidates.Add($env:TEMP) }
    if (-not [string]::IsNullOrWhiteSpace($env:TMP)) { [void]$candidates.Add($env:TMP) }
    foreach ($p in @($Profiles)) {
        [void]$candidates.Add([System.IO.Path]::Combine($p, "AppData\Local\Temp"))
    }
    foreach ($c in $candidates) {
        try {
            if (-not (Test-Path -LiteralPath $c)) { continue }
            $di = Get-Item -LiteralPath $c -Force -ErrorAction Stop
            if (-not $di.PSIsContainer -or (Test-IsReparsePoint $di)) { continue }
            $norm = [System.IO.Path]::GetFullPath($di.FullName).TrimEnd('\')
            if ($seen.Add($norm)) { [void]$roots.Add($norm) }
        } catch {}
    }
    return $roots.ToArray()
}

function Add-Finding {
    param(
        [string]$Category,
        [string]$ModuleName,
        [string]$Path,
        [string]$ItemType,
        [long]$SizeBytes,
        [string]$Reason,
        [string]$HashSummary = "",
        [string]$Advice = ""
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (-not (Test-IsSafeTargetPath $Path)) { return $false }
    $norm = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if (-not $Script:FindingKeys.Add($norm)) { return $false }
    $entry = [PSCustomObject]@{
        Category = $Category
        ModuleName = $ModuleName
        Path = $norm
        ItemType = $ItemType
        SizeBytes = $SizeBytes
        Reason = $Reason
        HashSummary = $HashSummary
        Advice = $Advice
    }
    [void]$Script:Findings.Add($entry)
    return $true
}

function Get-ZipEntryNamesReadOnly {
    param([string]$ZipPath, [int]$MaxEntries = 5000)
    $names = New-Object System.Collections.Generic.List[string]
    $fs = $null
    try {
        $fi = Get-Item -LiteralPath $ZipPath -Force -ErrorAction Stop
        if ($fi.PSIsContainer -or (Test-IsReparsePoint $fi)) { return @() }
        if ($fi.Length -lt 22 -or $fi.Length -gt 268435456) { return @() }

        $fs = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $tailSize = [int][Math]::Min([long]65557, $fs.Length)
        $tailOffset = $fs.Length - $tailSize
        $null = $fs.Seek($tailOffset, [System.IO.SeekOrigin]::Begin)
        $tail = New-Object byte[] $tailSize
        $got = $fs.Read($tail, 0, $tailSize)
        if ($got -lt 22) { return @() }

        $eocdPos = -1
        for ($i = $got - 22; $i -ge 0; $i--) {
            if ($tail[$i] -eq 0x50 -and $tail[$i + 1] -eq 0x4B -and $tail[$i + 2] -eq 0x05 -and $tail[$i + 3] -eq 0x06) {
                $cmtLen = [System.BitConverter]::ToUInt16($tail, $i + 20)
                if (($i + 22 + $cmtLen) -eq $got) {
                    $eocdPos = $i
                    break
                }
            }
        }
        if ($eocdPos -lt 0) { return @() }

        $totalEntries = [int][System.BitConverter]::ToUInt16($tail, $eocdPos + 10)
        $cdSize = [long][System.BitConverter]::ToUInt32($tail, $eocdPos + 12)
        $cdOffset = [long][System.BitConverter]::ToUInt32($tail, $eocdPos + 16)
        if ($cdOffset -eq 4294967295 -or $cdSize -eq 4294967295) { return @() }
        if ($cdSize -le 0 -or $cdSize -gt 16777216) { return @() }
        if (($cdOffset + $cdSize) -gt $fs.Length) { return @() }

        $null = $fs.Seek($cdOffset, [System.IO.SeekOrigin]::Begin)
        $cdBuf = New-Object byte[] ([int]$cdSize)
        $cdRead = 0
        while ($cdRead -lt [int]$cdSize) {
            $chunk = $fs.Read($cdBuf, $cdRead, ([int]$cdSize - $cdRead))
            if ($chunk -le 0) { break }
            $cdRead += $chunk
        }
        if ($cdRead -lt 46) { return @() }

        $pos = 0
        $count = 0
        while (($pos + 46) -le $cdRead -and $count -lt $MaxEntries -and $count -lt $totalEntries) {
            if ($cdBuf[$pos] -ne 0x50 -or $cdBuf[$pos + 1] -ne 0x4B -or $cdBuf[$pos + 2] -ne 0x01 -or $cdBuf[$pos + 3] -ne 0x02) {
                break
            }
            $fnLen = [int][System.BitConverter]::ToUInt16($cdBuf, $pos + 28)
            $exLen = [int][System.BitConverter]::ToUInt16($cdBuf, $pos + 30)
            $cmLen = [int][System.BitConverter]::ToUInt16($cdBuf, $pos + 32)
            if (($pos + 46 + $fnLen) -gt $cdRead) { break }
            if ($fnLen -gt 0) {
                $entryName = [System.Text.Encoding]::UTF8.GetString($cdBuf, $pos + 46, $fnLen)
                [void]$names.Add($entryName)
            }
            $pos += (46 + $fnLen + $exLen + $cmLen)
            $count++
        }
        return $names.ToArray()
    } catch {
        return @()
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

function Test-IsSideloadDllCandidate {
    param([string]$FileName)
    if ([string]::IsNullOrWhiteSpace($FileName)) { return $false }
    $lower = $FileName.ToLowerInvariant()
    return ($lower -match '^(python3\d*|version|winmm|d3d9|vcruntime\d*(?:_\d+)?)\.dll$')
}

function Get-AlphaStem {
    param([string]$FileName)
    if ([string]::IsNullOrWhiteSpace($FileName)) { return "" }
    $base = [System.IO.Path]::GetFileNameWithoutExtension($FileName.Trim()).ToLowerInvariant()
    return ($base -replace '[^a-z]+', '')
}

function Get-SideloadDllReason {
    param([string]$DllPath)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $DllPath -ErrorAction Stop
        $status = [string](Get-SafeProp $sig "Status" "UnknownError")
        if ($status -eq "HashMismatch") {
            return "Authenticode HashMismatch"
        }
        if ($status -eq "NotSigned") {
            $leaf = Split-Path -Leaf $DllPath
            $leafLower = $leaf.ToLowerInvariant()
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($DllPath)
            $orig = ([string](Get-SafeProp $vi "OriginalFilename" "")).Trim()
            if (-not [string]::IsNullOrWhiteSpace($orig)) {
                $origLeaf = (Split-Path -Leaf $orig).Trim()
                $origLower = $origLeaf.ToLowerInvariant()
                if ($origLower -ne $leafLower -and ($origLower.EndsWith(".dll") -or $origLower.EndsWith(".exe"))) {
                    $aFile = Get-AlphaStem $leafLower
                    $aOrig = Get-AlphaStem $origLower
                    if (-not [string]::IsNullOrWhiteSpace($aOrig) -and $aOrig -ne $aFile) {
                        return ("NotSigned + OriginalFilename mismatch (" + $origLeaf + ")")
                    }
                }
            }
        }
    } catch {}
    return ""
}

function Invoke-Module1SideloadScan {
    param([string[]]$Profiles)
    Write-Host "[1/6] Scanning for generic DLL-sideloading traps..." -ForegroundColor Cyan
    $candidateFolders = New-Object System.Collections.Generic.List[string]
    $seenFolders = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($p in @($Profiles)) {
        foreach ($sub in @("Documents", "Downloads", "Desktop")) {
            $root = [System.IO.Path]::Combine($p, $sub)
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $d1List = @()
            try {
                $d1List = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)
            } catch { continue }
            foreach ($d1 in $d1List) {
                if ($null -eq $d1 -or (Test-IsReparsePoint $d1)) { continue }
                if (Test-IsExcludedDirName $d1.Name) { continue }
                if ($seenFolders.Add($d1.FullName)) { [void]$candidateFolders.Add($d1.FullName) }
                $d2List = @()
                try {
                    $d2List = @(Get-ChildItem -LiteralPath $d1.FullName -Directory -Force -ErrorAction SilentlyContinue)
                } catch { continue }
                foreach ($d2 in $d2List) {
                    if ($null -eq $d2 -or (Test-IsReparsePoint $d2)) { continue }
                    if (Test-IsExcludedDirName $d2.Name) { continue }
                    if ($seenFolders.Add($d2.FullName)) { [void]$candidateFolders.Add($d2.FullName) }
                }
            }
        }
    }

    foreach ($folder in $candidateFolders) {
        if (Test-IsInsideFlaggedTrapDir $folder) { continue }
        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction SilentlyContinue)
        } catch { continue }
        if ($files.Count -lt 2) { continue }

        $exeFiles = @($files | Where-Object { -not (Test-IsReparsePoint $_) -and $_.Extension.Equals(".exe", [System.StringComparison]::OrdinalIgnoreCase) })
        if ($exeFiles.Count -eq 0) { continue }

        $dllHits = New-Object System.Collections.Generic.List[object]
        foreach ($f in $files) {
            if (Test-IsReparsePoint $f) { continue }
            if (-not (Test-IsSideloadDllCandidate $f.Name)) { continue }
            $reason = Get-SideloadDllReason $f.FullName
            if (-not [string]::IsNullOrWhiteSpace($reason)) {
                [void]$dllHits.Add([PSCustomObject]@{
                    Name = $f.Name
                    FullName = $f.FullName
                    Reason = $reason
                })
            }
        }

        if ($dllHits.Count -gt 0) {
            $stats = Get-FolderStats $folder
            $hashLines = New-Object System.Collections.Generic.List[string]
            foreach ($dh in $dllHits) {
                $h = Get-SafeFileSha256 $dh.FullName
                [void]$hashLines.Add(($dh.Name + "=" + $h))
                [void]$Script:FlaggedTrapDllNames.Add($dh.Name.ToLowerInvariant())
            }
            $exeSample = @($exeFiles | Select-Object -First 3)
            foreach ($ef in $exeSample) {
                $eh = Get-SafeFileSha256 $ef.FullName
                [void]$hashLines.Add(($ef.Name + "=" + $eh))
            }
            $reasonText = ($dllHits[0].Name + " [" + $dllHits[0].Reason + "] + " + $exeFiles.Count + " EXE in folder (" + $stats.FileCount + " files)")
            if (Add-Finding -Category "DLL_SIDELOAD_TRAP" -ModuleName "Module 1: DLL Sideloading Trap" -Path $folder -ItemType "Folder" -SizeBytes $stats.TotalBytes -Reason $reasonText -HashSummary ($hashLines -join "; ")) {
                [void]$Script:FlaggedTrapDirs.Add($folder.TrimEnd('\'))
            }
        }
    }

    # Check read-only ZIP Central Directory metadata for matching trap archives
    $zipCandidates = New-Object System.Collections.Generic.List[object]
    foreach ($p in @($Profiles)) {
        foreach ($sub in @("Downloads", "Documents", "Desktop")) {
            $root = [System.IO.Path]::Combine($p, $sub)
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $topZips = @()
            try {
                $topZips = @(Get-ChildItem -LiteralPath $root -File -Filter "*.zip" -Force -ErrorAction SilentlyContinue)
            } catch {}
            foreach ($z in $topZips) {
                if ($null -eq $z -or (Test-IsReparsePoint $z)) { continue }
                if ($z.Name.ToLowerInvariant().StartsWith("cleanroom_")) { continue }
                [void]$zipCandidates.Add($z)
            }
            $subDirs = @()
            try {
                $subDirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)
            } catch {}
            foreach ($sd in $subDirs) {
                if ($null -eq $sd -or (Test-IsReparsePoint $sd) -or (Test-IsExcludedDirName $sd.Name)) { continue }
                if (Test-IsInsideFlaggedTrapDir $sd.FullName) { continue }
                $subZips = @()
                try {
                    $subZips = @(Get-ChildItem -LiteralPath $sd.FullName -File -Filter "*.zip" -Force -ErrorAction SilentlyContinue)
                } catch {}
                foreach ($z in $subZips) {
                    if ($null -eq $z -or (Test-IsReparsePoint $z)) { continue }
                    if ($z.Name.ToLowerInvariant().StartsWith("cleanroom_")) { continue }
                    [void]$zipCandidates.Add($z)
                }
            }
        }
    }

    foreach ($zip in $zipCandidates) {
        if (Test-IsInsideFlaggedTrapDir $zip.FullName) { continue }
        $isSetupNamed = ($zip.Name -match '^(setup|install).*\.zip$')
        if (-not $isSetupNamed -and $Script:FlaggedTrapDllNames.Count -eq 0) { continue }

        $entries = @(Get-ZipEntryNamesReadOnly $zip.FullName)
        if ($entries.Count -eq 0) { continue }

        $hasExe = $false
        $matchedTrapDll = ""
        $matchedSideloadDll = ""
        foreach ($en in $entries) {
            if ([string]::IsNullOrWhiteSpace($en) -or $en.EndsWith("/") -or $en.EndsWith("\")) { continue }
            $leaf = Split-Path -Leaf ($en -replace '/', '\')
            if ([string]::IsNullOrWhiteSpace($leaf)) { continue }
            $ll = $leaf.ToLowerInvariant()
            if ($ll.EndsWith(".exe")) { $hasExe = $true }
            if ($Script:FlaggedTrapDllNames.Contains($ll)) { $matchedTrapDll = $leaf }
            if ((Test-IsSideloadDllCandidate $leaf) -and [string]::IsNullOrWhiteSpace($matchedSideloadDll)) {
                $matchedSideloadDll = $leaf
            }
        }

        $zipReason = ""
        if ($hasExe -and -not [string]::IsNullOrWhiteSpace($matchedTrapDll)) {
            $zipReason = ("Archive contains EXE + flagged trap DLL (" + $matchedTrapDll + ")")
        } elseif ($isSetupNamed -and $hasExe -and -not [string]::IsNullOrWhiteSpace($matchedSideloadDll)) {
            $zipReason = ("Setup/Install archive contains EXE + sideload-target DLL (" + $matchedSideloadDll + ")")
        }
        if (-not [string]::IsNullOrWhiteSpace($zipReason)) {
            $zh = Get-SafeFileSha256 $zip.FullName
            [void](Add-Finding -Category "DLL_SIDELOAD_TRAP" -ModuleName "Module 1: DLL Sideloading Trap Archive" -Path $zip.FullName -ItemType "File" -SizeBytes ([long]$zip.Length) -Reason $zipReason -HashSummary ($zip.Name + "=" + $zh))
        }
    }
}

function Invoke-Module2SecretScan {
    param([string[]]$Profiles)
    Write-Host "[2/6] Scanning Downloads/Desktop for plaintext API secret scripts..." -ForegroundColor Cyan
    $allowedExts = @(".js", ".ts", ".py", ".env", ".txt", ".ps1", ".json")
    $patterns = @(
        @{ Label = "Shopify Admin/Secret Token"; Regex = '\bshp(at|ss|ca|pa)_[A-Fa-f0-9]{24,}\b' },
        @{ Label = "Stripe Live Key"; Regex = '\bsk_live_[A-Za-z0-9]{20,}\b' },
        @{ Label = "GitHub Token"; Regex = '\bgh[pousr]_[A-Za-z0-9]{30,}\b' },
        @{ Label = "AWS Access Key ID"; Regex = '\bAKIA[0-9A-Z]{16}\b' }
    )

    foreach ($p in @($Profiles)) {
        foreach ($sub in @("Downloads", "Desktop")) {
            $root = [System.IO.Path]::Combine($p, $sub)
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $files = @()
            try {
                $files = @(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction SilentlyContinue)
            } catch { continue }

            foreach ($f in $files) {
                if ($null -eq $f -or (Test-IsReparsePoint $f)) { continue }
                if (Test-IsInsideFlaggedTrapDir $f.FullName) { continue }
                $nameLower = $f.Name.ToLowerInvariant()
                if ($nameLower.StartsWith("cleanroom_") -or $nameLower -eq "cleanup_receipt.txt") { continue }
                if ($f.Length -le 0 -or $f.Length -gt 524288) { continue }
                $ext = [System.IO.Path]::GetExtension($f.Name).ToLowerInvariant()
                if ($allowedExts -notcontains $ext -and $nameLower -ne ".env") { continue }

                $fs = $null
                $content = $null
                $matchedLabels = New-Object System.Collections.Generic.List[string]
                try {
                    $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                    $maxRead = [int][Math]::Min([long]524288, $fs.Length)
                    $buf = New-Object byte[] $maxRead
                    $totalRead = 0
                    while ($totalRead -lt $maxRead) {
                        $got = $fs.Read($buf, $totalRead, ($maxRead - $totalRead))
                        if ($got -le 0) { break }
                        $totalRead += $got
                    }
                    if ($totalRead -gt 0) {
                        $content = [System.Text.Encoding]::UTF8.GetString($buf, 0, $totalRead)
                        foreach ($pat in $patterns) {
                            if ($content -cmatch $pat.Regex) {
                                [void]$matchedLabels.Add([string]$pat.Label)
                            }
                        }
                    }
                } catch {} finally {
                    $content = $null
                    if ($null -ne $fs) { $fs.Dispose() }
                }

                if ($matchedLabels.Count -gt 0) {
                    $Script:SecretAlertCount++
                    $fh = Get-SafeFileSha256 $f.FullName
                    $labelText = ($matchedLabels -join ", ")
                    [void](Add-Finding -Category "PLAINTEXT_SECRET_SCRIPT" -ModuleName "Module 2: Plaintext Secret Script" -Path $f.FullName -ItemType "File" -SizeBytes ([long]$f.Length) -Reason ("Detected secret type(s): " + $labelText + " [VALUE REDACTED]") -HashSummary ($f.Name + "=" + $fh) -Advice "Rotate/revoke these tokens in your provider dashboard BEFORE/AFTER removing the files!")
                }
            }
        }
    }
}

function Invoke-Module3AnyDeskScan {
    param([string[]]$Profiles, [string[]]$TempRoots)
    Write-Host "[3/6] Scanning for portable AnyDesk binaries..." -ForegroundColor Cyan
    $scanRoots = New-Object System.Collections.Generic.List[string]
    $seenRoots = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($p in @($Profiles)) {
        foreach ($sub in @("Downloads", "Desktop")) {
            $r = [System.IO.Path]::Combine($p, $sub)
            if ((Test-Path -LiteralPath $r) -and $seenRoots.Add($r.ToLowerInvariant())) {
                [void]$scanRoots.Add($r)
            }
        }
        $roamingAny = [System.IO.Path]::Combine($p, "AppData\Roaming\AnyDesk")
        $traceFile = [System.IO.Path]::Combine($roamingAny, "connection_trace.txt")
        if (Test-Path -LiteralPath $traceFile) {
            try {
                $ti = Get-Item -LiteralPath $traceFile -Force -ErrorAction Stop
                if (-not $ti.PSIsContainer -and -not (Test-IsReparsePoint $ti)) {
                    [void]$Script:AnyDeskTraceItems.Add([PSCustomObject]@{
                        Path = $ti.FullName
                        ItemType = "File"
                        SizeBytes = [long]$ti.Length
                        Label = "AnyDesk connection_trace.txt"
                    })
                }
            } catch {}
        }
    }
    foreach ($tr in @($TempRoots)) {
        if ($seenRoots.Add($tr.ToLowerInvariant())) { [void]$scanRoots.Add($tr) }
    }

    foreach ($root in $scanRoots) {
        $topFiles = @()
        try {
            $topFiles = @(Get-ChildItem -LiteralPath $root -File -Filter "AnyDesk*.exe" -Force -ErrorAction SilentlyContinue)
        } catch {}
        foreach ($f in $topFiles) {
            if ($null -eq $f -or (Test-IsReparsePoint $f)) { continue }
            if (Test-IsInsideFlaggedTrapDir $f.FullName) { continue }
            $fh = Get-SafeFileSha256 $f.FullName
            [void](Add-Finding -Category "PORTABLE_ANYDESK" -ModuleName "Module 3: Portable AnyDesk Binary" -Path $f.FullName -ItemType "File" -SizeBytes ([long]$f.Length) -Reason "Portable remote-access executable outside Program Files" -HashSummary ($f.Name + "=" + $fh))
        }
        $subDirs = @()
        try {
            $subDirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)
        } catch {}
        foreach ($sd in $subDirs) {
            if ($null -eq $sd -or (Test-IsReparsePoint $sd) -or (Test-IsExcludedDirName $sd.Name)) { continue }
            if (Test-IsInsideFlaggedTrapDir $sd.FullName) { continue }
            $subFiles = @()
            try {
                $subFiles = @(Get-ChildItem -LiteralPath $sd.FullName -File -Filter "AnyDesk*.exe" -Force -ErrorAction SilentlyContinue)
            } catch {}
            foreach ($f in $subFiles) {
                if ($null -eq $f -or (Test-IsReparsePoint $f)) { continue }
                if (Test-IsInsideFlaggedTrapDir $f.FullName) { continue }
                $fh = Get-SafeFileSha256 $f.FullName
                [void](Add-Finding -Category "PORTABLE_ANYDESK" -ModuleName "Module 3: Portable AnyDesk Binary" -Path $f.FullName -ItemType "File" -SizeBytes ([long]$f.Length) -Reason "Portable remote-access executable outside Program Files" -HashSummary ($f.Name + "=" + $fh))
            }
        }
    }
}

function Invoke-Module4TempScan {
    param([string[]]$TempRoots)
    Write-Host "[4/6] Scanning %TEMP% for orphan DLLs, temp JS, and old unsigned binaries..." -ForegroundColor Cyan
    $cutoffUtc = [DateTime]::UtcNow.AddHours(-1)
    $currentExe = ""
    try {
        $proc = [System.Diagnostics.Process]::GetCurrentProcess()
        if ($null -ne $proc -and $null -ne $proc.MainModule) {
            $currentExe = [System.IO.Path]::GetFullPath($proc.MainModule.FileName).ToLowerInvariant()
        }
    } catch {}

    foreach ($root in @($TempRoots)) {
        $topFiles = @()
        try {
            $topFiles = @(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction SilentlyContinue)
        } catch { continue }

        foreach ($f in $topFiles) {
            if ($null -eq $f -or (Test-IsReparsePoint $f)) { continue }
            if (Test-IsInsideFlaggedTrapDir $f.FullName) { continue }
            $lower = $f.Name.ToLowerInvariant()
            if ($lower.StartsWith("cleanroom_")) { continue }
            if (-not [string]::IsNullOrWhiteSpace($currentExe) -and $f.FullName.ToLowerInvariant() -eq $currentExe) { continue }

            $reason = ""
            if ($lower -eq "gcapi.dll") {
                $reason = "Known orphan temp DLL (gcapi.dll)"
            } elseif ($lower.EndsWith(".tmp.js")) {
                $reason = "Orphan temporary JavaScript artifact (*.tmp.js)"
            } elseif (($lower.EndsWith(".exe") -or $lower.EndsWith(".dll")) -and $f.LastWriteTimeUtc -lt $cutoffUtc) {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop
                    $sigStatus = [string](Get-SafeProp $sig "Status" "UnknownError")
                    if ($sigStatus -ne "Valid") {
                        $reason = ("Unsigned/untrusted root %TEMP% binary older than 1 hour (" + $sigStatus + ")")
                    }
                } catch {}
            }

            if (-not [string]::IsNullOrWhiteSpace($reason)) {
                $fh = Get-SafeFileSha256 $f.FullName
                [void](Add-Finding -Category "TEMP_ARTIFACT" -ModuleName "Module 4: Safe %TEMP% Artifact" -Path $f.FullName -ItemType "File" -SizeBytes ([long]$f.Length) -Reason $reason -HashSummary ($f.Name + "=" + $fh))
            }
        }

        $subDirs = @()
        try {
            $subDirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)
        } catch {}
        foreach ($sd in $subDirs) {
            if ($null -eq $sd -or (Test-IsReparsePoint $sd)) { continue }
            if ($sd.Name.ToLowerInvariant().StartsWith("cleanroom_")) { continue }
            $subFiles = @()
            try {
                $subFiles = @(Get-ChildItem -LiteralPath $sd.FullName -File -Force -ErrorAction SilentlyContinue)
            } catch {}
            foreach ($f in $subFiles) {
                if ($null -eq $f -or (Test-IsReparsePoint $f)) { continue }
                if (Test-IsInsideFlaggedTrapDir $f.FullName) { continue }
                $lower = $f.Name.ToLowerInvariant()
                $reason = ""
                if ($lower -eq "gcapi.dll") {
                    $reason = "Known orphan temp DLL (gcapi.dll)"
                } elseif ($lower.EndsWith(".tmp.js")) {
                    $reason = "Orphan temporary JavaScript artifact (*.tmp.js)"
                }
                if (-not [string]::IsNullOrWhiteSpace($reason)) {
                    $fh = Get-SafeFileSha256 $f.FullName
                    [void](Add-Finding -Category "TEMP_ARTIFACT" -ModuleName "Module 4: Safe %TEMP% Artifact" -Path $f.FullName -ItemType "File" -SizeBytes ([long]$f.Length) -Reason $reason -HashSummary ($f.Name + "=" + $fh))
                }
            }
        }
    }
}

function Invoke-Module5BrowserAudit {
    param([string[]]$Profiles)
    Write-Host "[5/6] Auditing Chrome/Edge/Brave Developer Mode & unpacked extensions (read-only)..." -ForegroundColor Cyan
    $browsers = @(
        @{ Name = "Chrome"; Rel = "AppData\Local\Google\Chrome\User Data"; Url = "chrome://extensions"; ExeName = "chrome.exe" },
        @{ Name = "Edge"; Rel = "AppData\Local\Microsoft\Edge\User Data"; Url = "edge://extensions"; ExeName = "msedge.exe" },
        @{ Name = "Brave"; Rel = "AppData\Local\BraveSoftware\Brave-Browser\User Data"; Url = "brave://extensions"; ExeName = "brave.exe" }
    )

    foreach ($p in @($Profiles)) {
        foreach ($b in $browsers) {
            $userData = [System.IO.Path]::Combine($p, $b.Rel)
            if (-not (Test-Path -LiteralPath $userData)) { continue }
            $profDirs = @()
            try {
                $profDirs = @(Get-ChildItem -LiteralPath $userData -Directory -Force -ErrorAction SilentlyContinue | Where-Object {
                    -not (Test-IsReparsePoint $_) -and ($_.Name -eq "Default" -or $_.Name -eq "Guest Profile" -or $_.Name -like "Profile *")
                })
            } catch { continue }

            foreach ($pd in $profDirs) {
                # Read-only Preferences ONLY. NEVER read or edit Secure Preferences.
                $prefPath = [System.IO.Path]::Combine($pd.FullName, "Preferences")
                if (-not (Test-Path -LiteralPath $prefPath)) { continue }
                $fs = $null
                $sr = $null
                $raw = $null
                try {
                    $fi = Get-Item -LiteralPath $prefPath -Force -ErrorAction Stop
                    if ($fi.PSIsContainer -or (Test-IsReparsePoint $fi) -or $fi.Length -gt 16777216) { continue }
                    $fs = [System.IO.File]::Open($prefPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                    $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
                    $raw = $sr.ReadToEnd()
                } catch { continue } finally {
                    if ($null -ne $sr) { $sr.Dispose() }
                    if ($null -ne $fs) { $fs.Dispose() }
                }
                if ([string]::IsNullOrWhiteSpace($raw)) { continue }

                $json = $null
                try { $json = $raw | ConvertFrom-Json -ErrorAction Stop } catch { continue }
                $extRoot = Get-SafeProp $json "extensions" $null
                if ($null -eq $extRoot) { continue }

                $uiObj = Get-SafeProp $extRoot "ui" $null
                $devMode = [bool](Get-SafeProp $uiObj "developer_mode" $false)
                $unpacked = New-Object System.Collections.Generic.List[object]

                $settings = Get-SafeProp $extRoot "settings" $null
                if ($null -ne $settings) {
                    foreach ($prop in $settings.PSObject.Properties) {
                        $val = $prop.Value
                        $loc = Get-SafeProp $val "location" -1
                        if ($loc -eq 4) {
                            $manifest = Get-SafeProp $val "manifest" $null
                            $extName = [string](Get-SafeProp $manifest "name" $prop.Name)
                            if ([string]::IsNullOrWhiteSpace($extName)) { $extName = [string]$prop.Name }
                            $extPath = [string](Get-SafeProp $val "path" "(path not recorded)")
                            [void]$unpacked.Add([PSCustomObject]@{
                                Id = [string]$prop.Name
                                Name = $extName
                                Path = $extPath
                            })
                        }
                    }
                }

                if ($devMode -or $unpacked.Count -gt 0) {
                    [void]$Script:BrowserFindings.Add([PSCustomObject]@{
                        Browser = [string]$b.Name
                        Url = [string]$b.Url
                        ExeName = [string]$b.ExeName
                        ProfileDir = $pd.Name
                        ProfilePath = $pd.FullName
                        DeveloperMode = $devMode
                        Unpacked = $unpacked.ToArray()
                    })
                }
            }
        }
    }
}

function Find-BrowserExecutable {
    param([string]$BrowserName, [string]$ExeName)
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
        if (-not [string]::IsNullOrWhiteSpace($r)) { [void]$roots.Add($r) }
    }
    $relPath = ""
    if ($BrowserName -eq "Chrome") {
        $relPath = "Google\Chrome\Application\chrome.exe"
    } elseif ($BrowserName -eq "Edge") {
        $relPath = "Microsoft\Edge\Application\msedge.exe"
    } elseif ($BrowserName -eq "Brave") {
        $relPath = "BraveSoftware\Brave-Browser\Application\brave.exe"
    }
    if (-not [string]::IsNullOrWhiteSpace($relPath)) {
        foreach ($r in $roots) {
            $c = [System.IO.Path]::Combine($r, $relPath)
            if (Test-Path -LiteralPath $c) { return $c }
        }
    }
    $cmd = Get-Command $ExeName -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }
    return ""
}

function Disable-FolderContents {
    param([string]$DirPath)
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($DirPath)
    while ($queue.Count -gt 0) {
        $cur = $queue.Dequeue()
        $children = @()
        try {
            $children = @(Get-ChildItem -LiteralPath $cur -Force -ErrorAction SilentlyContinue)
        } catch { continue }
        foreach ($c in $children) {
            if ($null -eq $c -or (Test-IsReparsePoint $c)) { continue }
            if ($c.PSIsContainer) {
                $queue.Enqueue($c.FullName)
            } else {
                $ext = [System.IO.Path]::GetExtension($c.Name).ToLowerInvariant()
                if ($Script:ExecExts.Contains($ext) -and -not $c.Name.ToLowerInvariant().EndsWith(".disabled")) {
                    $newName = $c.Name + ".disabled"
                    try {
                        Rename-Item -LiteralPath $c.FullName -NewName $newName -Force -ErrorAction Stop
                    } catch {}
                }
            }
        }
    }
}

function Get-SafeSlugName {
    param([string]$Name)
    $clean = $Name -replace '[<>:"/\\|?*\x00-\x1F]', '_'
    if ($clean.Length -gt 80) { $clean = $clean.Substring(0, 80) }
    if ([string]::IsNullOrWhiteSpace($clean)) { $clean = "item" }
    return $clean
}

function Move-ItemToQuarantine {
    param($ItemObj, [string]$QuarantineRoot, [int]$Index)
    $catDir = [System.IO.Path]::Combine($QuarantineRoot, (Get-SafeSlugName $ItemObj.Category))
    try {
        if (-not (Test-Path -LiteralPath $catDir)) {
            $null = New-Item -ItemType Directory -Path $catDir -Force -ErrorAction Stop
        }
    } catch {
        return [PSCustomObject]@{ Status = "ERROR"; DestPath = ""; Error = $_.Exception.Message }
    }

    $leaf = Split-Path -Leaf $ItemObj.Path
    $safeLeaf = Get-SafeSlugName $leaf
    $destLeaf = ("{0:D3}_{1}" -f $Index, $safeLeaf)
    if ($ItemObj.ItemType -eq "Folder") {
        if (-not $destLeaf.ToLowerInvariant().EndsWith(".disabled")) {
            $destLeaf = $destLeaf + ".disabled"
        }
    } else {
        $ext = [System.IO.Path]::GetExtension($safeLeaf).ToLowerInvariant()
        if ($Script:DisableExts.Contains($ext) -and -not $destLeaf.ToLowerInvariant().EndsWith(".disabled")) {
            $destLeaf = $destLeaf + ".disabled"
        }
    }

    $destPath = [System.IO.Path]::Combine($catDir, $destLeaf)
    try {
        if (-not (Test-Path -LiteralPath $ItemObj.Path)) {
            return [PSCustomObject]@{ Status = "MISSING"; DestPath = ""; Error = "Item no longer exists" }
        }
        $srcItem = Get-Item -LiteralPath $ItemObj.Path -Force -ErrorAction Stop
        if (Test-IsReparsePoint $srcItem) {
            return [PSCustomObject]@{ Status = "SKIPPED"; DestPath = ""; Error = "Reparse point skipped for safety" }
        }
        Move-Item -LiteralPath $ItemObj.Path -Destination $destPath -Force -ErrorAction Stop
        if ($ItemObj.ItemType -eq "Folder") {
            Disable-FolderContents $destPath
        }
        return [PSCustomObject]@{ Status = "QUARANTINED"; DestPath = $destPath; Error = "" }
    } catch {
        try {
            if ($ItemObj.ItemType -eq "File") {
                Copy-Item -LiteralPath $ItemObj.Path -Destination $destPath -Force -ErrorAction Stop
                if (Test-Path -LiteralPath $destPath) {
                    Remove-Item -LiteralPath $ItemObj.Path -Force -ErrorAction Stop
                    return [PSCustomObject]@{ Status = "QUARANTINED"; DestPath = $destPath; Error = "" }
                }
            }
        } catch {}
        return [PSCustomObject]@{ Status = "FAILED"; DestPath = ""; Error = $_.Exception.Message }
    }
}

function Remove-ItemPermanently {
    param($ItemObj)
    if (-not (Test-IsSafeTargetPath $ItemObj.Path)) {
        return [PSCustomObject]@{ Status = "SKIPPED"; DestPath = ""; Error = "Safety guard rejected path" }
    }
    try {
        if (-not (Test-Path -LiteralPath $ItemObj.Path)) {
            return [PSCustomObject]@{ Status = "MISSING"; DestPath = ""; Error = "Item no longer exists" }
        }
        $srcItem = Get-Item -LiteralPath $ItemObj.Path -Force -ErrorAction Stop
        if (Test-IsReparsePoint $srcItem) {
            return [PSCustomObject]@{ Status = "SKIPPED"; DestPath = ""; Error = "Reparse point skipped for safety" }
        }
        if ($ItemObj.ItemType -eq "Folder") {
            Remove-Item -LiteralPath $ItemObj.Path -Recurse -Force -ErrorAction Stop
        } else {
            Remove-Item -LiteralPath $ItemObj.Path -Force -ErrorAction Stop
        }
        return [PSCustomObject]@{ Status = "DELETED"; DestPath = ""; Error = "" }
    } catch {
        return [PSCustomObject]@{ Status = "FAILED"; DestPath = ""; Error = $_.Exception.Message }
    }
}

function Read-YesNo {
    param([string]$Prompt, [bool]$DefaultYes = $false)
    $hint = if ($DefaultYes) { "[Y/n]" } else { "[y/N]" }
    try {
        $rawAns = Read-Host ($Prompt + " " + $hint)
        if ($null -eq $rawAns) { return $DefaultYes }
        $ans = ([string]$rawAns).Trim().ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($ans)) { return $DefaultYes }
        return ($ans -eq "y" -or $ans -eq "yes")
    } catch {
        return $false
    }
}

function Get-DesktopPath {
    try {
        $d = [Environment]::GetFolderPath("Desktop")
        if (-not [string]::IsNullOrWhiteSpace($d) -and (Test-Path -LiteralPath $d)) { return $d }
    } catch {}
    return [System.IO.Path]::Combine($env:USERPROFILE, "Desktop")
}

function Write-CleanupReceipt {
    param([bool]$IsAdminFlag)
    $lines = New-Object System.Collections.Generic.List[string]
    [void]$lines.Add("============================================================================")
    [void]$lines.Add("  CLEANROOM X-RAY v3.3 - SAFE AUTO-CLEANER RECEIPT (100% OFFLINE)")
    [void]$lines.Add("============================================================================")
    [void]$lines.Add(("Timestamp (UTC) : " + [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")))
    [void]$lines.Add(("Mode            : " + $Script:ModeChosen))
    [void]$lines.Add(("Admin Rights    : " + $IsAdminFlag))
    if (-not [string]::IsNullOrWhiteSpace($Script:QuarantineRoot)) {
        [void]$lines.Add(("Quarantine Dir  : " + $Script:QuarantineRoot))
    }
    [void]$lines.Add(("Items Acted On  : " + $Script:ActionResults.Count))
    [void]$lines.Add(("Recycle Bin     : " + $Script:RecycleBinStatus))
    [void]$lines.Add(("Defender Scan   : " + $Script:DefenderStatus))
    [void]$lines.Add("")
    [void]$lines.Add("NOTE: ZERO plaintext secret values are ever printed or saved in this file.")
    [void]$lines.Add("")
    [void]$lines.Add("--- CLEANUP ACTIONS ---")
    if ($Script:ActionResults.Count -eq 0) {
        [void]$lines.Add("(No files moved or deleted.)")
    } else {
        $idx = 0
        foreach ($r in $Script:ActionResults) {
            $idx++
            [void]$lines.Add(("[{0}] {1} | {2} | {3}" -f $idx, $r.Status, $r.Category, $r.ItemType))
            [void]$lines.Add(("    Source : " + $r.SourcePath))
            [void]$lines.Add(("    Size   : " + (Format-ByteSize $r.SizeBytes)))
            [void]$lines.Add(("    Reason : " + $r.Reason))
            if (-not [string]::IsNullOrWhiteSpace($r.HashSummary)) {
                [void]$lines.Add(("    SHA256 : " + $r.HashSummary))
            }
            if (-not [string]::IsNullOrWhiteSpace($r.DestPath)) {
                [void]$lines.Add(("    Dest   : " + $r.DestPath))
            }
            if (-not [string]::IsNullOrWhiteSpace($r.Error)) {
                [void]$lines.Add(("    Error  : " + $r.Error))
            }
        }
    }
    [void]$lines.Add("")
    [void]$lines.Add("--- BROWSER DEVMODE / UNPACKED EXTENSION AUDIT (READ-ONLY) ---")
    if ($Script:BrowserFindings.Count -eq 0) {
        [void]$lines.Add("(No Chromium Developer Mode or unpacked location=4 extensions detected.)")
    } else {
        foreach ($bf in $Script:BrowserFindings) {
            [void]$lines.Add(($bf.Browser + " | " + $bf.ProfileDir + " | DeveloperMode=" + $bf.DeveloperMode + " | Unpacked=" + @($bf.Unpacked).Count))
            foreach ($ux in @($bf.Unpacked)) {
                [void]$lines.Add(("    - " + $ux.Name + " (" + $ux.Id + ") -> " + $ux.Path))
            }
        }
    }
    [void]$lines.Add("")
    [void]$lines.Add("============================================================================")
    [void]$lines.Add("  MANDATORY CLOUD ACCOUNT ROTATION CHECKLIST (FROM A CLEAN PHONE / PC!)")
    [void]$lines.Add("============================================================================")
    [void]$lines.Add("[ ] 1. Gmail / Primary Email")
    [void]$lines.Add("       Change password, Sign out of all devices, verify recovery phone/email")
    [void]$lines.Add("       and forwarding rules, enable Authenticator App 2FA.")
    [void]$lines.Add("[ ] 2. Meta Business Manager / Facebook Ads")
    [void]$lines.Add("       Remove unknown admins/partners, rotate password, revoke sessions, 2FA.")
    [void]$lines.Add("[ ] 3. Shopify Admin + API Tokens")
    [void]$lines.Add("       Revoke & rotate ALL Admin/Storefront/Custom App API tokens, audit staff.")
    [void]$lines.Add("[ ] 4. TikTok Ads / Business Center")
    [void]$lines.Add("       Revoke active sessions, audit members/API keys, change password & 2FA.")
    [void]$lines.Add("[ ] 5. Anti-Detect Browser Accounts")
    [void]$lines.Add("       Change password, revoke API keys, rotate team seats & active sessions.")
    [void]$lines.Add("[ ] 6. Banking / Payment Processors / Crypto")
    [void]$lines.Add("       Change passwords, enable app/hardware 2FA, inspect recent transactions.")
    [void]$lines.Add("")

    $text = ($lines.ToArray() -join "`r`n")
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $desktop = Get-DesktopPath
    $writtenPaths = New-Object System.Collections.Generic.List[string]

    if (-not [string]::IsNullOrWhiteSpace($Script:QuarantineRoot) -and (Test-Path -LiteralPath $Script:QuarantineRoot)) {
        $qReceipt = [System.IO.Path]::Combine($Script:QuarantineRoot, "cleanup_receipt.txt")
        try {
            [System.IO.File]::WriteAllText($qReceipt, $text, $utf8NoBom)
            [void]$writtenPaths.Add($qReceipt)
        } catch {}
    }

    $deskReceipt = [System.IO.Path]::Combine($desktop, "cleanup_receipt.txt")
    try {
        [System.IO.File]::WriteAllText($deskReceipt, $text, $utf8NoBom)
        [void]$writtenPaths.Add($deskReceipt)
    } catch {
        $fallbackReceipt = [System.IO.Path]::Combine($desktop, ("cleanup_receipt_" + $Script:Stamp + ".txt"))
        try {
            [System.IO.File]::WriteAllText($fallbackReceipt, $text, $utf8NoBom)
            [void]$writtenPaths.Add($fallbackReceipt)
        } catch {}
    }
    return $writtenPaths.ToArray()
}

# ============================================================================
# MAIN FLOW
# ============================================================================
$isAdmin = Test-IsAdmin
Write-Host "============================================================================" -ForegroundColor Cyan
Write-Host "  CLEANROOM X-RAY v3.3 | OPT-IN SAFE AUTO-CLEANER | 100% OFFLINE" -ForegroundColor Cyan
Write-Host "  PREVIEW FIRST | QUARANTINE-FIRST (.disabled) | ZERO SECRET VALUES LOGGED" -ForegroundColor Cyan
Write-Host "============================================================================" -ForegroundColor Cyan
if (-not $isAdmin) {
    Write-Host "[NOTICE] Running without Administrator rights. Some profiles or Defender" -ForegroundColor Yellow
    Write-Host "         scans may be skipped. Recommended: Run RUN_CLEANER.bat as Admin." -ForegroundColor Yellow
}
Write-Host ""

# PHASE 1: DISCOVERY & PREVIEW (STRICTLY READ-ONLY)
$profiles = @(Get-ReadableUserProfiles)
$tempRoots = @(Get-TempRoots $profiles)
Write-Host ("Scanning {0} readable profile(s) and {1} temp root(s)..." -f $profiles.Count, $tempRoots.Count) -ForegroundColor Gray
Write-Host ""

Invoke-Module1SideloadScan $profiles
Invoke-Module2SecretScan $profiles
Invoke-Module3AnyDeskScan $profiles $tempRoots
Invoke-Module4TempScan $tempRoots
Invoke-Module5BrowserAudit $profiles

Write-Host ""
Write-Host "============================================================================" -ForegroundColor Green
Write-Host "  PHASE 1: DRY-RUN PREVIEW (NOTHING HAS BEEN MODIFIED YET)" -ForegroundColor Green
Write-Host "============================================================================" -ForegroundColor Green

$totalBytes = [long]0
foreach ($f in $Script:Findings) { $totalBytes += [long]$f.SizeBytes }

if ($Script:Findings.Count -eq 0) {
    Write-Host "[OK] 0 high-confidence trap folders, secret scripts, portable AnyDesk EXEs," -ForegroundColor Green
    Write-Host "     or orphan %TEMP% artifacts were detected." -ForegroundColor Green
} else {
    $groups = @($Script:Findings | Group-Object -Property ModuleName)
    foreach ($g in $groups) {
        $gBytes = [long]0
        foreach ($gi in @($g.Group)) { $gBytes += [long]$gi.SizeBytes }
        Write-Host ""
        Write-Host (">> {0} ({1} item(s), {2})" -f $g.Name, $g.Count, (Format-ByteSize $gBytes)) -ForegroundColor Yellow
        foreach ($item in @($g.Group)) {
            Write-Host ("   [{0}] {1} ({2})" -f $item.ItemType, $item.Path, (Format-ByteSize $item.SizeBytes))
            Write-Host ("          Reason: {0}" -f $item.Reason) -ForegroundColor Gray
            if (-not [string]::IsNullOrWhiteSpace($item.Advice)) {
                Write-Host ("          ACTION: {0}" -f $item.Advice) -ForegroundColor Magenta
            }
        }
    }
    Write-Host ""
    Write-Host ("TOTAL DETECTED: {0} item(s), {1}" -f $Script:Findings.Count, (Format-ByteSize $totalBytes)) -ForegroundColor Yellow
}

if ($Script:SecretAlertCount -gt 0) {
    Write-Host ""
    Write-Host "!!! SECRET TOKEN WARNING !!!" -ForegroundColor Red
    Write-Host ("Detected {0} file(s) containing plaintext API secret pattern(s)." -f $Script:SecretAlertCount) -ForegroundColor Red
    Write-Host "Rotate/revoke these tokens in your provider dashboard BEFORE/AFTER removing" -ForegroundColor Red
    Write-Host "the files! Actual secret values are NEVER printed or saved in receipts." -ForegroundColor Red
}

if ($Script:AnyDeskTraceItems.Count -gt 0) {
    Write-Host ""
    Write-Host ("[OPTIONAL PROMPT] Found {0} AnyDesk connection_trace.txt file(s) (NOT auto-selected)." -f $Script:AnyDeskTraceItems.Count) -ForegroundColor Gray
}

Write-Host ""
if ($Script:BrowserFindings.Count -eq 0) {
    Write-Host ">> Module 5: Chromium DevMode / Unpacked Extensions -> Clean (0 flagged)" -ForegroundColor Green
} else {
    Write-Host (">> Module 5: Chromium DevMode / Unpacked Extensions -> {0} profile(s) flagged" -f $Script:BrowserFindings.Count) -ForegroundColor Yellow
    foreach ($bf in $Script:BrowserFindings) {
        Write-Host ("   {0} [{1}] DevMode={2} | Unpacked={3}" -f $bf.Browser, $bf.ProfileDir, $bf.DeveloperMode, @($bf.Unpacked).Count)
        foreach ($ux in @($bf.Unpacked)) {
            Write-Host ("      - {0} -> {1}" -f $ux.Name, $ux.Path) -ForegroundColor Gray
        }
    }
    Write-Host "   Fix (5 sec): Toggle Developer Mode OFF and click Remove on any unknown unpacked extension." -ForegroundColor Gray
    Write-Host "   (CleanRoom NEVER edits Secure Preferences so browser integrity stays intact.)" -ForegroundColor Gray
}

if ($DryRun) {
    Write-Host ""
    Write-Host "[DRY-RUN COMPLETE] 0 files modified, 0 files written." -ForegroundColor Cyan
    exit 0
}

# PHASE 2: INTERACTIVE SAFE ACTION CHOICE
Write-Host ""
Write-Host "----------------------------------------------------------------------------"
if ($Script:Findings.Count -gt 0) {
    Write-Host "Choose how to handle the detected items above:" -ForegroundColor White
    Write-Host "  [1] Quarantine Safely (Recommended)" -ForegroundColor Green
    Write-Host "      Moves items to Desktop\CleanRoom_Quarantine_<timestamp>\ with .disabled"
    Write-Host "      suffix so executables/DLLs cannot run, and writes cleanup_receipt.txt."
    Write-Host "  [2] Permanent Delete + Empty Recycle Bin" -ForegroundColor Red
    Write-Host "      Requires typing DELETE to confirm permanent removal."
    Write-Host "  [3] Cancel (Touch Nothing)" -ForegroundColor Gray
    Write-Host ""
    $choice = ""
    try {
        $rawChoice = Read-Host "Enter choice [1/2/3]"
        if ($null -ne $rawChoice) { $choice = ([string]$rawChoice).Trim() } else { $choice = "3" }
    } catch { $choice = "3" }

    if ($choice -eq "1") {
        $Script:ModeChosen = "QUARANTINE"
        $desktop = Get-DesktopPath
        $Script:QuarantineRoot = [System.IO.Path]::Combine($desktop, ("CleanRoom_Quarantine_" + $Script:Stamp))
        $null = New-Item -ItemType Directory -Path $Script:QuarantineRoot -Force -ErrorAction Stop
        $idx = 0
        foreach ($item in $Script:Findings) {
            $idx++
            $res = Move-ItemToQuarantine $item $Script:QuarantineRoot $idx
            [void]$Script:ActionResults.Add([PSCustomObject]@{
                Status = $res.Status
                Category = $item.Category
                ItemType = $item.ItemType
                SourcePath = $item.Path
                SizeBytes = $item.SizeBytes
                Reason = $item.Reason
                HashSummary = $item.HashSummary
                DestPath = $res.DestPath
                Error = $res.Error
            })
            Write-Host ("  [{0}] {1}" -f $res.Status, $item.Path)
        }
    } elseif ($choice -eq "2") {
        $confirm = ""
        try {
            $rawConfirm = Read-Host "Type exact DELETE to permanently delete listed items and empty Recycle Bin"
            if ($null -ne $rawConfirm) { $confirm = ([string]$rawConfirm).Trim() }
        } catch { $confirm = "" }
        if ($confirm -cne "DELETE") {
            Write-Host "[CANCELLED] Confirmation did not match exact DELETE. Nothing was touched." -ForegroundColor Yellow
            exit 0
        }
        $Script:ModeChosen = "PERMANENT_DELETE"
        foreach ($item in $Script:Findings) {
            $res = Remove-ItemPermanently $item
            [void]$Script:ActionResults.Add([PSCustomObject]@{
                Status = $res.Status
                Category = $item.Category
                ItemType = $item.ItemType
                SourcePath = $item.Path
                SizeBytes = $item.SizeBytes
                Reason = $item.Reason
                HashSummary = $item.HashSummary
                DestPath = ""
                Error = $res.Error
            })
            Write-Host ("  [{0}] {1}" -f $res.Status, $item.Path)
        }
        if ($null -ne (Get-Command Clear-RecycleBin -ErrorAction SilentlyContinue)) {
            try {
                Clear-RecycleBin -Force -ErrorAction SilentlyContinue
                $Script:RecycleBinStatus = "Emptied"
                Write-Host "  [OK] Windows Recycle Bin emptied." -ForegroundColor Green
            } catch {
                $Script:RecycleBinStatus = "Failed or empty"
            }
        } else {
            $Script:RecycleBinStatus = "Clear-RecycleBin unavailable"
        }
    } else {
        Write-Host "[CANCELLED] No files moved, deleted, or modified." -ForegroundColor Cyan
        exit 0
    }
} else {
    if (-not (Read-YesNo "Proceed to optional AnyDesk trace, Recycle Bin, Browser & Defender checks?" $false)) {
        Write-Host "[DONE] Nothing touched." -ForegroundColor Cyan
        exit 0
    }
    $Script:ModeChosen = "GUIDED_CHECKS_ONLY"
}

# OPTIONAL: AnyDesk connection_trace.txt
if ($Script:AnyDeskTraceItems.Count -gt 0) {
    Write-Host ""
    if (Read-YesNo "Clear AnyDesk connection_trace.txt (ONLY if you no longer use AnyDesk)?" $false) {
        $idxA = $Script:ActionResults.Count
        foreach ($ti in $Script:AnyDeskTraceItems) {
            $idxA++
            $h = Get-SafeFileSha256 $ti.Path
            $obj = [PSCustomObject]@{
                Category = "ANYDESK_TRACE_OPTIONAL"
                ItemType = $ti.ItemType
                Path = $ti.Path
                SizeBytes = $ti.SizeBytes
                Reason = $ti.Label
                HashSummary = ((Split-Path -Leaf $ti.Path) + "=" + $h)
            }
            if ($Script:ModeChosen -eq "QUARANTINE" -and -not [string]::IsNullOrWhiteSpace($Script:QuarantineRoot)) {
                $res = Move-ItemToQuarantine $obj $Script:QuarantineRoot $idxA
            } else {
                $res = Remove-ItemPermanently $obj
            }
            [void]$Script:ActionResults.Add([PSCustomObject]@{
                Status = $res.Status
                Category = $obj.Category
                ItemType = $obj.ItemType
                SourcePath = $obj.Path
                SizeBytes = $obj.SizeBytes
                Reason = $obj.Reason
                HashSummary = $obj.HashSummary
                DestPath = $res.DestPath
                Error = $res.Error
            })
            Write-Host ("  [{0}] {1}" -f $res.Status, $obj.Path)
        }
    }
}

# OPTIONAL: Recycle Bin prompt when Quarantine or Guided Checks chosen
if ($Script:ModeChosen -ne "PERMANENT_DELETE") {
    Write-Host ""
    if (Read-YesNo "Empty Windows Recycle Bin now?" $false) {
        if ($null -ne (Get-Command Clear-RecycleBin -ErrorAction SilentlyContinue)) {
            try {
                Clear-RecycleBin -Force -ErrorAction SilentlyContinue
                $Script:RecycleBinStatus = "Emptied"
                Write-Host "  [OK] Windows Recycle Bin emptied." -ForegroundColor Green
            } catch {
                $Script:RecycleBinStatus = "Failed or empty"
            }
        } else {
            $Script:RecycleBinStatus = "Clear-RecycleBin unavailable"
        }
    }
}

# MODULE 5: GUIDED BROWSER EXTENSIONS LAUNCH
if ($Script:BrowserFindings.Count -gt 0) {
    Write-Host ""
    if (Read-YesNo "Open extensions page(s) to turn Developer Mode OFF and remove unpacked items?" $false) {
        $opened = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($bf in $Script:BrowserFindings) {
            if (-not $opened.Add($bf.Browser)) { continue }
            $exe = Find-BrowserExecutable $bf.Browser $bf.ExeName
            if (-not [string]::IsNullOrWhiteSpace($exe)) {
                try {
                    Start-Process -FilePath $exe -ArgumentList @($bf.Url) -ErrorAction Stop
                    Write-Host ("  [OPENED] {0} -> {1}" -f $bf.Browser, $bf.Url) -ForegroundColor Green
                } catch {
                    Write-Host ("  [TIP] Open manually in {0}: {1}" -f $bf.Browser, $bf.Url) -ForegroundColor Yellow
                }
            } else {
                Write-Host ("  [TIP] Open manually in {0}: {1}" -f $bf.Browser, $bf.Url) -ForegroundColor Yellow
            }
        }
    }
}

# MODULE 6: WINDOWS DEFENDER SCAN + MALWAREBYTES REMINDER
Write-Host ""
if ($null -ne (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) {
    Write-Host "Windows Defender Offline/Local Scan:" -ForegroundColor Cyan
    Write-Host "  [Q] Quick Scan   [F] Full Scan   [N] Skip"
    $scanChoice = ""
    try {
        $rawScan = Read-Host "Run Defender scan? [Q/F/N]"
        if ($null -ne $rawScan) { $scanChoice = ([string]$rawScan).Trim().ToUpperInvariant() } else { $scanChoice = "N" }
    } catch { $scanChoice = "N" }
    if ($scanChoice -eq "Q" -or $scanChoice -eq "F") {
        $sType = if ($scanChoice -eq "F") { "FullScan" } else { "QuickScan" }
        try {
            Write-Host ("Running Start-MpScan -ScanType {0} (this can take several minutes)..." -f $sType) -ForegroundColor Cyan
            Start-MpScan -ScanType $sType -ErrorAction Stop
            $Script:DefenderStatus = ($sType + " completed")
            Write-Host ("[OK] Defender {0} finished." -f $sType) -ForegroundColor Green
        } catch {
            $Script:DefenderStatus = ($sType + " error: " + $_.Exception.Message)
            Write-Host ("[NOTICE] Defender scan could not complete: " + $_.Exception.Message) -ForegroundColor Yellow
        }
    } else {
        $Script:DefenderStatus = "Skipped by user"
    }
} else {
    $Script:DefenderStatus = "Start-MpScan unavailable"
}

foreach ($pfRoot in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
    if ([string]::IsNullOrWhiteSpace($pfRoot)) { continue }
    $mp = [System.IO.Path]::Combine($pfRoot, "Malwarebytes\Anti-Malware\MBAM.exe")
    if (Test-Path -LiteralPath $mp) {
        Write-Host "[TIP] Malwarebytes is installed. Open Malwarebytes and run a Threat Scan too." -ForegroundColor Yellow
        break
    }
}

$receiptPaths = @(Write-CleanupReceipt $isAdmin)
Write-Host ""
Write-Host "============================================================================" -ForegroundColor Green
Write-Host "  CLEANUP COMPLETE - RECEIPT & ROTATION CHECKLIST SAVED" -ForegroundColor Green
Write-Host "============================================================================" -ForegroundColor Green
foreach ($rp in $receiptPaths) {
    Write-Host ("  Receipt: {0}" -f $rp) -ForegroundColor Cyan
}
if (-not [string]::IsNullOrWhiteSpace($Script:QuarantineRoot)) {
    Write-Host ("  Quarantine: {0}" -f $Script:QuarantineRoot) -ForegroundColor Cyan
}
Write-Host ""
Write-Host "IMPORTANT: From a CLEAN phone or separate PC, rotate passwords, revoke API" -ForegroundColor Yellow
Write-Host "tokens, sign out all devices, and enable Authenticator 2FA on:" -ForegroundColor Yellow
Write-Host "  Gmail | Meta Business | Shopify + API | TikTok Ads | Anti-Detect | Banking" -ForegroundColor Yellow
Write-Host ""
