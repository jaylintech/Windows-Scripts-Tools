<#
.SYNOPSIS
    Patch and exploitation triage for NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705),
    and RD Web / Forms-auth path bypass (CVE-2026-105519), plus recon / web shell / ransomware indicators.

.DESCRIPTION
    Read-only by default (pass -FlushIISLogs to flush HTTP.sys log buffers prior to scanning).
    1. Patch state: active System.Web.dll versions and running OS UBR against fixed floors,
       with per-CVE pending-reboot attribution (prevents a newly staged CU from falsely
       flagging already-active patches as pending).
    2. Files: NemesIIS temp drops (incl. bare o/e temp files, DeviceHealth*, .sorry/.tmpab,
       resp1a2b3.aspx/nms_k7p.aspx), recently modified scripts across all IIS virtual directories
       (parsed from applicationHost.config, including nested apps like RDWeb), and *.compiled markers.
    3. Process creation (Security 4688, Sysmon 1).
    4. PowerShell Script Block Logging (4104) with multi-part self-exclusion for this script
       and Post-Compromise-Sweep.ps1.
    5. IIS W3C logs: per-row UTC lookback filter, raw-space URI alignment, NemesIIS signatures
       (incl. X-C/o/e/KB2345/poolGate), CVE-2026-105519 URL-decoded RD Web bypass checks,
       web shell indicators, and IIS2Bleed short-name + HTTP 206 correlation tagged [PRE-BOOT] vs [POST-BOOT].

    Exit codes (RMM-friendly):
      0 = no CRITICAL/HIGH findings (or no findings at all when -AlertOnAll is set)
      1 = CRITICAL/HIGH findings detected (or any finding when -AlertOnAll is set)
      2 = not run as Administrator

.PARAMETER LookbackHours
    Hours back from now to inspect logs and modified web scripts. Default: 72.
.PARAMETER IISLogPath
    Root folder of IIS W3C logs. Default: C:\inetpub\logs\LogFiles
.PARAMETER FlushIISLogs
    Opt-in: runs 'netsh http flush logbuffer' before reading IIS logs.
.PARAMETER ExcludeUserSID
    Optional user SID(s) whose PowerShell 4104 matches are downgraded from HIGH to INFO
    (still recorded for auditability, without triggering exit code 1). Useful when
    re-running triage after your own interactive hunting session.
.PARAMETER AlertOnAll
    Return exit code 1 on MEDIUM/LOW/INFO findings in addition to CRITICAL/HIGH.
.PARAMETER PauseOnExit
    Wait for Enter before exiting.

.EXAMPLE
    .\NemesIIS-IIS2Bleed-Triage.ps1
.EXAMPLE
    .\NemesIIS-IIS2Bleed-Triage.ps1 -LookbackHours 168 -FlushIISLogs
.EXAMPLE
    .\NemesIIS-IIS2Bleed-Triage.ps1 -ExcludeUserSID 'S-1-5-21-0000000000-0000000000-0000000000-1001'
#>
# NEMESIIS-TRIAGE-SELF-EXCLUDE
[CmdletBinding()]
param(
    [int]$LookbackHours = 72,
    [string]$IISLogPath = "C:\inetpub\logs\LogFiles",
    [string[]]$ExcludeUserSID = @(),
    [switch]$FlushIISLogs,
    [switch]$AlertOnAll,
    [switch]$PauseOnExit
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Must be run as Administrator to read Security Event Logs and IIS logs."
    if ($PauseOnExit) { Read-Host "Press Enter to exit" }
    exit 2
}

$Cutoff    = (Get-Date).AddHours(-$LookbackHours)
$CutoffUTC = $Cutoff.ToUniversalTime()
$Findings  = [System.Collections.Generic.List[PSObject]]::new()

function FmtTime {
    param([datetime]$Utc)
    $u = if ($Utc.Kind -eq [DateTimeKind]::Utc) { $Utc } else { $Utc.ToUniversalTime() }
    $l = $u.ToLocalTime()
    $lFmt = if ($u.Date -ne $l.Date) { $l.ToString('yyyy-MM-dd HH:mm:ss') } else { $l.ToString('HH:mm:ss') }
    "{0}Z/{1}L" -f $u.ToString('yyyy-MM-dd HH:mm:ss'), $lFmt
}
function Add-Finding {
    param([string]$Severity, [string]$Category, [string]$Detail)
    $Findings.Add([PSCustomObject]@{
        Host     = $env:COMPUTERNAME
        Severity = $Severity
        Category = $Category
        Detail   = $Detail
    })
}
function Get-SafeWinEvent {
    param([string]$LogName, [int]$Id, [datetime]$StartTime)
    if (Get-WinEvent -ListLog $LogName -ErrorAction SilentlyContinue) {
        Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Id; StartTime = $StartTime } -ErrorAction SilentlyContinue
    }
}
function Get-FilesSafe {
    param([string]$Root)
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($Root)
    while ($stack.Count -gt 0) {
        $dir = [IO.DirectoryInfo]$stack.Pop()
        try { foreach ($f in $dir.EnumerateFiles()) { $f } } catch { }
        try {
            foreach ($sub in $dir.EnumerateDirectories()) {
                if (-not ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($sub.FullName) }
            }
        } catch { }
    }
}
function Get-FileVer {
    param([string]$Path)
    $raw = (Get-Item $Path).VersionInfo.ProductVersion
    if ($raw -match '^(\d+(\.\d+){1,3})') { return @{ Raw = $raw; Ver = [version]$Matches[1] } }
    return @{ Raw = $raw; Ver = $null }
}
function Test-DotNetVersionPatched {
    param([version]$Ver, [int]$Floor481 = 9366, [int]$Floor35 = 9192)
    if (-not $Ver) { return $false }
    switch ($true) {
        ($Ver.Major -eq 2)                                               { return ($Ver.Revision -ge $Floor35) }
        ($Ver.Major -eq 4 -and $Ver.Minor -eq 7)                         { return ($Ver.Build -ge 4152) }
        ($Ver.Major -eq 4 -and $Ver.Minor -eq 8 -and $Ver.Build -lt 9000) { return ($Ver.Build -ge 4813) }
        ($Ver.Major -eq 4 -and $Ver.Minor -eq 8 -and $Ver.Build -ge 9000) { return ($Ver.Build -ge $Floor481) }
        default { return $false }
    }
}
function Test-DotNet4Patched {
    param([string]$Path, [int]$Floor481 = 9366)
    if (-not (Test-Path $Path)) { return @{ Present = $false; Patched = $true; Version = "Not Installed" } }
    $fv = Get-FileVer $Path
    if (-not $fv.Ver) { return @{ Present = $true; Patched = $false; Version = "Unparsable: $($fv.Raw)" } }
    return @{ Present = $true; Patched = (Test-DotNetVersionPatched -Ver $fv.Ver -Floor481 $Floor481); Version = $fv.Raw }
}
function Test-DotNet35Patched {
    param([string]$Path, [int]$FloorRevision)
    if (-not (Test-Path $Path)) { return @{ Present = $false; Patched = $true; Version = "Not Installed" } }
    $fv = Get-FileVer $Path
    if (-not $fv.Ver) { return @{ Present = $true; Patched = $false; Version = "Unparsable: $($fv.Raw)" } }
    return @{ Present = $true; Patched = (Test-DotNetVersionPatched -Ver $fv.Ver -Floor35 $FloorRevision); Version = $fv.Raw }
}

$script:RdWebWinSxSHashes = $null
function Test-RdWebMatchesWinSxS {
    param([string]$FilePath)
    if ($FilePath -notmatch '(?i)^[A-Z]:\\Windows\\Web\\RDWeb\\') { return $false }
    try {
        $owner = (Get-Acl -LiteralPath $FilePath -ErrorAction Stop).Owner
        if ($owner -ne 'NT SERVICE\TrustedInstaller') { return $false }
        if ($null -eq $script:RdWebWinSxSHashes) {
            $script:RdWebWinSxSHashes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            Get-ChildItem -Path "$env:windir\WinSxS\*tsportalwebpart*" -File -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                if ($h) { [void]$script:RdWebWinSxSHashes.Add($h) }
            }
        }
        $fileHash = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop).Hash
        return ($fileHash -and $script:RdWebWinSxSHashes.Contains($fileHash))
    } catch { return $false }
}

Write-Host "`n=== IIS Security Triage: $env:COMPUTERNAME (Lookback: ${LookbackHours}h) ===" -ForegroundColor Cyan

# Discover IIS virtual directories and custom W3C log folders from applicationHost.config
$AhcPath     = "$env:windir\System32\inetsrv\config\applicationHost.config"
$WebRoots    = [System.Collections.Generic.List[string]]::new()
$WebRoots.Add('C:\inetpub\wwwroot')
$IISLogRoots = [System.Collections.Generic.List[string]]::new()
if ($IISLogPath) { $IISLogRoots.Add($IISLogPath) }
$hasRdWeb = $false
if (Test-Path $AhcPath) {
    try {
        $ahc = [xml](Get-Content $AhcPath -Raw)
        $defLog = $ahc.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
        if ($defLog) { $IISLogRoots.Add([Environment]::ExpandEnvironmentVariables($defLog)) }
        foreach ($s in $ahc.configuration.'system.applicationHost'.sites.site) {
            $siteLog = $s.logFile.directory
            if ($siteLog) { $IISLogRoots.Add([Environment]::ExpandEnvironmentVariables($siteLog)) }
            foreach ($app in $s.application) {
                if ($app.path -match '(?i)^/RDWeb($|/)') { $hasRdWeb = $true }
                foreach ($v in $app.virtualDirectory) {
                    $pp = [Environment]::ExpandEnvironmentVariables($v.physicalPath)
                    if ($pp) { $WebRoots.Add($pp) }
                }
            }
        }
    } catch { }
}
$WebRoots    = @($WebRoots    | Select-Object -Unique | Where-Object { Test-Path $_ })
$IISLogRoots = @($IISLogRoots | Select-Object -Unique | Where-Object { $_ -and (Test-Path $_) })

# -------------------------------------------------------------------------
# 1. Patch State: NemesIIS, IIS2Bleed, and CVE-2026-105519
# -------------------------------------------------------------------------
$cv       = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$build    = [int]$cv.CurrentBuild
$ubr      = [int]$cv.UBR
$osBuild  = "$build.$ubr"
$isServer = ($cv.InstallationType -ne 'Client')

$LastBootUTC   = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
$PendingReboot = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
                 (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
$wuPostBoot    = @(Get-SafeWinEvent -LogName 'System' -Id 19 -StartTime $LastBootUTC.ToLocalTime() |
                 Where-Object { $_.ProviderName -eq 'Microsoft-Windows-WindowsUpdateClient' } |
                 ForEach-Object { [string]$_.Properties[0].Value })
$installedKBs  = @(Get-HotFix -ErrorAction SilentlyContinue | Select-Object -ExpandProperty HotFixID)

# NemesIIS (Dec 8 2026 .NET Framework updates)
$dn35Floor     = switch ($build) { 17763 { 9077 } 14393 { 8990 } default { 9192 } }
$dn481Floor    = if ($build -eq 26300) { 10011 } else { 9366 }
$nemesiisNoFix = ($build -le 9600)

$dnPaths = @{
    x64_4  = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    x86_4  = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
    x64_35 = "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
    x86_35 = "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
}
$dn4x64  = Test-DotNet4Patched  $dnPaths.x64_4  -Floor481 $dn481Floor
$dn4x86  = Test-DotNet4Patched  $dnPaths.x86_4  -Floor481 $dn481Floor
$dn35x64 = Test-DotNet35Patched $dnPaths.x64_35 -FloorRevision $dn35Floor
$dn35x86 = Test-DotNet35Patched $dnPaths.x86_35 -FloorRevision $dn35Floor
$dn35Ver = "x64 $($dn35x64.Version) / x86 $($dn35x86.Version)"
$dnModPostBoot  = [bool]($dnPaths.Values | Where-Object { (Test-Path $_) -and (Get-Item $_).LastWriteTimeUtc -gt $LastBootUTC })
$dnWuPostBoot   = [bool]($wuPostBoot | Where-Object { $_ -match '\.NET Framework' })

# Prefer live w3wp.exe loaded System.Web(.ni).dll modules over pending-reboot heuristics so
# future monthly .NET updates (e.g., Jan Patch Tuesday) don't false-flag an already-patched host.
$liveW3wpChecked   = $false
$liveW3wpUnpatched = [System.Collections.Generic.List[string]]::new()
foreach ($wp in @(Get-Process -Name 'w3wp' -ErrorAction SilentlyContinue)) {
    try {
        foreach ($mod in @($wp.Modules | Where-Object { $_.ModuleName -match '(?i)^System\.Web(\.ni)?\.dll$' })) {
            $liveW3wpChecked = $true
            $mRaw = $mod.FileVersionInfo.ProductVersion
            $mVer = if ($mRaw -match '^(\d+(\.\d+){1,3})') { [version]$Matches[1] } else { $null }
            if (-not (Test-DotNetVersionPatched -Ver $mVer -Floor481 $dn481Floor -Floor35 $dn35Floor)) {
                $liveW3wpUnpatched.Add("PID $($wp.Id): $mRaw")
            }
        }
    } catch { }
}

$nemPending     = if ($liveW3wpChecked) { $liveW3wpUnpatched.Count -gt 0 } else { $PendingReboot -and ($dnModPostBoot -or $dnWuPostBoot) }
$nemesiisActive = (-not $nemesiisNoFix) -and $dn4x64.Patched -and $dn4x86.Patched -and $dn35x64.Patched -and $dn35x86.Patched -and (-not $nemPending)

if ($nemesiisNoFix) {
    Write-Host "[NO FIX]         NemesIIS        (OS build $osBuild - Server 2012/2012 R2 has no fix; isolate/migrate)" -ForegroundColor Red
    Add-Finding "CRITICAL" "NemesIIS-Patch" "OS build $osBuild has no NemesIIS fix available."
} elseif ($nemesiisActive) {
    $liveNote = if ($liveW3wpChecked) { " | live w3wp verified" } else { "" }
    Write-Host "[PATCHED]        NemesIIS        (x64: $($dn4x64.Version) | x86: $($dn4x86.Version) | 3.5: $dn35Ver$liveNote)" -ForegroundColor Green
} elseif ($dn4x64.Patched -and $dn4x86.Patched -and $dn35x64.Patched -and $dn35x86.Patched -and $nemPending) {
    $pendDetail = if ($liveW3wpUnpatched.Count -gt 0) { "running w3wp still holds old System.Web ($($liveW3wpUnpatched -join ', '))" } else { ".NET updated after last boot; reboot required to activate in memory" }
    Write-Host "[REBOOT REQ]     NemesIIS        ($pendDetail)" -ForegroundColor Yellow
    Add-Finding "HIGH" "PendingReboot" "NemesIIS .NET update requires worker recycle/reboot ($pendDetail)."
} else {
    Write-Host "[NOT PATCHED]    NemesIIS        (x64: $($dn4x64.Version) | x86: $($dn4x86.Version) | 3.5: $dn35Ver)" -ForegroundColor Red
    Add-Finding "CRITICAL" "NemesIIS-Patch" "Unpatched System.Web.dll (x64: $($dn4x64.Version), x86: $($dn4x86.Version), 3.5: $dn35Ver)"
}

# IIS2Bleed (Dec 8 2026 OS CU - running UBR is ground truth; unlisted builds are UNVERIFIED, not cleared)
$iis2Floor = switch ($build) {
    26100 { if ($isServer) { 34029 } else { 10248 } }
    20348 { 6016 }
    17763 { 9623 }
    19044 { 7940 }
    19045 { 7940 }
    26200 { 10248 }
    26300 { 10248 }
    28000 { 3779 }
    default { $null }
}
$iis2KBs      = @('KB5134635','KB5134633','KB5133464','KB5134640','KB5134642','KB5135566','KB5135564','KB5135659')
$iis2KbRegex  = $iis2KBs -join '|'
$cuStaged     = $PendingReboot -and [bool]($wuPostBoot | Where-Object { $_ -match 'Cumulative Update' })
$iis2Active   = ($null -ne $iis2Floor) -and ($ubr -ge $iis2Floor)
$iis2Staged   = ($null -ne $iis2Floor) -and ($ubr -lt $iis2Floor) -and $PendingReboot -and ([bool]($wuPostBoot | Where-Object { $_ -match $iis2KbRegex }) -or [bool]($installedKBs | Where-Object { $_ -in $iis2KBs }) -or $cuStaged)

if ($null -eq $iis2Floor) {
    Write-Host "[UNVERIFIED]     IIS2Bleed       (OS build $osBuild not mapped - treat as potentially vulnerable and verify in MSRC)" -ForegroundColor Yellow
    Add-Finding "MEDIUM" "IIS2Bleed-Patch" "OS build $osBuild is not in the script's fixed-UBR table; verify status in MSRC."
} elseif ($iis2Active) {
    Write-Host "[PATCHED]        IIS2Bleed       (OS Build: $osBuild, floor: $build.$iis2Floor)" -ForegroundColor Green
} elseif ($iis2Staged) {
    Write-Host "[REBOOT REQ]     IIS2Bleed       (OS CU staged; reboot and re-verify UBR >= $iis2Floor | Running: $osBuild)" -ForegroundColor Yellow
    Add-Finding "HIGH" "PendingReboot" "IIS2Bleed OS update staged; reboot pending (running $osBuild)."
} else {
    Write-Host "[NOT PATCHED]    IIS2Bleed       (OS Build: $osBuild, need UBR >= $iis2Floor)" -ForegroundColor Red
    Add-Finding "HIGH" "IIS2Bleed-Patch" "OS build $osBuild below IIS2Bleed fixed UBR $iis2Floor."
}

# CVE-2026-105519 (Dec 10 2026 OOB update - verified MSRC UBR floors; unmapped builds such as 26100 stay UNVERIFIED)
$c105Floor = switch ($build) {
    20348 { 6019 }   # Server 2022 (KB5143584)
    19045 { 7943 }   # Windows 10 22H2 (KB5143583)
    19044 { 7943 }   # Windows 10 21H2 (KB5143583)
    17763 { 9625 }   # Server 2019 / Win10 1809 (KB5143582)
    14393 { 9784 }   # Server 2016 / Win10 1607 (KB5143581)
    default { $null }
}
$c105KBs     = @('KB5143584', 'KB5143583', 'KB5143582', 'KB5143581', 'KB5143580', 'KB5143579')
$c105KbRegex = $c105KBs -join '|'
$c105Active  = ($null -ne $c105Floor) -and ($ubr -ge $c105Floor)
$c105Staged  = ($null -ne $c105Floor) -and ($ubr -lt $c105Floor) -and $PendingReboot -and ([bool]($wuPostBoot | Where-Object { $_ -match $c105KbRegex }) -or [bool]($installedKBs | Where-Object { $_ -in $c105KBs }) -or $cuStaged)

if ($null -eq $c105Floor) {
    Write-Host "[UNVERIFIED]     CVE-2026-105519 (OS build $osBuild not mapped - verify Dec 10 OOB KB in MSRC)" -ForegroundColor Yellow
    if ($hasRdWeb) { Add-Finding "MEDIUM" "CVE-2026-105519" "RD Web detected on unmapped OS build $osBuild; verify CVE-2026-105519 patch in MSRC." }
} elseif ($c105Active) {
    Write-Host "[PATCHED]        CVE-2026-105519 (OS Build: $osBuild, floor: $build.$c105Floor)" -ForegroundColor Green
} elseif ($c105Staged) {
    Write-Host "[REBOOT REQ]     CVE-2026-105519 (OOB update staged; reboot and re-verify UBR >= $c105Floor | Running: $osBuild)" -ForegroundColor Yellow
    Add-Finding "HIGH" "PendingReboot" "CVE-2026-105519 update staged; reboot pending (running $osBuild)."
} else {
    $sev = if ($hasRdWeb) { "HIGH" } else { "MEDIUM" }
    Write-Host "[NOT PATCHED]    CVE-2026-105519 (OS Build: $osBuild, need UBR >= $c105Floor | RDWeb=$hasRdWeb)" -ForegroundColor $(if ($hasRdWeb) { 'Red' } else { 'Yellow' })
    Add-Finding $sev "CVE-2026-105519" "OS build $osBuild below CVE-2026-105519 fixed UBR $c105Floor (RDWeb=$hasRdWeb)."
}

Write-Host ("[INFO]           Last Reboot: {0}  |  GlobalPendingReboot={1}  |  RDWeb={2}  |  WebRoots={3}`n" -f (FmtTime $LastBootUTC), $PendingReboot, $hasRdWeb, $WebRoots.Count) -ForegroundColor Gray

# -------------------------------------------------------------------------
# 2. Filesystem Artifacts, Ransomware Staging, Web Scripts & *.compiled Markers
# -------------------------------------------------------------------------
$tempScanDirs = @(
    "$env:windir\Temp",
    [IO.Path]::GetTempPath().TrimEnd('\')
) + @(Get-ChildItem 'C:\Users\*\AppData\Local\Temp', "$env:windir\ServiceProfiles\*\AppData\Local\Temp" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) | Select-Object -Unique
foreach ($td in $tempScanDirs) {
    Get-ChildItem -Path $td -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '(?i)^(o|e|o_[A-Za-z0-9]{6}\.txt|gp\.exe|godpotato.*\.exe)$|xmrig|cloudflared|tdagent|\.(sorry|tmpab)$' } |
        ForEach-Object {
            Add-Finding "CRITICAL" "NemesIIS-File" ("Temp artifact: {0} (Modified: {1}, {2:N0}B)" -f $_.FullName, (FmtTime $_.LastWriteTimeUtc), $_.Length)
        }
}

Get-ChildItem -Path 'C:\ProgramData' -Filter 'DeviceHealth*' -Force -ErrorAction SilentlyContinue | ForEach-Object {
    Add-Finding "CRITICAL" "Ransomware-Staging" ("Staging path found: {0} (Created: {1})" -f $_.FullName, (FmtTime $_.CreationTimeUtc))
}

$aspTempRoots = @(
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
foreach ($ar in $aspTempRoots) {
    Get-FilesSafe $ar | Where-Object { $_.Extension.ToLower() -eq '.compiled' } | ForEach-Object {
        $txt = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
        if ($txt -match 'virtualPath="([^"]+)"' -and $Matches[1] -match '(?i)WinSxS|aspnet_webadmin|/\.\.\./|\.\.|%2e|resp1a2b3|nms_k7p') {
            $sev = if ($_.CreationTimeUtc -ge $LastBootUTC -and $nemesiisActive) { "CRITICAL" } else { "HIGH" }
            $tag = if ($_.CreationTimeUtc -lt $LastBootUTC) { "PRE-BOOT" } else { "POST-BOOT" }
            Add-Finding $sev "NemesIIS-Compiled" ("[{0}] {1} ({2})" -f $tag, $_.FullName, (FmtTime $_.CreationTimeUtc))
        }
    }
}

$webExts = '.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.vbhtml'
$seenWeb = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($root in $WebRoots) {
    Get-FilesSafe $root | ForEach-Object {
        if ($_.Name -match '(?i)^(resp1a2b3|nms_k7p)\.aspx$' -or $_.Extension -match '(?i)^\.(sorry|tmpab)$') {
            if ($seenWeb.Add($_.FullName)) {
                Add-Finding "CRITICAL" "NemesIIS-File" ("Known NemesIIS webshell/ransomware artifact: {0} ({1})" -f $_.FullName, (FmtTime $_.LastWriteTimeUtc))
            }
        } elseif (($webExts -contains $_.Extension.ToLower()) -and ($_.LastWriteTimeUtc -ge $CutoffUTC)) {
            if ($seenWeb.Add($_.FullName)) {
                $act = if ($_.CreationTimeUtc -ge $CutoffUTC) { "NEW" } else { "Modified" }
                if (Test-RdWebMatchesWinSxS $_.FullName) {
                    Add-Finding "INFO" "WebShell-Check" ("{0} RDWeb script [WinSxS + TrustedInstaller verified]: {1} ({2})" -f $act, $_.FullName, (FmtTime $_.LastWriteTimeUtc))
                } else {
                    $sev = if ($_.CreationTimeUtc -ge $CutoffUTC) { "HIGH" } else { "MEDIUM" }
                    $rdNote = if ($_.FullName -match '(?i)^[A-Z]:\\Windows\\Web\\RDWeb\\') { " [NO WinSxS/TrustedInstaller match]" } else { "" }
                    Add-Finding $sev "WebShell-Check" ("{0} script{1}: {2} ({3})" -f $act, $rdNote, $_.FullName, (FmtTime $_.LastWriteTimeUtc))
                }
            }
        }
    }
}

# -------------------------------------------------------------------------
# 3. Process Creation (Security 4688 & Sysmon 1)
# -------------------------------------------------------------------------
$ReconBins     = '(?i)\\(whoami|hostname|ipconfig|net|net1|nltest|systeminfo|quser|qwinsta|tasklist|nslookup|arp|route|certutil|bitsadmin|curl|msbuild|cmd|powershell|pwsh|sqlps|cloudflared|xmrig|tdagent|.*potato.*)\.exe$'
$CompilerBins  = '(?i)\\(vbc|csc|cvtres)\.exe$'
$IISIdentities = '(?i)^(IIS APPPOOL\\|NT AUTHORITY\\IUSR|NT AUTHORITY\\NETWORK SERVICE)'
$ReconCmdRegex = '(?i)(\bwhoami\b|\bnet1?\s+(user|localgroup|group|view|share)|\bnltest\b|\bsysteminfo\b|\bcertutil\b.*-urlcache|-NoProf\s+-NonInterac|PAAjACAAVgBhAGwAaQBkAGEAdABlACAAYwBsAHUAcwB0AGUAcgAg|NEMESIIS-CMD-(BEGIN|END)|FromBase64String|DownloadString|Invoke-Expression|\biex\b|DeviceHealth|poolGate|xmrig|cloudflared|tdagent)'

foreach ($src in @(
    @{ Log = 'Security'; Id = 4688; Label = '4688'; ParentKey = 'ParentProcessName'; ChildKey = 'NewProcessName' },
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Label = 'Sysmon1'; ParentKey = 'ParentImage'; ChildKey = 'Image' }
)) {
    foreach ($ev in (Get-SafeWinEvent -LogName $src.Log -Id $src.Id -StartTime $Cutoff)) {
        $data = @{}
        ([xml]$ev.ToXml()).Event.EventData.Data | ForEach-Object { if ($_.Name) { $data[$_.Name] = $_.'#text' } }
        $user   = if ($src.Id -eq 4688) { "$($data['SubjectDomainName'])\$($data['SubjectUserName'])" } else { "$($data['User'])" }
        $parent = [string]$data[$src.ParentKey]
        $child  = [string]$data[$src.ChildKey]
        $cmd    = [string]$data['CommandLine']
        $ts     = FmtTime $ev.TimeCreated

        if ($cmd -match $ReconCmdRegex) {
            $sev = if ($user -match $IISIdentities -or $parent -match '(?i)\\w3wp\.exe$') { "CRITICAL" } else { "HIGH" }
            Add-Finding $sev "$($src.Label)-ReconCmd" "[$ts] User: $user | Parent: $parent | Child: $child | Cmd: $cmd"
        } elseif (($parent -match '(?i)\\w3wp\.exe$' -or $user -match $IISIdentities) -and $child -match $ReconBins) {
            Add-Finding "HIGH" "$($src.Label)-IISChild" "[$ts] User: $user | Parent: $parent | Child: $child | Cmd: $cmd"
        } elseif (($parent -match '(?i)\\w3wp\.exe$' -or $user -match $IISIdentities) -and $child -match $CompilerBins) {
            $cSev = if ($cmd -match '(?i)WinSxS|aspnet_webadmin|DeviceHealth|\\Public\\') { "HIGH" } else { "LOW" }
            $cTag = if ($cSev -eq "HIGH") { "Suspicious ASP.NET compile" } else { "Normal ASP.NET compile candidate (review if unexpected)" }
            Add-Finding $cSev "$($src.Label)-IISCompile" "[$ts] ${cTag}: $child | Cmd: $cmd"
        }
    }
}

# -------------------------------------------------------------------------
# 4. PowerShell Script Block Logging (Event ID 4104, multi-part self-exclude)
# -------------------------------------------------------------------------
$SelfMarker     = 'NEMESIIS-TRIAGE-SELF-EXCLUDE'
$SelfNames      = '(?i)(NemesIIS-IIS2Bleed-Triage|Post-Compromise-Sweep)\.ps1$'
$ExcludedSidSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($sid in @($ExcludeUserSID | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) { [void]$ExcludedSidSet.Add($sid.Trim()) }
$HuntingCmdRe   = '(?i)\b(Get-WinEvent|Select-String|Get-ChildItem|Get-ItemProperty)\b'
$OffensiveCmdRe = '(?i)\b(Invoke-Expression|iex|DownloadString|DownloadFile|Add-MpPreference|Set-MpPreference|New-LocalUser|Add-LocalGroupMember|vssadmin|ntdsutil|comsvcs|MiniDump|procdump|sekurlsa|mimikatz|certutil\s+.*-urlcache)\b'

$sbEvents   = @(Get-SafeWinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4104 -StartTime $Cutoff)
$selfIds    = @{}
foreach ($ev in $sbEvents) {
    if ($ev.Properties.Count -lt 5) { continue }
    $sbPath = [string]$ev.Properties[4].Value
    $sbText = [string]$ev.Properties[2].Value
    if (($sbPath -and ($sbPath -eq $PSCommandPath -or $sbPath -match $SelfNames)) -or $sbText.Contains($SelfMarker)) {
        $selfIds[[string]$ev.Properties[3].Value] = $true
    }
}
foreach ($ev in $sbEvents) {
    if ($ev.Properties.Count -lt 5) { continue }
    if ($selfIds.ContainsKey([string]$ev.Properties[3].Value)) { continue }
    $block = [string]$ev.Properties[2].Value
    if ($block -match $ReconCmdRegex) {
        $evSid = [string]$ev.UserId
        $isExcludedSid = $evSid -and $ExcludedSidSet.Contains($evSid)
        $isHuntingQuery = ($block -match $HuntingCmdRe) -and ($block -notmatch $OffensiveCmdRe)
        $sev = if ($isExcludedSid) { "INFO" } elseif ($isHuntingQuery) { "LOW" } else { "HIGH" }
        $tag = if ($isExcludedSid) { " [excluded SID]" } elseif ($isHuntingQuery) { " [hunting query]" } else { "" }
        $snippet = ($block -replace '\s+', ' ')
        if ($snippet.Length -gt 180) { $snippet = $snippet.Substring(0, 180) + "..." }
        Add-Finding $sev "PS-ScriptBlock" ("[{0}] UserSID: {1}{2} | {3}" -f (FmtTime $ev.TimeCreated), $evSid, $tag, $snippet)
    }
}

# -------------------------------------------------------------------------
# 5. IIS Log Hunting (Active-Log Safe, Hoisted Indices, Per-Row UTC Filter)
# -------------------------------------------------------------------------
$WebshellQueryRegex = '(?i)(whoami|ipconfig|net(\+|%20)user|nltest|systeminfo|certutil|powershell|cmd\.exe|/bin/sh|eval\(|base64_decode)'
$NemesIISSig        = '(?i)(WinSxS/[^/]*aspnet_webadmin|Shared[+\s]Sub[+\s]New|^/(\(X\([^)]*\)\)/)?:[\u201C\u201D\uFF02"],1\)|Request\.Headers\(["'']X-C["'']\)|WriteFile\([^)]*["''][oe]["'']\)|GetTempPath|KB2345|resp1a2b3\.aspx|nms_k7p\.aspx|poolGate)'
$RdSafeAsset        = '(?i)(^/RDWeb/Pages/([a-z]{2,3}(-[a-z0-9]+)*/)?(login\.aspx|password\.aspx|default\.ico|Site\.xsl|RDWAStrings\.xml|webfeed\.xsl)$|^/RDWeb/webclient/.*\.(html?|json|js|css|png|gif|ico|jpe?g|svg|woff2?|wasm|txt|map)$|\.(css|js|png|gif|ico|jpe?g|svg|woff2?)$)'
$RdObfuscated       = '(?i)(%[0-9a-f]{2}|~\d|\.\.|/\./|\\|\./)'

if ($IISLogRoots.Count -gt 0) {
    if ($FlushIISLogs) { netsh http flush logbuffer | Out-Null }
    $LogFiles = @(@(foreach ($lr in $IISLogRoots) {
        Get-ChildItem -Path $lr -Recurse -Filter "u_ex*.log" -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTimeUtc -ge $CutoffUTC.AddDays(-1) }
    }) | Sort-Object FullName -Unique)

    foreach ($log in $LogFiles) {
        $shortInfo     = @{}
        $p206Info      = @{}
        $nemPreBlocked = 0
        $nemPostBlocked = 0
        $nemSampleShown = 0
        $wsHits        = 0
        $ws404Hits     = 0
        $fCount = 0
        $iDate = -1; $iTime = -1; $iStem = -1; $iQuery = -1; $iUser = -1
        $iIp = -1; $iStatus = -1; $iWin32 = -1; $iBytes = -1; $iVer = -1

        $fs = [IO.FileStream]::new($log.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $sr = [IO.StreamReader]::new($fs)
        try {
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.StartsWith('#Fields:')) {
                    $fields  = $line.Substring(8).Trim().Split(' ')
                    $fCount  = $fields.Count
                    $iDate   = [Array]::IndexOf($fields, 'date')
                    $iTime   = [Array]::IndexOf($fields, 'time')
                    $iStem   = [Array]::IndexOf($fields, 'cs-uri-stem')
                    $iQuery  = [Array]::IndexOf($fields, 'cs-uri-query')
                    $iUser   = [Array]::IndexOf($fields, 'cs-username')
                    $iIp     = [Array]::IndexOf($fields, 'c-ip')
                    $iStatus = [Array]::IndexOf($fields, 'sc-status')
                    $iWin32  = [Array]::IndexOf($fields, 'sc-win32-status')
                    $iBytes  = [Array]::IndexOf($fields, 'sc-bytes')
                    $iVer    = [Array]::IndexOf($fields, 'cs-version')
                    continue
                }
                if ($fCount -eq 0 -or $line.Length -eq 0 -or $line[0] -eq '#') { continue }

                $cols  = $line.Split(' ')
                $extra = $cols.Count - $fCount
                if ($extra -lt 0 -or ($extra -gt 0 -and $iStem -lt 0) -or $iStem -lt 0 -or $iStatus -lt 0) { continue }

                $ts = [datetime]::MinValue; $hasTs = $false
                if ($iDate -ge 0 -and $iTime -ge 0) {
                    $dPos = if ($iDate -gt $iStem) { $iDate + $extra } else { $iDate }
                    $tPos = if ($iTime -gt $iStem) { $iTime + $extra } else { $iTime }
                    $hasTs = [datetime]::TryParseExact(($cols[$dPos] + ' ' + $cols[$tPos]), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$ts)
                    if ($hasTs -and $ts -lt $CutoffUTC) { continue }
                }
                $isPre = (-not $hasTs) -or ($ts -lt $LastBootUTC)
                $phase = if (-not $hasTs) { 'UNKNOWN' } elseif ($isPre) { 'PRE-BOOT' } else { 'POST-BOOT' }

                $uri    = if ($extra -eq 0) { $cols[$iStem] } else { $cols[$iStem..($iStem + $extra)] -join ' ' }
                $status = $cols[$(if ($iStatus -gt $iStem) { $iStatus + $extra } else { $iStatus })]
                $query  = if ($iQuery -ge 0) { $cols[$(if ($iQuery -gt $iStem) { $iQuery + $extra } else { $iQuery })] } else { '' }
                $ip     = if ($iIp    -ge 0) { $cols[$(if ($iIp    -gt $iStem) { $iIp    + $extra } else { $iIp })]    } else { '' }
                $user   = if ($iUser  -ge 0) { $cols[$(if ($iUser  -gt $iStem) { $iUser  + $extra } else { $iUser })]  } else { '-' }
                if (-not $uri) { continue }

                $uriDec = $uri
                if ($uri.IndexOf('%') -ge 0) { try { $uriDec = [Uri]::UnescapeDataString($uri) } catch { $uriDec = $uri } }

                $isNemesIIS = ($uri.Length -gt 259 -and $uri -match '(?i)(\.\.\.|%2e%2e%2e)') -or ($uri -match $NemesIISSig) -or (($uriDec -ne $uri) -and ($uriDec -match $NemesIISSig))
                if ($isNemesIIS) {
                    if ($status[0] -eq '2') {
                        $tag = if (-not $isPre -and $nemesiisActive) { "POST-BOOT - VERIFY BYPASS" } else { $phase }
                        Add-Finding "CRITICAL" "NemesIIS-IISLog" ("[{0}] {1} ({2}): HTTP {3} ({4} chars) from {5}" -f $tag, $log.Name, $(if ($hasTs) { FmtTime $ts } else { '?' }), $status, $uri.Length, $ip)
                    } elseif (-not $isPre -and $nemesiisActive) {
                        $nemPostBlocked++
                    } else {
                        $nemPreBlocked++
                        $nemSampleShown++
                        if ($nemSampleShown -le 5) {
                            Add-Finding "MEDIUM" "NemesIIS-IISLog" ("[{0}] {1}: blocked/failed attempt from {2} (HTTP {3})" -f $phase, $log.Name, $ip, $status)
                        }
                    }
                } elseif (($uri -match '(?i)rdweb' -or $uriDec -match '(?i)rdweb') -and ($status -eq '200' -or $status -eq '206')) {
                    $isObf = ($uri -match $RdObfuscated) -or (($uriDec -ne $uri) -and ($uriDec -match $RdObfuscated))
                    if ($uri -notmatch $RdSafeAsset -or $isObf) {
                        if (-not $user -or $user -eq '-' -or $isObf) {
                            Add-Finding "CRITICAL" "RDWeb-Bypass" ("[{0}] {1} ({2}): {3} user={4} -> HTTP {5}: {6}" -f $phase, $log.Name, $(if ($hasTs) { FmtTime $ts } else { '?' }), $ip, $user, $status, $uri.Substring(0, [Math]::Min(120, $uri.Length)))
                        }
                    }
                }

                if (-not $isNemesIIS -and ($uri -match $WebshellQueryRegex -or $query -match $WebshellQueryRegex)) {
                    $reqText = if ($query -and $query -ne '-') { "${uri}?${query}" } else { $uri }
                    if ($status -eq '404') {
                        $ws404Hits++
                        if ($ws404Hits -le 3) { Add-Finding "LOW" "IIS-WebshellProbe" "$($log.Name): $ip (HTTP 404): $reqText" }
                    } else {
                        $wsHits++
                        if ($wsHits -le 5) { Add-Finding "CRITICAL" "IIS-WebshellCmd" "[$phase] $($log.Name): $ip (HTTP $status): $reqText" }
                    }
                }

                if ($ip -and $status -eq '404' -and ($uri -match '~\d' -or $uriDec -match '~\d')) {
                    if (-not $shortInfo.ContainsKey($ip)) { $shortInfo[$ip] = @{ Count = 0; Pre = 0; Post = 0 } }
                    $shortInfo[$ip].Count++
                    if ($isPre) { $shortInfo[$ip].Pre++ } else { $shortInfo[$ip].Post++ }
                } elseif ($ip -and $status -eq '206') {
                    $bRaw = if ($iBytes -ge 0) { $cols[$(if ($iBytes -gt $iStem) { $iBytes + $extra } else { $iBytes })] } else { '0' }
                    $bVal = 0L; [void][long]::TryParse($bRaw, [ref]$bVal)
                    $w32  = if ($iWin32 -ge 0) { $cols[$(if ($iWin32 -gt $iStem) { $iWin32 + $extra } else { $iWin32 })] } else { '' }
                    $ver  = if ($iVer   -ge 0) { $cols[$(if ($iVer   -gt $iStem) { $iVer   + $extra } else { $iVer })]   } else { '' }
                    if (-not $p206Info.ContainsKey($ip)) {
                        $p206Info[$ip] = @{
                            Count = 0; Pre = 0; Post = 0; MaxBytes = 0L
                            Win32 = [System.Collections.Generic.HashSet[string]]::new()
                            Ver   = [System.Collections.Generic.HashSet[string]]::new()
                        }
                    }
                    $pi = $p206Info[$ip]
                    $pi.Count++
                    if ($isPre) { $pi.Pre++ } else { $pi.Post++ }
                    if ($bVal -gt $pi.MaxBytes) { $pi.MaxBytes = $bVal }
                    if ($w32) { [void]$pi.Win32.Add($w32) }
                    if ($ver) { [void]$pi.Ver.Add($ver) }
                }
            }
        } finally {
            $sr.Dispose()
            $fs.Dispose()
        }

        if ($nemPreBlocked  -gt 5) { Add-Finding "MEDIUM" "NemesIIS-IISLog" "$($log.Name): Total $nemPreBlocked pre-boot/unpatched non-2xx NemesIIS requests." }
        if ($nemPostBlocked -gt 0) { Add-Finding "INFO"   "NemesIIS-IISLog" "$($log.Name): $nemPostBlocked post-patch NemesIIS attempt(s) rejected (non-2xx)." }
        if ($wsHits         -gt 5) { Add-Finding "CRITICAL" "IIS-WebshellCmd" "$($log.Name): Total $wsHits non-404 command-like requests." }
        if ($ws404Hits      -gt 3) { Add-Finding "LOW" "IIS-WebshellProbe" "$($log.Name): Total $ws404Hits command-like 404 probes." }

        foreach ($ip in $shortInfo.Keys) {
            if ($p206Info.ContainsKey($ip)) {
                $si = $shortInfo[$ip]; $pi = $p206Info[$ip]
                $preHit = ($si.Pre -gt 0 -or $pi.Pre -gt 0)
                $sev = if ($preHit -or (-not $iis2Active)) { "HIGH" } else { "LOW" }
                $tag = if ($preHit) { "PRE-BOOT" } elseif (-not $iis2Active) { "UNPATCHED/UNVERIFIED" } else { "POST-PATCH" }
                Add-Finding $sev "IIS2Bleed-IISLog" ("[{0}] {1}: {2} triggered {3} short-name 404 + {4} HTTP 206 (maxBytes={5}, win32={6}, ver={7})" -f $tag, $log.Name, $ip, $si.Count, $pi.Count, $pi.MaxBytes, ($pi.Win32 -join ','), ($pi.Ver -join ','))
            }
        }
    }
} else {
    Write-Host "[INFO]           IIS log folder not found ($IISLogPath) - IIS log checks skipped." -ForegroundColor Gray
}

# -------------------------------------------------------------------------
# 6. Output & Exit Code
# -------------------------------------------------------------------------
if ($Findings.Count -gt 0) {
    $order = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2; LOW = 3; INFO = 4 }
    $Findings | Sort-Object { $order[$_.Severity] }, Category | Format-Table -AutoSize -Wrap
    $hasSevere = [bool]($Findings | Where-Object { $_.Severity -in 'CRITICAL', 'HIGH' })
    $exitCode  = if ($hasSevere -or $AlertOnAll) { 1 } else { 0 }
    if ($exitCode -eq 0) {
        Write-Host "[INFO] Only MEDIUM/LOW/INFO findings present - exiting 0 (pass -AlertOnAll to exit 1 on any finding)." -ForegroundColor Gray
    }
} else {
    Write-Host "[+] No NemesIIS, IIS2Bleed, CVE-2026-105519, or post-exploitation indicators found on $env:COMPUTERNAME." -ForegroundColor Green
    $exitCode = 0
}

if ($PauseOnExit) { Read-Host "Press Enter to exit (Code: $exitCode)" }
exit $exitCode
