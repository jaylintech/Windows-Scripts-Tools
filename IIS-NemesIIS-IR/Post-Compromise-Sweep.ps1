<#
.SYNOPSIS
    Post-compromise sweep for an IIS server exposed to NemesIIS (CVE-2026-142748),
    IIS2Bleed (CVE-2026-145705), and RD Web / Forms-auth path bypasses (CVE-2026-105519).
    READ-ONLY by default: collects evidence and flags anomalies without changing host state.

.DESCRIPTION
    Correlates IIS/HTTPERR UTC logs with Windows Event Logs and host artifacts.
    Console timestamps print full 4-digit year in both UTC and local time (Z / L) to avoid
    year-boundary and cross-midnight offset mistakes.
    Full datasets export to CSV/TXT in -OutDir alongside transcript.txt, FLAGS.csv, and a .zip.

    Sections:
      0  Context: OS build, System.Web.dll versions, patches, boot time, audit coverage, retention, IIS sites/pools
      1  IIS + HTTPERR logs: attacker IPs, NemesIIS (incl. X-C / o / e stubs), CVE-2026-105519 RD Web bypass + usage summary, IIS2Bleed ~1/206
      2  ASP.NET (1309/1315/1316) / w3wp / crash events and kernel dumps
      3  Process creation (4688, Sysmon 1) and live suspicious processes
      4  Logons (streamed 4624, uncapped non-0xc0000064 4625 via XPath + capped sample, 4648, RDP/RD Gateway)
      5  Accounts and local Administrators group
      6  Persistence: services, tasks (incl. Edge-masquerading/hex MSBuild tasks), Run keys, third-party remote-access tools, Winlogon, IFEO, accessibility, WMI, startup, IIS modules
      7  Filesystem: modified files, ransomware-wave IOCs (.sorry/.tmpab, DeviceHealth*, resp1a2b3/nms_k7p, bare o/e temp files), compiled ASP.NET payloads (locked-file safe), web-root scan, explicit + AutoGenKeys (with Win32 LastWriteTime)
      8  Defender: posture, detections, exclusions, tampering events
      9  PowerShell (4104/400), opt-in PSReadLine history, BITS, Prefetch, USN Journal info/opt-in scan, BAM
     10  Network (incl. port 18445 / poolGate checks), active firewall profiles + wide-open inbound rules, firewall change events, HTTP.sys URLs, log clearing

.PARAMETER StartUTC
    Start of the review window in UTC. Default: 72 hours ago.
.PARAMETER EndUTC
    End of the review window in UTC. Default: now.
.PARAMETER AttackerIPs
    Known-bad source IPs to highlight in IIS and HTTPERR logs.
.PARAMETER ExpectedPaths
    Normal URL path prefixes for this host. 2xx/POST traffic outside these is saved for review.
.PARAMETER ExcludePaths
    Folder fragments ignored when flagging new files (still written to files_in_window.csv), e.g. 'YourRMM\scripting'.
.PARAMETER TrustedRemoteTools
    Substrings identifying authorized remote-access tools (e.g. relay host or 16-char thumbprint).
    All detected tools are still saved to remote_access_tools.csv with Trusted=$true/$false.
.PARAMETER ExcludeUserSID
    Optional user SID(s) whose PowerShell 4104 matches are downgraded from HIGH to INFO
    (still saved to ps_scriptblocks_4104.csv and FLAGS.csv for auditability).
.PARAMETER MaxFailedLogons
    Cap for the raw 4625 sample (includes nonexistent users 0xc0000064). Default: 50000 (0 skips sample).
    All non-0xc0000064 failures across the full window are ALWAYS queried uncapped via server-side XPath.
.PARAMETER FlushIISLogs
    Opt-in: runs 'netsh http flush logbuffer' before reading IIS logs to capture the most recent ~60 seconds.
.PARAMETER IncludePSHistory
    Opt-in: copies modified users' PSReadLine ConsoleHost_history.txt files into -OutDir.
    Off by default to avoid bundling accidentally pasted credentials into archive files.
.PARAMETER ScanUsnJournal
    Opt-in: streams 'fsutil usn readjournal' looking for web scripts, dumps, ransomware extensions, and NemesIIS drop filenames.
.PARAMETER IISLogPath
    Root folder of IIS W3C logs. Default: C:\inetpub\logs\LogFiles
.PARAMETER OutDir
    Output folder. Default: C:\Temp\IR-<COMPUTERNAME>-<yyyyMMdd-HHmm>

.EXAMPLE
    .\Post-Compromise-Sweep.ps1
.EXAMPLE
    .\Post-Compromise-Sweep.ps1 -StartUTC "2026-12-08 00:00" -AttackerIPs 203.0.113.10, 198.51.100.7 -FlushIISLogs
.EXAMPLE
    .\Post-Compromise-Sweep.ps1 -TrustedRemoteTools 'instance-abc123','0123456789abcdef' -ExcludePaths 'YourRMM\scripting'
#>
# NEMESIIS-TRIAGE-SELF-EXCLUDE
[CmdletBinding()]
param(
    [datetime]$StartUTC           = (Get-Date).ToUniversalTime().AddHours(-72),
    [datetime]$EndUTC             = (Get-Date).ToUniversalTime(),
    [string[]]$AttackerIPs        = @(),
    [string[]]$ExpectedPaths      = @('/RDWeb', '/Rpc', '/RpcWithCert', '/remoteDesktopGateway'),
    [string[]]$ExcludePaths       = @(),
    [string[]]$TrustedRemoteTools = @(),
    [string[]]$ExcludeUserSID     = @(),
    [int]$MaxFailedLogons         = 50000,
    [switch]$FlushIISLogs,
    [switch]$IncludePSHistory,
    [switch]$ScanUsnJournal,
    [string]$IISLogPath           = 'C:\inetpub\logs\LogFiles',
    [string]$OutDir               = ("C:\Temp\IR-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
)

# ------------------------------------------------------------------------------------------
# Setup & Helpers
# ------------------------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "Run as Administrator (Security log, Defender, Firewall, and IIS config require elevation)."; exit 2 }

$AttackerIPs        = @($AttackerIPs        | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
$ExpectedPaths      = @($ExpectedPaths      | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
$ExcludePaths       = @($ExcludePaths       | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
$TrustedRemoteTools = @($TrustedRemoteTools | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

$AttackerSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($aip in $AttackerIPs) { [void]$AttackerSet.Add($aip) }
$ExcludedSidSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($esid in @($ExcludeUserSID | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) { [void]$ExcludedSidSet.Add($esid.Trim()) }

$StartUTC   = [datetime]::SpecifyKind($StartUTC, 'Utc')
$EndUTC     = [datetime]::SpecifyKind($EndUTC, 'Utc')
$StartLocal = $StartUTC.ToLocalTime()
$EndLocal   = $EndUTC.ToLocalTime()
$TzOffset   = [TimeZoneInfo]::Local.GetUtcOffset((Get-Date))
$TzLabel    = '{0}{1:hh\:mm}' -f $(if ($TzOffset -lt [TimeSpan]::Zero) { '-' } else { '+' }), $TzOffset
$MeSid      = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$SelfMarker = 'NEMESIIS-TRIAGE-SELF-EXCLUDE'
$SelfNames  = '(?i)(Invoke-NemesIISTriage|NemesIIS-IIS2Bleed-Triage|Post-Compromise-Sweep)\.ps1$'

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Start-Transcript -Path (Join-Path $OutDir 'transcript.txt') -Force | Out-Null

$Flags      = [System.Collections.Generic.List[object]]::new()
$FlagCount  = @{}
$FlagCap    = 25
$PrivateIP  = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1$|fe80:|-$|$)'
$Susp       = '(?i)(\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\PerfLogs\\|DeviceHealth|powershell|pwsh|\bcmd(\.exe)?\s+/[ck]\b|mshta|msbuild|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|cloudflared|xmrig|tdagent|poolGate|FromBase64|\s-e(nc|ncodedcommand)?\s|https?://)'
$SuspStrong = '(?i)(\\Windows\\Temp\\|\\AppData\\|\\Users\\Public\\|\\PerfLogs\\|DeviceHealth|powershell|pwsh|\bcmd(\.exe)?\s+/[ck]\b|mshta|msbuild|certutil|bitsadmin|cloudflared|xmrig|tdagent|poolGate|FromBase64|\s-e(nc|ncodedcommand)?\s|https?://)'
$ReconCmd   = '(?i)(\bwhoami\b|\bnet1?(\.exe)?\s+(user|localgroup|group|view|share|use)|\bnltest\b|\bsysteminfo\b|\bquser\b|\bqwinsta\b|\btasklist\b|\bipconfig\b|\barp\s+-a|certutil.*-urlcache|bitsadmin|FromBase64String|DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Invoke-Expression|\biex\b|comsvcs|MiniDump|procdump|sekurlsa|mimikatz|vssadmin|ntdsutil|reg(\.exe)?\s+save|Add-MpPreference|Set-MpPreference|New-LocalUser|Add-LocalGroupMember|-enc\s|msbuild\.exe|cloudflared|xmrig|tdagent|poolGate)'
$SuspBins   = '(?i)\\(whoami|nltest|net|net1|certutil|bitsadmin|procdump|godpotato|sweetpotato|printspoofer|juicypotato|gp|msbuild|csc|cvtres|cloudflared|xmrig|tdagent|.*potato.*)\.exe$'

if (-not ('SweepWin32.RegTime' -as [type])) {
    try {
        Add-Type -MemberDefinition '[DllImport("advapi32.dll", CharSet=CharSet.Unicode)] public static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle hKey, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e, IntPtr f, IntPtr g, IntPtr h, IntPtr i, IntPtr j, out long lw);' -Name RegTime -Namespace SweepWin32 -ErrorAction Stop
    } catch { }
}

function FmtTime {
    param([datetime]$Utc)
    $u = if ($Utc.Kind -eq [DateTimeKind]::Utc) { $Utc } else { $Utc.ToUniversalTime() }
    $l = $u.ToLocalTime()
    $lFmt = if ($u.Date -ne $l.Date) { $l.ToString('yyyy-MM-dd HH:mm:ss') } else { $l.ToString('HH:mm:ss') }
    "{0}Z ({1}L)" -f $u.ToString('yyyy-MM-dd HH:mm:ss'), $lFmt
}
function Flag {
    param([string]$Sev, [string]$Area, [string]$Detail)
    if (-not $FlagCount.ContainsKey($Area)) { $FlagCount[$Area] = 0 }
    $FlagCount[$Area]++
    $Flags.Add([pscustomobject]@{ Severity = $Sev; Area = $Area; Detail = $Detail })
    if ($FlagCount[$Area] -le $FlagCap) {
        $color = switch ($Sev) { 'CRITICAL' { 'Red' } 'HIGH' { 'Red' } 'MEDIUM' { 'Yellow' } 'GAP' { 'Magenta' } 'LOW' { 'DarkCyan' } default { 'Gray' } }
        Write-Host ("  [{0}] {1} - {2}" -f $Sev, $Area, $Detail) -ForegroundColor $color
    }
}
function Section { param([string]$Title) Write-Host "`n=== $Title ===" -ForegroundColor Cyan }
function Save {
    param($Data, [string]$Name)
    $rows = @($Data | Where-Object { $null -ne $_ })
    if ($rows.Count -gt 0) {
        $rows | Export-Csv -Path (Join-Path $OutDir "$Name.csv") -NoTypeInformation -Encoding UTF8
        Write-Host ("  -> {0} rows saved to {1}.csv" -f $rows.Count, $Name) -ForegroundColor DarkGray
    } else {
        Write-Host "  -> none ($Name)" -ForegroundColor DarkGray
    }
}
function Get-Ev {
    param([hashtable]$Filter)
    $f = $Filter.Clone()
    $f['StartTime'] = $StartLocal
    $f['EndTime']   = $EndLocal
    try { @(Get-WinEvent -FilterHashtable $f -ErrorAction Stop) } catch { @() }
}
function EvData {
    param($Ev)
    $h = @{}
    ([xml]$Ev.ToXml()).Event.EventData.Data | ForEach-Object { if ($_.Name) { $h[$_.Name] = $_.'#text' } }
    $h
}
function SidName {
    param($Sid)
    if (-not $Sid) { return '' }
    try { ([Security.Principal.SecurityIdentifier]"$Sid").Translate([Security.Principal.NTAccount]).Value } catch { "$Sid" }
}
function Read-Shared {
    param([string]$Path)
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    $sr = [IO.StreamReader]::new($fs)
    try { while ($null -ne ($l = $sr.ReadLine())) { $l } } finally { $sr.Dispose(); $fs.Dispose() }
}
function Read-BytesShared {
    param([string]$Path)
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    $ms = [IO.MemoryStream]::new()
    try { $fs.CopyTo($ms); return ,$ms.ToArray() }
    finally { $ms.Dispose(); $fs.Dispose() }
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
function Short {
    param([string]$s, [int]$n = 200)
    if (-not $s) { return '' }
    $s = $s -replace '\s+', ' '
    if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s }
}

Write-Host "`n##### Post-Compromise Sweep: $env:COMPUTERNAME #####" -ForegroundColor Cyan
Write-Host ("Window (UTC):   {0}Z -> {1}Z" -f $StartUTC.ToString('yyyy-MM-dd HH:mm'), $EndUTC.ToString('yyyy-MM-dd HH:mm'))
Write-Host ("Window (Local): {0} -> {1} (UTC{2})" -f $StartLocal.ToString('yyyy-MM-dd HH:mm'), $EndLocal.ToString('yyyy-MM-dd HH:mm'), $TzLabel)
Write-Host ("Attacker IPs:   {0}" -f $(if ($AttackerIPs.Count -gt 0) { $AttackerIPs -join ', ' } else { '(none supplied)' }))
Write-Host ("Expected paths: {0}" -f $(if ($ExpectedPaths.Count -gt 0) { $ExpectedPaths -join ', ' } else { '(none - all 2xx/POST logged)' }))
Write-Host "Output:         $OutDir"

# ------------------------------------------------------------------------------------------
# 0. Context
# ------------------------------------------------------------------------------------------
Section "0. CONTEXT: OS/PATCH STATE, REBOOT, AUDIT COVERAGE, IIS LAYOUT"
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Host ("  OS Build:  {0} ({1}.{2})" -f $cv.ProductName, $cv.CurrentBuild, $cv.UBR)
Get-Item "$env:windir\Microsoft.NET\Framework*\v*\System.Web.dll" -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host ("  .NET DLL:  {0} | {1}" -f $_.FullName, $_.VersionInfo.ProductVersion)
}
$bootUTC = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
Write-Host ("  Last boot: {0}  |  PendingReboot={1}" -f (FmtTime $bootUTC), $rebootPending)

Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID, Description, InstalledOn |
    Format-Table -AutoSize | Out-Host
$wu = Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19 } |
    Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, @{N = 'Update'; E = { $_.Properties[0].Value } }
$wu | Format-Table -AutoSize -Wrap | Out-Host
Save $wu 'windows_update_installs'

$procAudit = (auditpol /get /subcategory:"Process Creation" 2>$null) -join ' '
if ($procAudit -notmatch 'Success') { Flag 'GAP' 'Audit' 'Process Creation auditing (4688) is OFF (early-boot lsass/services/winlogon entries are normal before policy loads)' }
$cmdLineOn = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
if ($procAudit -match 'Success' -and $cmdLineOn -ne 1) { Flag 'GAP' 'Audit' '4688 is enabled but ProcessCreationIncludeCmdLine_Enabled is NOT set to 1' }
$Sysmon = [bool](Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)
if (-not $Sysmon) { Flag 'GAP' 'Audit' 'Sysmon not installed' }
$sbl = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue).EnableScriptBlockLogging
if ($sbl -ne 1) { Flag 'INFO' 'Audit' 'Script Block Logging not enforced by policy (4104 still logs suspicious blocks by default)' }
foreach ($ln in 'Security', 'System', 'Microsoft-Windows-PowerShell/Operational') {
    $meta   = Get-WinEvent -ListLog $ln -ErrorAction SilentlyContinue
    $oldest = Get-WinEvent -LogName $ln -MaxEvents 1 -Oldest -ErrorAction SilentlyContinue
    if ($oldest -and $oldest.TimeCreated -gt $StartLocal) {
        $mb = if ($meta) { [math]::Round($meta.MaximumSizeInBytes / 1MB, 0) } else { '?' }
        Flag 'GAP' 'Retention' ("{0} log (max {1} MB) starts at {2} - window start not covered" -f $ln, $mb, (FmtTime $oldest.TimeCreated))
    }
}

$AhcPath     = "$env:windir\System32\inetsrv\config\applicationHost.config"
$Ahc         = $null
if (Test-Path $AhcPath) { try { $Ahc = [xml](Get-Content $AhcPath -Raw) } catch { } }
$WebRoots    = [System.Collections.Generic.List[string]]::new()
$WebRoots.Add('C:\inetpub\wwwroot')
$IISLogRoots = [System.Collections.Generic.List[string]]::new()
if ($IISLogPath) { $IISLogRoots.Add($IISLogPath) }
if ($Ahc) {
    $defLog = $Ahc.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory
    if ($defLog) { $IISLogRoots.Add([Environment]::ExpandEnvironmentVariables($defLog)) }
    $siteRows = foreach ($s in $Ahc.configuration.'system.applicationHost'.sites.site) {
        $siteLog = $s.logFile.directory
        if ($siteLog) { $IISLogRoots.Add([Environment]::ExpandEnvironmentVariables($siteLog)) }
        foreach ($app in $s.application) {
            foreach ($v in $app.virtualDirectory) {
                $pp = [Environment]::ExpandEnvironmentVariables($v.physicalPath)
                $WebRoots.Add($pp)
                [pscustomobject]@{ SiteId = $s.id; Site = $s.name; App = $app.path; VDir = $v.path; AppPool = $app.applicationPool; PhysicalPath = $pp }
            }
        }
    }
    Write-Host "`n  IIS sites/apps:" -ForegroundColor Gray
    $siteRows | Format-Table -AutoSize | Out-Host
    Save $siteRows 'iis_sites'
    $poolRows = foreach ($p in $Ahc.configuration.'system.applicationHost'.applicationPools.add) {
        $idType = $p.processModel.identityType; if (-not $idType) { $idType = 'ApplicationPoolIdentity' }
        [pscustomobject]@{ AppPool = $p.name; AutoStart = $p.autoStart; Identity = $idType; User = $p.processModel.userName; LoadUserProfile = $p.processModel.loadUserProfile }
    }
    Write-Host "  App pools:" -ForegroundColor Gray
    $poolRows | Format-Table -AutoSize | Out-Host
    Save $poolRows 'iis_apppools'
}
$WebRoots    = @($WebRoots    | Select-Object -Unique | Where-Object { $_ -and (Test-Path $_) })
$IISLogRoots = @($IISLogRoots | Select-Object -Unique | Where-Object { $_ -and (Test-Path $_) })

# ------------------------------------------------------------------------------------------
# 1. IIS + HTTPERR logs
# ------------------------------------------------------------------------------------------
Section "1. IIS LOGS: NEMESIIS, RD WEB BYPASS (CVE-2026-105519), IIS2BLEED, UNEXPECTED PATHS"
if ($FlushIISLogs) {
    Write-Host "  Flushing HTTP.sys log buffer..." -ForegroundColor DarkGray
    netsh http flush logbuffer | Out-Null
}

$ExpectedRegex = if ($ExpectedPaths.Count -gt 0) {
    '(?i)^(' + (($ExpectedPaths | ForEach-Object { [regex]::Escape($_.TrimEnd('/')) }) -join '|') + ')(/|$)'
} else { '(?!)' }

$NemPat       = '(?i)(WinSxS|aspnet_webadmin|NEMESIIS|/\.\.\./|^/(\(X\([^)]*\)\)/)?:[\u201C\u201D\uFF02"],1\)|Shared[+\s]Sub[+\s]New|o_[a-z0-9]{6}\.txt|Request\.Headers\(["'']X-C["'']\)|WriteFile\([^)]*["''][oe]["'']\)|GetTempPath|KB2345|resp1a2b3\.aspx|nms_k7p\.aspx|poolGate)'
$RdSafeAsset  = '(?i)(^/RDWeb/Pages/([a-z]{2,3}(-[a-z0-9]+)*/)?(login\.aspx|password\.aspx|default\.ico|Site\.xsl|RDWAStrings\.xml|webfeed\.xsl)$|^/RDWeb/webclient/.*\.(html?|json|js|css|png|gif|ico|jpe?g|svg|woff2?|wasm|txt|map)$|\.(css|js|png|gif|ico|jpe?g|svg|woff2?)$)'
$RdObfuscated = '(?i)(%[0-9a-f]{2}|~\d|\.\.|/\./|\\|\./)'

$iisRows       = [System.Collections.Generic.List[object]]::new()
$rdWebActivity = [System.Collections.Generic.List[object]]::new()
$shortInfo     = @{}
$p206Info      = @{}
$iisLogs       = @(@(foreach ($lr in $IISLogRoots) {
    Get-ChildItem $lr -Recurse -Filter 'u_ex*.log' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTimeUtc -ge $StartUTC.AddDays(-1) }
}) | Sort-Object FullName -Unique)

Write-Host ("  Scanning {0} IIS W3C log file(s)..." -f @($iisLogs).Count) -ForegroundColor DarkGray
foreach ($log in $iisLogs) {
    $fCount = 0
    $iDate = -1; $iTime = -1; $iIp = -1; $iMethod = -1; $iStem = -1; $iQuery = -1
    $iUser = -1; $iStatus = -1; $iWin32 = -1; $iBytes = -1; $iTaken = -1; $iUA = -1; $iVer = -1
    foreach ($line in (Read-Shared $log.FullName)) {
        if ($line.StartsWith('#Fields:')) {
            $fields  = $line.Substring(8).Trim().Split(' ')
            $fCount  = $fields.Count
            $iDate   = [Array]::IndexOf($fields, 'date')
            $iTime   = [Array]::IndexOf($fields, 'time')
            $iIp     = [Array]::IndexOf($fields, 'c-ip')
            $iMethod = [Array]::IndexOf($fields, 'cs-method')
            $iStem   = [Array]::IndexOf($fields, 'cs-uri-stem')
            $iQuery  = [Array]::IndexOf($fields, 'cs-uri-query')
            $iUser   = [Array]::IndexOf($fields, 'cs-username')
            $iStatus = [Array]::IndexOf($fields, 'sc-status')
            $iWin32  = [Array]::IndexOf($fields, 'sc-win32-status')
            $iBytes  = [Array]::IndexOf($fields, 'sc-bytes')
            $iTaken  = [Array]::IndexOf($fields, 'time-taken')
            $iUA     = [Array]::IndexOf($fields, 'cs(User-Agent)')
            $iVer    = [Array]::IndexOf($fields, 'cs-version')
            continue
        }
        if ($fCount -eq 0 -or $line.Length -eq 0 -or $line[0] -eq '#') { continue }
        $c = $line.Split(' ')
        $ex = $c.Count - $fCount
        if ($ex -lt 0 -or ($ex -gt 0 -and $iStem -lt 0) -or $iDate -lt 0 -or $iTime -lt 0 -or $iStem -lt 0 -or $iStatus -lt 0) { continue }

        $dPos = if ($iDate -gt $iStem) { $iDate + $ex } else { $iDate }
        $tPos = if ($iTime -gt $iStem) { $iTime + $ex } else { $iTime }
        $ts = [datetime]::MinValue
        if (-not [datetime]::TryParseExact(($c[$dPos] + ' ' + $c[$tPos]), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$ts)) { continue }
        if ($ts -lt $StartUTC -or $ts -gt $EndUTC) { continue }

        $stem   = if ($ex -eq 0) { $c[$iStem] } else { $c[$iStem..($iStem + $ex)] -join ' ' }
        $st     = $c[$(if ($iStatus -gt $iStem) { $iStatus + $ex } else { $iStatus })]
        $m      = if ($iMethod -ge 0) { $c[$(if ($iMethod -gt $iStem) { $iMethod + $ex } else { $iMethod })] } else { '' }
        $ip     = if ($iIp     -ge 0) { $c[$(if ($iIp     -gt $iStem) { $iIp     + $ex } else { $iIp })]     } else { '' }
        $un     = if ($iUser   -ge 0) { $c[$(if ($iUser   -gt $iStem) { $iUser   + $ex } else { $iUser })]   } else { '-' }
        $is2xx  = ($st.Length -gt 0 -and $st[0] -eq '2')
        $isPre  = ($ts -lt $bootUTC)

        $stemDec = $stem
        if ($stem.IndexOf('%') -ge 0) { try { $stemDec = [Uri]::UnescapeDataString($stem) } catch { $stemDec = $stem } }

        $isNem    = ($stem -match $NemPat) -or (($stemDec -ne $stem) -and ($stemDec -match $NemPat))
        $isShort  = ($stem -match '~\d') -or (($stemDec -ne $stem) -and ($stemDec -match '~\d'))
        $isObf    = ($stem -match $RdObfuscated) -or (($stemDec -ne $stem) -and ($stemDec -match $RdObfuscated))
        $isRdPath = ($stem -match '(?i)rdweb') -or (($stemDec -ne $stem) -and ($stemDec -match '(?i)rdweb'))

        $why = [System.Collections.Generic.List[string]]::new()
        if ($ip -and $AttackerSet.Contains($ip))               { $why.Add('AttackerIP') }
        if ($isNem)                                            { $why.Add('NemesIIS-pattern') }
        if ($stem -notmatch $ExpectedRegex -and $is2xx)        { $why.Add('Unexpected-2xx') }
        if ($m -eq 'POST' -and $stem -notmatch $ExpectedRegex) { $why.Add('Unexpected-POST') }

        if ($isShort) {
            $why.Add('ShortName-8.3')
            if ($ip) {
                if (-not $shortInfo.ContainsKey($ip)) { $shortInfo[$ip] = @{ Count = 0; Pre = 0; Post = 0 } }
                $shortInfo[$ip].Count++
                if ($isPre) { $shortInfo[$ip].Pre++ } else { $shortInfo[$ip].Post++ }
            }
        }
        if ($st -eq '206' -and $ip) {
            $bRaw = if ($iBytes -ge 0) { $c[$(if ($iBytes -gt $iStem) { $iBytes + $ex } else { $iBytes })] } else { '0' }
            $bVal = 0L; [void][long]::TryParse($bRaw, [ref]$bVal)
            $w32  = if ($iWin32 -ge 0) { $c[$(if ($iWin32 -gt $iStem) { $iWin32 + $ex } else { $iWin32 })] } else { '' }
            $ver  = if ($iVer   -ge 0) { $c[$(if ($iVer   -gt $iStem) { $iVer   + $ex } else { $iVer })]   } else { '' }
            if (-not $p206Info.ContainsKey($ip)) {
                $p206Info[$ip] = @{
                    Count = 0; Pre = 0; Post = 0; MaxBytes = 0L
                    Win32 = [System.Collections.Generic.HashSet[string]]::new()
                    Ver   = [System.Collections.Generic.HashSet[string]]::new()
                    Paths = [System.Collections.Generic.HashSet[string]]::new()
                }
            }
            $pi = $p206Info[$ip]
            $pi.Count++
            if ($isPre) { $pi.Pre++ } else { $pi.Post++ }
            if ($bVal -gt $pi.MaxBytes) { $pi.MaxBytes = $bVal }
            if ($w32) { [void]$pi.Win32.Add($w32) }
            if ($ver) { [void]$pi.Ver.Add($ver) }
            if ($pi.Paths.Count -lt 5) { [void]$pi.Paths.Add((Short $stem 80)) }
        }

        # CVE-2026-105519 RD Web Forms-auth / path-equivalence check (evaluated on cs-uri-stem only)
        if ($isRdPath -and -not $isNem) {
            if ($m -eq 'POST' -and $stemDec -match '(?i)login\.aspx$' -and $st -eq '302') {
                $rdWebActivity.Add([pscustomobject]@{ TimeUTC = $ts; IP = $ip; User = $un; Method = $m; Status = $st; Action = 'Login-302'; Uri = $stem })
            } elseif (($st -eq '200' -or $st -eq '206') -and ($stem -notmatch $RdSafeAsset -or $isObf)) {
                if ($un -and $un -ne '-' -and -not $isObf) {
                    $act = if ($stem -match '(?i)\.rdp$') { 'RDP-Download' } elseif ($stem -match '(?i)/Feed') { 'Feed' } else { 'Page-2xx' }
                    $rdWebActivity.Add([pscustomobject]@{ TimeUTC = $ts; IP = $ip; User = $un; Method = $m; Status = $st; Action = $act; Uri = $stem })
                } else {
                    $why.Add('RDWeb-AuthBypass-Check')
                }
            } elseif ($st -eq '500' -and $isObf) {
                $why.Add('RDWeb-Obfuscated-500')
            }
        }

        if ($why.Count -gt 0) {
            $iisRows.Add([pscustomobject]@{
                TimeUTC     = $ts
                Phase       = if ($isPre) { 'PRE-BOOT' } else { 'POST-BOOT' }
                Log         = $log.Name
                IP          = $ip
                User        = $un
                Method      = $m
                Status      = $st
                Win32Status = if ($iWin32 -ge 0) { $c[$(if ($iWin32 -gt $iStem) { $iWin32 + $ex } else { $iWin32 })] } else { '' }
                Bytes       = if ($iBytes -ge 0) { $c[$(if ($iBytes -gt $iStem) { $iBytes + $ex } else { $iBytes })] } else { '' }
                TimeTakenMs = if ($iTaken -ge 0) { $c[$(if ($iTaken -gt $iStem) { $iTaken + $ex } else { $iTaken })] } else { '' }
                HttpVersion = if ($iVer   -ge 0) { $c[$(if ($iVer   -gt $iStem) { $iVer   + $ex } else { $iVer })]   } else { '' }
                Reason      = ($why -join ',')
                Uri         = $stem
                Query       = if ($iQuery -ge 0) { $c[$(if ($iQuery -gt $iStem) { $iQuery + $ex } else { $iQuery })] } else { '' }
                UserAgent   = if ($iUA    -ge 0) { $c[$(if ($iUA    -gt $iStem) { $iUA    + $ex } else { $iUA })]    } else { '' }
            })
        }
    }
}
Save $iisRows 'iis_hits'
Save $rdWebActivity 'rdweb_activity'

if ($rdWebActivity.Count -gt 0) {
    Write-Host "`n  Authenticated RD Web portal activity (verify before stopping RDWebAccess):" -ForegroundColor Gray
    $rdWebActivity | Group-Object User | ForEach-Object {
        $g = $_.Group | Sort-Object TimeUTC
        [pscustomobject]@{
            User      = $_.Name
            Logins302 = @($g | Where-Object Action -eq 'Login-302').Count
            RdpFiles  = @($g | Where-Object Action -eq 'RDP-Download').Count
            FeedHits  = @($g | Where-Object Action -eq 'Feed').Count
            IPs       = (($g.IP | Select-Object -Unique) -join ', ')
            LastUTC   = $g[-1].TimeUTC.ToString('yyyy-MM-dd HH:mm')
        }
    } | Format-Table -AutoSize -Wrap | Out-Host
}

foreach ($h in ($iisRows | Where-Object { $_.Reason -match 'AttackerIP|NemesIIS' -and $_.Status -match '^2' })) {
    $note = if ($h.Phase -eq 'POST-BOOT') { 'POST-BOOT - VERIFY PATCH/BYPASS' } else { 'PRE-BOOT' }
    Flag 'CRITICAL' 'IIS-Exploit' ("[{0}] {1} {2} got HTTP {3} ({4}B, {5}ms): {6}" -f $note, (FmtTime $h.TimeUTC), $h.IP, $h.Status, $h.Bytes, $h.TimeTakenMs, (Short $h.Uri 120))
}
foreach ($h in ($iisRows | Where-Object { $_.Reason -match 'RDWeb-AuthBypass-Check' })) {
    Flag 'CRITICAL' 'RDWeb-Bypass' ("[{0}] {1} {2} user={3} {4} {5} -> HTTP {6}" -f $h.Phase, (FmtTime $h.TimeUTC), $h.IP, $h.User, $h.Method, (Short $h.Uri 120), $h.Status)
}
$obf500 = @($iisRows | Where-Object { $_.Reason -match 'RDWeb-Obfuscated-500' })
if ($obf500.Count -gt 0) {
    Flag 'MEDIUM' 'RDWeb-Bypass' ("{0} obfuscated RD Web request(s) returned HTTP 500 - inspect iis_hits.csv" -f $obf500.Count)
}

$nemIPs = $iisRows | Where-Object { $_.Reason -match 'NemesIIS|AttackerIP' } | Group-Object IP
if ($nemIPs) {
    Write-Host "`n  Exploit-pattern / attacker IP activity by source:" -ForegroundColor Gray
    $nemIPs | ForEach-Object {
        $g = $_.Group | Sort-Object TimeUTC
        [pscustomobject]@{
            IP       = $_.Name
            Requests = $_.Count
            PreBoot  = @($g | Where-Object Phase -eq 'PRE-BOOT').Count
            PostBoot = @($g | Where-Object Phase -eq 'POST-BOOT').Count
            FirstUTC = $g[0].TimeUTC.ToString('yyyy-MM-dd HH:mm')
            LastUTC  = $g[-1].TimeUTC.ToString('yyyy-MM-dd HH:mm')
            Statuses = (($g.Status | Select-Object -Unique) -join ',')
        }
    } | Sort-Object Requests -Descending | Format-Table -AutoSize | Out-Host
}
$non2xx = @($iisRows | Where-Object { $_.Reason -match 'Unexpected-2xx|Unexpected-POST' -and $_.Reason -notmatch 'NemesIIS|AttackerIP|RDWeb-AuthBypass-Check' })
if ($non2xx.Count -gt 0) {
    Flag 'MEDIUM' 'IIS-Review' ("{0} 2xx/POST requests outside -ExpectedPaths from {1} IPs - review iis_hits.csv" -f $non2xx.Count, @($non2xx.IP | Select-Object -Unique).Count)
}

# IIS2Bleed: W3C logs omit Range headers; sc-bytes < file size does NOT rule out an OOB read exceeding a small Range
$p206 = foreach ($k in $p206Info.Keys) {
    $pi = $p206Info[$k]
    [pscustomobject]@{
        IP                = $k
        Responses206      = $pi.Count
        PreBoot206        = $pi.Pre
        PostBoot206       = $pi.Post
        MaxBytes          = $pi.MaxBytes
        Win32Statuses     = ($pi.Win32 -join ',')
        HttpVersions      = ($pi.Ver -join ',')
        ShortNameRequests = if ($shortInfo.ContainsKey($k)) { $shortInfo[$k].Count } else { 0 }
        SamplePaths       = ($pi.Paths -join '; ')
    }
}
Save ($p206 | Sort-Object Responses206 -Descending) 'iis_206_by_ip'
foreach ($k in $shortInfo.Keys) {
    if ($p206Info.ContainsKey($k)) {
        $si = $shortInfo[$k]; $pi = $p206Info[$k]
        $sev = if ($si.Pre -gt 0 -or $pi.Pre -gt 0) { 'HIGH' } else { 'LOW' }
        Flag $sev 'IIS2Bleed-Log' ("{0}: {1} short-name (~1) + {2} HTTP 206 (pre-boot 206={3}, post-boot={4}, maxBytes={5}, win32={6}, ver={7})" -f $k, $si.Count, $pi.Count, $pi.Pre, $pi.Post, $pi.MaxBytes, ($pi.Win32 -join ','), ($pi.Ver -join ','))
    }
}
if ($shortInfo.Count -gt 0) { Flag 'MEDIUM' 'IIS2Bleed-Probe' ("8.3 short-name (~1) requests from {0} IP(s) - see ShortName-8.3 rows in iis_hits.csv" -f $shortInfo.Count) }

Write-Host "`n  HTTPERR (requests HTTP.sys rejected before IIS):" -ForegroundColor Gray
$heParts = @('WinSxS', 'webadmin', 'NEMESIIS', 'poolGate', 'resp1a2b3', 'nms_k7p') + @($AttackerIPs | ForEach-Object { [regex]::Escape($_) })
$heRegex = '(?i)(' + ($heParts -join '|') + ')'
$heRows = foreach ($f in (Get-ChildItem "$env:windir\System32\LogFiles\HTTPERR" -Filter '*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $StartUTC.AddDays(-1) })) {
    foreach ($line in (Read-Shared $f.FullName)) {
        if ($line.Length -lt 19 -or $line[0] -eq '#') { continue }
        $hts = [datetime]::MinValue
        if ([datetime]::TryParseExact($line.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$hts)) {
            if ($hts -lt $StartUTC -or $hts -gt $EndUTC) { continue }
        }
        if ($line -match $heRegex) { [pscustomobject]@{ File = $f.Name; Line = $line } }
    }
}
Save $heRows 'httperr_hits'
if ($heRows) { Flag 'MEDIUM' 'HTTPERR' ("{0} HTTPERR line(s) in window match attacker IPs / exploit patterns" -f @($heRows).Count) }

# ------------------------------------------------------------------------------------------
# 2. ASP.NET (1309/1315/1316), w3wp and crash events
# ------------------------------------------------------------------------------------------
Section "2. ASP.NET / W3WP / CRASH EVENTS"
$asp = @(Get-Ev @{ LogName = 'Application'; ProviderName = 'ASP.NET 4.0.30319.0' } |
    Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, Id, @{N = 'Message'; E = { Short $_.Message 600 } })
Save $asp 'aspnet_events'
foreach ($a in ($asp | Where-Object { $_.Message -match '(?i)NEMESIIS|WinSxS|webadmin|ProcessStartInfo|StartWithCreateProcess|X-C|KB2345|resp1a2b3|nms_k7p' })) {
    Flag 'HIGH' 'ASP.NET' ("{0} Event {1}: {2}" -f (FmtTime $a.TimeUTC), $a.Id, (Short $a.Message 160))
}
$asp1315 = @($asp | Where-Object { $_.Id -eq 1315 }).Count
$asp1316 = @($asp | Where-Object { $_.Id -eq 1316 }).Count
Write-Host ("  ASP.NET forged-key / MAC replay counts in window: Event 1315 (Forms Auth)={0}, Event 1316 (ViewState MAC)={1}" -f $asp1315, $asp1316) -ForegroundColor Gray
if ($asp1315 -gt 0 -or $asp1316 -gt 0) {
    Flag 'MEDIUM' 'ASP.NET-Replay' ("{0} Event 1315 (Forms Auth) and {1} Event 1316 (ViewState MAC) failure(s) in window - verify rotation fallout vs. forged-key replay" -f $asp1315, $asp1316)
}
$was = Get-Ev @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Id = 5009, 5010, 5011, 5013 } |
    Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, Id, @{N = 'Message'; E = { Short $_.Message 300 } }
Save $was 'w3wp_crash_events'
if ($was) { Flag 'MEDIUM' 'w3wp' ("{0} worker-process crash/terminate event(s) (WAS 5009-5013)" -f @($was).Count) }
$bsod = @(Get-Ev @{ LogName = 'System'; Id = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting' }) +
        @(Get-Ev @{ LogName = 'System'; Id = 41; ProviderName = 'Microsoft-Windows-Kernel-Power' })
$bsodRows = $bsod | Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, Id, ProviderName, @{N = 'Message'; E = { Short $_.Message 300 } }
Save $bsodRows 'crash_events'
foreach ($b in $bsodRows) { Flag 'MEDIUM' 'Crash' ("{0} unexpected crash/bugcheck (ID {1})" -f (FmtTime $b.TimeUTC), $b.Id) }
$dumps = Get-ChildItem "$env:windir\Minidump\*.dmp", "$env:windir\MEMORY.DMP" -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -ge $StartUTC -and $_.LastWriteTimeUtc -le $EndUTC }
Save ($dumps | Select-Object FullName, Length, LastWriteTimeUtc) 'crash_dumps'
foreach ($d in $dumps) { Flag 'MEDIUM' 'Crash-Dump' ("{0} kernel dump {1} - check faulting module (http.sys = IIS2Bleed candidate)" -f (FmtTime $d.LastWriteTimeUtc), $d.FullName) }

# ------------------------------------------------------------------------------------------
# 3. Process creation & live suspicious processes
# ------------------------------------------------------------------------------------------
Section "3. PROCESS CREATION (4688 / SYSMON 1) & LIVE PROCESSES"
$procRows = [System.Collections.Generic.List[object]]::new()
foreach ($e in (Get-Ev @{ LogName = 'Security'; Id = 4688 })) {
    $d = EvData $e
    $procRows.Add([pscustomobject]@{ TimeUTC = $e.TimeCreated.ToUniversalTime(); Source = '4688'; User = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"; Parent = $d['ParentProcessName']; Image = $d['NewProcessName']; CommandLine = $d['CommandLine'] })
}
if ($Sysmon) {
    foreach ($e in (Get-Ev @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 })) {
        $d = EvData $e
        $procRows.Add([pscustomobject]@{ TimeUTC = $e.TimeCreated.ToUniversalTime(); Source = 'Sysmon1'; User = $d['User']; Parent = $d['ParentImage']; Image = $d['Image']; CommandLine = $d['CommandLine'] })
    }
}
Save $procRows 'process_creation'
foreach ($p in $procRows) {
    $t = FmtTime $p.TimeUTC
    if ($p.Parent -match '(?i)\\w3wp\.exe$') {
        if ($p.Image -match '(?i)\\(csc|vbc|cvtres)\.exe$') {
            $cSev = if ($p.CommandLine -match '(?i)WinSxS|aspnet_webadmin|DeviceHealth|\\Public\\') { 'HIGH' } else { 'LOW' }
            Flag $cSev 'w3wp-Compile' ("{0} w3wp compiled code: {1} {2}" -f $t, (Split-Path $p.Image -Leaf), (Short $p.CommandLine 120))
        } else {
            Flag 'CRITICAL' 'w3wp-Child' ("{0} w3wp spawned {1}: {2}" -f $t, $p.Image, (Short $p.CommandLine 160))
        }
    } elseif ($p.User -match '(?i)^(IIS APPPOOL\\|NT AUTHORITY\\IUSR)') {
        Flag 'CRITICAL' 'AppPool-Exec' ("{0} {1} ran {2}: {3}" -f $t, $p.User, $p.Image, (Short $p.CommandLine 160))
    } elseif ($p.CommandLine -match $ReconCmd) {
        $isMe = ($p.User -match ("(^|\\)" + [regex]::Escape($env:USERNAME) + "$"))
        $sev  = if ($isMe) { 'INFO' } else { 'HIGH' }
        Flag $sev 'Recon-Cmd' ("{0} {1}{2}: {3}" -f $t, $p.User, $(if ($isMe) { ' [current user]' } else { '' }), (Short $p.CommandLine 160))
    }
}

# Live running processes matching NemesIIS ransomware / tunnel / miner / potato IOCs
$liveSusp = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    ("$($_.Name) $($_.ExecutablePath) $($_.CommandLine)" -match '(?i)(msbuild|cloudflared|xmrig|tdagent|poolGate|DeviceHealth|potato)') -or
    (("$($_.Name)" -match '(?i)^(csc|vbc|cvtres)\.exe$') -and ("$($_.CommandLine)" -match '(?i)WinSxS|aspnet_webadmin|DeviceHealth|\\Public\\'))
} | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine)
Save $liveSusp 'live_suspicious_processes'
foreach ($lp in $liveSusp) {
    Flag 'CRITICAL' 'Live-Process' ("PID {0} ({1}): {2}" -f $lp.ProcessId, $lp.Name, (Short "$($lp.ExecutablePath) $($lp.CommandLine)" 180))
}

# ------------------------------------------------------------------------------------------
# 4. Logons
# ------------------------------------------------------------------------------------------
Section "4. LOGONS"
Write-Host "  Reading 4624 successful logons (streamed)..." -ForegroundColor DarkGray
$all4624 = [System.Collections.Generic.List[object]]::new()
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $StartLocal; EndTime = $EndLocal } -ErrorAction Stop | ForEach-Object {
        $p = $_.Properties
        if ($p.Count -lt 19) { return }
        $all4624.Add([pscustomobject]@{
            TimeUTC     = $_.TimeCreated.ToUniversalTime()
            UserName    = "$($p[5].Value)"
            Domain      = "$($p[6].Value)"
            LogonType   = "$($p[8].Value)"
            Auth        = "$($p[10].Value)"
            Workstation = "$($p[11].Value)"
            Process     = "$($p[17].Value)"
            IP          = "$($p[18].Value)"
        })
    }
} catch { }
$logonRows = foreach ($x in $all4624) {
    $u = $x.UserName; $lt = $x.LogonType; $ip = $x.IP
    if ($u -match '\$$' -or $u -in 'ANONYMOUS LOGON', 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE') { continue }
    if ($u -match '^(DWM|UMFD)-\d+$') { continue }
    if ($lt -eq '3' -and $ip -match $PrivateIP) { continue }
    if ($lt -notin '2', '3', '7', '8', '9', '10', '11') { continue }
    [pscustomobject]@{ TimeUTC = $x.TimeUTC; User = "$($x.Domain)\$u"; LogonType = $lt; IP = $ip; Workstation = $x.Workstation; Process = $x.Process; Auth = $x.Auth }
}
Save $logonRows 'logons_4624'
foreach ($l in $logonRows) {
    if ($l.LogonType -eq '9') { Flag 'HIGH' 'Logon' ("{0} NewCredentials (runas /netonly) logon: {1}" -f (FmtTime $l.TimeUTC), $l.User) }
    elseif ($l.LogonType -eq '8') { Flag 'HIGH' 'Logon' ("{0} cleartext (type 8) logon: {1} from {2}" -f (FmtTime $l.TimeUTC), $l.User, $l.IP) }
    elseif ($l.IP -notmatch $PrivateIP) { Flag 'MEDIUM' 'Logon-PublicIP' ("{0} {1} type {2} from {3} - verify user/location" -f (FmtTime $l.TimeUTC), $l.User, $l.LogonType, $l.IP) }
}
Write-Host "  Interactive/RDP/public-IP logons by user:" -ForegroundColor Gray
$logonRows | Group-Object User, LogonType, IP | Sort-Object Count -Descending | Select-Object -First 25 Count, Name | Format-Table -AutoSize | Out-Host

# 4625 Pass A: UNCAPPED server-side XPath excluding nonexistent users (0xc0000064 / 0xC0000064)
Write-Host "  Reading ALL non-0xc0000064 4625 failures (uncapped server-side XPath)..." -ForegroundColor DarkGray
$sIso  = $StartUTC.ToString('yyyy-MM-ddTHH:mm:ss.000Z')
$eIso  = $EndUTC.ToString('yyyy-MM-ddTHH:mm:ss.999Z')
$xpath = "*[System[EventID=4625 and TimeCreated[@SystemTime>='$sIso' and @SystemTime<='$eIso']] and EventData[Data[@Name='SubStatus']!='0xc0000064' and Data[@Name='SubStatus']!='0xC0000064']]"
$realFail = [System.Collections.Generic.List[object]]::new()
try {
    Get-WinEvent -LogName 'Security' -FilterXPath $xpath -ErrorAction Stop | ForEach-Object {
        $p = $_.Properties
        if ($p.Count -lt 20) { return }
        $stat = if ($null -ne $p[7].Value) { '0x{0:x8}' -f $p[7].Value } else { '' }
        $sub  = if ($null -ne $p[9].Value) { '0x{0:x8}' -f $p[9].Value } else { '' }
        $realFail.Add([pscustomobject]@{
            TimeUTC   = $_.TimeCreated.ToUniversalTime()
            User      = "$($p[5].Value)"
            Domain    = "$($p[6].Value)"
            IP        = "$($p[19].Value)"
            LogonType = "$($p[10].Value)"
            Process   = "$($p[18].Value)"
            Status    = $stat
            SubStatus = $sub
        })
    }
} catch { }
Save $realFail 'logon_failures_4625_non64'

$hot = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
if ($realFail.Count -gt 0) {
    $rfGroups = $realFail | Group-Object User, Status, SubStatus | Sort-Object Count -Descending
    Write-Host "  Non-0xc0000064 failed logons across FULL window (0xc000006a=wrong pass, 0xc0000234=locked, 0xc0000072=disabled):" -ForegroundColor Gray
    $rfGroups | Select-Object -First 25 Count, Name | Format-Table -AutoSize | Out-Host
    foreach ($g in $rfGroups) {
        $sample = $g.Group[0]
        $uname  = $sample.User
        $sub    = $sample.SubStatus
        if ($sub -eq '0xc0000234') {
            Flag 'HIGH' 'Spray-Lockout' ("'{0}' locked out ({1} 0xc0000234 event(s) in window)" -f $uname, $g.Count)
            if ($uname -and $uname -ne '-') { [void]$hot.Add($uname) }
        } elseif ($sub -eq '0xc000006a') {
            Flag 'MEDIUM' 'Spray-RealAccount' ("'{0}' wrong-password failures ({1}x 0xc000006a; note NTLM also returns this for disabled Guest with non-blank pass)" -f $uname, $g.Count)
            if ($g.Count -ge 5 -and $uname -and $uname -ne '-') { [void]$hot.Add($uname) }
        } elseif ($sub -eq '0xc0000072') {
            Flag 'INFO' 'Spray-Disabled' ("'{0}' disabled-account failure ({1}x 0xc0000072)" -f $uname, $g.Count)
        }
    }
}

# 4625 Pass B: Optional capped sample for total spray volume and top source IPs
if ($MaxFailedLogons -gt 0) {
    Write-Host ("  Sampling newest {0:N0} total 4625 events for spray volume..." -f $MaxFailedLogons) -ForegroundColor DarkGray
    $failSample = [System.Collections.Generic.List[object]]::new()
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $StartLocal; EndTime = $EndLocal } -MaxEvents $MaxFailedLogons -ErrorAction Stop | ForEach-Object {
            $p = $_.Properties
            if ($p.Count -lt 20) { return }
            $failSample.Add([pscustomobject]@{
                TimeUTC   = $_.TimeCreated.ToUniversalTime()
                User      = "$($p[5].Value)"
                IP        = "$($p[19].Value)"
                LogonType = "$($p[10].Value)"
                Process   = "$($p[18].Value)"
                Status    = if ($null -ne $p[7].Value) { '0x{0:x8}' -f $p[7].Value } else { '' }
                SubStatus = if ($null -ne $p[9].Value) { '0x{0:x8}' -f $p[9].Value } else { '' }
            })
            if ($failSample.Count % 25000 -eq 0) { Write-Host ("    ...{0:N0} read" -f $failSample.Count) -ForegroundColor DarkGray }
        }
    } catch { }
    Save $failSample 'logon_failures_4625_sample'
    if ($failSample.Count -gt 0) {
        $ipCount = @{}; $userCount = @{}
        foreach ($f in $failSample) { $ipCount[$f.IP]++; $userCount[$f.User]++ }
        Write-Host "  Top failed-logon sources in sample ('-' = IIS/RD Web; check IIS logs for client IPs):" -ForegroundColor Gray
        $ipCount.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 @{N = 'Count'; E = { $_.Value } }, @{N = 'IP'; E = { $_.Key } } | Format-Table -AutoSize | Out-Host
        if ($failSample.Count -ge 500) {
            $capNote = if ($failSample.Count -ge $MaxFailedLogons) { " (sample cap reached; oldest sampled: $(FmtTime $failSample[$failSample.Count - 1].TimeUTC) - real-account XPath above is uncapped)" } else { '' }
            Flag 'HIGH' 'PasswordSpray' ("{0:N0} failed logons for {1:N0} distinct usernames{2}" -f $failSample.Count, $userCount.Count, $capNote)
        }
        $userCount.GetEnumerator() | Where-Object { $_.Value -ge 25 -and $_.Key -and $_.Key -ne '-' } | ForEach-Object { [void]$hot.Add($_.Key) }
    }
}

# Deduplicated Spray-Success correlation against full 4624 list
if ($hot.Count -gt 0) {
    $all4624 | Where-Object { $hot.Contains($_.UserName) } | Group-Object UserName, LogonType, IP | ForEach-Object {
        $g = $_.Group | Sort-Object TimeUTC
        $s = $g[0]
        Flag 'CRITICAL' 'Spray-Success' ("Targeted account '{0}' had {1} successful type {2} logon(s) from {3} ({4} -> {5})" -f $s.UserName, $g.Count, $s.LogonType, $s.IP, (FmtTime $g[0].TimeUTC), (FmtTime $g[-1].TimeUTC))
    }
}

$explicit = Get-Ev @{ LogName = 'Security'; Id = 4648 } | ForEach-Object {
    $d = EvData $_
    [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); Subject = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"; TargetUser = "$($d['TargetDomainName'])\$($d['TargetUserName'])"; TargetServer = $d['TargetServerName']; Process = $d['ProcessName'] }
}
Save $explicit 'explicit_creds_4648'
foreach ($x in ($explicit | Where-Object { ($_.Process -match '(?i)w3wp' -or $_.Subject -match '(?i)IIS APPPOOL') -and $_.TargetUser -notmatch '\$$' })) {
    Flag 'CRITICAL' 'ExplicitCreds' ("{0} {1} used explicit creds for {2} via {3}" -f (FmtTime $x.TimeUTC), $x.Subject, $x.TargetUser, $x.Process)
}

$rdp = @()
$rdp += Get-Ev @{ LogName = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = 1149 } |
    ForEach-Object { [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); Event = '1149 RDP auth'; User = "$($_.Properties[1].Value)\$($_.Properties[0].Value)"; Source = $_.Properties[2].Value } }
$rdp += Get-Ev @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 21, 25 } |
    ForEach-Object { [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); Event = "$($_.Id) session"; User = $_.Properties[0].Value; Source = $_.Properties[2].Value } }
$rdp += Get-Ev @{ LogName = 'Microsoft-Windows-TerminalServices-Gateway/Operational'; Id = 302, 303 } |
    ForEach-Object { [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); Event = "$($_.Id) RD Gateway"; User = ''; Source = (Short $_.Message 200) } }
Save $rdp 'rdp_sessions'
Write-Host "  RDP / RD Gateway sessions by user + source:" -ForegroundColor Gray
$rdp | Group-Object Event, User, Source | Sort-Object Count -Descending | Select-Object -First 25 Count, Name | Format-Table -AutoSize -Wrap | Out-Host

# ------------------------------------------------------------------------------------------
# 5. Accounts and groups
# ------------------------------------------------------------------------------------------
Section "5. ACCOUNTS AND GROUPS"
$acct = Get-Ev @{ LogName = 'Security'; Id = 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4735, 4738, 4756, 4781 } | ForEach-Object {
    $d = EvData $_
    [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); Id = $_.Id; By = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"; Target = "$($d['TargetDomainName'])\$($d['TargetUserName'])"; Member = $d['MemberName']; Summary = (($_.Message -split "`n")[0]).Trim() }
}
Save $acct 'account_changes'
foreach ($a in $acct) { Flag 'HIGH' 'Account' ("{0} {1} by {2} on {3} {4}" -f (FmtTime $a.TimeUTC), $a.Summary, $a.By, $a.Target, $a.Member) }

foreach ($u in (Get-LocalUser -ErrorAction SilentlyContinue)) {
    if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $StartLocal) { Flag 'HIGH' 'LocalUser' ("Local user '{0}' password set {1} (enabled: {2})" -f $u.Name, (FmtTime $u.PasswordLastSet), $u.Enabled) }
    if ($u.Enabled -and $u.Name -in 'Guest', 'DefaultAccount') { Flag 'MEDIUM' 'LocalUser' ("Built-in '{0}' is enabled" -f $u.Name) }
}
Write-Host "  Local Administrators:" -ForegroundColor Gray
try { Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize | Out-Host }
catch { net localgroup administrators | Out-Host }

# ------------------------------------------------------------------------------------------
# 6. Persistence & Remote-Access Tools
# ------------------------------------------------------------------------------------------
Section "6. PERSISTENCE"
$allSvcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
$svcNew = @()
$svcNew += Get-Ev @{ LogName = 'System'; Id = 7045 } | ForEach-Object { [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); Source = '7045'; Name = $_.Properties[0].Value; ImagePath = $_.Properties[1].Value; Account = $_.Properties[4].Value } }
$svcNew += Get-Ev @{ LogName = 'Security'; Id = 4697 } | ForEach-Object { $d = EvData $_; [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); Source = '4697'; Name = $d['ServiceName']; ImagePath = $d['ServiceFileName']; Account = $d['ServiceAccount'] } }
Save $svcNew 'services_installed'
foreach ($s in $svcNew) {
    $sev = if ($s.ImagePath -match $Susp) { 'CRITICAL' } else { 'MEDIUM' }
    Flag $sev 'Service-New' ("{0} '{1}' -> {2} ({3})" -f (FmtTime $s.TimeUTC), $s.Name, $s.ImagePath, $s.Account)
}
foreach ($s in $allSvcs) {
    if ($s.PathName -match $Susp -and $s.PathName -notmatch '(?i)Windows Defender\\Platform') {
        Flag 'HIGH' 'Service-Path' ("'{0}' ({1}) runs: {2}" -f $s.Name, $s.State, $s.PathName)
    }
}

$taskEv = Get-Ev @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106, 140, 141 } |
    Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, Id, @{N = 'Task'; E = { $_.Properties[0].Value } }, @{N = 'User'; E = { $_.Properties[1].Value } }
Save $taskEv 'task_events'
foreach ($t in ($taskEv | Where-Object { $_.Task -notmatch '^\\Microsoft\\' })) {
    Flag 'MEDIUM' 'Task-Event' ("{0} event {1} task '{2}' by {3}" -f (FmtTime $t.TimeUTC), $t.Id, $t.Task, $t.User)
}
$taskRows = @(foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
    foreach ($a in $t.Actions) {
        [pscustomobject]@{ Task = "$($t.TaskPath)$($t.TaskName)"; TaskName = $t.TaskName; State = "$($t.State)"; Author = $t.Author; Date = $t.Date; RunAs = $t.Principal.UserId; Execute = $a.Execute; Arguments = $a.Arguments }
    }
})
Save $taskRows 'scheduled_tasks_all'
foreach ($t in $taskRows) {
    $act = "$($t.Execute) $($t.Arguments)"
    $builtinOk = $t.Task -like '\Microsoft\*' -and $act -notmatch $SuspStrong
    $isEdgeMasq = ($t.TaskName -match '(?i)EdgeUpdate|MicrosoftEdge') -and ($t.Execute -notmatch '(?i)MicrosoftEdgeUpdate\.exe|msedge\.exe')
    $isHexMsbuild = ($t.TaskName -match '^[0-9a-fA-F]{8,}$') -and ($act -match '(?i)msbuild|DeviceHealth|project\.xml|payload\.dat')
    if ($isEdgeMasq -or $isHexMsbuild -or ($act -match '(?i)msbuild\.exe|DeviceHealth|project\.xml|payload\.dat|xmrig|cloudflared|tdagent|poolGate')) {
        Flag 'CRITICAL' 'Task-RansomwareIOC' ("'{0}' runs: {1} {2}" -f $t.Task, $t.Execute, (Short $t.Arguments 140))
    } elseif ($act -match $Susp -and -not $builtinOk) {
        Flag 'HIGH' 'Task-Action' ("'{0}' runs: {1} {2}" -f $t.Task, $t.Execute, (Short $t.Arguments 140))
    }
}

New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -ErrorAction SilentlyContinue | Out-Null
$runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
)
Get-ChildItem 'HKU:\' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-(18|19|20|21-[\d-]+|82-[\d-]+)$' } | ForEach-Object {
    $runKeys += "HKU:\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
    $runKeys += "HKU:\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
}
$runRows = @(foreach ($k in $runKeys) {
    $props = Get-ItemProperty $k -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
        [pscustomobject]@{ Key = $k; Name = $p.Name; Value = "$($p.Value)" }
    }
})
Save $runRows 'run_keys'
foreach ($r in ($runRows | Where-Object { $_.Value -match $Susp })) { Flag 'HIGH' 'RunKey' ("{0} : {1} = {2}" -f $r.Key, $r.Name, (Short $r.Value 160)) }

$startup = @(Get-ChildItem 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp', 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne 'desktop.ini' })
Save ($startup | Select-Object FullName, CreationTimeUtc, LastWriteTimeUtc) 'startup_folders'
foreach ($f in ($startup | Where-Object { $_.CreationTimeUtc -ge $StartUTC -or $_.LastWriteTimeUtc -ge $StartUTC })) {
    Flag 'HIGH' 'Startup' ("{0} (created {1})" -f $f.FullName, (FmtTime $f.CreationTimeUtc))
}

# Third-party remote-access tools across Run keys, Services, Scheduled Tasks, Startup folders, and program dirs
$RemoteToolPat = '(?i)(screenconnect|connectwise control|gotoassist|goto ?resolve|logmein|teamviewer|anydesk|splashtop|dualmon|rustdesk|atera|meshagent|remote ?utilities|supremo|zoho ?assist|bomgar|beyondtrust|netsupport|ammyy|simplehelp|tightvnc|ultravnc|realvnc|tacticalrmm|action1|remotepc|parsec|chrome remote desktop)'
$trustRe = if ($TrustedRemoteTools.Count -gt 0) { '(?i)(' + (($TrustedRemoteTools | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')' } else { $null }
function New-RtRow {
    param([string]$Where, [string]$Name, [string]$Detail)
    $meta = @()
    if ($Detail -match '\(([0-9a-fA-F]{16})\)') { $meta += "id=$($Matches[1])" }
    if ($Detail -match '[?&]h=([^&"''\s]+)')   { $meta += "relay=$($Matches[1])" }
    $extra = if ($meta.Count -gt 0) { " [$($meta -join ', ')]" } else { '' }
    $isTrusted = [bool]($trustRe -and ("$Name $Detail" -match $trustRe))
    [pscustomobject]@{ Trusted = $isTrusted; Where = $Where; Name = $Name; Detail = "$Detail$extra" }
}
$rtRows = [System.Collections.Generic.List[object]]::new()
foreach ($r in ($runRows  | Where-Object { "$($_.Name) $($_.Value)" -match $RemoteToolPat }))                                { $rtRows.Add((New-RtRow 'RunKey' $r.Name "$($r.Key) = $($r.Value)")) }
foreach ($s in ($allSvcs  | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $RemoteToolPat }))           { $rtRows.Add((New-RtRow "Service ($($s.State))" $s.DisplayName $s.PathName)) }
foreach ($t in ($taskRows | Where-Object { "$($_.Task) $($_.Execute) $($_.Arguments)" -match $RemoteToolPat }))              { $rtRows.Add((New-RtRow "Task ($($t.State))" $t.Task "$($t.Execute) $($t.Arguments)")) }
foreach ($f in ($startup  | Where-Object { $_.FullName -match $RemoteToolPat }))                                             { $rtRows.Add((New-RtRow 'Startup' $f.Name $f.FullName)) }
Get-ChildItem "$env:ProgramFiles", "${env:ProgramFiles(x86)}", "$env:ProgramData" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match $RemoteToolPat } | ForEach-Object {
        $rtRows.Add((New-RtRow 'Folder' $_.Name "$($_.FullName) (created $($_.CreationTimeUtc.ToString('yyyy-MM-dd'))Z)"))
    }
Save $rtRows 'remote_access_tools'
foreach ($r in ($rtRows | Where-Object { -not $_.Trusted })) {
    Flag 'MEDIUM' 'RemoteTool' ("{0}: {1} -> {2} - confirm owner" -f $r.Where, $r.Name, (Short $r.Detail 180))
}

$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($wl.Shell -and $wl.Shell -notmatch '^(?i)explorer\.exe,?$') { Flag 'HIGH' 'Winlogon' "Shell = $($wl.Shell)" }
if ($wl.Userinit -and $wl.Userinit -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { Flag 'HIGH' 'Winlogon' "Userinit = $($wl.Userinit)" }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
    $dbg = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger
    if ($dbg) { Flag 'HIGH' 'IFEO' ("{0} Debugger = {1}" -f $_.PSChildName, $dbg) }
}
$ShellHashes = @(foreach ($sh in "$env:windir\System32\cmd.exe", "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe", "$env:windir\explorer.exe") {
    (Get-FileHash $sh -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
})
foreach ($bin in 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe') {
    $p = Join-Path "$env:windir\System32" $bin
    if (-not (Test-Path $p)) { continue }
    $sig  = Get-AuthenticodeSignature $p -ErrorAction SilentlyContinue
    $orig = (Get-Item $p).VersionInfo.OriginalFilename -replace '\.mui$', ''
    $hash = (Get-FileHash $p -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    $isShell = ($orig -match '(?i)^(cmd|powershell|pwsh|explorer|conhost)\.exe') -or ($hash -in $ShellHashes)
    if ($sig.Status -ne 'Valid' -or $isShell) {
        Flag 'CRITICAL' 'Accessibility' ("{0}: signature {1}, OriginalFilename '{2}' (possible shell swap)" -f $bin, $sig.Status, $orig)
    }
}

$wmiCons = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer' -ErrorAction SilentlyContinue)
$wmiRows = foreach ($c in $wmiCons) { [pscustomobject]@{ Class = $c.CimClass.CimClassName; Name = $c.Name; Command = "$($c.CommandLineTemplate)$($c.ScriptText)" } }
Save $wmiRows 'wmi_consumers'
foreach ($w in ($wmiRows | Where-Object { $_.Class -in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer' })) {
    Flag 'CRITICAL' 'WMI' ("{0} '{1}': {2}" -f $w.Class, $w.Name, (Short $w.Command 160))
}

if ($Ahc) {
    $modRows = foreach ($m in $Ahc.configuration.'system.webServer'.globalModules.add) {
        [pscustomobject]@{ Name = $m.name; Image = [Environment]::ExpandEnvironmentVariables($m.image) }
    }
    Save $modRows 'iis_global_modules'
    foreach ($m in $modRows) {
        if ($m.Image -notmatch '^(?i)C:\\Windows\\(System32|SysWOW64)\\(inetsrv\\)?|^(?i)C:\\Windows\\Microsoft\.NET\\') { Flag 'HIGH' 'IIS-Module' ("Global module '{0}' loads from {1}" -f $m.Name, $m.Image) }
        elseif ((Test-Path $m.Image) -and (Get-AuthenticodeSignature $m.Image).Status -ne 'Valid') { Flag 'HIGH' 'IIS-Module' ("Global module '{0}' is unsigned: {1}" -f $m.Name, $m.Image) }
    }
    $ahcItem = Get-Item $AhcPath
    if ($ahcItem.LastWriteTimeUtc -ge $StartUTC) { Flag 'MEDIUM' 'IIS-Config' ("applicationHost.config modified {0} - diff against C:\inetpub\history" -f (FmtTime $ahcItem.LastWriteTimeUtc)) }
}

# ------------------------------------------------------------------------------------------
# 7. Filesystem, Ransomware-Wave IOCs & Machine Keys
# ------------------------------------------------------------------------------------------
Section "7. FILESYSTEM: NEW/CHANGED FILES, RANSOMWARE IOCS, COMPILED PAYLOADS, MACHINE KEYS"
$ExecExt   = '.exe', '.dll', '.sys', '.scr', '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.js', '.jse', '.hta', '.wsf', '.aspx', '.ashx', '.asmx', '.asp', '.config', '.zip', '.7z', '.rar', '.dmp', '.lnk', '.sorry', '.tmpab'
$WebExt    = '.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.vbhtml', '.soap'
$NoiseDir  = '(?i)\\(Package Cache|Windows Defender\\(Definition Updates|Platform|Scans)|Microsoft\\Windows\\WER|SoftwareDistribution|Microsoft\\Windows Defender Advanced Threat Protection)\\'
$UserNoise = if ($ExcludePaths.Count -gt 0) { '(?i)(' + (($ExcludePaths | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')' } else { '(?!)' }
$scan = [System.Collections.Generic.List[object]]::new()
foreach ($r in $WebRoots) { $scan.Add(@{ Path = $r; All = $true; Tag = 'WebRoot' }) }
$scan.Add(@{ Path = "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"; All = $true; Tag = 'AspTemp' })
$scan.Add(@{ Path = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files"; All = $true; Tag = 'AspTemp' })
$scan.Add(@{ Path = 'C:\inetpub\temp'; All = $true; Tag = 'InetpubTemp' })
$scan.Add(@{ Path = "$env:windir\System32\inetsrv"; All = $false; Tag = 'inetsrv' })
$scan.Add(@{ Path = "$env:windir\Temp"; All = $true; Tag = 'WinTemp' })
$scan.Add(@{ Path = 'C:\Users\Public'; All = $true; Tag = 'Public' })
$scan.Add(@{ Path = 'C:\PerfLogs'; All = $true; Tag = 'PerfLogs' })
$scan.Add(@{ Path = "$env:windir\System32\Tasks"; All = $true; Tag = 'TaskXML' })
$scan.Add(@{ Path = 'C:\ProgramData'; All = $false; Tag = 'ProgramData' })
Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $scan.Add(@{ Path = (Join-Path $_.FullName 'AppData\Local\Temp'); All = $false; Tag = 'UserTemp' })
    $scan.Add(@{ Path = (Join-Path $_.FullName 'Downloads'); All = $false; Tag = 'Downloads' })
}
Get-ChildItem "$env:windir\ServiceProfiles" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $scan.Add(@{ Path = (Join-Path $_.FullName 'AppData\Local\Temp'); All = $false; Tag = 'ServiceTemp' })
}

# Explicit Dec 12 ransomware-wave & bare o/e temp-file checks (any date, including AppPool & ServiceProfiles)
$tempCheckDirs = @([IO.Path]::GetTempPath().TrimEnd('\'), "$env:windir\Temp") +
                 @(Get-ChildItem 'C:\Users\*\AppData\Local\Temp', "$env:windir\ServiceProfiles\*\AppData\Local\Temp" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) |
                 Select-Object -Unique
foreach ($td in $tempCheckDirs) {
    foreach ($bare in 'o', 'e') {
        $bp = Join-Path $td $bare
        if (Test-Path -LiteralPath $bp -PathType Leaf) {
            $bi = Get-Item -LiteralPath $bp -Force -ErrorAction SilentlyContinue
            Flag 'CRITICAL' 'NemesIIS-TempFile' ("Bare single-char temp file '{0}' ({1:N0}B, modified {2})" -f $bp, $bi.Length, (FmtTime $bi.LastWriteTimeUtc))
        }
    }
}
Get-ChildItem 'C:\ProgramData' -Filter 'DeviceHealth*' -Force -ErrorAction SilentlyContinue | ForEach-Object {
    Flag 'CRITICAL' 'Ransomware-Staging' ("Found DeviceHealth staging path: {0} (created {1})" -f $_.FullName, (FmtTime $_.CreationTimeUtc))
    Get-ChildItem $_.FullName -Include 'project.xml', 'payload.dat', 'task.xml' -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Flag 'CRITICAL' 'Ransomware-Staging' ("Staging artifact: {0} ({1:N0}B)" -f $_.FullName, $_.Length)
    }
}

$fileRows = [System.Collections.Generic.List[object]]::new()
foreach ($s in $scan) {
    if (-not (Test-Path $s.Path)) { continue }
    $hits = Get-FilesSafe $s.Path | Where-Object {
        (($_.CreationTimeUtc -ge $StartUTC -and $_.CreationTimeUtc -le $EndUTC) -or ($_.LastWriteTimeUtc -ge $StartUTC -and $_.LastWriteTimeUtc -le $EndUTC)) -and
        ($s.All -or ($ExecExt -contains $_.Extension.ToLower()) -or ($_.Name -match '(?i)^(o|e|project\.xml|payload\.dat|task\.xml|resp1a2b3\.aspx|nms_k7p\.aspx)$'))
    }
    foreach ($f in $hits) {
        $ext = $f.Extension.ToLower(); $signer = ''; $sigStatus = ''
        if ($ext -in '.exe', '.dll', '.sys', '.scr') {
            try {
                $sig = Get-AuthenticodeSignature $f.FullName -ErrorAction Stop
                $sigStatus = "$($sig.Status)"; if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject -replace '^CN=([^,]+).*', '$1' }
            } catch { $sigStatus = 'AccessDenied' }
        }
        $fileRows.Add([pscustomobject]@{ Tag = $s.Tag; CreatedUTC = $f.CreationTimeUtc; ModifiedUTC = $f.LastWriteTimeUtc; Size = $f.Length; Signature = $sigStatus; Signer = $signer; Path = $f.FullName })
    }
}
$fileRows = @($fileRows | Sort-Object Path -Unique)
Save $fileRows 'files_in_window'

foreach ($f in $fileRows) {
    $leaf = Split-Path $f.Path -Leaf
    $ext  = [IO.Path]::GetExtension($f.Path).ToLower()
    $when = FmtTime $f.CreatedUTC
    if ($ext -in '.sorry', '.tmpab' -or $leaf -match '(?i)^(resp1a2b3\.aspx|nms_k7p\.aspx|gp\.exe|godpotato.*\.exe|o_[a-z0-9]{6}\.txt)$|xmrig|cloudflared|tdagent') {
        Flag 'CRITICAL' 'NemesIIS-Artifact' ("{0} {1} ({2:N0}B)" -f $when, $f.Path, $f.Size); continue
    }
    switch ($f.Tag) {
        'WebRoot' {
            if ($WebExt -contains $ext) {
                if (Test-RdWebMatchesWinSxS $f.Path) {
                    Flag 'INFO' 'WebRoot-Patched' ("{0} RDWeb file [WinSxS + TrustedInstaller verified]: {1}" -f (FmtTime $f.ModifiedUTC), $f.Path)
                } elseif ($f.CreatedUTC -ge $StartUTC) {
                    $rdNote = if ($f.Path -match '(?i)^[A-Z]:\\Windows\\Web\\RDWeb\\') { ' [NO WinSxS/TrustedInstaller match]' } else { '' }
                    Flag 'CRITICAL' 'WebRoot-Script' ("{0} NEW{1} {2}" -f $when, $rdNote, $f.Path)
                } else {
                    $rdNote = if ($f.Path -match '(?i)^[A-Z]:\\Windows\\Web\\RDWeb\\') { ' [NO WinSxS/TrustedInstaller match]' } else { '' }
                    Flag 'MEDIUM' 'WebRoot-Modified' ("{0} modified{1} {2} (verify against patch time)" -f (FmtTime $f.ModifiedUTC), $rdNote, $f.Path)
                }
            }
            elseif ($ext -eq '.config') { Flag 'HIGH' 'WebRoot-Config' ("{0} {1}" -f $when, $f.Path) }
            elseif ($ext -in '.dll', '.exe' -and $f.Signature -ne 'Valid') { Flag 'HIGH' 'WebRoot-Binary' ("{0} {1} ({2})" -f $when, $f.Path, $f.Signature) }
        }
        'AspTemp' { }
        'TaskXML' { if ($f.Path -notmatch '(?i)\\Tasks\\Microsoft\\') { Flag 'MEDIUM' 'Task-File' ("{0} {1}" -f $when, $f.Path) } }
        default {
            if ($f.Path -match $NoiseDir -or $f.Path -match $UserNoise) { break }
            if ($ext -eq '.dmp') { Flag 'HIGH' 'DumpFile' ("{0} {1} ({2:N0}B)" -f $when, $f.Path, $f.Size) }
            elseif ($ext -in '.exe', '.dll', '.sys', '.scr' -and $f.Signature -ne 'Valid') { Flag 'HIGH' 'Unsigned-Binary' ("{0} {1} ({2})" -f $when, $f.Path, $f.Signature) }
            elseif ($ext -in '.ps1', '.bat', '.cmd', '.vbs', '.js', '.jse', '.hta', '.wsf') { Flag 'HIGH' 'Script-Drop' ("{0} {1}" -f $when, $f.Path) }
            elseif ($f.Tag -in 'WinTemp', 'Public', 'PerfLogs' -and $ext -in '.txt', '.zip', '.7z', '.rar') { Flag 'MEDIUM' 'Temp-File' ("{0} {1} ({2:N0}B)" -f $when, $f.Path, $f.Size) }
        }
    }
}
$aspTempCount = @($fileRows | Where-Object { $_.Tag -eq 'AspTemp' }).Count
if ($aspTempCount -gt 0) { Flag 'MEDIUM' 'AspTemp' ("{0} Temporary ASP.NET Files written in window (post-patch recompile is normal; see content scan)" -f $aspTempCount) }

Write-Host "`n  Content scan: Temporary ASP.NET Files (any date, junction- and lock-safe)..." -ForegroundColor Gray
$aspTempPaths = @(
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
$aspAllFiles  = @(foreach ($ap in $aspTempPaths) { Get-FilesSafe $ap })
$srcExts      = '.vb', '.cs', '.cmdline', '.out', '.err'
$aspHits = $aspAllFiles | Where-Object { $srcExts -contains $_.Extension.ToLower() } |
    Select-String -Pattern 'NEMESIIS|WinSxS|Process\.Start|ProcessStartInfo|cmd\.exe|powershell|Assembly\.Load|FromBase64String|Headers\(["'']X-C["'']\)|WriteFile\([^)]*["''][oe]["'']\)|KB2345|poolGate' -ErrorAction SilentlyContinue |
    Select-Object Path, LineNumber, @{N = 'Line'; E = { Short $_.Line 300 } }
Save $aspHits 'aspnet_temp_payload_hits'
foreach ($h in $aspHits) { Flag 'CRITICAL' 'Compiled-Payload' ("{0}:{1} {2}" -f $h.Path, $h.LineNumber, (Short $h.Line 120)) }

$compiledHits = @(foreach ($f in ($aspAllFiles | Where-Object { $_.Extension.ToLower() -eq '.compiled' })) {
    $txt = try { (Read-Shared $f.FullName) -join "`n" } catch { '' }
    if ($txt -notmatch 'virtualPath="([^"]+)"') { continue }
    $vp = $Matches[1]
    if ($vp -notmatch '(?i)WinSxS|aspnet_webadmin|/\.\.\./|\.\.|%2e|resp1a2b3|nms_k7p') { continue }
    $asm = if ($txt -match 'assembly="([^"]+)"') { $Matches[1] } else { '' }
    $dll = if ($asm) { Join-Path $f.DirectoryName "$asm.dll" } else { '' }
    [pscustomobject]@{ CreatedUTC = $f.CreationTimeUtc; Compiled = $f.FullName; VirtualPath = $vp; Assembly = $asm; Dll = $(if ($dll -and (Test-Path $dll)) { $dll } else { '' }) }
})
$dllReadErrors = 0
$dllHits = @(foreach ($f in ($aspAllFiles | Where-Object { $_.Name -like 'App_Web_*.dll' })) {
    try { $bytes = Read-BytesShared $f.FullName } catch { $dllReadErrors++; continue }
    if ($bytes.Length -lt 2) { continue }
    $oddPart = if ($bytes.Length -ge 3) { [Text.Encoding]::Unicode.GetString($bytes, 1, (($bytes.Length - 1) -band (-bnot 1))) } else { '' }
    $text    = ([Text.Encoding]::Unicode.GetString($bytes, 0, ($bytes.Length -band (-bnot 1))) + $oddPart + [Text.Encoding]::ASCII.GetString($bytes)).ToUpperInvariant()
    $iocs    = @('NEMESIIS', 'X-CMD', 'X-PATH', 'X-NT', 'X-C', 'KB2345', 'POOLGATE', 'PROCESS.START', 'READALLTEXT', 'GETTEMPPATH', 'CMD.EXE', 'WINSXS') | Where-Object { $text.Contains($_) }
    if ($iocs -contains 'NEMESIIS' -or $iocs -contains 'WINSXS' -or $iocs -contains 'KB2345' -or $iocs -contains 'POOLGATE' -or ($iocs -contains 'CMD.EXE' -and ($iocs -contains 'X-CMD' -or $iocs -contains 'X-C'))) {
        [pscustomobject]@{ CreatedUTC = $f.CreationTimeUtc; Dll = $f.FullName; Indicators = ($iocs -join ',') }
    }
})
if ($dllReadErrors -gt 0) { Flag 'GAP' 'Payload-DLL' ("Could not read {0} App_Web_*.dll file(s)" -f $dllReadErrors) }
Save $compiledHits 'aspnet_compiled_exploit_markers'
Save $dllHits 'aspnet_payload_dlls'
foreach ($h in $compiledHits) { Flag 'CRITICAL' 'Compiled-Payload' ("{0} exploit page compiled: {1}" -f (FmtTime $h.CreatedUTC), $h.Compiled) }
foreach ($h in $dllHits) { Flag 'CRITICAL' 'Payload-DLL' ("{0} {1} contains: {2}" -f (FmtTime $h.CreatedUTC), (Split-Path $h.Dll -Leaf), $h.Indicators) }
if ($compiledHits.Count -gt 0 -or $dllHits.Count -gt 0) {
    $evDir = Join-Path $OutDir 'aspnet_payloads'
    New-Item -ItemType Directory -Path $evDir -Force | Out-Null
    $copyIdx = 0
    foreach ($p in (@($compiledHits.Compiled) + @($compiledHits.Dll) + @($dllHits.Dll) | Select-Object -Unique | Where-Object { $_ })) {
        $copyIdx++
        Copy-Item $p (Join-Path $evDir ("{0:D3}_{1}" -f $copyIdx, (Split-Path $p -Leaf))) -ErrorAction SilentlyContinue
    }
    Write-Host "  -> payload artifacts copied to aspnet_payloads\" -ForegroundColor DarkGray
}

Write-Host "  Content scan: web roots (any date, junction-safe)..." -ForegroundColor Gray
$webScanExts = '.aspx', '.ashx', '.asmx', '.asp', '.cshtml', '.cs', '.vb', '.config'
$webFiles = @(@(foreach ($r in $WebRoots) { Get-FilesSafe $r | Where-Object { $webScanExts -contains $_.Extension.ToLower() } }) | Sort-Object FullName -Unique)
foreach ($wf in ($webFiles | Where-Object { $_.Name -match '(?i)^(resp1a2b3|nms_k7p)\.aspx$' })) {
    Flag 'CRITICAL' 'WebShell-KnownName' ("Known NemesIIS webshell filename found: {0} (created {1})" -f $wf.FullName, (FmtTime $wf.CreationTimeUtc))
}
$shellHits = $webFiles | Select-String -Pattern 'Process\.Start|ProcessStartInfo|cmd\.exe|powershell|Assembly\.Load\(|WScript\.Shell|eval\s*\(\s*Request|FromBase64String|System\.Reflection\.Assembly|Headers\(["'']X-C["'']\)|poolGate' -ErrorAction SilentlyContinue |
    Select-Object Path, LineNumber, @{N = 'Line'; E = { Short $_.Line 300 } }
Save $shellHits 'webroot_shell_pattern_hits'
foreach ($h in $shellHits) { Flag 'HIGH' 'WebShell-Pattern' ("{0}:{1} {2}" -f $h.Path, $h.LineNumber, (Short $h.Line 120)) }

$mk = @($webFiles | Where-Object { $_.Name -ieq 'web.config' }) +
      @(Get-Item "$env:windir\Microsoft.NET\Framework*\v*\Config\web.config", "$env:windir\Microsoft.NET\Framework*\v*\Config\machine.config" -ErrorAction SilentlyContinue) |
      Sort-Object FullName -Unique
$mkHits = @($mk | Select-String -Pattern '<machineKey\b[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{16,}' -ErrorAction SilentlyContinue | Select-Object Path, LineNumber)
Save $mkHits 'explicit_machinekeys'
foreach ($h in $mkHits) { Flag 'INFO' 'MachineKey' ("Explicit static machineKey in {0} - clearing AutoGenKeyV4 will NOT rotate it; rotate directly in config" -f $h.Path) }

$autoKeyRows = [System.Collections.Generic.List[object]]::new()
$zPtr = [IntPtr]::Zero
$akSources = @(
    'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
)
foreach ($akRoot in $akSources) {
    Get-ChildItem $akRoot -ErrorAction SilentlyContinue | ForEach-Object {
        $ft = 0L; $lw = ''
        if ('SweepWin32.RegTime' -as [type]) {
            try {
                if ([SweepWin32.RegTime]::RegQueryInfoKey($_.Handle, $zPtr, $zPtr, $zPtr, $zPtr, $zPtr, $zPtr, $zPtr, $zPtr, $zPtr, $zPtr, [ref]$ft) -eq 0 -and $ft -gt 0) {
                    $lw = [datetime]::FromFileTimeUtc($ft).ToString('u')
                }
            } catch { }
        }
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $v4Len = if ($null -ne $p.AutoGenKeyV4) { $p.AutoGenKeyV4.Length } else { 0 }
        $autoKeyRows.Add([pscustomobject]@{ SID = $_.PSChildName; Account = (SidName $_.PSChildName); V4Bytes = $v4Len; LastWriteUTC = $lw; RegistryPath = $_.PSPath })
    }
}
Get-ChildItem 'HKU:\' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-(21-[\d-]+|82-[\d-]+)$' } | ForEach-Object {
    $sid = $_.PSChildName
    $hkAk = "HKU:\$sid\Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys"
    if (Test-Path $hkAk) {
        $p = Get-ItemProperty $hkAk -ErrorAction SilentlyContinue
        $v4Len = if ($null -ne $p.AutoGenKeyV4) { $p.AutoGenKeyV4.Length } else { 0 }
        $autoKeyRows.Add([pscustomobject]@{ SID = $sid; Account = (SidName $sid); V4Bytes = $v4Len; LastWriteUTC = ''; RegistryPath = $hkAk })
    }
}
Save $autoKeyRows 'aspnet_autogenkeys'
if ($autoKeyRows.Count -gt 0) {
    Flag 'INFO' 'MachineKey' ("{0} ASP.NET AutoGenKeys entry/entries found (see aspnet_autogenkeys.csv) - rotate on exposed ASP.NET hosts" -f $autoKeyRows.Count)
} elseif ($mkHits.Count -eq 0) {
    Flag 'INFO' 'MachineKey' 'No explicit machineKey or ASP.NET AutoGenKeys found in web.config/registry'
}

# ------------------------------------------------------------------------------------------
# 8. Defender
# ------------------------------------------------------------------------------------------
Section "8. DEFENDER"
try {
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    if (-not $mpStatus.RealTimeProtectionEnabled) { Flag 'HIGH' 'Defender' 'Real-time protection is OFF' }
    if (-not $mpStatus.AntivirusEnabled)          { Flag 'HIGH' 'Defender' 'Antivirus is disabled' }
    if (-not $mpStatus.IsTamperProtected)         { Flag 'INFO' 'Defender' 'Tamper protection is off' }
    $det = Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $StartLocal } |
        Select-Object InitialDetectionTime, ThreatID, ProcessName, DomainUser, ActionSuccess, @{N = 'Resources'; E = { $_.Resources -join '; ' } }
    Save $det 'defender_detections'
    foreach ($d in $det) { Flag 'HIGH' 'Defender-Detect' ("{0} {1} {2}" -f (FmtTime $d.InitialDetectionTime), $d.ProcessName, (Short $d.Resources 140)) }
    $mp = Get-MpPreference -ErrorAction Stop
    foreach ($prop in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') {
        foreach ($v in @($mp.$prop)) { if ($v) { Flag 'MEDIUM' 'Defender-Exclusion' ("{0}: {1} - confirm authorized" -f $prop, $v) } }
    }
} catch { Flag 'GAP' 'Defender' "Could not query Defender: $($_.Exception.Message)" }
$mpEv = Get-Ev @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012 } |
    Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, Id, @{N = 'Message'; E = { Short $_.Message 400 } }
Save $mpEv 'defender_events'
foreach ($e in $mpEv) {
    if ($e.Id -in 5001, 5010, 5012) { Flag 'HIGH' 'Defender-Tamper' ("{0} event {1}: protection disabled" -f (FmtTime $e.TimeUTC), $e.Id) }
    elseif ($e.Id -eq 5007 -and $e.Message -match '(?i)Exclusions') { Flag 'CRITICAL' 'Defender-Tamper' ("{0} exclusion added/changed: {1}" -f (FmtTime $e.TimeUTC), (Short $e.Message 160)) }
}

# ------------------------------------------------------------------------------------------
# 9. PowerShell, PSReadLine, BITS, Prefetch, USN Journal, BAM
# ------------------------------------------------------------------------------------------
Section "9. POWERSHELL / BITS / PREFETCH / USN / BAM"
$sbRaw = @(Get-Ev @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 })
$selfIds = @{}
foreach ($ev in $sbRaw) {
    if ($ev.Properties.Count -lt 5) { continue }
    $sp = [string]$ev.Properties[4].Value
    $st = [string]$ev.Properties[2].Value
    if (($sp -and ($sp -eq $PSCommandPath -or $sp -match $SelfNames)) -or $st.Contains($SelfMarker)) {
        $selfIds[[string]$ev.Properties[3].Value] = $true
    }
}
$sb = @(foreach ($ev in $sbRaw) {
    if ($ev.Properties.Count -lt 5) { continue }
    if ($selfIds.ContainsKey([string]$ev.Properties[3].Value)) { continue }
    [pscustomobject]@{ TimeUTC = $ev.TimeCreated.ToUniversalTime(); UserSid = "$($ev.UserId)"; User = (SidName $ev.UserId); ScriptPath = $ev.Properties[4].Value; Text = (Short ([string]$ev.Properties[2].Value) 1000) }
})
Save $sb 'ps_scriptblocks_4104'
$HuntingCmdRe   = '(?i)\b(Get-WinEvent|Select-String|Get-ChildItem|Get-ItemProperty)\b'
$OffensiveCmdRe = '(?i)\b(Invoke-Expression|iex|DownloadString|DownloadFile|Add-MpPreference|Set-MpPreference|New-LocalUser|Add-LocalGroupMember|vssadmin|ntdsutil|comsvcs|MiniDump|procdump|sekurlsa|mimikatz|certutil\s+.*-urlcache)\b'
foreach ($b in ($sb | Where-Object { $_.Text -match $ReconCmd })) {
    $isMe           = ($b.UserSid -eq $MeSid)
    $isExcludedSid  = $b.UserSid -and $ExcludedSidSet.Contains($b.UserSid)
    $isHuntingQuery = ($b.Text -match $HuntingCmdRe) -and ($b.Text -notmatch $OffensiveCmdRe)
    $sev = if ($isMe -or $isExcludedSid) { 'INFO' } elseif ($isHuntingQuery) { 'LOW' } else { 'HIGH' }
    $tag = if ($isMe) { ' [current user]' } elseif ($isExcludedSid) { ' [excluded SID]' } elseif ($isHuntingQuery) { ' [hunting query]' } else { '' }
    Flag $sev 'PS-ScriptBlock' ("{0} {1}{2}: {3}" -f (FmtTime $b.TimeUTC), $b.User, $tag, (Short $b.Text 140))
}

$ps400 = Get-Ev @{ LogName = 'Windows PowerShell'; Id = 400 } | ForEach-Object {
    $hostApp = if ($_.Message -match 'HostApplication=(.*)') { $Matches[1].Trim() } else { '' }
    [pscustomobject]@{ TimeUTC = $_.TimeCreated.ToUniversalTime(); HostApplication = $hostApp }
}
Save $ps400 'ps_engine_starts_400'
foreach ($p in ($ps400 | Where-Object { $_.HostApplication -match '(?i)\s-e(nc|ncodedcommand)?\s|FromBase64|DownloadString|https?://|-w(indowstyle)?\s+h' })) {
    Flag 'HIGH' 'PS-HostApp' ("{0} {1}" -f (FmtTime $p.TimeUTC), (Short $p.HostApplication 160))
}

$hist = Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt' -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -ge $StartUTC }
foreach ($h in $hist) {
    $owner = $h.FullName.Split('\')[2]
    if ($IncludePSHistory) {
        Copy-Item $h.FullName (Join-Path $OutDir "PSReadLine_$owner.txt") -ErrorAction SilentlyContinue
        Flag $(if ($owner -ne $env:USERNAME) { 'MEDIUM' } else { 'INFO' }) 'PS-History' ("{0} ConsoleHost_history.txt updated {1} - COPIED (inspect for accidental creds before sharing zip)" -f $owner, (FmtTime $h.LastWriteTimeUtc))
    } else {
        Flag $(if ($owner -ne $env:USERNAME) { 'MEDIUM' } else { 'INFO' }) 'PS-History' ("{0} ConsoleHost_history.txt updated {1} - not copied (use -IncludePSHistory only if output is secured)" -f $owner, (FmtTime $h.LastWriteTimeUtc))
    }
}

$bits = Get-Ev @{ LogName = 'Microsoft-Windows-Bits-Client/Operational'; Id = 3, 59, 60 } |
    Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, Id, @{N = 'Message'; E = { Short $_.Message 400 } }
Save $bits 'bits_events'
foreach ($b in ($bits | Where-Object { $_.Id -eq 59 -and $_.Message -match 'https?://' -and $_.Message -notmatch '(?i)(microsoft|windowsupdate|msedge|office|live|adobe|google|gvt1|digicert|akamai)\.' })) {
    Flag 'HIGH' 'BITS' ("{0} {1}" -f (FmtTime $b.TimeUTC), (Short $b.Message 160))
}
try { Save (Get-BitsTransfer -AllUsers -ErrorAction Stop | Select-Object DisplayName, JobState, OwnerAccount, CreationTime, @{N = 'Files'; E = { ($_.FileList.RemoteName) -join '; ' } }) 'bits_jobs_current' } catch { }

$pf = Get-ChildItem "$env:windir\Prefetch" -Filter '*.pf' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $StartUTC -and $_.LastWriteTimeUtc -le $EndUTC }
if ($pf) { Save ($pf | Select-Object Name, CreationTimeUtc, LastWriteTimeUtc) 'prefetch_in_window' }
else { Write-Host "  -> no Prefetch entries in window (disabled by default on Server)" -ForegroundColor DarkGray }

# NTFS USN Journal metadata (plus opt-in filtered readjournal)
$usnOut = fsutil usn queryjournal $env:SystemDrive 2>&1
$usnOut | Set-Content -Path (Join-Path $OutDir 'usn_journal_info.txt') -Encoding UTF8
if ($ScanUsnJournal) {
    Write-Host "  Scanning NTFS USN Journal ($env:SystemDrive) for scripts/dumps/ransomware/NemesIIS drops..." -ForegroundColor DarkGray
    $usnPat = '(?i)(o_[a-z0-9]{6}\.txt|"[oe]"|gp\.exe|godpotato|xmrig|cloudflared|tdagent|DeviceHealth|resp1a2b3\.aspx|nms_k7p\.aspx|project\.xml|payload\.dat|\.(aspx|ashx|asmx|asp|dmp|sorry|tmpab)")'
    $usnHits = fsutil usn readjournal $env:SystemDrive csv 2>$null | Where-Object { $_ -match $usnPat } | ForEach-Object { [pscustomobject]@{ Record = $_ } }
    Save $usnHits 'usn_journal_hits'
}

# BAM / DAM last-execution timestamps (survive reboot, no command lines)
$bamRows = [System.Collections.Generic.List[object]]::new()
foreach ($svcKey in 'bam', 'dam') {
    Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\$svcKey\State\UserSettings" -ErrorAction SilentlyContinue | ForEach-Object {
        $sid = $_.PSChildName
        $acctName = SidName $sid
        (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object {
            $_.Name -notlike 'PS*' -and $_.Name -notin 'SequenceNumber', 'Version' -and $_.Value -is [byte[]] -and $_.Value.Length -ge 8
        } | ForEach-Object {
            $bt = [DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($_.Value, 0))
            $bamRows.Add([pscustomobject]@{ Source = $svcKey.ToUpper(); LastExecUTC = $bt; SID = $sid; Account = $acctName; Path = $_.Name })
        }
    }
}
Save ($bamRows | Sort-Object LastExecUTC -Descending) 'bam_executions'
foreach ($b in $bamRows) {
    if ($b.SID -match '^S-1-5-82-') {
        $sev = if ($b.LastExecUTC -ge $StartUTC -and $b.LastExecUTC -le $EndUTC) { 'CRITICAL' } else { 'HIGH' }
        Flag $sev 'BAM-AppPool' ("{0} {1} executed {2}" -f (FmtTime $b.LastExecUTC), $b.Account, $b.Path)
    } elseif ($b.LastExecUTC -ge $StartUTC -and $b.LastExecUTC -le $EndUTC -and $b.Path -match $SuspBins) {
        Flag 'MEDIUM' 'BAM-SuspBin' ("{0} {1} executed {2}" -f (FmtTime $b.LastExecUTC), $b.Account, $b.Path)
    }
}

# ------------------------------------------------------------------------------------------
# 10. Network, Firewall Posture, HTTP.sys URLs, Log Clearing
# ------------------------------------------------------------------------------------------
Section "10. NETWORK / FIREWALL / HTTP.SYS / LOG CLEARING"
$conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notmatch $PrivateIP } | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
    [pscustomobject]@{ Remote = "$($_.RemoteAddress):$($_.RemotePort)"; Local = "$($_.LocalAddress):$($_.LocalPort)"; PID = $_.OwningProcess; Process = $proc.Name; Path = $proc.Path }
}
$conns | Format-Table -AutoSize | Out-Host
Save $conns 'connections_external_now'
foreach ($c in ($conns | Where-Object { $_.Process -match '(?i)^(w3wp|powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript|certutil|cloudflared|xmrig|tdagent|msbuild)$' })) {
    Flag 'CRITICAL' 'Net-Conn' ("{0} (PID {1}) connected out to {2}" -f $c.Process, $c.PID, $c.Remote)
}
# Check for NemesIIS proxy/backdoor port 18445 listeners or connections
$p18445 = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq 18445 -or $_.RemotePort -eq 18445 })
foreach ($p in $p18445) {
    $pr = Get-Process -Id $p.OwningProcess -ErrorAction SilentlyContinue
    Flag 'CRITICAL' 'Port-18445' ("TCP port 18445 active ({0} {1}:{2} -> {3}:{4}, proc={5} PID={6})" -f $p.State, $p.LocalAddress, $p.LocalPort, $p.RemoteAddress, $p.RemotePort, $pr.Name, $p.OwningProcess)
}
Save (Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object Entry, Data, TimeToLive) 'dns_cache_now'

# Active Windows Firewall profile state & wide-open inbound Allow rules (excludes AppContainer & service-scoped rules)
try {
    $fwProfs = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked, LogFileName)
    $fwProfs | Format-Table -AutoSize | Out-Host
    Save $fwProfs 'firewall_profiles'
    foreach ($fp in $fwProfs) {
        if (-not $fp.Enabled) { Flag 'HIGH' 'Firewall-Profile' ("Windows Firewall profile '{0}' is DISABLED (host block rules are inactive)" -f $fp.Name) }
        elseif ($fp.DefaultInboundAction -eq 'Allow') { Flag 'HIGH' 'Firewall-Profile' ("Windows Firewall profile '{0}' DefaultInboundAction is Allow" -f $fp.Name) }
    }
    $portF = @{}; Get-NetFirewallPortFilter        | ForEach-Object { $portF[$_.InstanceID] = $_ }
    $addrF = @{}; Get-NetFirewallAddressFilter     | ForEach-Object { $addrF[$_.InstanceID] = $_ }
    $appF  = @{}; Get-NetFirewallApplicationFilter | ForEach-Object { $appF[$_.InstanceID]  = $_ }
    $svcF  = @{}; Get-NetFirewallServiceFilter     | ForEach-Object { $svcF[$_.InstanceID]  = $_ }
    $wideOpen = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | ForEach-Object {
        $id   = $_.Name
        $lp   = if ($portF.ContainsKey($id)) { (@($portF[$id].LocalPort) -join ',') } else { 'Any' }
        $pr   = if ($portF.ContainsKey($id)) { "$($portF[$id].Protocol)" } else { 'Any' }
        $ra   = if ($addrF.ContainsKey($id)) { (@($addrF[$id].RemoteAddress) -join ',') } else { 'Any' }
        $prog = if ($appF.ContainsKey($id))  { [string]$appF[$id].Program } else { 'Any' }
        $pkg  = if ($appF.ContainsKey($id))  { [string]$appF[$id].Package } else { '' }
        $svc  = if ($svcF.ContainsKey($id))  { [string]$svcF[$id].Service } else { 'Any' }
        if ($lp -eq 'Any' -and $ra -eq 'Any' -and $prog -eq 'Any' -and [string]::IsNullOrEmpty($pkg) -and ($svc -in '', 'Any')) {
            [pscustomobject]@{ DisplayName = $_.DisplayName; Profile = "$($_.Profile)"; Protocol = $pr; LocalPort = $lp; RemoteAddress = $ra }
        }
    })
    Save $wideOpen 'firewall_wide_open_rules'
    foreach ($w in $wideOpen) { Flag 'HIGH' 'Firewall-WideOpen' ("Inbound Allow-Any rule '{0}' (Profile={1}, Proto={2})" -f $w.DisplayName, $w.Profile, $w.Protocol) }
} catch { Flag 'GAP' 'Firewall' "Could not query Windows Firewall state: $($_.Exception.Message)" }

$httpUrls = @(netsh http show servicestate 2>$null | Select-String 'https?://' | ForEach-Object { $_.Line.Trim() } | Sort-Object -Unique)
if ($httpUrls.Count -gt 0) {
    $httpUrls | Set-Content -Path (Join-Path $OutDir 'httpsys_urls.txt') -Encoding UTF8
    if ($httpUrls -match '/SRA_\{')         { Flag 'INFO' 'HTTP.sys' 'SSTP VPN endpoint (/SRA_{...}/) registered on HTTP.sys - confirm whether used' }
    if ($httpUrls -match '/IPHTTPS/')       { Flag 'INFO' 'HTTP.sys' 'DirectAccess IP-HTTPS endpoint registered on HTTP.sys (check NLS TCP 62000 before firewall changes)' }
    if ($httpUrls -match '/KDCPROXY/')      { Flag 'INFO' 'HTTP.sys' 'KDC Proxy endpoint (/KDCPROXY/) registered on HTTP.sys' }
    if ($httpUrls -match 'poolGate|:18445') { Flag 'CRITICAL' 'HTTP.sys' 'Suspicious poolGate / port 18445 listener registered on HTTP.sys' }
}

$fw = Get-Ev @{ LogName = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Id = 2004, 2005, 2006, 2033, 2052, 2097, 2099 } |
    Select-Object @{N = 'TimeUTC'; E = { $_.TimeCreated.ToUniversalTime() } }, Id, @{N = 'Message'; E = { Short $_.Message 400 } }
Save $fw 'firewall_rule_changes'
if ($fw) { Flag 'MEDIUM' 'Firewall' ("{0} firewall rule add/change/delete event(s) in window - review firewall_rule_changes.csv" -f @($fw).Count) }

$clr = @(Get-Ev @{ LogName = 'Security'; Id = 1102 }) + @(Get-Ev @{ LogName = 'System'; Id = 104 })
foreach ($e in $clr) { Flag 'CRITICAL' 'Log-Cleared' ("{0} {1} event {2}: {3}" -f (FmtTime $e.TimeCreated), $e.LogName, $e.Id, (Short $e.Message 120)) }

# ------------------------------------------------------------------------------------------
# Summary
# ------------------------------------------------------------------------------------------
Section "SUMMARY"
$order = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2; LOW = 3; GAP = 4; INFO = 5 }
if ($Flags.Count -gt 0) {
    $Flags | Sort-Object { $order[$_.Severity] }, Area | Export-Csv (Join-Path $OutDir 'FLAGS.csv') -NoTypeInformation -Encoding UTF8
    $Flags | Group-Object Severity | Sort-Object { $order[$_.Name] } | ForEach-Object { Write-Host ("  {0,-8} {1}" -f $_.Name, $_.Count) }
} else {
    Write-Host "  No flags raised." -ForegroundColor Green
}
foreach ($k in $FlagCount.Keys) { if ($FlagCount[$k] -gt $FlagCap) { Write-Host ("  ({0} more '{1}' flags not shown - see FLAGS.csv)" -f ($FlagCount[$k] - $FlagCap), $k) -ForegroundColor DarkGray } }
Write-Host "`n  CRITICAL / HIGH:" -ForegroundColor Cyan
$Flags | Where-Object { $_.Severity -in 'CRITICAL', 'HIGH' } | Sort-Object { $order[$_.Severity] }, Area | Select-Object -First 60 |
    Format-Table Severity, Area, Detail -AutoSize -Wrap | Out-Host
Write-Host "  Evidence gaps:" -ForegroundColor Magenta
$Flags | Where-Object { $_.Severity -eq 'GAP' } | ForEach-Object { Write-Host "   - $($_.Detail)" -ForegroundColor Magenta }

Stop-Transcript | Out-Null
$zip = "$OutDir.zip"
try {
    Compress-Archive -Path "$OutDir\*" -DestinationPath $zip -Force -ErrorAction Stop
    Write-Host "`n[+] Evidence: $OutDir  (zipped: $zip)" -ForegroundColor Green
} catch {
    Write-Host "`n[+] Evidence: $OutDir  (zip failed: $($_.Exception.Message))" -ForegroundColor Yellow
}
