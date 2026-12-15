<#
.SYNOPSIS
    Read-only triage and post-rotation verification script for NemesIIS (CVE-2026-142748),
    IIS2Bleed (CVE-2026-145705), and CVE-2026-105519 on Windows Server IIS hosts.

.DESCRIPTION
    Invoke-NemesIISTriage.ps1 runs four read-only forensic and verification checks designed
    for Windows Server 2019/2022 IIS and RDS hosts (including legacy hosts running native
    Windows Defender without a third-party EDR agent):

      1. Patch Ground-Truth Verification:
         - Inspects active OS CurrentBuild.UBR, LastBootUpTime, recent Windows Update
           Event ID 19 entries, and System.Web.dll ProductVersion across both Framework
           and Framework64 (v2.0.50727 and v4.0.30319), checking against minimum fixed
           .NET builds (4.7.4152.0 / 4.8.4813.0 / 4.8.9366.0).

      2. ASP.NET Machine-Key Audit (Registry + Static web.config):
         - Reads native Win32 LastWriteTime via RegQueryInfoKey and V4Bytes length across
           64-bit HKLM, WOW6432Node, and loaded HKEY_USERS AutoGenKeys hives.
         - Scans IIS site web.config files for static hardcoded <machineKey> tags (without
           exposing secret key material), since clearing AutoGenKeyV4 in the registry will
           not rotate a hardcoded web.config machineKey.

      3. Column-Shift-Safe W3C IIS Log Parser:
         - Dynamically reads #Fields: headers from IIS W3C logs and compensates for literal
           unencoded spaces in cs-uri-stem ($extra = $cols.Count - $fields.Count) so
           sc-status, sc-win32-status, c-ip, and cs-uri-query stay aligned.
         - Matches exploit indicators strictly against cs-uri-stem (avoiding User-Agent
           false positives on benign requests) and outputs dual UTC/Local timestamps.

      4. Post-Rotation & Ransomware Delta Sweep:
         - Queries ASP.NET Application Event IDs 1309 (unhandled exceptions), 1315 (Forms
           Auth decryption failures), and 1316 (ViewState MAC failures).
         - Checks BAM (S-1-5-82-* IIS AppPool SIDs) for worker-launched executables,
           inspects known NemesIIS ransomware staging paths (C:\ProgramData\DeviceHealth*,
           project.xml/payload.dat/task.xml, .sorry/.tmpab markers), suspicious MSBuild /
           Edge-masquerading scheduled tasks, and native Windows Defender status.

.PARAMETER LogRoot
    Root folder containing IIS W3C log subfolders (W3SVC*). Defaults to
    `C:\inetpub\logs\LogFiles`.

.PARAMETER LogLookbackDays
    Number of days of W3C log files to parse based on file LastWriteTime. Default is 7.

.PARAMETER EventLookbackHours
    Number of hours to query for ASP.NET Event IDs 1309, 1315, and 1316. Default is 24.

.PARAMETER WebConfigRoots
    Optional additional directory paths to scan for web.config files containing static
    <machineKey> definitions. Defaults to IIS physical site roots (or C:\inetpub\wwwroot).

.PARAMETER SkipW3CLogScan
    Skips W3C log scanning (useful for fast post-rotation delta checks).

.PARAMETER Json
    Serializes the diagnostic report to JSON for SIEM ingestion or IR ticket notes.

.EXAMPLE
    $Audit = .\Invoke-NemesIISTriage.ps1 -LogLookbackDays 7
    $Audit.Findings | Format-Table Severity, Category, Finding, Recommendation -Wrap

.EXAMPLE
    .\Invoke-NemesIISTriage.ps1 -SkipW3CLogScan -EventLookbackHours 4 -Json

.OUTPUTS
    PSCustomObject or String (when -Json is specified)

.NOTES
    Author:   Jaylin Halteman (jaylin.tech)
    Repo:     github.com/jaylintech/Windows-Scripts-Tools
    Requires: Windows PowerShell 5.1 or PowerShell 7+ (Run as Administrator for full registry/log/BAM visibility)
#>
[CmdletBinding()]
[OutputType([PSCustomObject], [string])]
param(
    [Parameter(Mandatory = $false)]
    [string]$LogRoot = 'C:\inetpub\logs\LogFiles',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 90)]
    [int]$LogLookbackDays = 7,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 720)]
    [int]$EventLookbackHours = 24,

    [Parameter(Mandatory = $false)]
    [string[]]$WebConfigRoots,

    [Parameter(Mandatory = $false)]
    [switch]$SkipW3CLogScan,

    [Parameter(Mandatory = $false)]
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Native Win32 Helper for Registry Key LastWriteTime ---
function Initialize-RegTimeHelper {
    if (-not ('JaylinWin32.RegTime' -as [type])) {
        $sig = @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
public static extern int RegQueryInfoKey(
    Microsoft.Win32.SafeHandles.SafeRegistryHandle hKey,
    IntPtr lpClass, IntPtr lpcchClass, IntPtr lpReserved,
    IntPtr lpcSubKeys, IntPtr lpcbMaxSubKeyLen, IntPtr lpcbMaxClassLen,
    IntPtr lpcValues, IntPtr lpcbMaxValueNameLen, IntPtr lpcbMaxValueLen,
    IntPtr lpcbSecurityDescriptor,
    out long lpftLastWriteTime);
'@
        Add-Type -MemberDefinition $sig -Name 'RegTime' -Namespace 'JaylinWin32' -ErrorAction Stop
    }
}

function Get-RegistryKeyLastWriteUtc {
    param([Microsoft.Win32.RegistryKey]$RegKey)

    if ($null -eq $RegKey) { return $null }
    $ft = 0L
    $z = [IntPtr]::Zero
    $rc = [JaylinWin32.RegTime]::RegQueryInfoKey($RegKey.Handle, $z, $z, $z, $z, $z, $z, $z, $z, $z, $z, [ref]$ft)
    if ($rc -eq 0 -and $ft -gt 0) {
        return [DateTime]::FromFileTimeUtc($ft)
    }
    return $null
}

function Format-DualTimestamp {
    param([DateTime]$UtcTime)

    $utc = $UtcTime.ToUniversalTime()
    $loc = $utc.ToLocalTime()
    return "$($utc.ToString('yyyy-MM-dd HH:mm:ss'))Z / $($loc.ToString('yyyy-MM-dd HH:mm:ss'))L"
}
#endregion

#region --- 1. Patch Baseline Verification ---
function Get-IISPatchBaseline {
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue

    $buildStr = if ($null -ne $cv) { "$($cv.CurrentBuildNumber).$($cv.UBR)" } else { 'Unknown' }
    $lastBootUtc = if ($null -ne $os -and $null -ne $os.LastBootUpTime) { ([DateTime]$os.LastBootUpTime).ToUniversalTime() } else { $null }

    $dllCandidates = @(
        "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll",
        "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
        "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
        "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    )

    $dllRecords = New-Object System.Collections.Generic.List[PSCustomObject]
    foreach ($dllPath in $dllCandidates) {
        if (Test-Path -LiteralPath $dllPath) {
            $item = Get-Item -LiteralPath $dllPath -ErrorAction SilentlyContinue
            $vi = $item.VersionInfo
            $ver = $null
            $meetsMinimum = $null
            $minimumRequired = $null

            $parsedVer = $null
            if ([version]::TryParse($vi.ProductVersion, [ref]$parsedVer)) {
                $ver = $parsedVer
                if ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -ge 9000) {
                    $minimumRequired = '4.8.9366.0'
                    $meetsMinimum = ($ver -ge [version]'4.8.9366.0')
                }
                elseif ($ver.Major -eq 4 -and $ver.Minor -eq 8) {
                    $minimumRequired = '4.8.4813.0'
                    $meetsMinimum = ($ver -ge [version]'4.8.4813.0')
                }
                elseif ($ver.Major -eq 4 -and $ver.Minor -ge 6) {
                    $minimumRequired = '4.7.4152.0'
                    $meetsMinimum = ($ver -ge [version]'4.7.4152.0')
                }
                elseif ($ver.Major -eq 2) {
                    $minimumRequired = '2.0.50727.9077 (2019) / 2.0.50727.9192 (2022)'
                    $meetsMinimum = ($ver -ge [version]'2.0.50727.9077')
                }
            }

            $dllRecords.Add([PSCustomObject]@{
                Path            = $dllPath
                FileVersion     = $vi.FileVersion
                ProductVersion  = $vi.ProductVersion
                LastWriteUtc    = $item.LastWriteTimeUtc.ToString('o')
                MinimumBaseline = $minimumRequired
                MeetsMinimum    = $meetsMinimum
            })
        }
    }

    $recentUpdates = New-Object System.Collections.Generic.List[PSCustomObject]
    try {
        $wuEvents = @(Get-WinEvent -FilterHashtable @{
            LogName      = 'System'
            ProviderName = 'Microsoft-Windows-WindowsUpdateClient'
            Id           = 19
            StartTime    = (Get-Date).AddDays(-14)
        } -MaxEvents 20 -ErrorAction SilentlyContinue)
        foreach ($ev in $wuEvents) {
            $firstLine = if (-not [string]::IsNullOrWhiteSpace($ev.Message)) { (($ev.Message -split '\r?\n')[0]).Trim() } else { '' }
            $recentUpdates.Add([PSCustomObject]@{
                TimeUtc = ([DateTime]$ev.TimeCreated).ToUniversalTime().ToString('o')
                Summary = $firstLine
            })
        }
    }
    catch {}

    return [PSCustomObject]@{
        ProductName    = if ($null -ne $cv) { [string]$cv.ProductName } else { 'Unknown' }
        OsBuildUbr     = $buildStr
        LastBootUtc    = if ($null -ne $lastBootUtc) { $lastBootUtc.ToString('o') } else { $null }
        SystemWebDlls  = $dllRecords.ToArray()
        RecentEvent19s = $recentUpdates.ToArray()
    }
}
#endregion

#region --- 2. AutoGenKeyV4 & Static web.config <machineKey> Audit ---
function Get-AspNetMachineKeyAudit {
    param([string[]]$ExtraWebConfigRoots)

    Initialize-RegTimeHelper

    $hiveRoots = New-Object System.Collections.Generic.List[PSCustomObject]
    $hiveRoots.Add([PSCustomObject]@{ Scope = 'HKLM-64'; Path = 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys' })
    $hiveRoots.Add([PSCustomObject]@{ Scope = 'HKLM-32-WOW6432'; Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys' })

    if (Test-Path 'Registry::HKEY_USERS') {
        Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object {
            $_.PSChildName -notlike '*_Classes' -and $_.PSChildName -ne '.DEFAULT'
        } | ForEach-Object {
            $uPath = "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys"
            if (Test-Path $uPath) {
                $hiveRoots.Add([PSCustomObject]@{ Scope = "HKU-$($_.PSChildName)"; Path = $uPath })
            }
        }
    }

    $regKeys = New-Object System.Collections.Generic.List[PSCustomObject]
    foreach ($root in $hiveRoots) {
        if (-not (Test-Path $root.Path)) { continue }

        Get-ChildItem -Path $root.Path -ErrorAction SilentlyContinue | ForEach-Object {
            $lwUtc = Get-RegistryKeyLastWriteUtc -RegKey $_
            $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
            $v4Bytes = 0
            if ($null -ne $props -and $null -ne $props.PSObject.Properties['AutoGenKeyV4'] -and $null -ne $props.AutoGenKeyV4) {
                $v4Bytes = $props.AutoGenKeyV4.Length
            }
            $creationRaw = if ($null -ne $props -and $null -ne $props.PSObject.Properties['AutoGenKeyCreationTime']) { $props.AutoGenKeyCreationTime } else { $null }

            $regKeys.Add([PSCustomObject]@{
                Scope              = $root.Scope
                Sid                = $_.PSChildName
                RegistryPath       = $_.Name
                LastWriteUtc       = if ($null -ne $lwUtc) { $lwUtc.ToString('o') } else { $null }
                V4Bytes            = $v4Bytes
                HasCreationTimeVal = ($null -ne $creationRaw)
            })
        }
    }

    # Collect IIS physical site roots + optional extra roots for static <machineKey> checks
    $scanDirs = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    if (Test-Path 'C:\inetpub\wwwroot') { [void]$scanDirs.Add('C:\inetpub\wwwroot') }

    $appHostCfg = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if (Test-Path -LiteralPath $appHostCfg) {
        try {
            [xml]$ahXml = Get-Content -LiteralPath $appHostCfg -Raw -ErrorAction Stop
            $vdirs = $ahXml.SelectNodes('//site/application/virtualDirectory[@physicalPath]')
            foreach ($vd in $vdirs) {
                $expanded = [Environment]::ExpandEnvironmentVariables([string]$vd.physicalPath)
                if (-not [string]::IsNullOrWhiteSpace($expanded) -and (Test-Path -LiteralPath $expanded)) {
                    [void]$scanDirs.Add($expanded)
                }
            }
        }
        catch {}
    }

    foreach ($extra in @($ExtraWebConfigRoots)) {
        if (-not [string]::IsNullOrWhiteSpace($extra) -and (Test-Path -LiteralPath $extra)) {
            [void]$scanDirs.Add($extra)
        }
    }

    $staticConfigs = New-Object System.Collections.Generic.List[PSCustomObject]
    foreach ($dir in $scanDirs) {
        $configs = @(Get-ChildItem -LiteralPath $dir -Filter 'web.config' -Recurse -Depth 3 -ErrorAction SilentlyContinue)
        foreach ($cfg in $configs) {
            try {
                [xml]$xml = Get-Content -LiteralPath $cfg.FullName -Raw -ErrorAction Stop
                $mkNodes = $xml.SelectNodes('//system.web/machineKey')
                foreach ($mk in $mkNodes) {
                    $valKey = [string]$mk.GetAttribute('validationKey')
                    $decKey = [string]$mk.GetAttribute('decryptionKey')
                    $isStatic = ((-not [string]::IsNullOrWhiteSpace($valKey)) -and ($valKey -notmatch '^AutoGenerate')) -or
                                ((-not [string]::IsNullOrWhiteSpace($decKey)) -and ($decKey -notmatch '^AutoGenerate'))
                    if ($isStatic) {
                        $staticConfigs.Add([PSCustomObject]@{
                            ConfigPath         = $cfg.FullName
                            LastWriteUtc       = $cfg.LastWriteTimeUtc.ToString('o')
                            HasStaticValKey    = (-not [string]::IsNullOrWhiteSpace($valKey) -and $valKey -notmatch '^AutoGenerate')
                            HasStaticDecKey    = (-not [string]::IsNullOrWhiteSpace($decKey) -and $decKey -notmatch '^AutoGenerate')
                            ValidationAttr     = [string]$mk.GetAttribute('validation')
                            DecryptionAttr     = [string]$mk.GetAttribute('decryption')
                        })
                    }
                }
            }
            catch {}
        }
    }

    return [PSCustomObject]@{
        AutoGenKeys       = $regKeys.ToArray()
        StaticMachineKeys = $staticConfigs.ToArray()
    }
}
#endregion

#region --- 3. Column-Shift-Safe W3C IIS Log Parser ---
function Search-NemesIISW3CLogs {
    param(
        [string]$RootPath,
        [int]$DaysBack
    )

    $result = [PSCustomObject]@{
        LogRoot         = $RootPath
        FilesScanned    = 0
        ShiftedRowsSeen = 0
        MatchCount      = 0
        Matches         = @()
        Error           = $null
    }

    if (-not (Test-Path -LiteralPath $RootPath)) {
        $result.Error = "IIS log root not found: $RootPath"
        return $result
    }

    $cutoff = (Get-Date).AddDays(-$DaysBack)
    $logFiles = @(Get-ChildItem -LiteralPath $RootPath -Filter 'u_ex*.log' -Recurse -ErrorAction SilentlyContinue |
                  Where-Object { $_.LastWriteTime -ge $cutoff })

    # Patterns matched strictly against cs-uri-stem (never cs(User-Agent))
    $stemPattern = '(?i)(winsxs|nemesiis|diagnostics\.process|processstartinfo|gettemppath|r\.write\(|writefile\(|\\\.\\|%22|;|a"b\.aspx|\.\./|\.\.\\|rdweb/pages/.*(\.\.|%2e%2e|;))'
    $matchesList = New-Object System.Collections.Generic.List[PSCustomObject]

    foreach ($file in $logFiles) {
        $result.FilesScanned++
        $fields = @()
        $idxDate = -1; $idxTime = -1; $idxMethod = -1; $idxStem = -1
        $idxQuery = -1; $idxClientIp = -1; $idxStatus = -1; $idxWin32 = -1; $idxUserAgent = -1

        try {
            $reader = [System.IO.StreamReader]::new($file.FullName)
            try {
                while ($null -ne ($line = $reader.ReadLine())) {
                    if ($line.Length -eq 0) { continue }
                    if ($line.StartsWith('#Fields:')) {
                        $fields = @($line.Substring(8).Trim() -split '\s+')
                        $idxDate      = [Array]::IndexOf($fields, 'date')
                        $idxTime      = [Array]::IndexOf($fields, 'time')
                        $idxMethod    = [Array]::IndexOf($fields, 'cs-method')
                        $idxStem      = [Array]::IndexOf($fields, 'cs-uri-stem')
                        $idxQuery     = [Array]::IndexOf($fields, 'cs-uri-query')
                        $idxClientIp  = [Array]::IndexOf($fields, 'c-ip')
                        $idxStatus    = [Array]::IndexOf($fields, 'sc-status')
                        $idxWin32     = [Array]::IndexOf($fields, 'sc-win32-status')
                        $idxUserAgent = [Array]::IndexOf($fields, 'cs(User-Agent)')
                        continue
                    }
                    if ($line.StartsWith('#') -or $fields.Count -eq 0 -or $idxStem -lt 0) { continue }

                    $cols = @($line -split ' ')
                    if ($cols.Count -lt $fields.Count) { continue }

                    $extra = $cols.Count - $fields.Count
                    $stem = if ($extra -gt 0) {
                        $result.ShiftedRowsSeen++
                        ($cols[$idxStem..($idxStem + $extra)] -join ' ')
                    }
                    else {
                        $cols[$idxStem]
                    }

                    if ($stem -notmatch $stemPattern) { continue }

                    $adj = {
                        param([int]$baseIdx)
                        if ($baseIdx -lt 0) { return $null }
                        $effective = if ($baseIdx -gt $idxStem) { $baseIdx + $extra } else { $baseIdx }
                        if ($effective -ge 0 -and $effective -lt $cols.Count) { return $cols[$effective] }
                        return $null
                    }

                    $dualTs = $null
                    if ($idxDate -ge 0 -and $idxTime -ge 0) {
                        $rawTs = "$($cols[$idxDate])T$($cols[$idxTime])Z"
                        $parsed = [DateTime]::MinValue
                        if ([DateTime]::TryParse($rawTs, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$parsed)) {
                            $dualTs = Format-DualTimestamp -UtcTime $parsed
                        }
                    }

                    $matchesList.Add([PSCustomObject]@{
                        LogFile        = $file.Name
                        Timestamp      = $dualTs
                        ColumnShift    = $extra
                        ClientIp       = & $adj $idxClientIp
                        Method         = & $adj $idxMethod
                        Status         = & $adj $idxStatus
                        Win32Status    = & $adj $idxWin32
                        UriStem        = $stem
                        UriQuery       = & $adj $idxQuery
                        UserAgent      = & $adj $idxUserAgent
                    })
                }
            }
            finally {
                $reader.Dispose()
            }
        }
        catch {
            $result.Error = "Error reading $($file.FullName): $($_.Exception.Message)"
        }
    }

    $result.Matches = $matchesList.ToArray()
    $result.MatchCount = $matchesList.Count
    return $result
}
#endregion

#region --- 4. Post-Rotation & Ransomware Delta Sweep ---
function Invoke-PostRotationDeltaSweep {
    param([int]$LookbackHours)

    $cutoff = (Get-Date).AddHours(-$LookbackHours)

    # ASP.NET Event IDs 1309, 1315, 1316
    $aspEvents = New-Object System.Collections.Generic.List[PSCustomObject]
    $count1309 = 0; $count1315 = 0; $count1316 = 0
    try {
        $rawAsp = @(Get-WinEvent -FilterHashtable @{
            LogName      = 'Application'
            ProviderName = 'ASP.NET 4.0.30319.0'
            Id           = 1309, 1315, 1316
            StartTime    = $cutoff
        } -MaxEvents 100 -ErrorAction SilentlyContinue)

        foreach ($ev in $rawAsp) {
            if ($ev.Id -eq 1309) { $count1309++ }
            elseif ($ev.Id -eq 1315) { $count1315++ }
            elseif ($ev.Id -eq 1316) { $count1316++ }

            $summary = if (-not [string]::IsNullOrWhiteSpace($ev.Message)) {
                (($ev.Message -split '\r?\n' | Where-Object { $_ -match 'Exception|Process|Message|Request|Validation' } | Select-Object -First 2) -join ' | ').Trim()
            }
            else { '' }

            $aspEvents.Add([PSCustomObject]@{
                Timestamp = Format-DualTimestamp -UtcTime ([DateTime]$ev.TimeCreated).ToUniversalTime()
                EventId   = $ev.Id
                Summary   = $summary
            })
        }
    }
    catch {}

    # BAM IIS AppPool (S-1-5-82-*) execution artifacts
    $bamHits = New-Object System.Collections.Generic.List[PSCustomObject]
    $bamRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    if (Test-Path $bamRoot) {
        Get-ChildItem -Path $bamRoot -ErrorAction SilentlyContinue | Where-Object {
            $_.PSChildName -like 'S-1-5-82-*'
        } | ForEach-Object {
            $sid = $_.PSChildName
            $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -or $p.Name -in @('Version', 'SequenceNumber')) { continue }
                $execUtc = $null
                if ($p.Value -is [byte[]] -and $p.Value.Length -ge 8) {
                    $ft = [BitConverter]::ToInt64($p.Value, 0)
                    if ($ft -gt 0) { $execUtc = [DateTime]::FromFileTimeUtc($ft).ToString('o') }
                }
                $bamHits.Add([PSCustomObject]@{
                    AppPoolSid = $sid
                    BinaryPath = $p.Name
                    LastRunUtc = $execUtc
                })
            }
        }
    }

    # Known NemesIIS ransomware staging paths & artifacts
    $stagingHits = New-Object System.Collections.Generic.List[string]
    foreach ($candidate in @(
        (Get-ChildItem -Path 'C:\ProgramData' -Filter 'DeviceHealth*' -ErrorAction SilentlyContinue),
        (Get-ChildItem -Path 'C:\ProgramData' -Include 'project.xml', 'payload.dat', 'task.xml' -Recurse -Depth 2 -ErrorAction SilentlyContinue),
        (Get-ChildItem -Path 'C:\Users\Public' -Include '*.sorry', '*.tmpab' -Recurse -Depth 2 -ErrorAction SilentlyContinue)
    )) {
        foreach ($item in @($candidate)) {
            if ($null -ne $item) { $stagingHits.Add($item.FullName) }
        }
    }

    # Suspicious scheduled tasks referencing MSBuild / DeviceHealth / xmrig / temp loaders
    $suspiciousTasks = New-Object System.Collections.Generic.List[PSCustomObject]
    if (Get-Command -Name 'Get-ScheduledTask' -ErrorAction SilentlyContinue) {
        try {
            foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
                $actionStr = (@($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ').Trim()
                if ($actionStr -match '(?i)(msbuild\.exe|DeviceHealth|xmrig|cloudflared|payload\.dat|project\.xml)' -and $task.TaskPath -notlike '\Microsoft\*') {
                    $suspiciousTasks.Add([PSCustomObject]@{
                        TaskPath = $task.TaskPath
                        TaskName = $task.TaskName
                        State    = [string]$task.State
                        Actions  = $actionStr
                    })
                }
            }
        }
        catch {}
    }

    # Native Windows Defender status
    $defender = [PSCustomObject]@{
        Checked               = $false
        RealTimeEnabled       = $null
        AntivirusSignatureAge = $null
        SignatureVersion      = $null
    }
    if (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue) {
        try {
            $mp = Get-MpComputerStatus -ErrorAction Stop
            $defender.Checked = $true
            $defender.RealTimeEnabled = [bool]$mp.RealTimeProtectionEnabled
            $defender.AntivirusSignatureAge = $mp.AntivirusSignatureAge
            $defender.SignatureVersion = [string]$mp.AntivirusSignatureVersion
        }
        catch {}
    }

    return [PSCustomObject]@{
        AspNet1309Count   = $count1309
        AspNet1315Count   = $count1315
        AspNet1316Count   = $count1316
        AspNetEvents      = $aspEvents.ToArray()
        BamIisPoolEntries = $bamHits.ToArray()
        StagingFileHits   = $stagingHits.ToArray()
        SuspiciousTasks   = $suspiciousTasks.ToArray()
        WindowsDefender   = $defender
    }
}
#endregion

#region --- Main Execution & Findings Engine ---
$findings = New-Object System.Collections.Generic.List[PSCustomObject]
$script:healthStatus = 'Healthy'

function Add-TriageFinding {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Info', 'Warning', 'Critical')]
        [string]$Severity,

        [Parameter(Mandatory = $true)]
        [string]$Category,

        [Parameter(Mandatory = $true)]
        [string]$Finding,

        [Parameter(Mandatory = $true)]
        [string]$Recommendation
    )

    $findings.Add([PSCustomObject]@{
        Severity       = $Severity
        Category       = $Category
        Finding        = $Finding
        Recommendation = $Recommendation
    })

    if ($Severity -eq 'Critical') { $script:healthStatus = 'Critical' }
    elseif ($Severity -eq 'Warning' -and $script:healthStatus -ne 'Critical') { $script:healthStatus = 'Warning' }
}

$patchBaseline = Get-IISPatchBaseline
$machineKeys = Get-AspNetMachineKeyAudit -ExtraWebConfigRoots $WebConfigRoots
$w3cLogs = if ($SkipW3CLogScan.IsPresent) { $null } else { Search-NemesIISW3CLogs -RootPath $LogRoot -DaysBack $LogLookbackDays }
$deltaSweep = Invoke-PostRotationDeltaSweep -LookbackHours $EventLookbackHours

# Evaluate Patch Baseline
foreach ($dll in $patchBaseline.SystemWebDlls) {
    if ($dll.MeetsMinimum -eq $false) {
        Add-TriageFinding -Severity 'Critical' -Category 'PatchBaseline' `
            -Finding "Unpatched System.Web.dll detected at $($dll.Path) (ProductVersion=$($dll.ProductVersion), expected >= $($dll.MinimumBaseline))." `
            -Recommendation 'Install the December 2026 .NET Framework and Windows IIS security updates and reboot.'
    }
}

# Evaluate Static web.config <machineKey>
foreach ($mk in $machineKeys.StaticMachineKeys) {
    Add-TriageFinding -Severity 'Warning' -Category 'StaticMachineKey' `
        -Finding "Static <machineKey> found in $($mk.ConfigPath). Clearing registry AutoGenKeyV4 will NOT rotate this key." `
        -Recommendation 'Generate and replace validationKey/decryptionKey directly in web.config (note: active Forms Auth/ViewState sessions will be invalidated).'
}

# Evaluate W3C Log Matches
if ($null -ne $w3cLogs -and $w3cLogs.MatchCount -gt 0) {
    Add-TriageFinding -Severity 'Warning' -Category 'W3CLogIndicators' `
        -Finding "Found $($w3cLogs.MatchCount) suspicious cs-uri-stem request(s) across $($w3cLogs.FilesScanned) IIS W3C log file(s) ($($w3cLogs.ShiftedRowsSeen) column-shifted rows handled)." `
        -Recommendation 'Compare match timestamps (UTC vs. Local) against patch reboot time and inspect ASP.NET Event ID 1309 for any HTTP 500 Process.Start rows.'
}

# Evaluate Post-Rotation Delta Sweep
if ($deltaSweep.AspNet1315Count -gt 0 -or $deltaSweep.AspNet1316Count -gt 0) {
    Add-TriageFinding -Severity 'Warning' -Category 'MachineKeyReplay' `
        -Finding "Detected $($deltaSweep.AspNet1315Count) Event 1315 (Forms Auth) and $($deltaSweep.AspNet1316Count) Event 1316 (ViewState MAC) failure(s) in the last $EventLookbackHours hours." `
        -Recommendation 'Expected briefly right after key rotation from stale user cookies; persistent bursts indicate forged-key replay attempts.'
}
if ($deltaSweep.BamIisPoolEntries.Count -gt 0) {
    Add-TriageFinding -Severity 'Warning' -Category 'BamIisExecution' `
        -Finding "Found $($deltaSweep.BamIisPoolEntries.Count) BAM execution record(s) under IIS AppPool SIDs (S-1-5-82-*)." `
        -Recommendation 'Inspect DeltaSweep.BamIisPoolEntries for unexpected binaries (cmd.exe, powershell.exe, msbuild.exe, csc.exe, cloudflared, xmrig).'
}
if ($deltaSweep.StagingFileHits.Count -gt 0 -or $deltaSweep.SuspiciousTasks.Count -gt 0) {
    Add-TriageFinding -Severity 'Critical' -Category 'RansomwareStaging' `
        -Finding "Detected $($deltaSweep.StagingFileHits.Count) staging file hit(s) and $($deltaSweep.SuspiciousTasks.Count) suspicious scheduled task(s)." `
        -Recommendation 'Isolate host immediately and perform full IR triage on matched paths and tasks.'
}
if ($deltaSweep.WindowsDefender.Checked -and (-not $deltaSweep.WindowsDefender.RealTimeEnabled -or $deltaSweep.WindowsDefender.AntivirusSignatureAge -gt 3)) {
    Add-TriageFinding -Severity 'Warning' -Category 'DefenderHealth' `
        -Finding "Windows Defender health degraded (RealTimeEnabled=$($deltaSweep.WindowsDefender.RealTimeEnabled), SignatureAgeDays=$($deltaSweep.WindowsDefender.AntivirusSignatureAge))." `
        -Recommendation 'Verify Defender real-time protection is enabled and run Update-MpSignature.'
}

$report = [PSCustomObject]@{
    PSTypeName         = 'JaylinTech.NemesIISTriageReport'
    TimestampUtc       = [DateTime]::UtcNow.ToString('o')
    ComputerName       = $env:COMPUTERNAME
    HealthStatus       = $script:healthStatus
    FindingCount       = $findings.Count
    Findings           = $findings.ToArray()
    PatchBaseline      = $patchBaseline
    MachineKeys        = $machineKeys
    W3CLogScan         = $w3cLogs
    DeltaSweep         = $deltaSweep
}

if ($Json.IsPresent) {
    return ($report | ConvertTo-Json -Depth 8)
}
else {
    return $report
}
