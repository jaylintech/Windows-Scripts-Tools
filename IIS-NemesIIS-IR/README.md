# IIS-NemesIIS-IR

Read-only PowerShell triage and post-compromise forensic tooling for **NemesIIS (`CVE-2026-142748`)**, **IIS2Bleed (`CVE-2026-145705`)**, and **`CVE-2026-105519`** on Windows Server 2019/2022 IIS and RDS hosts.

This folder ships two complementary read-only tools:

1. **`Invoke-NemesIISTriage.ps1`** — Fast fleet screening & JSON-friendly verifier (patch baseline, `AutoGenKeyV4` / static `<machineKey>`, column-shift-safe W3C scan, and quick delta sweep).
2. **`Post-Compromise-Sweep.ps1`** — Deep 11-section forensic collector exporting full CSV/TXT datasets, `FLAGS.csv`, `transcript.txt`, and a `.zip` evidence bundle.

---

## 1. `Post-Compromise-Sweep.ps1` (Deep Forensic Collector)

Full read-only evidence collector built for live IR across IIS and RDS servers—especially legacy servers running active Windows Defender without third-party EDR or `Event 4688`.

### Sections Collected

- **0 — Context:** OS build/UBR, `System.Web.dll` versions, recent updates, boot time, audit coverage, log retention gaps, IIS sites & app pools.
- **1 — IIS & HTTPERR Logs:** Column-shift-safe W3C parsing (`$extra`), `NemesIIS` (including `X-C`, `o`/`e` readback stubs, `KB2345`, `resp1a2b3.aspx`, `nms_k7p.aspx`, `poolGate`), `CVE-2026-105519` RD Web bypasses + authenticated RD Web usage summary, and `IIS2Bleed` `~1`/HTTP `206` correlation.
- **2 — ASP.NET / Crashes:** Application log `1309` unhandled exceptions, **`1315`/`1316`** forged-key replay counts, WAS `5009–5013` crashes, bugchecks, and kernel dumps.
- **3 — Processes:** `4688` / Sysmon `1` (`w3wp` children, AppPool execution, recon commands) plus live process check for `msbuild`, `csc`, `cvtres`, `cloudflared`, `xmrig`, `tdagent`, `poolGate`, and potato binaries.
- **4 — Logons:** Streamed `4624`, **uncapped** non-`0xc0000064` `4625` via server-side `-FilterXPath` + capped spray sample, deduplicated spray-success correlation, `4648`, and RDP/RD Gateway sessions.
- **5 & 6 — Accounts & Persistence:** Account/group changes, services, scheduled tasks (flagging Edge-masquerading and hex-named `MSBuild` tasks), Run keys, third-party remote-access tools (`-TrustedRemoteTools`), Winlogon, IFEO, accessibility binary swaps, WMI consumers, startup folders, and IIS global modules.
- **7 — Filesystem & Machine Keys:** Modified files, ransomware-wave IOCs (`.sorry`/`.tmpab`, `C:\ProgramData\DeviceHealth*` `project.xml`/`payload.dat`/`task.xml`, bare `o`/`e` temp files), lock-safe compiled ASP.NET payload scanning (`App_Web_*.dll` + `.compiled`), web-root scan, static `web.config` `<machineKey>` detection, and `AutoGenKeys` with Win32 `LastWriteTime`.
- **8, 9 & 10 — Defender, PowerShell, BAM, USN & Network:** Defender health/detections/exclusions/tampering, self-excluding `4104`/`400`, opt-in `-IncludePSHistory`, BITS, Prefetch, opt-in `-ScanUsnJournal`, BAM (`S-1-5-82-*` + suspicious binaries), external TCP connections + port `18445`/`poolGate` check, active firewall profiles & wide-open inbound Allow rules, `netsh http show servicestate` URLs, and log-clearing events (`1102`/`104`).

### Usage

```powershell
# Default 72-hour read-only forensic sweep (exports CSVs, FLAGS.csv, and .zip to C:\Temp\IR-*)
.\Post-Compromise-Sweep.ps1

# Extended window with known attacker IPs and HTTP.sys log buffer flush
.\Post-Compromise-Sweep.ps1 -StartUTC "2026-12-08 00:00" -AttackerIPs 203.0.113.10, 198.51.100.7 -FlushIISLogs

# Whitelist known RMM paths/relay identifiers and include NTFS USN journal scan
.\Post-Compromise-Sweep.ps1 -TrustedRemoteTools 'instance-abc123','0123456789abcdef' -ExcludePaths 'YourRMM\scripting' -ScanUsnJournal
```

---

## 2. `Invoke-NemesIISTriage.ps1` (Fast Fleet Screening)

Lightweight read-only screening script emitting structured `[PSCustomObject]` or `-Json` output for quick fleet checks, RMM tasks, or post-rotation verification.

### What It Checks

1. **Patch Ground Truth (`Get-IISPatchBaseline`)**
   - Reports OS `CurrentBuild.UBR`, `LastBootUpTime`, recent Windows Update Event `19` entries, and `System.Web.dll` `ProductVersion` across both `Framework` and `Framework64` (`v2.0.50727` and `v4.0.30319`) against minimum patched `.NET` builds (`4.7.4152.0` / `4.8.4813.0` / `4.8.9366.0`).

2. **ASP.NET Machine-Key Audit (`Get-AspNetMachineKeyAudit`)**
   - Audits `AutoGenKeys` across 64-bit `HKLM`, `WOW6432Node`, and loaded `HKEY_USERS` hives using native Win32 `RegQueryInfoKey` `LastWriteTime` (since `AutoGenKeyCreationTime` goes stale when `AutoGenKeyV4` is deleted).
   - Scans IIS physical site roots for static hardcoded `<machineKey>` definitions in `web.config` (without printing secret keys), since clearing `AutoGenKeyV4` in the registry will not rotate a static `web.config` key.

3. **Column-Shift-Safe W3C IIS Log Parser (`Search-NemesIISW3CLogs`)**
   - Dynamically reads `#Fields:` headers and shifts columns right by `$extra = $cols.Count - $fields.Count` whenever malformed NemesIIS URIs contain literal unencoded spaces in `cs-uri-stem`.
   - Matches exploit patterns strictly against `cs-uri-stem` (eliminating scanner `User-Agent` false positives on benign `/` requests) and outputs dual UTC/Local timestamps (`yyyy-MM-dd HH:mm:ssZ / yyyy-MM-dd HH:mm:ssL`).

4. **Post-Rotation & Ransomware Delta Sweep (`Invoke-PostRotationDeltaSweep`)**
   - Queries ASP.NET Application Event IDs `1309` (unhandled exceptions), `1315` (Forms Auth decryption failures), and `1316` (ViewState MAC failures).
   - Checks BAM (`S-1-5-82-*` IIS AppPool SIDs) for worker-launched executables, sweeps known NemesIIS ransomware staging paths (`C:\ProgramData\DeviceHealth*`, `project.xml`/`payload.dat`/`task.xml`, `.sorry`/`.tmpab`), inspects non-Microsoft scheduled tasks for `MSBuild`/miner loaders, and checks native Windows Defender health (`Get-MpComputerStatus`).

### Usage

```powershell
# 1. Full read-only triage (patch check + machine keys + 7-day W3C log parse + delta sweep)
$Audit = .\Invoke-NemesIISTriage.ps1 -LogLookbackDays 7
$Audit.Findings | Format-Table Severity, Category, Finding, Recommendation -Wrap

# 2. Inspect column-shift-safe W3C matches with dual UTC/Local timestamps
$Audit.W3CLogScan.Matches | Format-Table Timestamp, ClientIp, Status, Win32Status, ColumnShift, UriStem -AutoSize

# 3. Fast post-rotation delta check emitting JSON for ticket notes or RMM
.\Invoke-NemesIISTriage.ps1 -SkipW3CLogScan -EventLookbackHours 4 -Json
```

### MSRC References

- [CVE-2026-142748 (NemesIIS)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [CVE-2026-145705 (IIS2Bleed)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [CVE-2026-105519 (IIS Path-Equivalence Bypass)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
