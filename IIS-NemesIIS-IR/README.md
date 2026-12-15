# IIS-NemesIIS-IR

Read-only PowerShell triage and post-rotation verification tooling for **NemesIIS (`CVE-2026-142748`)**, **IIS2Bleed (`CVE-2026-145705`)**, and **`CVE-2026-105519`** on Windows Server 2019/2022 IIS and RDS hosts.

---

## `Invoke-NemesIISTriage.ps1`

Built during live fleet triage to catch the real-world gaps missed by generic advisories—including column-shifted W3C logs, stale `AutoGenKeyV4` registry timestamps, hardcoded `web.config` `<machineKey>` tags, and post-rotation ransomware delta sweeps on hosts running native Windows Defender without third-party EDR.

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
