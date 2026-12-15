# IIS-NemesIIS-IR

Read-only PowerShell triage and post-compromise forensic tooling for **NemesIIS (`CVE-2026-142748`)**, **IIS2Bleed (`CVE-2026-145705`)**, and **`CVE-2026-105519`** on Windows Server 2019/2022 IIS and RDS hosts.

This folder ships two complementary read-only tools:

1. **`NemesIIS-IIS2Bleed-Triage.ps1`** — Fast RMM-friendly fleet screening (per-CVE patch/UBR floors with pending-reboot attribution, `System.Web.dll` checks, temp/ransomware artifacts, `4688`/`Sysmon 1`/`4104`, and column-shift-safe W3C log hunting with `[PRE-BOOT]`/`[POST-BOOT]` tagging).
2. **`Post-Compromise-Sweep.ps1`** — Deep 11-section forensic collector exporting full CSV/TXT datasets, `FLAGS.csv`, `transcript.txt`, and a `.zip` evidence bundle.

---

## 1. `NemesIIS-IIS2Bleed-Triage.ps1` (Fast Fleet Screening)

Designed for rapid multi-host triage and RMM execution with clean exit codes (`0` = no CRITICAL/HIGH findings, `1` = findings detected, `2` = not elevated).

### What It Checks

1. **Per-CVE Patch Verification & Pending-Reboot Attribution:** Validates `System.Web.dll` across `Framework`/`Framework64` (`.NET 4.x` and `.NET 3.5`) and running OS UBR against fixed floors for `NemesIIS`, `IIS2Bleed`, and `CVE-2026-105519` (`14393.9784`, `17763.9625`, `19044.7943`, `19045.7943`, `20348.6019`). Running UBR takes precedence so patched hosts with unrelated pending reboots don't false-alarm. *(Note: Server 2025 / build `26100` has an `IIS2Bleed` floor, while its `CVE-2026-105519` floor for `KB5143580` is intentionally left `[UNVERIFIED]` outside the 2019/2022 fleet scope—verify in MSRC.)*
2. **Filesystem & Compiled Artifacts:** Checks `C:\Windows\Temp`, user/AppPool profile temp folders (`C:\Users\*\AppData\Local\Temp`), and `ServiceProfiles\*\AppData\Local\Temp` (`o`/`e`, `o_xxxxxx.txt`, `gp.exe`, `godpotato`, `xmrig`, `cloudflared`, `tdagent`, `.sorry`/`.tmpab`), `C:\ProgramData\DeviceHealth*`, `resp1a2b3.aspx`/`nms_k7p.aspx`, recent scripts across all IIS virtual directories in `applicationHost.config` (automatically verifying modified `C:\Windows\Web\RDWeb\` files against local `WinSxS\*tsportalwebpart*` SHA-256 hashes + `TrustedInstaller` ownership so Windows Update patches downgrade to `INFO`; note this proves Microsoft origin assuming the attacker did not escalate to local admin/`SYSTEM`), and `*.compiled` exploit markers.
3. **Process & PowerShell Telemetry:** Inspects `Security 4688`, `Sysmon 1` (scoring routine `csc`/`vbc`/`cvtres` compilation as `LOW` unless the command line is suspicious), and `PowerShell 4104` (with multi-part self-exclusion for both scripts).
4. **Column-Shift-Safe W3C Log Hunting:** Automatically discovers custom per-site log folders from `applicationHost.config`, aligns raw-space exploit URIs (`$extra`), correlates `NemesIIS` (`X-C`, `o`/`e`, `KB2345`, `poolGate`), URL-decoded `CVE-2026-105519` RD Web bypasses (allowing standard `/RDWeb/webclient/` static assets and `password.aspx` when non-obfuscated), webshell queries, and `IIS2Bleed` short-name `404` + HTTP `206` bursts tagged `[PRE-BOOT]` vs. `[POST-BOOT]`.

### Usage

```powershell
# Default 72-hour read-only RMM/fleet triage
.\NemesIIS-IIS2Bleed-Triage.ps1

# 7-day lookback with HTTP.sys log buffer flush
.\NemesIIS-IIS2Bleed-Triage.ps1 -LookbackHours 168 -FlushIISLogs

# Downgrade verified admin/support SID's 4104 hunting blocks to INFO (still logged for auditability)
.\NemesIIS-IIS2Bleed-Triage.ps1 -ExcludeUserSID 'S-1-5-21-0000000000-0000000000-0000000000-1001'
```

---

## 2. `Post-Compromise-Sweep.ps1` (Deep Forensic Collector)

Full 11-section read-only forensic collector built for live IR across IIS and RDS servers—especially legacy servers running active Windows Defender without third-party EDR or `Event 4688`.

### Sections Collected

- **0 — Context:** OS build/UBR, `System.Web.dll` versions, recent updates, boot time, audit coverage, log retention gaps, IIS sites & app pools.
- **1 — IIS & HTTPERR Logs:** Column-shift-safe W3C parsing (`$extra`), `NemesIIS` (`X-C`, `o`/`e` readback stubs, `KB2345`, `resp1a2b3.aspx`, `nms_k7p.aspx`, `poolGate`), `CVE-2026-105519` RD Web bypasses + authenticated RD Web usage summary, and `IIS2Bleed` `~1`/HTTP `206` correlation.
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

### MSRC References

- [CVE-2026-142748 (NemesIIS)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [CVE-2026-145705 (IIS2Bleed)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [CVE-2026-105519 (IIS Path-Equivalence Bypass)](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
