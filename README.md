# Windows endpoint hardening: audit, measure, remediate

One PowerShell script that brings Windows 10 / 11 and Windows Server 2016+ machines up to the level a
vulnerability scanner expects, without running the scanner on every site. It is built for an RMM: it runs as
SYSTEM, needs no interaction, takes its parameters from RMM input variables and reports through StdOut.

The workflow is three RMM components and no device groups:

| # | Component | What it does | When |
|---|---|---|---|
| 1 | `components/1-Start-Audit.ps1` | Turns on the logging that shows whether legacy protocols are still used and registers a small usage sampler. Prints a baseline. | Once per device (new clients: add them to the job) |
| 2 | `components/2-Get-Report.ps1` | Read-only report: compliance of every item plus the usage evidence collected so far. | Monthly / quarterly, or on demand |
| 3 | `components/3-Remediate.ps1` | Applies the fixes. Each device decides from its own audit data what is safe. | After reviewing a report |

The three files are the same script (`Invoke-EndpointHardening.ps1`) with a different default for `-Mode`.

> **Status.** The script is exercised by an automated test suite that runs it under PowerShell 7 against a
> simulated Windows (see `tests/`). It has not been run by the authors on physical Windows hosts with Windows
> PowerShell 5.1. Pilot every step on one workstation and one server (`-WhatIf` first) before a fleet run.

## What is covered

| Group | Items | Remediation |
|---|---|---|
| `PROTOCOLS` | `LLMNR` `MDNS` `NBTNS` `NTLMV1` `PS2` `SMBSIGNING` `SMB1CLIENT` `SMB1SERVER` `TLS12` `TLS10` `TLS11` `SWEET32` (3DES ciphers) `WDIGEST` | Registry / feature changes |
| `REGISTRY` | `WINVERIFYTRUST` (CVE-2013-3900), `SPECULATIVE` (Spectre v2, SSBD, MDS, MMIO stale data), `UNQUOTEDPATHS` | Registry changes |
| `RUNTIMES` | `DOTNET` (end-of-life, superseded and outdated .NET runtimes), `VCREDIST` (Visual C++ 2005-2013), `SQLNCLI` (SQL Native Client 2005-2012), `ACCESSENGINE` (Access Database Engine 2007 / 2010) | Uninstall when nothing loads them; update supported .NET |
| `APPS` | `APP-<ID>` for each catalogued application that is installed, `TEAMSCLASSIC`, `STOREAPPS`, `REMOTETOOLS` | Update (winget), uninstall when retired or unused |
| `MANUAL` | `OSPATCH`, `FIRMWARE`, `EVENTLOGCRASHER` | Reported only |

Not covered, by design: network devices (switches, printers, firewalls), Windows cumulative updates (leave them to
the RMM patch policy; `OSPATCH` tells you which devices are behind) and BIOS updates (`FIRMWARE` flags old ones).

### Application catalogue

The catalogue lives near the top of the script (`$AppCatalog`). Each entry has a policy:

| Policy | Behaviour | Entries |
|---|---|---|
| `RemoveIfUnused` | Updated when outdated. Uninstalled when it has not been used for `-UnusedAppDays` (180), but only with `-RemoveUnusedApps`. | Chrome, Firefox, Zoom, Webex, Citrix Workspace, VLC, Snagit, Wireshark, PDF Architect, WinSCP, PuTTY, FileZilla, standalone Java, Python |
| `Update` | Updated when outdated, never removed. | Edge, Acrobat / Reader, Git, 7-Zip, Notepad++, PDFCreator, PowerToys, VS Code, Greenshot, VMware Tools, Zoom Outlook plugin, Dell Command Update |
| `RemoveAlways` | Retired product: uninstalled. | Skype |
| `Bloat` | Reported; uninstalled only with `-RemoveBloat`. | OEM utilities, factory trialware |
| `Report` | Reported only. | Adobe Creative Cloud, MFA logon agent, SQL Server and Office editions past end of support |

How "used" is decided (all local, no network): a running process, the usage sampler, Prefetch (workstations) and the
write time of browser profile data. An application with no trace of use is only called unused on a workstation with
Prefetch active, or after the sampler has covered the whole `-UnusedAppDays` period.

How "outdated" is decided: the age of the installed binary against a per-application limit (`-StaleAppDays`, 60, for
applications that release every few weeks). It is a heuristic, shown as "likely outdated". Updates go through winget;
where winget is missing (most servers) the item is reported as `MANUAL`.

Java and Python: the language is not end-of-life, old builds are. A standalone install is removed when neither its
own process nor any program with the runtime loaded was seen for `-UnusedAppDays`; when it is in use it has to be
updated by hand. A Java runtime that ships inside another product's folder is not a standalone install: it is
updated with that product and is not touched here.

### Remote-access and RMM agents (`REMOTETOOLS`)

Lists every remote-control and RMM agent in the installed-software list. Without `SanctionedRemoteTools` it is
information only. With it (name fragments, for example `Splashtop,Datto`), every other tool is flagged, and
`-RemoveRemoteTools` uninstalls the flagged ones that have a silent uninstaller. A product name cannot show whose
account an agent reports to, so two installs of the same product look identical: confirm ownership before removal.

Per-user copies that stopped updating (for example an old Zoom in a rarely used admin profile) are removed with
`-RemoveUnusedApps`; only the program folder is deleted, never the profile data.

## Workflow

1. **Start the audit** (component 1). Reboot at the next maintenance window: Windows only starts logging TLS
   handshakes after a restart. Everything else starts immediately.
2. **Wait a few weeks.** `-MinDataDays` (14) is the minimum the script accepts before it will call a
   data-dependent item "not in use".
3. **Pull the report** (component 2). Read the job StdOut, or save the StdOut of all devices into a folder and run
   `tools/ConvertFrom-HardeningOutput.ps1` to get one spreadsheet, a per-item fleet view and a suggested plan.
4. **Remediate** (component 3), either by tier (`MaxTier`) or with a plan (`Plan`).
5. Keep component 2 on a monthly or quarterly schedule. The sampler keeps running unless `AuditDays` was set.

### What the audit switches on (component 1)

| Source | Answers | Cost |
|---|---|---|
| Schannel handshake logging (event 36880) | Who still negotiates TLS 1.0 / 1.1, inbound and outbound | System log entries; the log is grown to 128 MB so it does not wrap |
| SMB1 access auditing (event 3000) | Which clients still connect with SMB1 | Negligible |
| Logon success auditing (event 4624) | NTLMv1 / LM logons | Usually already on |
| SMB signing audit events | Peers that cannot sign (Windows 11 24H2 / Server 2025 and later) | Negligible |
| Usage sampler | NetBIOS sessions, SMB1 sessions and connections, unsigned SMB, mDNS, catalogued applications running, which processes load an end-of-life .NET / VC++ / SQL client / Access engine runtime, Java or Python | A hidden scheduled task every 15 minutes at below-normal priority, about a second of CPU; the runtime check runs hourly. State is one small JSON file. |

Event logs on a busy machine wrap quickly (a workstation can write 10,000 TLS handshake events a day and keep less than a
day of logons), so the sampler copies what matters out of them on every run: old-protocol and 3DES handshakes and NTLMv1
logons are counted in the usage state and survive the log wrapping. The report shows both windows.

`-Mode DisableAudit` reverts all of it. `-AuditDays N` makes the audit switch itself off after N days.

### Remediation safety rules

* An item is skipped when its tier is above `MaxTier`, when usage was detected, or when a data-dependent item has
  less than `MinDataDays` of data. `-Force` (or `ITEM!` in a plan) overrides the usage and data gates.
* An application that is running is never uninstalled.
* `SMBSIGNING` waits for the audit window like the other data-dependent items, so peers that cannot sign have time to show up.
* TLS 1.0 / 1.1 are not disabled while TLS 1.2 is disabled on the host.
* An end-of-life .NET runtime that a process was seen loading is reported as `MANUAL` (update that application).
* `-WhatIf` shows every change and writes nothing except the report.

Tiers: 1 = safe almost anywhere; 2 = after reviewing audit data; 3 = high blast radius (domain controllers,
SQL / IIS / RDS / Exchange hosts, file servers; removal of VC++ and SQL client runtimes).

## Targeting without device groups

Run every component against all devices and narrow it with input variables:

| Variable | Example | Meaning |
|---|---|---|
| `OnlyDevice` | `PC01,SRV*` | Run only on matching computer names; every other device exits 0 at once |
| `SkipDevice` | `SRV-SQL01` | Never run on these |
| `OnlyUser` | `jsmith,admin*` | Limit per-user profile clean-up to these profile names |
| `Include` / `Exclude` | `PROTOCOLS,APP-CHROME` | Items, groups or wildcards |
| `Plan` | `*=PROTOCOLS,APPS;SRV*=-NBTNS,NTLMV1!;PC07=NONE` | Explicit per-device list for component 3 |

Plan rules: every entry whose host pattern matches the computer applies, least specific first. Items add up,
`-ITEM` removes one, `NONE` clears the list, `ITEM!` forces that item. A listed item is applied whatever its tier.
A device without a matching entry is only audited. The converter tool writes a plan from the report: per device,
the open items that were measured as not in use and are at or below tier 2.

## RMM set-up

Create three components, paste one file from `components/` into each, and add the input variables you want to
control (same names as the parameters; booleans are the string `true`, lists are comma separated):

| Component | Useful variables |
|---|---|
| 1 Start audit | `OnlyDevice`, `SkipDevice`, `AuditDays`, `NoSampler`, `DattoUdf` |
| 2 Report | `OnlyDevice`, `Include`, `LookbackDays`, `DattoUdf`, `UsageToStdErr`, `IgnoreSourceIPs`, `SanctionedRemoteTools` |
| 3 Remediate | `MaxTier`, `Plan`, `Include`, `Exclude`, `OnlyDevice`, `SkipDevice`, `OnlyUser`, `RemoveUnusedApps`, `RemoveBloat`, `SanctionedRemoteTools`, `RemoveRemoteTools`, `Force`, `MinDataDays` |

Notes:

* The script relaunches itself in 64-bit PowerShell when the agent starts a 32-bit host.
* `DattoUdf N` writes three custom fields: N = open and manual items, N+1 = items in use / without data,
  N+2 = reboot flag, mode, last run and data days. Exporting the device list with those columns is the quickest
  fleet overview.
* `IgnoreSourceIPs` takes the addresses of vulnerability-scanner probes so their SMB1 / NTLM probes are not counted
  as usage.
* If the RMM refuses a script of this size, attach the file to the component and use a two-line launcher:
  `& "$PSScriptRoot\Invoke-EndpointHardening.ps1" -Mode Audit; exit $LASTEXITCODE`
* Give the job a generous timeout (feature queries and a busy Security log can take minutes; uninstalls longer).

### Output

* Human-readable log: one block per item with compliance evidence and usage detail.
* `<-Start Result->` ... `<-End Result->`: status line plus `INUSE:` and `NODATA:` lines.
* `##HRD|2|host|role|mode|item|tier|state|inuse|datadays|action|evidence|usage`: one line per item for the converter.
* `SUMMARY|host=...|noncompliant=...|manual=...|inuse=...|nodata=...|remediated=...|errors=...|reboot=...`
* Files on the device: `%ProgramData%\EndpointHardening\Hardening_<host>_<stamp>.csv/.json/.log` (kept 400 days),
  `UsageState_<host>.json`. State: `HKLM\SOFTWARE\EndpointHardening`. Both locations can be changed with
  `ReportPath` and `StateKey`.

Exit codes: 0 = done (audit modes exit 0 even with findings; `-StrictExit` changes that), 1 = a fix was attempted
and the item is still non-compliant, 2 = error or bad parameter, 3010 = remediation done, reboot required.

## Converter

```powershell
.\tools\ConvertFrom-HardeningOutput.ps1 -Path C:\Temp\audit-output -OutDir C:\Temp\audit-report
```

Reads saved StdOut files (only the `##HRD|` lines) and writes `Hardening-Items.csv`, `Hardening-Fleet.csv` and
`Hardening-Plan.txt`.

## Maintenance

* `$DotNetEol` holds Microsoft's end-of-support dates for .NET. Review it once a year.
* `$AppCatalog` is the place to add applications, change a policy or adjust an age limit.
* After editing `Invoke-EndpointHardening.ps1`, regenerate the three component files (they differ only in the
  default of `-Mode`) and run the tests.

## Tests

```powershell
pwsh ./tests/Invoke-SmokeTests.ps1
```

Runs the script under PowerShell 7 against a simulated Windows (in-memory registry, files, services, events,
scheduled tasks) and checks 28 scenarios: audit, sampler, WhatIf, tiered and planned remediation, usage gates,
targeting, bad input and a Server 2016 domain controller. Nothing on the machine is changed. The simulation proves
the control flow and the decisions; it cannot prove the behaviour of Windows itself, vendor uninstallers or winget.

## Things to know before a fleet run

* A GPO that sets one of these values wins on the next refresh. Mirror the setting in GPO or keep component 3 on a
  schedule.
* Removing a Visual C++ runtime, SQL Native Client or Access Database Engine is only as safe as the audit window is long: a program that is
  started less often than that is not seen. Both are tier 3 and easy to undo by reinstalling the runtime.
* `SPECULATIVE` needs CPU microcode (BIOS) to take effect and costs some CPU on busy servers.
* Scanners that read the registry want explicit values, so TLS 1.0 / 1.1 and WDigest are written explicitly even on
  builds where the default is already safe.
