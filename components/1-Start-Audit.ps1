# RMM component 1: start the audit (logging + usage sampler), print a baseline.
# Generated from Invoke-EndpointHardening.ps1 - identical except for the default of -Mode ('EnableAudit'). Do not edit; regenerate.
#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Audit, measure and (optionally) remediate legacy-protocol, registry, runtime and third-party application
    findings on Windows 10 / 11 and Windows Server 2016+ (workstations, member servers, domain controllers).

.DESCRIPTION
    Items
        Protocols   LLMNR MDNS NBTNS NTLMV1 PS2 SMBSIGNING SMB1CLIENT SMB1SERVER TLS12 TLS10 TLS11 SWEET32 WDIGEST
        Registry    WINVERIFYTRUST SPECULATIVE UNQUOTEDPATHS
        Runtimes    DOTNET (end-of-life / stale .NET runtimes) VCREDIST (VC++ 2005-2013) SQLNCLI (SQL Native Client)
                    ACCESSENGINE (Access Database Engine 2007 / 2010)
        Apps        APP-<ID> for every catalogued application that is installed (APP-CHROME, APP-FIREFOX, APP-ZOOM ...),
                    TEAMSCLASSIC, STOREAPPS, REMOTETOOLS (remote-access / RMM agents; see -SanctionedRemoteTools)
        Manual      OSPATCH FIRMWARE EVENTLOGCRASHER (reported, never changed by this script)
    Groups usable in -Include / -Exclude / -Plan: PROTOCOLS REGISTRY RUNTIMES APPS MANUAL ALL. Wildcards work (APP-*).

    Modes (-Mode)
        EnableAudit   Run 1 ("start audit"). Turns on the logging needed to answer "is anyone still using this?" and
                      registers a small usage sampler (scheduled task, every -SampleMinutes). Then prints a baseline.
        Audit         Run 2 ("report", default). Checks compliance and reads the usage data. Changes nothing.
                      Safe to schedule monthly / quarterly. Everything needed is written to StdOut.
        Remediate     Run 3. Applies fixes. Each device decides for itself from its own audit data: an item is skipped
                      when its tier is above -MaxTier, when usage was detected, or when fewer than -MinDataDays of
                      audit data exist. -Plan replaces tiers with an explicit per-device list. -Force overrides usage
                      and data gates (never the "application is running right now" guard).
        DisableAudit  Reverts the logging changes made by EnableAudit and removes the sampler task.
        Sample        Internal. One usage sample; used by the sampler scheduled task.

    Tiers (blast radius, evaluated per host role)
        1  Safe to apply immediately on almost any box.
        2  Apply after reviewing a few weeks of audit data.
        3  High blast radius (DCs, SQL/IIS/RDS/Exchange hosts, busy file servers). Change window.

    Targeting without device groups
        -OnlyDevice PC01,SRV*      run only on matching computer names (everything else exits 0 immediately)
        -SkipDevice SRV-SQL01      never run on these
        -OnlyUser   jsmith,admin*  limit per-user profile clean-up to these profile names
        -Plan "*=PROTOCOLS,APPS;SRV*=-NBTNS,NTLMV1!;PC07=NONE"
                                   Remediate exactly the listed items per device. Every entry that matches the computer
                                   name applies, least specific first: items add up, -ITEM removes one, NONE clears the
                                   list, ITEM! forces that item past the usage / data gates. A listed item is applied
                                   whatever its tier. Devices without a matching entry are only audited.

    RMM input variables
        Every parameter can also be supplied as an environment variable of the same name (RMM component input
        variable). Booleans arrive as the string "true". Lists are comma separated.
        The script re-launches itself in 64-bit PowerShell when started from a 32-bit host.
        Output ends with a <-Start Result-> ... <-End Result-> block, one "##HRD|" line per item (machine readable,
        see ConvertFrom-HardeningOutput.ps1) and a SUMMARY| line. -UsageToStdErr repeats in-use items on StdErr.
        -DattoUdf N writes custom field N (open items), N+1 (in use / no data), N+2 (reboot|mode|last run).

.EXAMPLE
    .\Invoke-EndpointHardening.ps1 -Mode EnableAudit             # run 1, reboot at the next window
    .\Invoke-EndpointHardening.ps1                               # run 2, a few weeks later (audit only)
    .\Invoke-EndpointHardening.ps1 -Mode Remediate -WhatIf       # show what would be done
    .\Invoke-EndpointHardening.ps1 -Mode Remediate -MaxTier 2 -RemoveUnusedApps
    .\Invoke-EndpointHardening.ps1 -Mode Remediate -Plan "PC01=TLS10,TLS11;*=PROTOCOLS"
    .\Invoke-EndpointHardening.ps1 -Mode DisableAudit

.NOTES
    Exit codes  0    = done; Audit modes exit 0 even with findings (use -StrictExit for 1 on findings)
                1    = Remediate: a fix was attempted and the item is still non-compliant (-StrictExit: any open item)
                2    = script error / an item threw / bad parameter
                3010 = changes applied, reboot required
    If a GPO sets any of these keys the GPO wins on the next refresh - mirror the setting in GPO or run this on a schedule.
    Reports: <ReportPath>\Hardening_<host>_<stamp>.csv/.json/.log, usage data in UsageState_<host>.json.
    State:   -StateKey (default HKLM\SOFTWARE\EndpointHardening).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('Audit', 'EnableAudit', 'DisableAudit', 'Remediate', 'Sample')][string]$Mode = 'EnableAudit',
    [ValidateRange(1, 3)][int]$MaxTier = 1,
    [string[]]$Include,
    [string[]]$Exclude,
    [switch]$Force,
    [string[]]$OnlyDevice,                              # computer-name patterns this run is limited to
    [string[]]$SkipDevice,                              # computer-name patterns that are never touched
    [string[]]$OnlyUser,                                # profile-name patterns for per-user clean-up (default: all profiles)
    [string]$Plan,                                      # "*=ITEM,GROUP;HOST*=-ITEM,ITEM!;HOST2=NONE" (Remediate only)
    [switch]$RemoveUnusedApps,                          # Remediate: uninstall catalogued apps with no use in -UnusedAppDays (needs MaxTier >= 2 or a plan entry)
    [switch]$RemoveBloat,                               # Remediate: also uninstall catalogued OEM utilities / trialware
    [string[]]$SanctionedRemoteTools,                   # name fragments of the remote-access / RMM tools that belong here (e.g. Splashtop,Datto); everything else is flagged
    [switch]$RemoveRemoteTools,                         # Remediate: uninstall remote-access / RMM tools that are not sanctioned (needs -SanctionedRemoteTools)
    [ValidateRange(30, 3650)][int]$UnusedAppDays = 180, # "never opened" threshold
    [ValidateRange(14, 3650)][int]$StaleAppDays = 60,   # an evergreen app / runtime whose binaries are older than this is treated as outdated
    [ValidateRange(14, 3650)][int]$PatchAgeDays = 45,   # OSPATCH: days since the last Windows update before it is reported
    [ValidateRange(1, 365)][int]$LookbackDays = 30,
    [ValidateRange(0, 365)][int]$MinDataDays = 14,      # audit data needed before a data-dependent item may be remediated (0 = off)
    [ValidateRange(0, 3650)][int]$AuditDays = 0,        # EnableAudit: switch the audit sources off again after this many days (0 = keep running)
    [string]$ReportPath = "$env:ProgramData\EndpointHardening",
    [string]$StateKey = 'HKLM:\SOFTWARE\EndpointHardening',
    [string[]]$IgnoreSourceIPs,                         # scanner/probe addresses excluded from SMB1 and NTLMv1 evidence
    [string]$CollectTo,                                 # optional UNC share; CSV/JSON copied to <CollectTo>\<domain>\<host>\
    [ValidateRange(0, 28)][int]$DattoUdf = 0,             # write summary to RMM custom field N, N+1, N+2 (HKLM\SOFTWARE\CentraStage\CustomN)
    [switch]$UsageToStdErr,                             # also write in-use / no-data items to StdErr
    [switch]$NoSampler,                                 # EnableAudit: do not register the usage sampler scheduled task
    [ValidateRange(5, 1440)][int]$SampleMinutes = 15,   # sampler interval
    [ValidateRange(0, 1024)][int]$SystemLogMB = 128,    # EnableAudit: grow the System log to at least this size (0 = leave alone)
    [switch]$StrictExit,                                # exit 1 on findings in Audit modes too
    [switch]$NoRelaunch                                 # internal: do not re-launch in 64-bit PowerShell
)

# ---------------------------------------------------------------- RMM input variables (environment variables of the same name)
$script:EnvParamNotes = @()
$envParamTypes = @{
    Mode = 'string'; MaxTier = 'int'; Include = 'array'; Exclude = 'array'; Force = 'switch'; OnlyDevice = 'array'; SkipDevice = 'array'
    OnlyUser = 'array'; Plan = 'string'; RemoveUnusedApps = 'switch'; RemoveBloat = 'switch'; SanctionedRemoteTools = 'array'; RemoveRemoteTools = 'switch'; UnusedAppDays = 'int'; StaleAppDays = 'int'
    PatchAgeDays = 'int'; LookbackDays = 'int'; MinDataDays = 'int'; AuditDays = 'int'; ReportPath = 'string'; StateKey = 'string'
    IgnoreSourceIPs = 'array'; CollectTo = 'string'; DattoUdf = 'int'; UsageToStdErr = 'switch'; NoSampler = 'switch'; SampleMinutes = 'int'
    SystemLogMB = 'int'; StrictExit = 'switch'
}
$envParamRanges = @{ MaxTier = @(1, 3); UnusedAppDays = @(30, 3650); StaleAppDays = @(14, 3650); PatchAgeDays = @(14, 3650); LookbackDays = @(1, 365)
                     MinDataDays = @(0, 365); AuditDays = @(0, 3650); DattoUdf = @(0, 28); SampleMinutes = @(5, 1440); SystemLogMB = @(0, 1024) }
foreach ($pName in @($envParamTypes.Keys)) {
    if ($PSBoundParameters.ContainsKey($pName)) { continue }
    $raw = [Environment]::GetEnvironmentVariable($pName)
    if ([string]::IsNullOrWhiteSpace($raw)) { continue }
    $raw = $raw.Trim()
    try {
        switch ($envParamTypes[$pName]) {
            'switch' { Set-Variable -Name $pName -Value ([switch]($raw -in 'true', '1', 'yes', 'y', 'on')) }
            'int'    {
                $n = [int]$raw; $rg = $envParamRanges[$pName]
                if ($rg -and ($n -lt $rg[0] -or $n -gt $rg[1])) { throw "must be between $($rg[0]) and $($rg[1])" }
                Set-Variable -Name $pName -Value $n
            }
            'array'  { Set-Variable -Name $pName -Value ([string[]]@($raw -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) }
            default  {
                if ($pName -eq 'Mode' -and $raw -notin 'Audit', 'EnableAudit', 'DisableAudit', 'Remediate', 'Sample') { throw 'must be Audit, EnableAudit, DisableAudit or Remediate' }
                Set-Variable -Name $pName -Value $raw
            }
        }
        $script:EnvParamNotes += "$pName=$raw"
    } catch {
        Write-Host "ERROR: environment variable $pName='$raw' is not a valid value for -$pName : $($_.Exception.Message)" -ForegroundColor Red
        exit 2
    }
}
# "-Include A,B" arrives as the single string "A,B" when started with powershell.exe -File; normalise every list parameter
foreach ($pName in 'Include', 'Exclude', 'IgnoreSourceIPs', 'OnlyDevice', 'SkipDevice', 'OnlyUser', 'SanctionedRemoteTools') {
    $v = Get-Variable -Name $pName -ValueOnly
    if ($null -ne $v) { Set-Variable -Name $pName -Value ([string[]]@($v | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })) }
}

# ---------------------------------------------------------------- device targeting (replaces RMM device groups)
function Test-NameMatch { param([string]$Name, [string[]]$Patterns) foreach ($p in $Patterns) { if ($Name -like $p) { return $true } }; $false }
if ($Mode -ne 'Sample') {
    if ($OnlyDevice -and -not (Test-NameMatch $env:COMPUTERNAME $OnlyDevice)) { Write-Host "SKIPPED|host=$($env:COMPUTERNAME)|reason=not listed in OnlyDevice"; exit 0 }
    if ($SkipDevice -and (Test-NameMatch $env:COMPUTERNAME $SkipDevice)) { Write-Host "SKIPPED|host=$($env:COMPUTERNAME)|reason=listed in SkipDevice"; exit 0 }
}

# ---------------------------------------------------------------- 64-bit re-launch (RMM agents often start a 32-bit host)
if (-not $NoRelaunch -and $env:PROCESSOR_ARCHITEW6432 -in 'AMD64', 'ARM64' -and $PSCommandPath) {
    $ps64 = Join-Path $env:WINDIR 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps64) {
        $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-NoRelaunch')
        foreach ($kv in $PSBoundParameters.GetEnumerator()) {
            if ($kv.Key -eq 'NoRelaunch') { continue }
            $val = $kv.Value
            if ($val -is [switch]) { if ($val.IsPresent) { $argList += "-$($kv.Key)" } }
            elseif ($val -is [array]) { $argList += "-$($kv.Key)"; $argList += ($val -join ',') }
            else { $argList += "-$($kv.Key)"; $argList += [string]$val }
        }
        Write-Host '[relaunch] 32-bit PowerShell host detected - restarting in 64-bit PowerShell'
        & $ps64 @argList
        exit $LASTEXITCODE
    }
}

$ReportPath = $ReportPath.TrimEnd('\', '/')   # a trailing backslash would escape the closing quote in the sampler task command line
$ErrorActionPreference = 'Continue'
$ConfirmPreference     = 'None'          # never block on a confirmation prompt (RMM jobs are non-interactive)
$ProgressPreference    = 'SilentlyContinue'
$script:WhatIf         = [bool]$WhatIfPreference
$WhatIfPreference      = $false          # WhatIf is implemented by Invoke-Change; reports/logs must still be written
$script:RebootRequired = $false
$script:Stamp          = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:StateKey       = $StateKey
$script:SamplerTaskName = 'Endpoint Hardening Usage Sampler'
$script:LogFile        = $null
$script:UnquotedRows   = @()
$SchannelKey  = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
$LsaKey       = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$LanSrvKey    = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$LanWksKey    = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$NetBTIfKey   = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
$ItemGroups   = @{
    PROTOCOLS = @('LLMNR', 'MDNS', 'NBTNS', 'NTLMV1', 'PS2', 'SMBSIGNING', 'SMB1CLIENT', 'SMB1SERVER', 'TLS12', 'TLS10', 'TLS11', 'SWEET32', 'WDIGEST')
    REGISTRY  = @('WINVERIFYTRUST', 'SPECULATIVE', 'UNQUOTEDPATHS')
    RUNTIMES  = @('DOTNET', 'VCREDIST', 'SQLNCLI', 'ACCESSENGINE')
    APPS      = @('APP-*', 'TEAMSCLASSIC', 'STOREAPPS', 'REMOTETOOLS')
    MANUAL    = @('OSPATCH', 'FIRMWARE', 'EVENTLOGCRASHER')
    ALL       = @('*')
}

# ---------------------------------------------------------------- helpers
function Write-Log {
    param([string]$Msg, [string]$Color = 'Gray')
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Msg
    Write-Host $line -ForegroundColor $Color
    if ($script:LogFile) { try { [System.IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine, [System.Text.Encoding]::UTF8) } catch {} }
}
function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}
function Get-RegKind {
    # RegistryValueKind name (DWord, String, ExpandString, MultiString, ...) or $null when the value is absent
    param([string]$Path, [string]$Name)
    try {
        $k = Get-Item -LiteralPath $Path -ErrorAction Stop
        if (@($k.GetValueNames()) -contains $Name) { $k.GetValueKind($Name).ToString() } else { $null }
    } catch { $null }
}
function Show-Reg { param($Value) if ($null -eq $Value) { '<absent>' } else { "$Value" } }
function Invoke-Change {
    # Runs $Action unless the script was started with -WhatIf. Callers discard the output ($null = Invoke-Change ...).
    param([string]$Description, [scriptblock]$Action)
    if ($script:WhatIf) { Write-Log "WHATIF: $Description" 'Yellow'; return }
    Write-Log "CHANGE: $Description" 'Cyan'
    & $Action
}
function Set-RegDword {
    # Ensures a REG_DWORD value (re-types a REG_SZ "1" etc.). Returns a one-line description.
    param([string]$Path, [string]$Name, [int]$Value)
    $cur = Get-RegValue $Path $Name; $kind = Get-RegKind $Path $Name
    if ($kind -eq 'DWord' -and $cur -eq $Value) { return "$Name already $Value" }
    $was = if ($null -eq $cur) { '<absent>' } elseif ($kind -ne 'DWord') { "$cur [$kind]" } else { "$cur" }
    $null = Invoke-Change "$Path\$Name = $Value (DWORD, was $was)" {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType DWord -Force -ErrorAction Stop | Out-Null
    }
    if ($script:WhatIf) { "would set $Name=$Value" } else { "$Name set to $Value (was $was)" }
}
function Set-RegString {
    param([string]$Path, [string]$Name, [string]$Value)
    $cur = Get-RegValue $Path $Name; $kind = Get-RegKind $Path $Name
    if ($kind -eq 'String' -and "$cur" -eq $Value) { return "$Name already $Value" }
    $was = if ($null -eq $cur) { '<absent>' } else { "$cur [$kind]" }
    $null = Invoke-Change "$Path\$Name = '$Value' (REG_SZ, was $was)" {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType String -Force -ErrorAction Stop | Out-Null
    }
    if ($script:WhatIf) { "would set $Name=$Value" } else { "$Name set to $Value (was $was)" }
}
function Get-State { param([string]$Name) Get-RegValue $script:StateKey $Name }
function Set-State {
    param([string]$Name, $Value)
    try {
        if (-not (Test-Path -LiteralPath $script:StateKey)) { New-Item -Path $script:StateKey -Force -ErrorAction Stop | Out-Null }
        Set-ItemProperty -LiteralPath $script:StateKey -Name $Name -Value "$Value" -Type String -ErrorAction Stop
    } catch { Write-Log "  state write $Name failed: $($_.Exception.Message)" 'DarkYellow' }
}
function Remove-State { param([string]$Name) Remove-ItemProperty -LiteralPath $script:StateKey -Name $Name -ErrorAction SilentlyContinue }
function ConvertFrom-StateTime {
    param([string]$Text)
    try { if ($Text) { [datetime]::ParseExact($Text, 's', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null } } catch { $null }
}
function Get-EventsSafe {
    param([hashtable]$Hash, [string]$Xml, [int]$Max = 20000)
    try {
        if ($Xml) { @(Get-WinEvent -FilterXml ([xml]$Xml) -MaxEvents $Max -ErrorAction Stop) }
        else      { @(Get-WinEvent -FilterHashtable $Hash -MaxEvents $Max -ErrorAction Stop) }
    } catch { @() }
}
function Get-OldestEventTime {
    # TimeCreated of the oldest event matching the filter, or $null when none / log missing
    param([hashtable]$Hash)
    try { (Get-WinEvent -FilterHashtable $Hash -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { $null }
}
function Get-DaysSince { param($Time) if ($Time -is [datetime]) { [math]::Round(((Get-Date) - $Time).TotalDays, 1) } else { $null } }
function Get-WindowDays {
    # usable audit window in days: the smaller of the lookback and the age of the oldest available record; $null = no data
    param($OldestTime)
    $d = Get-DaysSince $OldestTime
    if ($null -eq $d) { $null } else { [math]::Round([math]::Min([double]$LookbackDays, [double]$d), 1) }
}
function Resolve-InUse {
    # Hits -> in use. No hits -> not in use when the data window is long enough, otherwise unknown ($null).
    param([int]$Hits, $WindowDays)
    if ($Hits -gt 0) { return $true }
    if ($null -eq $WindowDays) { return $null }
    if ($WindowDays -ge $MinDataDays) { $false } else { $null }
}
function Format-Top {
    param($Groups, [int]$Take = 10)
    $g = @($Groups | Where-Object { $null -ne $_ })
    if ($g.Count -eq 0) { return '' }
    ($g | Sort-Object Count -Descending | Select-Object -First $Take | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
}
function Convert-IPv4Mapped { param([string]$Ip) if ($Ip -match '^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$') { $Matches[1] } else { $Ip } }
function Test-IgnoredSource { param([string]$Ip) if (-not $IgnoreSourceIPs) { return $false }; $IgnoreSourceIPs -contains (Convert-IPv4Mapped $Ip) }
function Get-Count { param($List) @($List | Where-Object { "$_" -ne '' }).Count }
function Join-List { param($List, [string]$Empty = 'none', [int]$Take = 0) $l = @($List | Where-Object { "$_" -ne '' }); if ($Take -gt 0) { $l = @($l | Select-Object -First $Take) }; if ($l.Count) { $l -join ',' } else { $Empty } }
function Get-OptionalFeatureState {
    param([string]$Name)
    try { (Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop).State.ToString() } catch { 'NotAvailable' }
}
function Disable-OptionalFeatureSafe {
    # Disables each optional feature that is currently Enabled. Returns @{ Text; Reboot; Changed }.
    param([string[]]$Names)
    $done = @(); $reboot = $false
    foreach ($n in $Names) {
        if ((Get-OptionalFeatureState $n) -ne 'Enabled') { continue }
        if ($script:WhatIf) { Write-Log "WHATIF: Disable-WindowsOptionalFeature $n" 'Yellow'; $done += "$n (whatif)"; continue }
        Write-Log "CHANGE: Disable-WindowsOptionalFeature $n" 'Cyan'
        try {
            $r = Disable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart -ErrorAction Stop -WarningAction SilentlyContinue
            $done += $n
            if ($r.RestartNeeded) { $reboot = $true }
        } catch { $done += "$n FAILED ($($_.Exception.Message))"; Write-Log "  Disable-WindowsOptionalFeature $n failed: $($_.Exception.Message)" 'Red' }
    }
    if ($reboot) { $script:RebootRequired = $true }
    @{ Text = $(if ($done) { "feature(s) disabled: $($done -join ', ')" } else { 'no optional feature change needed' }); Reboot = $reboot; Changed = ($done.Count -gt 0) }
}
function Get-ServerFeatureState {
    # Installed / Available / Removed / InstallPending / UninstallPending, or NotAvailable (not a server, or feature unknown)
    param([string]$Name)
    if (-not $Role.IsServer) { return 'NotAvailable' }
    try {
        $f = Get-WindowsFeature -Name $Name -ErrorAction Stop -WarningAction SilentlyContinue
        if ($f) { "$($f.InstallState)" } else { 'NotAvailable' }
    } catch { 'NotAvailable' }
}
function Uninstall-ServerFeatureSafe {
    param([string]$Name)
    if ($script:WhatIf) { Write-Log "WHATIF: Uninstall-WindowsFeature $Name" 'Yellow'; return @{ Text = "$Name (whatif)"; Reboot = $false; Changed = $true } }
    Write-Log "CHANGE: Uninstall-WindowsFeature $Name" 'Cyan'
    try {
        $r = Uninstall-WindowsFeature -Name $Name -ErrorAction Stop -WarningAction SilentlyContinue
        $rb = ("$($r.RestartNeeded)" -in 'Yes', 'Maybe')
        if ($rb) { $script:RebootRequired = $true }
        @{ Text = "server feature $Name removed (success=$($r.Success), restart=$($r.RestartNeeded))"; Reboot = $rb; Changed = [bool]$r.Success }
    } catch {
        Write-Log "  Uninstall-WindowsFeature $Name failed: $($_.Exception.Message)" 'Red'
        @{ Text = "$Name FAILED ($($_.Exception.Message))"; Reboot = $false; Changed = $false }
    }
}
function Test-Smb1Dialect { param($Dialect) $d = "$Dialect".Trim(); ($d -match '^[01]\.') -or ($d -match '^NT ') }
function Test-MdnsService { param($Svc) ($Svc.Name -match 'Bonjour|mDNSResponder|DNS-SD') -or ($Svc.DisplayName -match 'Bonjour|mDNS|DNS-SD') }
function Get-NbtCacheEntries {
    # rows look like "    FILESRV        <20>  UNIQUE          192.168.1.5         420"; match on the <xx> and IP tokens only (locale independent)
    $rows = @()
    try {
        $out = & nbtstat.exe -c 2>$null
        foreach ($line in @($out)) {
            if ("$line" -match '^\s*(\S+)\s+<([0-9A-Fa-f]{2})>\s+\S+\s+(\d{1,3}(?:\.\d{1,3}){3})') { $rows += "$($Matches[1])<$($Matches[2])>=$($Matches[3])" }
        }
    } catch {}
    $rows
}
function ConvertFrom-Stamp {
    # usage-state timestamps are stored as yyyyMMddHHmmss (a form ConvertFrom-Json never turns into a DateTime on any PowerShell version)
    param([string]$Text)
    try { if ($Text) { [datetime]::ParseExact($Text, 'yyyyMMddHHmmss', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null } } catch { $null }
}
function ConvertFrom-InstallDate {
    param([string]$Text)
    try { if ($Text -match '^\d{8}$') { [datetime]::ParseExact($Text, 'yyyyMMdd', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null } } catch { $null }
}
function Format-Date { param($Time) if ($Time -is [datetime]) { $Time.ToString('yyyy-MM-dd') } else { 'unknown' } }
function Split-CommandLine {
    # "C:\dir\app.exe" /x  or  C:\dir\app.exe /x  ->  @{ File; Args }
    param([string]$CommandLine)
    $c = "$CommandLine".Trim()
    if ($c -match '^"([^"]+)"\s*(.*)$') { return @{ File = $Matches[1]; Args = $Matches[2] } }
    if ($c -match '^(.+?\.exe)(\s+(.*))?$') { return @{ File = $Matches[1]; Args = "$($Matches[3])" } }
    @{ File = $c; Args = '' }
}
function Invoke-ProcessWithTimeout {
    # Starts a process hidden and waits. Returns the exit code, 'TIMEOUT' (process killed) or 'FAILED: <message>'.
    param([string]$FilePath, [string]$Arguments, [int]$TimeoutSec = 900)
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath; $psi.Arguments = $Arguments; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch {}; return 'TIMEOUT' }
        return $p.ExitCode
    } catch { return "FAILED: $($_.Exception.Message)" }
}
function Get-UserProfiles {
    if ($null -ne $script:Profiles) { return $script:Profiles }
    $list = @()
    try {
        foreach ($p in @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.LocalPath })) {
            $list += [pscustomobject]@{ Name = (Split-Path -Path "$($p.LocalPath)" -Leaf); Path = "$($p.LocalPath)"; Sid = "$($p.SID)"; Loaded = [bool]$p.Loaded; LastUse = $p.LastUseTime }
        }
    } catch {}
    $script:Profiles = $list
    $list
}
function Get-InstalledSoftware {
    # Uninstall entries from both machine views and from every loaded user hive
    if ($null -ne $script:Software) { return $script:Software }
    $roots = @(@{ P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; S = 'Machine'; U = '' })
    if ([Environment]::Is64BitOperatingSystem) { $roots += @{ P = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; S = 'Machine'; U = '' } }
    foreach ($pr in @(Get-UserProfiles | Where-Object { $_.Loaded })) { $roots += @{ P = "Registry::HKEY_USERS\$($pr.Sid)\Software\Microsoft\Windows\CurrentVersion\Uninstall"; S = 'User'; U = $pr.Name } }
    $list = @()
    foreach ($r in $roots) {
        foreach ($k in @(Get-ChildItem -LiteralPath $r.P -ErrorAction SilentlyContinue)) {
            $p = $null; try { $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop } catch { continue }
            if (-not $p -or [string]::IsNullOrWhiteSpace("$($p.DisplayName)")) { continue }
            $list += [pscustomobject]@{
                Name = "$($p.DisplayName)".Trim(); Version = "$($p.DisplayVersion)".Trim(); Publisher = "$($p.Publisher)".Trim()
                InstallDate = (ConvertFrom-InstallDate "$($p.InstallDate)"); InstallLocation = "$($p.InstallLocation)".Trim('"', ' ')
                UninstallString = "$($p.UninstallString)".Trim(); QuietUninstallString = "$($p.QuietUninstallString)".Trim()
                IsMsi = ($p.WindowsInstaller -eq 1); SystemComponent = ($p.SystemComponent -eq 1)
                KeyName = "$($k.PSChildName)"; KeyPath = "$($k.PSPath)"; Scope = $r.S; User = $r.U
            }
        }
    }
    $script:Software = $list
    $list
}
function Find-Software {
    param([string]$Match, [string]$NotMatch, [switch]$IncludeSystemComponents)
    @(Get-InstalledSoftware | Where-Object { $_.Name -match $Match -and (-not $NotMatch -or $_.Name -notmatch $NotMatch) -and ($IncludeSystemComponents -or -not $_.SystemComponent) })
}
function Uninstall-SoftwareEntry {
    # Silent uninstall of one Uninstall-key entry. Returns a one-line result; never prompts; 20-minute timeout.
    param($Entry, [string]$SilentArgs, [switch]$UninstallIsSilent)
    $label = "$($Entry.Name) $($Entry.Version)".Trim()
    $file = $null; $argText = ''
    $msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    if ($Entry.IsMsi -and $Entry.KeyName -match '^\{[0-9A-Fa-f-]{36}\}$') { $file = $msiexec; $argText = "/x $($Entry.KeyName) /qn /norestart" }
    elseif ($Entry.QuietUninstallString) { $c = Split-CommandLine $Entry.QuietUninstallString; $file = $c.File; $argText = $c.Args; if ($file -match 'Package Cache' -and $argText -notmatch '(?i)/norestart') { $argText = "$argText /norestart".Trim() } }
    elseif ($Entry.UninstallString -match '(?i)msiexec' -and $Entry.UninstallString -match '(\{[0-9A-Fa-f-]{36}\})') { $file = $msiexec; $argText = "/x $($Matches[1]) /qn /norestart" }
    elseif ($Entry.UninstallString -match 'Package Cache') { $c = Split-CommandLine $Entry.UninstallString; $file = $c.File; $argText = '/uninstall /quiet /norestart' }
    elseif ($Entry.UninstallString -and ($SilentArgs -or $UninstallIsSilent)) { $c = Split-CommandLine $Entry.UninstallString; $file = $c.File; $argText = "$($c.Args) $SilentArgs".Trim() }
    else { return "$label SKIPPED: no silent uninstall method known - remove it manually" }
    if ($file -notmatch '(?i)msiexec\.exe$' -and -not (Test-Path -LiteralPath $file)) { return "$label SKIPPED: uninstaller not found ($file)" }
    if ($script:WhatIf) { Write-Log "WHATIF: uninstall $label ($file $argText)" 'Yellow'; return "would uninstall $label" }
    Write-Log "CHANGE: uninstall $label ($file $argText)" 'Cyan'
    $rc = Invoke-ProcessWithTimeout $file $argText 1200
    $gone = -not (Test-Path -LiteralPath $Entry.KeyPath)
    if (-not $gone -and $Entry.Scope -eq 'User' -and $file -notmatch '(?i)msiexec\.exe$' -and -not (Test-Path -LiteralPath $file)) {
        # a per-user uninstaller run as SYSTEM removes the files but cannot reach the user's own registration: drop the orphaned entry
        Remove-Item -LiteralPath $Entry.KeyPath -Recurse -Force -ErrorAction SilentlyContinue
        $gone = -not (Test-Path -LiteralPath $Entry.KeyPath)
    }
    $script:Software = $null
    if ("$rc" -in '3010', '1641') { $script:RebootRequired = $true }
    if ($gone -or "$rc" -in '0', '3010', '1641', '1605') { "$label removed (exit $rc)" } else { "$label uninstall FAILED (exit $rc)" }
}
function Get-WingetPath {
    if ($null -ne $script:Winget) { return $script:Winget }
    $script:Winget = ''
    try {
        $dirs = @(Get-ChildItem -Path (Join-Path $env:ProgramFiles 'WindowsApps') -Directory -Filter 'Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe' -ErrorAction Stop |
            Where-Object { $_.Name -match '^Microsoft\.DesktopAppInstaller_(\d+(\.\d+){1,3})_(x64|arm64)__' -and (Test-Path -LiteralPath (Join-Path $_.FullName 'winget.exe')) } |
            Sort-Object { [version]($_.Name -replace '^Microsoft\.DesktopAppInstaller_(\d+(\.\d+){1,3})_.*$', '$1') } -Descending)
        if ($dirs.Count -gt 0) { $script:Winget = Join-Path $dirs[0].FullName 'winget.exe' }
    } catch {}
    $script:Winget
}
function Update-WithWinget {
    # Upgrades one package by exact winget id. Returns a one-line result starting with OK / CURRENT / MANUAL / FAILED.
    param([string]$Id, [string]$Label)
    if (-not $Id) { return "MANUAL: $Label is outdated; no automatic update source is catalogued - update it with the vendor installer or the RMM software policy" }
    $wg = Get-WingetPath
    if (-not $wg) { return "MANUAL: $Label is outdated and winget is not available on this host - update it with the RMM software policy" }
    if ($script:WhatIf) { Write-Log "WHATIF: winget upgrade --id $Id" 'Yellow'; return "would update $Label (winget $Id)" }
    Write-Log "CHANGE: winget upgrade --id $Id" 'Cyan'
    $rc = Invoke-ProcessWithTimeout $wg "upgrade --id $Id --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity" 1800
    $script:Software = $null
    switch ("$rc") {
        '0'           { return "OK: $Label updated (winget $Id)" }
        '-1978335189' { return "CURRENT: winget offers no newer version of $Label" }
        '-1978335212' { return "MANUAL: winget does not recognise this install of $Label ($Id) - update it with the vendor installer" }
        default       { return "FAILED: winget upgrade $Id returned $rc" }
    }
}
function Get-PrefetchTime {
    # last start of a program according to Prefetch (workstations; the feature is off on servers)
    param([string[]]$Procs)
    $best = $null
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    foreach ($n in $Procs) {
        try { foreach ($f in @(Get-ChildItem -Path $dir -Filter "$n.EXE-*.pf" -ErrorAction Stop)) { if ($null -eq $best -or $f.LastWriteTime -gt $best) { $best = $f.LastWriteTime } } } catch {}
    }
    $best
}
function Test-PrefetchActive {
    if ($null -ne $script:PrefetchActive) { return $script:PrefetchActive }
    $script:PrefetchActive = $false
    try { $script:PrefetchActive = (@(Get-ChildItem -Path (Join-Path $env:SystemRoot 'Prefetch') -Filter '*.pf' -ErrorAction Stop | Select-Object -First 20).Count -ge 20) } catch {}
    $script:PrefetchActive
}
function Get-NewestFileTime {
    # newest LastWriteTime among files matching a profile-relative wildcard path, across all profiles
    param([string[]]$RelativePaths)
    $best = $null
    foreach ($pr in @(Get-UserProfiles)) {
        foreach ($rel in $RelativePaths) {
            try { foreach ($f in @(Get-Item -Path (Join-Path $pr.Path $rel) -ErrorAction SilentlyContinue)) { if ($null -eq $best -or $f.LastWriteTime -gt $best) { $best = $f.LastWriteTime } } } catch {}
        }
    }
    $best
}

# ---------------------------------------------------------------- application catalogue
# Policy   RemoveIfUnused  update when outdated; uninstall when unused for -UnusedAppDays (only with -RemoveUnusedApps)
#          Update          update when outdated, never removed
#          RemoveAlways    retired product with no supported version: uninstall
#          Bloat           OEM utility / trialware: reported; uninstalled only with -RemoveBloat
#          Report          reported only (managed by its own console, licence-bound, or a dependency of something else)
# MaxAge   days after which the installed binary is treated as outdated (0 = never judged by age). Evergreen apps release every few weeks.
# Procs    process names that prove use (sampler + Prefetch).  UseFiles: per-profile files whose write time proves use.
# UserDirs per-profile install folders (profile relative) and UserExe, the binary inside them.
$AppCatalog = @(
    @{ Id = 'CHROME'; Name = 'Google Chrome'; Match = '^Google Chrome$'; Policy = 'RemoveIfUnused'; MaxAge = -1; Winget = 'Google.Chrome'; Procs = @('chrome'); SilentArgs = '--force-uninstall'
       Exe = @('%ProgramFiles%\Google\Chrome\Application\chrome.exe', '%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe'); UseFiles = @('AppData\Local\Google\Chrome\User Data\*\History')
       UserDirs = @('AppData\Local\Google\Chrome\Application'); UserExe = 'chrome.exe' }
    @{ Id = 'FIREFOX'; Name = 'Mozilla Firefox'; Match = '^Mozilla Firefox'; Policy = 'RemoveIfUnused'; MaxAge = -1; Winget = 'Mozilla.Firefox'; Procs = @('firefox'); SilentArgs = '/S'
       Exe = @('%ProgramFiles%\Mozilla Firefox\firefox.exe', '%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe'); UseFiles = @('AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite')
       UserDirs = @('AppData\Local\Mozilla Firefox'); UserExe = 'firefox.exe' }
    @{ Id = 'ZOOM'; Name = 'Zoom'; Match = '^Zoom( Workplace)?(\s*\((32|64)-bit\))?$'; Policy = 'RemoveIfUnused'; MaxAge = -1; Winget = 'Zoom.Zoom'; Procs = @('Zoom'); UninstallIsSilent = $true
       Exe = @('%ProgramFiles%\Zoom\bin\Zoom.exe', '%ProgramFiles(x86)%\Zoom\bin\Zoom.exe'); UserDirs = @('AppData\Roaming\Zoom\bin'); UserExe = 'Zoom.exe' }
    @{ Id = 'ZOOMOUTLOOK'; Name = 'Zoom Outlook Plugin'; Match = '^Zoom Outlook Plugin'; Policy = 'Update'; MaxAge = 365; Winget = 'Zoom.ZoomOutlookPlugin'; Procs = @()
       Exe = @('%ProgramFiles(x86)%\Zoom\Zoom Outlook Plugin\ZoomOutlookPluginHost.exe', '%ProgramFiles%\Zoom\Zoom Outlook Plugin\ZoomOutlookPluginHost.exe') }
    @{ Id = 'WEBEX'; Name = 'Cisco Webex'; Match = '^(Cisco )?Webex( Meetings)?( App)?$'; Policy = 'RemoveIfUnused'; MaxAge = -1; Winget = 'Cisco.CiscoWebexMeetings'; Procs = @('atmgr', 'webexmta', 'CiscoCollabHost', 'Webex', 'ptoneclk')
       Exe = @('%ProgramFiles(x86)%\Webex\Webex\Applications\ptoneclk.exe', '%ProgramFiles%\Cisco Spark\CiscoCollabHost.exe') }
    @{ Id = 'SKYPE'; Name = 'Skype (retired May 2025)'; Match = '^Skype(\s|$)'; NotMatch = 'Business|Meetings App|Web Plugin'; Policy = 'RemoveAlways'; MaxAge = 0; Procs = @('Skype'); SilentArgs = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' }
    @{ Id = 'CITRIX'; Name = 'Citrix Workspace'; Match = '^Citrix Workspace'; Policy = 'RemoveIfUnused'; MaxAge = 365; Winget = 'Citrix.Workspace'; Procs = @('wfica32', 'CDViewer'); SilentArgs = '/silent'
       Exe = @('%ProgramFiles(x86)%\Citrix\ICA Client\wfica32.exe', '%ProgramFiles%\Citrix\ICA Client\wfica32.exe') }
    @{ Id = 'ACROBAT'; Name = 'Adobe Acrobat / Reader'; Match = '^Adobe Acrobat( Reader)?( DC)?( \((32|64)-bit\))?( - .*)?$'; Policy = 'Update'; MaxAge = -1; Winget = 'Adobe.Acrobat.Reader.64-bit'; Procs = @('Acrobat', 'AcroRd32')
       Exe = @('%ProgramFiles%\Adobe\Acrobat DC\Acrobat\Acrobat.exe', '%ProgramFiles(x86)%\Adobe\Acrobat Reader DC\Reader\AcroRd32.exe', '%ProgramFiles(x86)%\Adobe\Acrobat DC\Acrobat\Acrobat.exe') }
    @{ Id = 'GIT'; Name = 'Git for Windows'; Match = '^Git( version [\d.]+)?$'; Policy = 'Update'; MaxAge = 365; Winget = 'Git.Git'; Procs = @('git', 'git-bash'); Exe = @('%ProgramFiles%\Git\cmd\git.exe', '%ProgramFiles(x86)%\Git\cmd\git.exe') }
    @{ Id = 'WINSCP'; Name = 'WinSCP'; Match = '^WinSCP'; Policy = 'RemoveIfUnused'; MaxAge = 365; Winget = 'WinSCP.WinSCP'; SilentArgs = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'; Procs = @('WinSCP'); Exe = @('%ProgramFiles(x86)%\WinSCP\WinSCP.exe', '%ProgramFiles%\WinSCP\WinSCP.exe')
       UserDirs = @('AppData\Local\Programs\WinSCP'); UserExe = 'WinSCP.exe' }
    @{ Id = 'PUTTY'; Name = 'PuTTY'; Match = '^PuTTY release'; Policy = 'RemoveIfUnused'; MaxAge = 540; Winget = 'PuTTY.PuTTY'; Procs = @('putty'); Exe = @('%ProgramFiles%\PuTTY\putty.exe', '%ProgramFiles(x86)%\PuTTY\putty.exe') }
    @{ Id = 'FILEZILLA'; Name = 'FileZilla'; Match = '^FileZilla( Client)?( [\d.]+)?$'; Policy = 'RemoveIfUnused'; SilentArgs = '/S'; MaxAge = 365; Winget = 'TimKosse.FileZilla.Client'; Procs = @('filezilla'); Exe = @('%ProgramFiles%\FileZilla FTP Client\filezilla.exe') }
    @{ Id = '7ZIP'; Name = '7-Zip'; Match = '^7-Zip'; Policy = 'Update'; MaxAge = 730; Winget = '7zip.7zip'; Procs = @('7zFM', '7zG', '7z'); Exe = @('%ProgramFiles%\7-Zip\7z.exe', '%ProgramFiles(x86)%\7-Zip\7z.exe') }
    @{ Id = 'VLC'; Name = 'VLC media player'; Match = '^VLC media player'; Policy = 'RemoveIfUnused'; MaxAge = 540; Winget = 'VideoLAN.VLC'; Procs = @('vlc'); SilentArgs = '/S'; Exe = @('%ProgramFiles%\VideoLAN\VLC\vlc.exe', '%ProgramFiles(x86)%\VideoLAN\VLC\vlc.exe') }
    @{ Id = 'NOTEPADPP'; Name = 'Notepad++'; Match = '^Notepad\+\+'; Policy = 'Update'; MaxAge = 365; Winget = 'Notepad++.Notepad++'; Procs = @('notepad++'); Exe = @('%ProgramFiles%\Notepad++\notepad++.exe', '%ProgramFiles(x86)%\Notepad++\notepad++.exe') }
    @{ Id = 'DELLCOMMAND'; Name = 'Dell Command | Update'; Match = '^Dell Command \| Update'; Policy = 'Update'; MaxAge = 365; Winget = 'Dell.CommandUpdate.Universal'; Procs = @('DellCommandUpdate', 'dcu-cli')
       Exe = @('%ProgramFiles%\Dell\CommandUpdate\dcu-cli.exe', '%ProgramFiles(x86)%\Dell\CommandUpdate\dcu-cli.exe') }
    @{ Id = 'SNAGIT'; Name = 'Snagit'; Match = '^Snagit'; Policy = 'RemoveIfUnused'; MaxAge = 0; Procs = @('Snagit32', 'SnagitEditor', 'SnagitCapture', 'Snagit'); Note = 'licensed per major version; an update is a purchase' }
    @{ Id = 'JAVA'; Name = 'Java runtime / JDK (standalone install)'; Match = '^(Eclipse Temurin|AdoptOpenJDK|OpenJDK|Amazon Corretto|Azul Zulu|Java\(TM\)|Java \d|Java SE)'; Policy = 'RemoveIfUnused'; MaxAge = 0; Procs = @('java', 'javaw'); ModKey = 'jvm'
       Note = 'Java itself is not end-of-life, old builds are: when it is in use, update to the newest build of the same major version. A Java runtime bundled inside another product folder is not listed here; it is updated with that product' }
    @{ Id = 'PYTHON'; Name = 'Python'; Match = '^Python \d\.\d+\.\d+ \((32|64)-bit\)$'; Policy = 'RemoveIfUnused'; MaxAge = 0; Procs = @('python', 'pythonw', 'py'); ModKey = 'python'; Note = 'when it is in use, update to the newest patch of the same minor version' }
    @{ Id = 'EDGE'; Name = 'Microsoft Edge'; Match = '^Microsoft Edge$'; Policy = 'Update'; MaxAge = -1; Winget = 'Microsoft.Edge'; Procs = @('msedge'); Exe = @('%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe', '%ProgramFiles%\Microsoft\Edge\Application\msedge.exe'); Note = 'Edge updates itself; an old build means its updater is blocked or broken' }
    @{ Id = 'PDFCREATOR'; Name = 'PDFCreator'; Match = '^PDFCreator'; Policy = 'Update'; MaxAge = 365; Winget = 'pdfforge.PDFCreator'; Procs = @('PDFCreator'); Exe = @('%ProgramFiles%\PDFCreator\PDFCreator.exe', '%ProgramFiles(x86)%\PDFCreator\PDFCreator.exe') }
    @{ Id = 'PDFARCHITECT'; Name = 'PDF Architect'; Match = '^PDF Architect'; Policy = 'RemoveIfUnused'; MaxAge = 0; Procs = @('architect'); Note = 'bundled with PDFCreator; rarely used' }
    @{ Id = 'POWERTOYS'; Name = 'Microsoft PowerToys'; Match = '^PowerToys'; Policy = 'Update'; MaxAge = 180; Winget = 'Microsoft.PowerToys'; Procs = @('PowerToys'); Exe = @('%ProgramFiles%\PowerToys\PowerToys.exe')
       UserDirs = @('AppData\Local\PowerToys'); UserExe = 'PowerToys.exe' }
    @{ Id = 'VSCODE'; Name = 'Visual Studio Code'; Match = '^Microsoft Visual Studio Code'; Policy = 'Update'; MaxAge = 120; Winget = 'Microsoft.VisualStudioCode'; Procs = @('Code'); Exe = @('%ProgramFiles%\Microsoft VS Code\Code.exe')
       UserDirs = @('AppData\Local\Programs\Microsoft VS Code'); UserExe = 'Code.exe' }
    @{ Id = 'GREENSHOT'; Name = 'Greenshot'; Match = '^Greenshot'; Policy = 'Update'; MaxAge = 730; Winget = 'Greenshot.Greenshot'; Procs = @('Greenshot'); Exe = @('%ProgramFiles%\Greenshot\Greenshot.exe') }
    @{ Id = 'WIRESHARK'; Name = 'Wireshark'; Match = '^Wireshark'; Policy = 'RemoveIfUnused'; MaxAge = 365; Winget = 'WiresharkFoundation.Wireshark'; Procs = @('Wireshark', 'tshark', 'dumpcap'); SilentArgs = '/S'; Exe = @('%ProgramFiles%\Wireshark\Wireshark.exe') }
    @{ Id = 'VMWARETOOLS'; Name = 'VMware Tools'; Match = '^VMware Tools$'; Policy = 'Update'; MaxAge = 540; Procs = @(); Exe = @('%ProgramFiles%\VMware\VMware Tools\vmtoolsd.exe'); Note = 'update from the hypervisor or the vendor installer' }
    @{ Id = 'SQLSERVER-EOL'; Name = 'SQL Server past end of support'; Match = '^Microsoft SQL Server (2005|2008|2008 R2|2012|2014|2016)( \(64-bit\))?$'; Policy = 'Report'; MaxAge = 0; Procs = @(); Note = 'database engine past end of support: plan a migration; never removed by this script' }
    @{ Id = 'OFFICE-EOL'; Name = 'Microsoft Office past end of support'; Match = '^Microsoft Office (Professional|Standard|Home|LTSC|ProPlus|Small Business).*\b(2007|2010|2013|2016|2019|2021)\b'; Policy = 'Report'; MaxAge = 0; Procs = @(); Note = 'perpetual Office past end of support: replace with a supported edition' }
    @{ Id = 'ADOBECC'; Name = 'Adobe Creative Cloud'; Match = '^Adobe Creative Cloud$'; Policy = 'Report'; MaxAge = 0; Procs = @('Creative Cloud'); Note = 'updates itself when a user signs in' }
    @{ Id = 'MFA-AGENT'; Name = 'Duo Authentication for Windows Logon'; Match = '^Duo (Authentication for Windows Logon|Security Authentication Proxy)'; Policy = 'Report'; MaxAge = 0; Procs = @(); Note = 'security agent: update from its own console / installer, test logon afterwards' }
    @{ Id = 'OEMTOOLS'; Name = 'OEM utilities'; Match = '^(Dell SupportAssist|Dell Peripheral Manager|Dell Digital Delivery|Dell Optimizer|Alienware Command Center|HP Support Assistant|HP Wolf Security|HP Sure|Lenovo Vantage|Lenovo Welcome)'; Policy = 'Bloat'; MaxAge = 0; Procs = @(); Note = 'OEM helper with a history of privilege-escalation CVEs' }
    @{ Id = 'TRIALWARE'; Name = 'Preinstalled trialware'; Match = '^(McAfee|Norton (360|Security|Internet)|WildTangent|ExpressVPN|Dropbox Promotion|Booking\.com|Amazon Assistant|Amazon Alexa|Candy Crush|Spotify$)'; Policy = 'Bloat'; MaxAge = 0; Procs = @(); Note = 'factory-image software' }
)
foreach ($c in $AppCatalog) { if ($c.MaxAge -lt 0) { $c.MaxAge = $StaleAppDays } }
function Get-WatchProcessNames { @($AppCatalog | ForEach-Object { $_.Procs } | Where-Object { $_ } | ForEach-Object { "$_".ToLower() } | Sort-Object -Unique) }

# ---------------------------------------------------------------- event collectors shared by the sampler and the report
function Get-NtlmV1Logons {
    param([int]$Days, $Since)
    $ms = if ($Since -is [datetime]) { [int64][math]::Ceiling(((Get-Date) - $Since).TotalMilliseconds) } else { [int64]$Days * 86400000 }
    $xml = @"
<QueryList><Query Id="0" Path="Security"><Select Path="Security">
*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) &lt;= $ms]]]
and *[EventData[Data[@Name='LmPackageName']='NTLM V1' or Data[@Name='LmPackageName']='LM']]
</Select></Query></QueryList>
"@
    foreach ($e in (Get-EventsSafe -Xml $xml)) {
        try {
            $x = [xml]$e.ToXml(); $d = @{}
            foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
            [pscustomobject]@{ Time = $e.TimeCreated; User = "$($d.TargetDomainName)\$($d.TargetUserName)"; Workstation = "$($d.WorkstationName)"; Ip = (Convert-IPv4Mapped "$($d.IpAddress)"); Package = "$($d.LmPackageName)"; LogonType = "$($d.LogonType)" }
        } catch {}
    }
}
function ConvertTo-TlsLabel {
    # Schannel reports the protocol as text ("TLS 1.0") on most builds and as a number (769 = 0x0301) on some
    param($Raw)
    $s = "$Raw".Trim()
    if ($s -match '\b(SSL|TLS) ?([0-9]\.[0-9])\b') { return "$($Matches[1]) $($Matches[2])" }
    switch ($s) {
        '2'   { return 'SSL 2.0' }
        '768' { return 'SSL 3.0' }
        '769' { return 'TLS 1.0' }
        '770' { return 'TLS 1.1' }
        '771' { return 'TLS 1.2' }
        '772' { return 'TLS 1.3' }
    }
    if ($s) { "other($s)" } else { 'unknown' }
}
function Get-SchannelHandshakes {
    param([int]$Days, $Since, [int]$Max = 20000)
    $start = if ($Since -is [datetime]) { $Since } else { (Get-Date).AddDays(-$Days) }
    $ev = Get-EventsSafe -Hash @{ LogName = 'System'; ProviderName = 'Schannel'; Id = 36880; StartTime = $start } -Max $Max
    foreach ($e in $ev) {
        $m = "$($e.Message)"
        $props = @($e.Properties | ForEach-Object { "$($_.Value)" })
        $proto = ConvertTo-TlsLabel $m                                   # protocol names are not localised, labels are
        if ($proto -eq 'unknown' -and $props.Count -ge 2) { $proto = ConvertTo-TlsLabel $props[1] }
        $side = if ($m -match '(?i)\bserver handshake') { 'Inbound' } elseif ($m -match '(?i)\bclient handshake') { 'Outbound' }
                elseif ($props.Count -ge 1 -and $props[0] -match '(?i)server') { 'Inbound' } elseif ($props.Count -ge 1 -and $props[0] -match '(?i)client') { 'Outbound' } else { 'Unknown' }
        $target = if ($m -match 'Target name:\s*([^\r\n]+)') { $Matches[1].Trim() } else { '' }
        $cipher = -1; if ($m -match 'CipherSuite:\s*0x([0-9A-Fa-f]+)') { try { $cipher = [Convert]::ToInt32($Matches[1], 16) } catch {} }
        [pscustomobject]@{ Time = $e.TimeCreated; Side = $side; Protocol = $proto; Target = $target; Cipher = $cipher }
    }
}
$TripleDesSuites = @(0x000A, 0x0013, 0x0016, 0x001B, 0x008B, 0x008F, 0x0093, 0xC003, 0xC008, 0xC00D, 0xC012, 0xC017)
function Get-HandshakesCached {
    # the report reads the newest 20000 handshake events once and reuses them for TLS10, TLS11 and SWEET32
    if ($null -eq $script:HsCache) { $script:HsCache = @(Get-SchannelHandshakes -Days $LookbackDays) }
    $script:HsCache
}
function Get-MaxDays { param($A, $B) if ($null -eq $A) { return $B }; if ($null -eq $B) { return $A }; [math]::Max([double]$A, [double]$B) }

# ---------------------------------------------------------------- usage sampler: aggregate state (one small JSON file per host)
# Seen keys:  smb1in:<client>  smb1out:<server>  unsigned:<server>  tcp139:<ip>  nbt:<name>  mdnssvc:<service>  mdnsproc:<process>
#             proc:<catalogued process>  net:<.NET major>|<process>  mod:<vc2013|sqlncli|ace|jvm|python>|<process>
#             tls:<protocol>|<side>  tlsold:<SSL/TLS 1.0/1.1>|<side>|<target>  3des:<side>|<target>  ntlmv1:<user>|<workstation>/<ip>
# Busy machines overwrite their event logs within hours or days, so the sampler copies the few events that matter into the state
# on every run (EventMark = how far it has read; TlsFirst / NtlmFirst = since when).
$RuntimeModules = [ordered]@{ vc2005 = 'msvcr80.dll'; vc2008 = 'msvcr90.dll'; vc2010 = 'msvcr100.dll'; vc2012 = 'msvcr110.dll'; vc2013 = 'msvcr120.dll'; sqlncli = 'sqlncli1*.dll'
                               ace = 'acecore.dll'; jvm = 'jvm.dll'; python = 'python3*.dll' }
# Office itself loads its own (current) copy of the Access engine; those processes say nothing about the old redistributable engine
$OfficeProcesses = @('winword.exe', 'excel.exe', 'msaccess.exe', 'outlook.exe', 'powerpnt.exe', 'onenote.exe', 'mspub.exe', 'visio.exe', 'winproj.exe', 'lync.exe')
function Get-UsageStateFile { Join-Path $ReportPath "UsageState_$($env:COMPUTERNAME).json" }
function Read-UsageState {
    $st = @{ Version = 2; First = ''; Last = ''; Samples = 0; ModuleSamples = 0; TlsFirst = ''; NtlmFirst = ''; EventMark = ''; Seen = @{} }
    $f = Get-UsageStateFile
    if (Test-Path -LiteralPath $f) {
        try {
            $j = Get-Content -LiteralPath $f -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $st.First = "$($j.First)"; $st.Last = "$($j.Last)"; $st.Samples = [int]$j.Samples; $st.ModuleSamples = [int]$j.ModuleSamples
            $st.TlsFirst = "$($j.TlsFirst)"; $st.NtlmFirst = "$($j.NtlmFirst)"; $st.EventMark = "$($j.EventMark)"
            if ($j.Seen) { foreach ($p in $j.Seen.PSObject.Properties) { $st.Seen[$p.Name] = @{ F = "$($p.Value.F)"; L = "$($p.Value.L)"; N = [int]$p.Value.N } } }
        } catch { $st = @{ Version = 2; First = ''; Last = ''; Samples = 0; ModuleSamples = 0; TlsFirst = ''; NtlmFirst = ''; EventMark = ''; Seen = @{} } }
    }
    $st
}
function Write-UsageState {
    param($State)
    $f = Get-UsageStateFile; $tmp = "$f.tmp"
    [System.IO.File]::WriteAllText($tmp, ([pscustomobject]$State | ConvertTo-Json -Depth 4 -Compress), (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $f -Force -ErrorAction Stop
}
function Get-DotNetMajorOfProcess {
    # which shared .NET runtime a process loaded: major version, 'sc' for a self-contained app (ships its own runtime), '?' when unknown
    param([int]$ProcId)
    try {
        $p = Get-Process -Id $ProcId -ErrorAction Stop
        foreach ($m in @($p.Modules)) {
            if ("$($m.ModuleName)" -eq 'coreclr.dll') {
                if ("$($m.FileName)" -match '\\Microsoft\.NETCore\.App\\(\d+)\.') { return $Matches[1] }
                return 'sc'
            }
        }
        if ($p.Path) {
            $rc = [System.IO.Path]::ChangeExtension($p.Path, 'runtimeconfig.json')
            if (Test-Path -LiteralPath $rc) {
                $txt = Get-Content -LiteralPath $rc -Raw -ErrorAction Stop
                if ($txt -match '"version"\s*:\s*"(\d+)\.') { return $Matches[1] }
                if ($txt -match '"tfm"\s*:\s*"net(?:coreapp)?(\d+)\.') { return $Matches[1] }
            }
        }
    } catch {}
    '?'
}
function Get-RuntimeObservations {
    # Which processes have a legacy VC++ runtime, SQL Native Client or a shared .NET runtime loaded. tasklist /m also sees 32-bit modules.
    $keys = @()
    foreach ($k in $RuntimeModules.Keys) {
        try {
            foreach ($line in @(& tasklist.exe /m $RuntimeModules[$k] /fo csv /nh 2>$null)) {
                if ("$line" -match '^"([^"]+)","(\d+)"') { $img = $Matches[1].ToLower(); if ($k -eq 'ace' -and $OfficeProcesses -contains $img) { continue }; $keys += "mod:$k|$img" }
            }
        } catch {}
    }
    try {
        foreach ($line in @(& tasklist.exe /m coreclr.dll /fo csv /nh 2>$null)) {
            if ("$line" -match '^"([^"]+)","(\d+)"') {
                $img = $Matches[1].ToLower(); $major = Get-DotNetMajorOfProcess ([int]$Matches[2])
                if ($major -ne 'sc') { $keys += "net:$major|$img" }
            }
        }
    } catch {}
    @($keys | Sort-Object -Unique)
}
function Get-UsageObservations {
    # One point-in-time observation of the things that leave no event-log trail. Cheap; -WithModules adds the runtime check (hourly).
    param([bool]$WithModules)
    $keys = @()
    try {
        foreach ($s in @(Get-SmbSession -ErrorAction Stop)) { if (Test-Smb1Dialect $s.Dialect) { $keys += "smb1in:$($s.ClientComputerName)" } }
    } catch {}
    try {
        $conn = @(Get-SmbConnection -ErrorAction Stop)
        foreach ($c in $conn) {
            if (Test-Smb1Dialect $c.Dialect) { $keys += "smb1out:$($c.ServerName)" }
            if ($c.PSObject.Properties['Signed'] -and -not $c.Signed -and -not $c.Encrypted) { $keys += "unsigned:$($c.ServerName)" }
        }
    } catch {}
    try { foreach ($t in @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $_.LocalPort -eq 139 -or $_.RemotePort -eq 139 })) { $keys += "tcp139:$($t.RemoteAddress)" } } catch {}
    foreach ($n in @(Get-NbtCacheEntries | Select-Object -First 10)) { $keys += "nbt:$n" }
    try { foreach ($u in @(Get-NetUDPEndpoint -LocalPort 5353 -ErrorAction Stop)) { $p = Get-Process -Id $u.OwningProcess -ErrorAction SilentlyContinue; if ($p) { $keys += "mdnsproc:$($p.ProcessName)" } } } catch {}
    foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { (Test-MdnsService $_) -and $_.Status -eq 'Running' })) { $keys += "mdnssvc:$($s.Name)" }
    $watch = @(Get-WatchProcessNames)
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $n = "$($p.ProcessName)".ToLower()
        if ($watch -contains $n) { $keys += "proc:$n" }
        if ($n -eq 'teams') { $path = ''; try { $path = "$($p.Path)" } catch {}; if ($path -match '\\AppData\\Local\\Microsoft\\Teams\\') { $keys += 'proc:teams-classic' } }
    }
    if ($WithModules) { $keys += @(Get-RuntimeObservations) }
    @($keys | Where-Object { $_ -and $_ -notmatch ':$' } | Sort-Object -Unique)
}

# ---------------------------------------------------------------- Sample mode (sampler scheduled task): update the usage state and exit
if ($Mode -eq 'Sample') {
    try {
        New-Item -Path $ReportPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
        $until = ConvertFrom-StateTime "$(Get-State 'AuditUntil')"
        if ($until -and (Get-Date) -gt $until -and $PSCommandPath) {
            # the audit window is over: switch the audit sources off again (same script, DisableAudit mode) and stop
            & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -Mode DisableAudit -ReportPath $ReportPath -StateKey $StateKey -NoRelaunch | Out-Null
            exit 0
        }
        $st = Read-UsageState
        $every = [Math]::Max(1, [int][Math]::Round(60 / $SampleMinutes))     # runtime (module) check about once an hour
        $withModules = (($st.Samples % $every) -eq 0)
        $now = (Get-Date).ToString('yyyyMMddHHmmss')
        $counts = @{}
        foreach ($k in @(Get-UsageObservations -WithModules $withModules)) { $counts[$k] = 1 }
        # events since the previous run (at most 3 days back after a long power-off)
        $nowT = Get-Date; $mark = ConvertFrom-Stamp "$($st.EventMark)"
        $since = if ($mark -is [datetime] -and ($nowT - $mark).TotalDays -lt 3 -and $mark -lt $nowT) { $mark } else { $nowT.AddMinutes(-($SampleMinutes + 5)) }
        if ([bool]((Get-RegValue $SchannelKey 'EventLogging') -band 4)) {
            foreach ($h in @(Get-SchannelHandshakes -Since $since -Max 5000)) {
                $k = "tls:$($h.Protocol)|$($h.Side)"; $counts[$k] = 1 + [int]$counts[$k]
                if ($h.Protocol -in 'TLS 1.0', 'TLS 1.1', 'SSL 3.0', 'SSL 2.0') { $k = "tlsold:$($h.Protocol)|$($h.Side)|$($h.Target)"; $counts[$k] = 1 + [int]$counts[$k] }
                if ($TripleDesSuites -contains $h.Cipher) { $k = "3des:$($h.Side)|$($h.Target)"; $counts[$k] = 1 + [int]$counts[$k] }
            }
            if (-not $st.TlsFirst) { $st.TlsFirst = $now }
        }
        foreach ($l in @(Get-NtlmV1Logons -Since $since)) {
            if ($l.User -match 'ANONYMOUS LOGON$') { continue }
            $k = "ntlmv1:$($l.User)|$($l.Workstation)/$($l.Ip)"; $counts[$k] = 1 + [int]$counts[$k]
        }
        if (-not $st.NtlmFirst) { $st.NtlmFirst = $now }
        $st.EventMark = $now
        foreach ($k in @($counts.Keys)) {
            if ($st.Seen.ContainsKey($k)) { $st.Seen[$k].L = $now; $st.Seen[$k].N = [int]$st.Seen[$k].N + [int]$counts[$k] }
            elseif ($st.Seen.Count -lt 3000) { $st.Seen[$k] = @{ F = $now; L = $now; N = [int]$counts[$k] } }
        }
        if (-not $st.First) { $st.First = $now }
        $st.Last = $now; $st.Samples = [int]$st.Samples + 1
        if ($withModules) { $st.ModuleSamples = [int]$st.ModuleSamples + 1 }
        Write-UsageState $st
        exit 0
    } catch { Write-Host "sample failed: $($_.Exception.Message)"; exit 2 }
}

# ---------------------------------------------------------------- report folder, log, host role
try { New-Item -Path $ReportPath -ItemType Directory -Force -ErrorAction Stop | Out-Null; $script:LogFile = Join-Path $ReportPath "Hardening_$($env:COMPUTERNAME)_$Stamp.log" }
catch { Write-Host "WARNING: cannot create $ReportPath ($($_.Exception.Message)); console output only" -ForegroundColor Yellow }

$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$Role = [ordered]@{
    Host         = $env:COMPUTERNAME
    OS           = $os.Caption
    Build        = [int]$os.BuildNumber
    Version      = "$($os.Version)"
    IsServer     = ($os.ProductType -ne 1)
    IsDC         = ($cs.DomainRole -ge 4)
    DomainJoined = [bool]$cs.PartOfDomain
    Domain       = $(if ($cs.PartOfDomain) { "$($cs.Domain)" } else { 'WORKGROUP' })
    Is64Bit      = [Environment]::Is64BitOperatingSystem
    LastBoot     = $os.LastBootUpTime
    HasSQL       = [bool](Get-Service -Name 'MSSQL*' -ErrorAction SilentlyContinue)
    HasIIS       = [bool](Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue)
    HasExchange  = [bool](Get-Service -Name 'MSExchangeIS' -ErrorAction SilentlyContinue)
    HasVeeam     = [bool](Get-Service -Name 'Veeam*' -ErrorAction SilentlyContinue)
    HasHyperV    = [bool](Get-Service -Name 'vmms' -ErrorAction SilentlyContinue)
    HasRDSHost   = $false
    HasShares    = $false
}
if ($Role.IsServer) { try { $Role.HasRDSHost = [bool](Get-WindowsFeature -Name RDS-RD-Server -ErrorAction Stop -WarningAction SilentlyContinue | Where-Object Installed) } catch {} }
try { $Role.HasShares = [bool](Get-SmbShare -Special $false -ErrorAction Stop | Where-Object { $_.Name -ne 'print$' }) } catch {}
$RoleText  = if ($Role.IsDC) { 'Domain Controller' } elseif ($Role.IsServer) { 'Member Server' } else { 'Workstation' }
$Workloads = @('SQL', 'IIS', 'Exchange', 'Veeam', 'HyperV', 'RDSHost', 'Shares') | Where-Object { $Role."Has$_" }

Write-Log "Host: $($Role.Host)  OS: $($Role.OS) (build $($Role.Build), $(if ($Role.Is64Bit) {'x64'} else {'x86'}))  Role: $RoleText  Domain: $($Role.Domain)  Workloads: $(if ($Workloads) { $Workloads -join ',' } else { 'none' })" 'White'
Write-Log "Mode: $Mode  MaxTier: $MaxTier  Lookback: $LookbackDays d  MinDataDays: $MinDataDays  Force: $([bool]$Force)  RemoveUnusedApps: $([bool]$RemoveUnusedApps)  WhatIf: $($script:WhatIf)  Process: $(if ([Environment]::Is64BitProcess) {'64-bit'} else {'32-bit'})" 'White'
if ($script:EnvParamNotes) { Write-Log "Parameters from environment (RMM input variables): $($script:EnvParamNotes -join '; ')" 'DarkGray' }
if ($OnlyUser) { Write-Log "Per-user clean-up limited to profiles: $($OnlyUser -join ', ')" 'DarkGray' }

# ---------------------------------------------------------------- item selection: -Include / -Exclude / -Plan
function Expand-ItemNames {
    # upper-cases names and replaces group names (PROTOCOLS, APPS ...) with their members; entries may be wildcards
    param([string[]]$Names)
    $out = @()
    foreach ($n in $Names) {
        $u = "$n".Trim().ToUpper()
        if (-not $u) { continue }
        if ($ItemGroups.ContainsKey($u)) { $out += $ItemGroups[$u] } else { $out += $u }
    }
    @($out | Select-Object -Unique)
}
function Resolve-Plan {
    # -Plan "*=PROTOCOLS;SRV*=-NBTNS,NTLMV1!;PC07=NONE"  ->  @{ Matched; Entry; Items; Forced }  ($null when no plan was given)
    # Every entry whose host pattern matches this computer applies, least specific first: items add up, -ITEM removes, NONE clears, ITEM! forces.
    if ([string]::IsNullOrWhiteSpace($Plan)) { return $null }
    $hits = @()
    foreach ($e in @($Plan -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $i = $e.IndexOf('=')
        if ($i -lt 1) { throw "plan entry '$e' is not in the form HOST=ITEM,ITEM" }
        $best = -1
        foreach ($hp in @($e.Substring(0, $i) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            if ($env:COMPUTERNAME -notlike $hp) { continue }
            $score = if ($hp -notmatch '[\*\?\[]') { 100000 } else { ($hp -replace '[\*\?]', '').Length }
            if ($score -gt $best) { $best = $score }
        }
        if ($best -ge 0) { $hits += [pscustomobject]@{ Score = $best; Text = $e; ItemsText = $e.Substring($i + 1) } }
    }
    if ($hits.Count -eq 0) { return @{ Matched = $false; Entry = ''; Items = @(); Forced = @() } }
    $items = @(); $forced = @()
    foreach ($h in @($hits | Sort-Object Score)) {
        foreach ($t in @($h.ItemsText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            $isForced = $t.EndsWith('!'); $name = $t.TrimEnd('!').Trim()
            if ($name -eq 'NONE') { $items = @(); $forced = @(); continue }
            if ($name.StartsWith('-')) { $drop = @(Expand-ItemNames @($name.Substring(1))); $items = @($items | Where-Object { $_ -notin $drop }); $forced = @($forced | Where-Object { $_ -notin $drop }); continue }
            $exp = @(Expand-ItemNames @($name))
            $items += $exp; if ($isForced) { $forced += $exp }
        }
    }
    @{ Matched = $true; Entry = (@($hits | Sort-Object Score | ForEach-Object { $_.Text }) -join ' ; '); Items = @($items | Select-Object -Unique); Forced = @($forced | Select-Object -Unique) }
}
$IncludeX = @(); if ($Include) { $IncludeX = @(Expand-ItemNames $Include) }
$ExcludeX = @(); if ($Exclude) { $ExcludeX = @(Expand-ItemNames $Exclude) }
$PlanX = $null
try { $PlanX = Resolve-Plan } catch { Write-Log "ERROR: -Plan: $($_.Exception.Message)" 'Red'; exit 2 }
if ($PlanX -and $Mode -eq 'Remediate') {
    if ($PlanX.Matched) { Write-Log "Plan entry for this device: $($PlanX.Entry)" 'White' }
    else { Write-Log 'Plan has no entry for this device: audit only, nothing will be changed.' 'Yellow' }
}

# ---------------------------------------------------------------- usage sampler (scheduled task) + audit coverage
function Register-UsageSampler {
    if (-not $PSCommandPath) { return 'sampler NOT registered: script path unknown (start the script from a .ps1 file)' }
    if ($script:WhatIf) { Write-Log "WHATIF: register scheduled task '$($script:SamplerTaskName)' every $SampleMinutes min" 'Yellow'; return 'sampler (whatif)' }
    try {
        $dest = Join-Path $ReportPath 'Invoke-EndpointHardening.ps1'
        if ($PSCommandPath -ne $dest) { Copy-Item -LiteralPath $PSCommandPath -Destination $dest -Force -ErrorAction Stop }
        $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $arg = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Mode Sample -ReportPath "{1}" -StateKey "{2}" -SampleMinutes {3} -NoRelaunch' -f $dest, $ReportPath, $script:StateKey, $SampleMinutes
        $action    = New-ScheduledTaskAction -Execute $exe -Argument $arg
        $trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes $SampleMinutes) -RepetitionDuration (New-TimeSpan -Days 3650)
        $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew -Hidden -Priority 7
        $registered = $false; $regErr = 'unknown error'
        foreach ($sysId in 'S-1-5-18', 'NT AUTHORITY\SYSTEM') {
            try {
                $principal = New-ScheduledTaskPrincipal -UserId $sysId -LogonType ServiceAccount -RunLevel Highest
                Register-ScheduledTask -TaskName $script:SamplerTaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
                $registered = $true; break
            } catch { $regErr = $_.Exception.Message }
        }
        if (-not $registered) { throw $regErr }
        Set-State 'SamplerTask' $script:SamplerTaskName
        "sampler task registered (every $SampleMinutes min, below-normal priority -> $(Get-UsageStateFile))"
    } catch { "sampler NOT registered: $($_.Exception.Message)" }
}
function Unregister-UsageSampler {
    $t = Get-ScheduledTask -TaskName $script:SamplerTaskName -ErrorAction SilentlyContinue
    if (-not $t) { return 'sampler task not present' }
    if ($script:WhatIf) { Write-Log "WHATIF: remove scheduled task '$($script:SamplerTaskName)'" 'Yellow'; return 'sampler removal (whatif)' }
    try {
        Unregister-ScheduledTask -TaskName $script:SamplerTaskName -Confirm:$false -ErrorAction Stop
        Remove-State 'SamplerTask'
        'sampler task removed (usage data kept for later reports)'
    } catch { "sampler task removal failed: $($_.Exception.Message)" }
}
function Get-SampleSummary {
    # Usage state as objects. "Recent" lists only contain what was seen inside the lookback window.
    $st = Read-UsageState
    $first = ConvertFrom-Stamp $st.First; $last = ConvertFrom-Stamp $st.Last
    $cut = (Get-Date).AddDays(-$LookbackDays)
    $seen = @{}
    foreach ($k in @($st.Seen.Keys)) { $seen[$k] = [pscustomobject]@{ First = (ConvertFrom-Stamp $st.Seen[$k].F); Last = (ConvertFrom-Stamp $st.Seen[$k].L); Count = [int]$st.Seen[$k].N } }
    $days = $null; $window = $null
    if ($first -is [datetime] -and $last -is [datetime]) {
        $days = [math]::Round(($last - $first).TotalDays, 1)
        $from = if ($first -gt $cut) { $first } else { $cut }
        $window = [math]::Max(0, [math]::Round(($last - $from).TotalDays, 1))     # part of the sampled period that lies inside the lookback
    }
    $evWin = { param($stamp) $f = ConvertFrom-Stamp "$stamp"; if ($f -is [datetime] -and $last -is [datetime]) { $from = if ($f -gt $cut) { $f } else { $cut }; [math]::Max(0, [math]::Round(($last - $from).TotalDays, 1)) } else { $null } }
    $o = [ordered]@{ File = (Get-UsageStateFile); Count = [int]$st.Samples; ModuleSamples = [int]$st.ModuleSamples; First = $first; Last = $last; Days = $days; WindowDays = $window; Seen = $seen }
    $recent = { param($prefix) @($seen.Keys | Where-Object { $_.StartsWith($prefix) -and $seen[$_].Last -is [datetime] -and $seen[$_].Last -ge $cut } | ForEach-Object { $_.Substring($prefix.Length) } | Sort-Object -Unique) }
    $o.Smb1Sessions = @(& $recent 'smb1in:'); $o.Smb1Outbound = @(& $recent 'smb1out:'); $o.UnsignedOutbound = @(& $recent 'unsigned:'); $o.Tcp139Remote = @(& $recent 'tcp139:')
    $o.TlsWindowDays = (& $evWin $st.TlsFirst); $o.NtlmWindowDays = (& $evWin $st.NtlmFirst)
    $o.NbtCacheNames = @(& $recent 'nbt:'); $o.Mdns5353Procs = @(& $recent 'mdnsproc:'); $o.MdnsServices = @(& $recent 'mdnssvc:')
    [pscustomobject]$o
}
function Get-SeenLast { param([string]$Key) $s = $Coverage.Samples.Seen; if ($s.ContainsKey($Key) -and $s[$Key].Last -is [datetime]) { $s[$Key].Last } else { $null } }
function Get-SeenSuffixes {
    # everything recorded under a key prefix inside the lookback window, e.g. 'net:8|' -> process names
    param([string]$Prefix)
    $s = $Coverage.Samples.Seen; $cut = (Get-Date).AddDays(-$LookbackDays)
    @($s.Keys | Where-Object { $_.StartsWith($Prefix) -and $s[$_].Last -is [datetime] -and $s[$_].Last -ge $cut } | ForEach-Object { $_.Substring($Prefix.Length) } | Sort-Object -Unique)
}
function Get-SamplerText {
    param($S)
    if ($S.Count -eq 0) { return 'sampler: no samples yet (run -Mode EnableAudit, or -NoSampler was used)' }
    if (-not ($S.First -is [datetime]) -or -not ($S.Last -is [datetime])) { return "sampler: $($S.Count) samples (timestamps unreadable)" }
    "sampler: $($S.Count) samples over $($S.Days) d ($($S.First.ToString('MM-dd HH:mm')) -> $($S.Last.ToString('MM-dd HH:mm'))), $($S.WindowDays) d inside the lookback"
}
function Get-AuditCoverage {
    $c = [ordered]@{}
    $c.AuditEnabledOn      = ConvertFrom-StateTime (Get-State 'AuditEnabledOn')
    $c.AuditUntil          = ConvertFrom-StateTime (Get-State 'AuditUntil')
    $c.AuditState          = "$(Get-State 'AuditState')"
    $c.RebootedSinceEnable = $(if ($c.AuditEnabledOn -and $Role.LastBoot) { $Role.LastBoot -gt $c.AuditEnabledOn } else { $null })
    $el = Get-RegValue $SchannelKey 'EventLogging'
    $c.SchannelLoggingOn   = [bool]($el -band 4)
    $c.SchannelOldest      = Get-OldestEventTime @{ LogName = 'System'; ProviderName = 'Schannel'; Id = 36880 }
    $c.SchannelWindowDays  = Get-WindowDays $c.SchannelOldest
    $c.Security4624Oldest  = Get-OldestEventTime @{ LogName = 'Security'; Id = 4624 }
    $c.SecurityWindowDays  = Get-WindowDays $c.Security4624Oldest
    $c.PSLogOldest         = Get-OldestEventTime @{ LogName = 'Windows PowerShell'; Id = 400 }
    $c.PSWindowDays        = Get-WindowDays $c.PSLogOldest
    $c.Smb1AuditOn         = $null; try { $c.Smb1AuditOn = [bool](Get-SmbServerConfiguration -ErrorAction Stop).AuditSmb1Access } catch {}
    $c.Smb1AuditSince      = ConvertFrom-StateTime (Get-State 'Smb1AuditOn')
    $c.Smb1WindowDays      = $(if ($c.Smb1AuditOn -and $c.Smb1AuditSince) { Get-WindowDays $c.Smb1AuditSince } else { $null })
    $c.Samples             = Get-SampleSummary
    $c.SamplerTaskPresent  = [bool](Get-ScheduledTask -TaskName $script:SamplerTaskName -ErrorAction SilentlyContinue)
    $c.SampleWindowDays    = $(if ($c.Samples.Count -gt 0) { $c.Samples.WindowDays } else { $null })
    $c.TlsSampleWindowDays  = $c.Samples.TlsWindowDays
    $c.NtlmSampleWindowDays = $c.Samples.NtlmWindowDays
    # the runtime (module) check runs about hourly, so it needs its own minimum before "never seen loaded" means anything
    $c.ModuleWindowDays    = $(if ($c.Samples.ModuleSamples -ge 24) { $c.SampleWindowDays } else { $null })
    [pscustomobject]$c
}
function Get-TlsWindowDays {
    # Days of TLS handshake history that can be trusted: what the fetched log events really span (the newest 20000 can be
    # less than two days on a busy machine), or what the sampler has recorded, whichever is longer.
    param($Handshakes)
    $logWin = $null
    $h = @($Handshakes)
    if ($h.Count -gt 0) { $logWin = Get-WindowDays (($h | Sort-Object Time | Select-Object -First 1).Time) }
    Get-MaxDays $logWin $Coverage.TlsSampleWindowDays
}
function Write-CoverageReport {
    param($C)
    Write-Log '--- Audit data coverage ---' 'White'
    $fmt = { param($t) if ($t -is [datetime]) { $t.ToString('yyyy-MM-dd HH:mm') } else { 'n/a' } }
    Write-Log ("  Audit enabled: {0} ({1} d ago)  state={2}  rebooted since: {3}{4}" -f (& $fmt $C.AuditEnabledOn), (Show-Reg (Get-DaysSince $C.AuditEnabledOn)), $(if ($C.AuditState) { $C.AuditState } else { 'never' }), (Show-Reg $C.RebootedSinceEnable), $(if ($C.AuditUntil) { "  auto-stop: $(& $fmt $C.AuditUntil)" } else { '' }))
    $sch = if (-not $C.SchannelLoggingOn) { 'OFF (EnableAudit + reboot needed for TLS data)' } elseif ($null -eq $C.SchannelOldest) { 'ON but no 36880 events yet (reboot pending?)' } else { "ON, oldest event $(& $fmt $C.SchannelOldest) -> $($C.SchannelWindowDays) d usable" }
    Write-Log "  Schannel handshake log (TLS10/TLS11): $sch" $(if ($C.SchannelLoggingOn -and $C.SchannelOldest) { 'Gray' } else { 'DarkYellow' })
    Write-Log "  Security 4624 logons (NTLMV1): $(if ($C.Security4624Oldest) { "oldest $(& $fmt $C.Security4624Oldest) -> $($C.SecurityWindowDays) d usable" } else { 'NO 4624 events (Logon success auditing off?)' })"
    Write-Log "  SMB1 access audit (SMB1SERVER): $(if ($C.Smb1AuditOn) { "ON$(if ($C.Smb1AuditSince) { ", since $(& $fmt $C.Smb1AuditSince) -> $($C.Smb1WindowDays) d usable" } else { ' (start time unknown - run EnableAudit once to stamp it)' })" } else { 'OFF' })"
    Write-Log "  $(Get-SamplerText $C.Samples); runtime checks: $($C.Samples.ModuleSamples); task present: $($C.SamplerTaskPresent)"
    Write-Log "  sampler event record: TLS handshakes $(Show-Reg $C.TlsSampleWindowDays) d, NTLMv1 logons $(Show-Reg $C.NtlmSampleWindowDays) d$(if ($C.Samples.Count -gt 0 -and $null -eq $C.NtlmSampleWindowDays) { ' - the sampler on this device predates event recording: run Start Audit again' })"
    Write-Log "  PowerShell log (PS2): $(if ($C.PSLogOldest) { "oldest $(& $fmt $C.PSLogOldest) -> $($C.PSWindowDays) d" } else { 'no events' })"
}

# ---------------------------------------------------------------- EnableAudit / DisableAudit
function Enable-AuditSources {
    Write-Log '--- Enabling audit/logging sources ---' 'Magenta'
    $notes = @()
    $el = Get-RegValue $SchannelKey 'EventLogging'
    if (-not ($el -band 4)) {
        if (-not $script:WhatIf) { Set-State 'SchannelPrevEventLogging' $(if ($null -eq $el) { '' } else { "$el" }) }
        Set-RegDword $SchannelKey 'EventLogging' 7 | Out-Null
        $script:RebootRequired = $true
        $notes += 'Schannel EventLogging=7 (one reboot needed before 36880 events appear)'
    } else { $notes += "Schannel logging already on (EventLogging=$el)" }
    try {
        $cfg = Get-SmbServerConfiguration -ErrorAction Stop
        if (-not $cfg.AuditSmb1Access) {
            $null = Invoke-Change 'Set-SmbServerConfiguration -AuditSmb1Access $true' { Set-SmbServerConfiguration -AuditSmb1Access $true -Force -Confirm:$false -ErrorAction Stop }
            if (-not $script:WhatIf) { Set-State 'Smb1AuditWasOn' '0'; Set-State 'Smb1AuditOn' ((Get-Date).ToString('s')) }
            $notes += 'SMB1 access auditing on (event 3000)'
        } else {
            if (-not $script:WhatIf) { Set-State 'Smb1AuditWasOn' '1'; if (-not (Get-State 'Smb1AuditOn')) { Set-State 'Smb1AuditOn' ((Get-Date).ToString('s')) } }
            $notes += 'SMB1 access auditing already on'
        }
    } catch { Write-Log "  SMB1 access auditing not available: $($_.Exception.Message)" 'DarkYellow' }
    # SMB signing audit events (Windows 11 24H2 / Server 2025 / hosts with KB5066913); parameter presence decides support
    $srvCmd = Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue
    if ($srvCmd -and $srvCmd.Parameters.ContainsKey('AuditClientDoesNotSupportSigning')) {
        $cur = $null; try { $cur = [bool](Get-SmbServerConfiguration -ErrorAction Stop).AuditClientDoesNotSupportSigning } catch {}
        if (-not $cur) {
            $null = Invoke-Change 'Set-SmbServerConfiguration -AuditClientDoesNotSupportSigning $true' { Set-SmbServerConfiguration -AuditClientDoesNotSupportSigning $true -Force -Confirm:$false -ErrorAction Stop }
            if (-not $script:WhatIf) { Set-State 'SmbSignAuditServerWasOn' '0' }
            $notes += 'SMB server signing audit on (SMBServer/Audit 3021/3022)'
        } else { if (-not $script:WhatIf) { Set-State 'SmbSignAuditServerWasOn' '1' }; $notes += 'SMB server signing audit already on' }
    } else { $notes += 'SMB signing audit events not supported by this build' }
    $cliCmd = Get-Command Set-SmbClientConfiguration -ErrorAction SilentlyContinue
    if ($cliCmd -and $cliCmd.Parameters.ContainsKey('AuditServerDoesNotSupportSigning')) {
        $cur = $null; try { $cur = [bool](Get-SmbClientConfiguration -ErrorAction Stop).AuditServerDoesNotSupportSigning } catch {}
        if (-not $cur) {
            $null = Invoke-Change 'Set-SmbClientConfiguration -AuditServerDoesNotSupportSigning $true' { Set-SmbClientConfiguration -AuditServerDoesNotSupportSigning $true -Force -Confirm:$false -ErrorAction Stop }
            if (-not $script:WhatIf) { Set-State 'SmbSignAuditClientWasOn' '0' }
            $notes += 'SMB client signing audit on (SMBClient/Audit 31998/31999)'
        } else { if (-not $script:WhatIf) { Set-State 'SmbSignAuditClientWasOn' '1' } }
    }
    # Logon success auditing by subcategory GUID (names are localised)
    $null = Invoke-Change 'auditpol: enable Logon success auditing (4624)' { & auditpol.exe /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null }
    $notes += 'Logon success auditing on'
    if ($SystemLogMB -gt 0) {
        try {
            $sysLog = Get-WinEvent -ListLog System -ErrorAction Stop
            $target = [int64]$SystemLogMB * 1MB
            if ($sysLog.MaximumSizeInBytes -lt $target) {
                $null = Invoke-Change "System event log max size $([math]::Round($sysLog.MaximumSizeInBytes / 1MB)) MB -> $SystemLogMB MB (Schannel logging is chatty)" { & wevtutil.exe sl System /ms:$target | Out-Null }
                $notes += "System log grown to $SystemLogMB MB (not shrunk back by DisableAudit)"
            }
        } catch { Write-Log "  could not adjust System log size: $($_.Exception.Message)" 'DarkYellow' }
    }
    if ($NoSampler) { $notes += 'sampler skipped (-NoSampler)' } else { $notes += (Register-UsageSampler) }
    if (-not $script:WhatIf) {
        if (-not (Get-State 'AuditEnabledOn') -or (Get-State 'AuditState') -ne 'On') { Set-State 'AuditEnabledOn' ((Get-Date).ToString('s')) }   # re-running EnableAudit keeps the original start
        Set-State 'AuditState' 'On'
        if ($AuditDays -gt 0) { Set-State 'AuditUntil' ((Get-Date).AddDays($AuditDays).ToString('s')); $notes += "audit sources switch themselves off after $AuditDays days" } else { Remove-State 'AuditUntil' }
    }
    foreach ($n in $notes) { Write-Log "  $n" 'Magenta' }
    Write-Log "Audit sources enabled. Reboot once so Schannel starts logging 36880 events, then wait $MinDataDays+ days and run -Mode Audit (the report)." 'Magenta'
}
function Disable-AuditSources {
    Write-Log '--- Reverting audit/logging sources ---' 'Magenta'
    $notes = @()
    $prev = "$(Get-State 'SchannelPrevEventLogging')"
    $target = 1; if ($prev -match '^\d+$') { $target = [int]$prev }
    if ((Get-RegValue $SchannelKey 'EventLogging') -ne $target) {
        Set-RegDword $SchannelKey 'EventLogging' $target | Out-Null
        $script:RebootRequired = $true
        $notes += "Schannel EventLogging=$target (applies after reboot)"
    }
    if ((Get-State 'Smb1AuditWasOn') -eq '0') {
        try {
            if ((Get-SmbServerConfiguration -ErrorAction Stop).AuditSmb1Access) {
                $null = Invoke-Change 'Set-SmbServerConfiguration -AuditSmb1Access $false' { Set-SmbServerConfiguration -AuditSmb1Access $false -Force -Confirm:$false -ErrorAction Stop }
                $notes += 'SMB1 access auditing off'
            }
        } catch {}
    } else { $notes += 'SMB1 access auditing left as found' }
    $srvCmd = Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue
    if ((Get-State 'SmbSignAuditServerWasOn') -eq '0' -and $srvCmd -and $srvCmd.Parameters.ContainsKey('AuditClientDoesNotSupportSigning')) {
        $null = Invoke-Change 'Set-SmbServerConfiguration -AuditClientDoesNotSupportSigning $false' { Set-SmbServerConfiguration -AuditClientDoesNotSupportSigning $false -Force -Confirm:$false -ErrorAction SilentlyContinue }
        $notes += 'SMB server signing audit off'
    }
    $cliCmd = Get-Command Set-SmbClientConfiguration -ErrorAction SilentlyContinue
    if ((Get-State 'SmbSignAuditClientWasOn') -eq '0' -and $cliCmd -and $cliCmd.Parameters.ContainsKey('AuditServerDoesNotSupportSigning')) {
        $null = Invoke-Change 'Set-SmbClientConfiguration -AuditServerDoesNotSupportSigning $false' { Set-SmbClientConfiguration -AuditServerDoesNotSupportSigning $false -Force -Confirm:$false -ErrorAction SilentlyContinue }
        $notes += 'SMB client signing audit off'
    }
    $notes += (Unregister-UsageSampler)
    $notes += 'Logon success auditing and the System log size are left as they are'
    if (-not $script:WhatIf) {
        Set-State 'AuditState' 'Off'; Set-State 'AuditDisabledOn' ((Get-Date).ToString('s')); Remove-State 'AuditUntil'
        foreach ($n in 'SchannelPrevEventLogging', 'Smb1AuditWasOn', 'SmbSignAuditServerWasOn', 'SmbSignAuditClientWasOn') { Remove-State $n }
    }
    foreach ($n in $notes) { Write-Log "  $n" 'Magenta' }
}

# ---------------------------------------------------------------- data collectors
function Get-Smb1AuditEvents {
    param([int]$Days)
    $ev = Get-EventsSafe -Hash @{ LogName = 'Microsoft-Windows-SMBServer/Audit'; Id = 3000; StartTime = (Get-Date).AddDays(-$Days) }
    foreach ($e in $ev) {
        $ip = ''
        if ($e.Properties.Count -ge 1) { $ip = "$($e.Properties[0].Value)".Trim() }
        if (-not $ip -and "$($e.Message)" -match '(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:.]{2,})') { $ip = $Matches[1] }
        [pscustomobject]@{ Time = $e.TimeCreated; Client = (Convert-IPv4Mapped $ip) }
    }
}
function Get-SmbSigningAuditEvents {
    # Win11 24H2 / Server 2025 / KB5066913: peers that do not support signing (or encryption). Best-effort peer name = first event property.
    param([int]$Days)
    $rows = @()
    foreach ($q in @(@{ Log = 'Microsoft-Windows-SMBServer/Audit'; Ids = @(3021, 3022); Side = 'client' }, @{ Log = 'Microsoft-Windows-SMBClient/Audit'; Ids = @(31998, 31999); Side = 'server' })) {
        foreach ($e in (Get-EventsSafe -Hash @{ LogName = $q.Log; Id = $q.Ids; StartTime = (Get-Date).AddDays(-$Days) })) {
            $peer = ''; if ($e.Properties.Count -ge 1) { $peer = "$($e.Properties[0].Value)".Trim() }
            $rows += [pscustomobject]@{ Time = $e.TimeCreated; Side = $q.Side; Id = $e.Id; Peer = $peer }
        }
    }
    $rows
}
function Get-PS2EngineStarts {
    param([int]$Days)
    $ev = @(Get-EventsSafe -Hash @{ LogName = 'Windows PowerShell'; Id = 400; StartTime = (Get-Date).AddDays(-$Days) } | Where-Object { "$($_.Message)" -match 'EngineVersion=2\.0' })
    foreach ($e in $ev) {
        $hostApp = if ("$($e.Message)" -match 'HostApplication=([^\r\n]+)') { $Matches[1].Trim() } else { 'unknown' }
        [pscustomobject]@{ Time = $e.TimeCreated; HostApplication = $hostApp }
    }
}
function Get-TlsState {
    param([string]$Ver)
    $base = "$SchannelKey\Protocols\TLS $Ver"
    $out = @{}
    foreach ($side in 'Client', 'Server') {
        $en = Get-RegValue "$base\$side" 'Enabled'; $dbd = Get-RegValue "$base\$side" 'DisabledByDefault'
        $present = ($null -ne $en) -or ($null -ne $dbd)
        if ($present) {
            $eff = (($null -eq $en) -or ($en -ne 0)) -and (($null -eq $dbd) -or ($dbd -eq 0))
        } else {
            # Absent key = OS default. TLS 1.2 is on from Windows 8/2012. TLS 1.0/1.1 are on by default up to Win11 23H2 / Server 2022
            # and documented as off by default from build 26100 (Win11 24H2 / Server 2025); scanners read the registry, so the
            # compliance test below still requires an explicit Enabled=0 on every build.
            $eff = if ($Ver -eq '1.2') { $Role.Build -ge 9200 } else { $Role.Build -lt 26100 }
        }
        $out[$side] = [pscustomobject]@{ Present = $present; Enabled = $en; DisabledByDefault = $dbd; Effective = $eff; ExplicitlyDisabled = ($en -eq 0 -and $null -ne $en) }
    }
    $out
}
function Set-TlsProtocol {
    param([string]$Ver, [bool]$On)
    $base = "$SchannelKey\Protocols\TLS $Ver"
    $acts = @(); $changed = $false
    foreach ($side in 'Client', 'Server') {
        $r1 = Set-RegDword "$base\$side" 'Enabled' $(if ($On) { 1 } else { 0 })
        $r2 = Set-RegDword "$base\$side" 'DisabledByDefault' $(if ($On) { 0 } else { 1 })
        if ($r1 -notmatch '^\S+ already' -or $r2 -notmatch '^\S+ already') { $changed = $true }
        $acts += "$side`: $r1; $r2"
    }
    if ($changed) { $script:RebootRequired = $true }
    @{ Text = ($acts -join ' | '); Changed = $changed }
}
function Get-DotNetStrongCrypto {
    # SchUseStrongCrypto + SystemDefaultTlsVersions for .NET 4.x (and 2.0/3.5 when installed), both registry views
    $paths = @('HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319',
               'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727')
    $missing = @()
    foreach ($p in $paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        foreach ($n in 'SchUseStrongCrypto', 'SystemDefaultTlsVersions') { if ((Get-RegValue $p $n) -ne 1) { $missing += "$p\$n" } }
    }
    $missing
}
function Get-UnquotedServicePaths {
    # Every service whose raw ImagePath is unquoted and whose executable path contains a space (CWE-428)
    $rows = @()
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
        $raw = $null; $kind = 'String'
        try {
            $raw = $k.GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -ne $raw) { $kind = $k.GetValueKind('ImagePath').ToString() }
        } catch { continue }
        if ($null -eq $raw) { continue }
        $raw = "$raw".Trim()
        if ($raw -eq '' -or $raw.StartsWith('"')) { continue }
        if ($raw -notmatch '^([A-Za-z]:[\\/]|%[^%]+%[\\/])') { continue }        # kernel drivers (\SystemRoot\..., system32\drivers\...) are not affected
        $m = [regex]::Match($raw, '^(.*?\.exe)(\s.*)?$', 'IgnoreCase')
        if (-not $m.Success) { continue }
        $exe = $m.Groups[1].Value; $rest = $m.Groups[2].Value
        $exeFs = [Environment]::ExpandEnvironmentVariables($exe) -replace '/', '\'
        if ($exeFs -notmatch '\s') { continue }                                   # no space in the executable path = not vulnerable
        if ($exeFs -notmatch '^[A-Za-z]:\\') { continue }
        $status = 'VULNERABLE'; $note = ''
        if ($exeFs -like "$env:ProgramFiles\WindowsApps\*") { $status = 'SKIP-MSIX'; $note = 'MSIX package service - Windows rewrites the path on app update; WindowsApps ACL denies writes' }
        elseif (-not (Test-Path -LiteralPath $exeFs)) { $status = 'REVIEW'; $note = "executable not found at '$exeFs' - orphaned service or parse mismatch; review manually" }
        $svc = Get-Service -Name $k.PSChildName -ErrorAction SilentlyContinue
        $rows += [pscustomobject]@{ Service = $k.PSChildName; DisplayName = $(if ($svc) { $svc.DisplayName } else { '' }); StartType = $(if ($svc) { "$($svc.StartType)" } else { '' })
                                    ImagePath = $raw; Kind = $kind; NewImagePath = ('"{0}"{1}' -f $exe, $rest); Status = $status; Note = $note; KeyPath = $k.PSPath }
    }
    $rows
}
function Repair-UnquotedServicePath {
    param($Row)
    $type = if ($Row.Kind -eq 'ExpandString') { 'ExpandString' } else { 'String' }
    if ($script:WhatIf) { Write-Log "WHATIF: $($Row.Service) ImagePath -> $($Row.NewImagePath)" 'Yellow'; return "$($Row.Service) (whatif)" }
    Write-Log "CHANGE: $($Row.Service) ImagePath -> $($Row.NewImagePath) [$type]" 'Cyan'
    try {
        Set-ItemProperty -LiteralPath $Row.KeyPath -Name ImagePath -Value $Row.NewImagePath -Type $type -ErrorAction Stop
        $check = (Get-Item -LiteralPath $Row.KeyPath).GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ("$check" -eq $Row.NewImagePath) { "$($Row.Service) quoted" } else { "$($Row.Service) VERIFY FAILED ('$check')" }
    } catch { "$($Row.Service) FAILED ($($_.Exception.Message))" }
}
function Remove-Smb1ParentIfUnused {
    # Once neither the SMB1 client nor the SMB1 server is wanted, drop the parent package too (client OS: SMB1Protocol; server: FS-SMB1).
    $start = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
    $clientOff = (($null -eq $start) -or ($start -eq 4))
    $serverOff = $false; try { $serverOff = -not [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
    if (-not ($clientOff -and $serverOff)) { return 'parent SMB1 package kept (the other side is still enabled)' }
    if ($Role.IsServer) {
        if ((Get-ServerFeatureState 'FS-SMB1') -in 'Installed', 'InstallPending') { return (Uninstall-ServerFeatureSafe 'FS-SMB1').Text }
        return 'FS-SMB1 not installed'
    }
    (Disable-OptionalFeatureSafe @('SMB1Protocol')).Text
}


# ---------------------------------------------------------------- item definitions
# Each item: Id, Name, Tier (scriptblock -> int), DataDependent (needs -MinDataDays of audit data before it may be remediated),
#   Check -> @{ Compliant; Evidence }   Usage -> @{ InUse ($true / $false / $null = unknown); Detail; WindowDays }   Fix -> @{ Action; Reboot }
# Optional: FixWhenInUse (Fix decides for itself what is safe), Manual (no Fix; reported with ManualText), ReportOnly (information only).
# Scriptblocks receive the item as their first argument ($Item) and can read $Role, $Coverage, $Workloads, $script:ItemForce, $script:ItemTier.
$Items = @(
    @{ Id = 'LLMNR'; Name = 'LLMNR disabled'; Tier = { 1 }; DataDependent = $false
       Check = {
           $v = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
           @{ Compliant = ($v -eq 0); Evidence = "Policy EnableMulticast=$(if ($null -eq $v) { '<absent> (LLMNR on)' } else { $v }); expected 0" }
       }
       Usage = {
           $d = if ($Role.DomainJoined) { 'Domain-joined: name resolution goes to AD DNS, LLMNR only fires when DNS fails. Breakage risk very low.' }
                else { 'WORKGROUP host: LLMNR may be how peers find each other by short name. Confirm DNS/hosts entries before disabling.' }
           @{ InUse = $null; Detail = "No per-query counter exists for LLMNR. $d"; WindowDays = $null }
       }
       Fix = { @{ Action = (Set-RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0); Reboot = $false } }
    },
    @{ Id = 'MDNS'; Name = 'mDNS disabled'; Tier = { if ($Role.IsServer) { 1 } else { 2 } }; DataDependent = $false
       Check = {
           $v = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS'
           $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { Test-MdnsService $_ })
           $running = @($svcs | Where-Object { $_.Status -eq 'Running' })
           @{ Compliant = (($v -eq 0) -and $running.Count -eq 0)
              Evidence = "Dnscache EnableMDNS=$(if ($null -eq $v) { '<absent> (on)' } else { $v }); expected 0. 3rd-party mDNS services: $(if ($svcs) { (@($svcs | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ',') } else { 'none' })" }
       }
       Usage = {
           $procs = @()
           try { $procs = @(Get-NetUDPEndpoint -LocalPort 5353 -ErrorAction Stop | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; if ($p) { $p.ProcessName } } | Sort-Object -Unique) } catch {}
           # Browsers/apps with their own mDNS socket (Chrome/Edge cast discovery) are unaffected by EnableMDNS=0, so they are informational.
           # Only a running 3rd-party mDNS *service* (Bonjour) counts as in use, because remediation stops and disables that service.
           $svcRunning = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { (Test-MdnsService $_) -and $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
           $S = $Coverage.Samples
           $seen = @($S.MdnsServices | Where-Object { "$_" -ne '' })
           $note = if (-not $Role.IsServer) { ' Workstation impact of EnableMDNS=0: Windows-side .local resolution (AirPrint/IPP discovery, some printer-finder apps); browser casting is unaffected.' } else { '' }
           @{ InUse = (($svcRunning.Count -gt 0) -or ($seen.Count -gt 0))
              Detail = "UDP/5353 listeners now: $(Join-List $procs). 3rd-party mDNS service running now: $(Join-List $svcRunning); seen running by the sampler: $(Join-List $seen) ($(Get-SamplerText $S)).$note"
              WindowDays = $Coverage.SampleWindowDays }
       }
       Fix = {
           $a = @(); $rb = $false
           $r = Set-RegDword 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0; $a += $r; if ($r -notmatch '^\S+ already') { $rb = $true }
           foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { Test-MdnsService $_ })) {
               $svcName = $s.Name
               $null = Invoke-Change "Stop + disable service $svcName" { Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue; Set-Service -Name $svcName -StartupType Disabled -ErrorAction Stop }
               $a += "service $svcName disabled"
           }
           if ($rb) { $script:RebootRequired = $true }
           @{ Action = ($a -join '; '); Reboot = $rb }
       }
    },
    @{ Id = 'NBTNS'; Name = 'NetBIOS over TCP/IP disabled'; Tier = { 2 }; DataDependent = $true
       Check = {
           $map = @{}; try { Get-NetAdapter -IncludeHidden -ErrorAction Stop | ForEach-Object { $map[("$($_.InterfaceGuid)" -replace '[{}]', '').ToUpper()] = $_.Name } } catch {}
           $bad = @()
           foreach ($k in @(Get-ChildItem -LiteralPath $NetBTIfKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'Tcpip_*' })) {
               $opt = Get-RegValue $k.PSPath 'NetbiosOptions'
               if ($opt -ne 2) { $g = ($k.PSChildName.Substring(6) -replace '[{}]', '').ToUpper(); $bad += "$(if ($map[$g]) { $map[$g] } else { $g })=$(Show-Reg $opt)" }
           }
           @{ Compliant = ($bad.Count -eq 0); Evidence = $(if ($bad) { "Interfaces with NetbiosOptions<>2: $($bad -join ', ')" } else { 'All interfaces NetbiosOptions=2' }) }
       }
       Usage = {
           $cache = @(Get-NbtCacheEntries)
           $conns = @(); try { $conns = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $_.LocalPort -eq 139 -or $_.RemotePort -eq 139 } | ForEach-Object { "$($_.RemoteAddress)" } | Sort-Object -Unique) } catch {}
           $wins = @(); try { $wins = @(Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction Stop | Where-Object { $_.WINSPrimaryServer } | ForEach-Object { $_.WINSPrimaryServer }) } catch {}
           $S = $Coverage.Samples
           $hits = $cache.Count + $conns.Count + (Get-Count $S.Tcp139Remote) + (Get-Count $S.NbtCacheNames)
           @{ InUse = (Resolve-InUse $hits $Coverage.SampleWindowDays)
              Detail = "Now: NetBIOS name cache $($cache.Count) [$(Join-List $cache -Take 5)], TCP/139 sessions with [$(Join-List $conns -Take 8)]. Audit window ($(Get-SamplerText $S)): TCP/139 peers [$(Join-List $S.Tcp139Remote -Take 10)], cached names [$(Join-List $S.NbtCacheNames -Take 10)]. WINS: $(Join-List $wins -Empty 'no'). Typical dependents: legacy LOB apps using \\NETBIOSNAME, old copiers scanning to SMB, Explorer 'Network' browsing of old devices."
              WindowDays = $Coverage.SampleWindowDays }
       }
       Fix = {
           $wmi = 0; $reg = 0; $rb = $false; $immediate = @{}
           try {
               foreach ($cfg in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' -ErrorAction Stop)) {
                   if ($cfg.TcpipNetbiosOptions -eq 2) { continue }
                   $guid = ("$($cfg.SettingID)" -replace '[{}]', '').ToUpper()
                   $desc = "SetTcpipNetbios(2) on '$($cfg.Description)' (was $($cfg.TcpipNetbiosOptions))"
                   if ($script:WhatIf) { Write-Log "WHATIF: $desc" 'Yellow'; $wmi++; continue }
                   Write-Log "CHANGE: $desc" 'Cyan'
                   $res = Invoke-CimMethod -InputObject $cfg -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } -ErrorAction Stop
                   if ($res.ReturnValue -eq 0) { $immediate[$guid] = $true; $wmi++ }
                   elseif ($res.ReturnValue -eq 1) { $wmi++; $rb = $true }
                   else { Write-Log "  SetTcpipNetbios returned $($res.ReturnValue) on '$($cfg.Description)' - registry fallback" 'DarkYellow' }
               }
           } catch { Write-Log "  WMI NetBIOS change failed: $($_.Exception.Message) - registry fallback" 'DarkYellow' }
           foreach ($k in @(Get-ChildItem -LiteralPath $NetBTIfKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'Tcpip_*' })) {
               if ((Get-RegValue $k.PSPath 'NetbiosOptions') -eq 2) { continue }
               Set-RegDword $k.PSPath 'NetbiosOptions' 2 | Out-Null
               $reg++
               if (-not $immediate[($k.PSChildName.Substring(6) -replace '[{}]', '').ToUpper()]) { $rb = $true }
           }
           if ($rb) { $script:RebootRequired = $true }
           @{ Action = "NetBIOS disabled on $wmi active adapter(s) via WMI (immediate) and $reg further interface key(s) via registry (after reboot). New/VPN adapters default back to 'use DHCP setting' - re-run on a schedule, or set DHCP option 001 / GPO."; Reboot = $rb }
       }
    },
    @{ Id = 'NTLMV1'; Name = 'NTLMv1 refused (LmCompatibilityLevel=5)'; DataDependent = $true
       Tier = { if ($Role.IsServer -and ($Role.IsDC -or $Role.HasShares -or $Role.HasIIS -or $Role.HasSQL -or $Role.HasExchange)) { 3 } else { 2 } }
       Check = {
           $lvl = Get-RegValue $LsaKey 'LmCompatibilityLevel'; $nolm = Get-RegValue $LsaKey 'NoLMHash'
           $meaning = @{ 0 = 'send LM+NTLMv1'; 1 = 'send LM+NTLMv1 (NTLMv2 session security if negotiated)'; 2 = 'send NTLMv1 only'; 3 = 'send NTLMv2 only, accept all'; 4 = 'send NTLMv2, refuse LM'; 5 = 'send NTLMv2, refuse LM and NTLMv1' }
           $shown = if ($null -eq $lvl) { '<absent> (OS default = 3)' } else { "$lvl ($($meaning[[int]$lvl]))" }
           @{ Compliant = ($lvl -eq 5); Evidence = "LmCompatibilityLevel=$shown; expected 5. NoLMHash=$(if ($null -eq $nolm) { '<absent> (default 1)' } else { $nolm })" }
       }
       Usage = {
           # ANONYMOUS LOGON null sessions are tagged "NTLM V1" by LSA regardless of policy and are not blocked by level 5
           $all = @(Get-NtlmV1Logons -Days $LookbackDays | Where-Object { -not (Test-IgnoredSource $_.Ip) })
           $anon = @($all | Where-Object { $_.User -match 'ANONYMOUS LOGON$' })
           $hits = @($all | Where-Object { $_.User -notmatch 'ANONYMOUS LOGON$' })
           $srcs = Format-Top ($hits | Group-Object { "$($_.Workstation)/$($_.Ip)" })
           $users = Format-Top ($hits | Group-Object User) 5
           $lvl = Get-RegValue $LsaKey 'LmCompatibilityLevel'
           $outbound = if ($null -ne $lvl -and $lvl -le 2) { " WARNING: this host is configured to SEND NTLMv1 (level $lvl) - every non-Kerberos authentication it makes is NTLMv1." } else { '' }
           $scope = if ($Role.IsDC) { 'DC view: 4624 here covers logons AT the DC only; NTLM to member servers is logged on those servers - audit every file/app server too.' } else { 'Inbound to this host only.' }
           # the Security log often reaches back less than a day, so the sampler keeps its own record of NTLMv1 logons
           $sampled = @(Get-SeenSuffixes 'ntlmv1:' | Where-Object { -not (Test-IgnoredSource (($_ -split '/')[-1])) })
           $win = Get-MaxDays $Coverage.SecurityWindowDays $Coverage.NtlmSampleWindowDays
           @{ InUse = (Resolve-InUse ($hits.Count + $sampled.Count) $win)
              Detail = "Inbound NTLMv1/LM logons (4624) still in the Security log: $($hits.Count)$(if ($anon) { " (+$($anon.Count) ANONYMOUS null-session logons ignored)" }). Sources: $(if ($srcs) { $srcs } else { 'none' }). Accounts: $(if ($users) { $users } else { 'none' }). Recorded by the sampler: $(Join-List $sampled -Take 8). The Security log reaches back $(Show-Reg $Coverage.SecurityWindowDays) d; the sampler has recorded logons for $(Show-Reg $Coverage.NtlmSampleWindowDays) d. $scope$outbound"
              WindowDays = $win }
       }
       Fix = {
           $a = @((Set-RegDword $LsaKey 'LmCompatibilityLevel' 5), (Set-RegDword $LsaKey 'NoLMHash' 1))
           @{ Action = ($a -join '; ') + ' (effective for new authentications; no reboot needed)'; Reboot = $false }
       }
    },
    @{ Id = 'PS2'; Name = 'PowerShell 2.0 engine removed'; Tier = { 1 }; DataDependent = $false
       Check = {
           if ($Role.IsServer) {
               $st = Get-ServerFeatureState 'PowerShell-V2'
               @{ Compliant = ($st -notin 'Installed', 'InstallPending'); Evidence = "Server feature PowerShell-V2 state: $st$(if ($st -eq 'NotAvailable') { ' (not offered on this build = already gone)' })" }
           } else {
               $st = Get-OptionalFeatureState 'MicrosoftWindowsPowerShellV2Root'
               @{ Compliant = ($st -ne 'Enabled'); Evidence = "Optional feature MicrosoftWindowsPowerShellV2Root state: $st$(if ($st -eq 'NotAvailable') { ' (removed from this build by Microsoft)' })" }
           }
       }
       Usage = {
           $ev = @(Get-PS2EngineStarts -Days $LookbackDays)
           $hosts = Format-Top ($ev | Group-Object HostApplication) 5
           @{ InUse = ($ev.Count -gt 0); Detail = "PowerShell v2 engine starts (event 400, EngineVersion=2.0) last $LookbackDays d: $($ev.Count); PowerShell log covers $(Show-Reg $Coverage.PSWindowDays) d. Host apps: $(if ($hosts) { $hosts } else { 'none' })"; WindowDays = $Coverage.PSWindowDays }
       }
       Fix = {
           if ($Role.IsServer) { $f = Uninstall-ServerFeatureSafe 'PowerShell-V2' }
           else { $f = Disable-OptionalFeatureSafe @('MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2') }
           @{ Action = $f.Text; Reboot = [bool]$f.Reboot }
       }
    },
    @{ Id = 'SMBSIGNING'; Name = 'SMB signing required (server + client)'; Tier = { if ($Role.IsServer -and -not $Role.IsDC) { 2 } else { 1 } }; DataDependent = $true
       Check = {
           $s = $null; $c = $null; $svcNote = ''
           try { $s = [bool](Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature } catch { $svcNote = ' (Get-SmbServerConfiguration failed - Server service stopped?)' }
           try { $c = [bool](Get-SmbClientConfiguration -ErrorAction Stop).RequireSecuritySignature } catch {}
           $rs = Get-RegValue $LanSrvKey 'RequireSecuritySignature'; $es = Get-RegValue $LanSrvKey 'EnableSecuritySignature'
           $rc = Get-RegValue $LanWksKey 'RequireSecuritySignature'; $ec = Get-RegValue $LanWksKey 'EnableSecuritySignature'
           $live  = if ($null -eq $s) { $rs -eq 1 } else { $s }       # fall back to the registry when the live query is unavailable
           $livec = if ($null -eq $c) { $rc -eq 1 } else { $c }
           @{ Compliant = ($live -and $livec -and $rs -eq 1 -and $es -eq 1 -and $rc -eq 1 -and $ec -eq 1)
              Evidence = "Live: server=$(Show-Reg $s) client=$(Show-Reg $c)$svcNote. Registry: LanmanServer Require=$(Show-Reg $rs) Enable=$(Show-Reg $es); LanmanWorkstation Require=$(Show-Reg $rc) Enable=$(Show-Reg $ec); scanner expects all =1" }
       }
       Usage = {
           $sess = @(); try { $sess = @(Get-SmbSession -ErrorAction Stop) } catch {}
           $smb1 = @($sess | Where-Object { Test-Smb1Dialect $_.Dialect } | ForEach-Object { "$($_.ClientComputerName)" } | Sort-Object -Unique)
           $byDialect = Format-Top ($sess | Group-Object Dialect)
           $S = $Coverage.Samples
           $audit = @(Get-SmbSigningAuditEvents -Days $LookbackDays)
           $auditClients = @($audit | Where-Object { $_.Side -eq 'client' } | ForEach-Object { $_.Peer } | Sort-Object -Unique)
           $auditServers = @($audit | Where-Object { $_.Side -eq 'server' } | ForEach-Object { $_.Peer } | Sort-Object -Unique)
           $allSmb1 = @(@($smb1) + @($S.Smb1Sessions) | Where-Object { "$_" -ne '' } | Sort-Object -Unique)
           # needs the audit window: SMB1 peers and (on builds that log them) peers that cannot sign only show up over time
           @{ InUse = (Resolve-InUse ($allSmb1.Count + $audit.Count) $Coverage.SampleWindowDays)
              Detail = "Inbound sessions now: $($sess.Count) by dialect [$byDialect]. SMB1 clients seen (cannot be relied on to sign): $(Join-List $allSmb1). Outbound connections the sampler saw unsigned (servers to spot-check): $(Join-List $S.UnsignedOutbound -Take 10). SMB signing/encryption audit events last $LookbackDays d: $($audit.Count) (clients: $(Join-List $auditClients -Take 10); servers: $(Join-List $auditServers -Take 10)). Every SMB2+ client/server can sign; the real casualties are SMB1-only NAS/copiers. $(Get-SamplerText $S)"
              WindowDays = $Coverage.SampleWindowDays }
       }
       Fix = {
           $a = @()
           try { if (-not (Get-SmbServerConfiguration -ErrorAction Stop).RequireSecuritySignature) { $null = Invoke-Change 'Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true' { Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -Confirm:$false -ErrorAction Stop }; $a += 'server signing required' } } catch { $a += "server live config: $($_.Exception.Message)" }
           try { if (-not (Get-SmbClientConfiguration -ErrorAction Stop).RequireSecuritySignature) { $null = Invoke-Change 'Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true' { Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -Confirm:$false -ErrorAction Stop }; $a += 'client signing required' } } catch { $a += "client live config: $($_.Exception.Message)" }
           # write the explicit registry values the scanner reads, even when the live config already says required
           $a += Set-RegDword $LanSrvKey 'RequireSecuritySignature' 1
           $a += Set-RegDword $LanSrvKey 'EnableSecuritySignature' 1
           $a += Set-RegDword $LanWksKey 'RequireSecuritySignature' 1
           $a += Set-RegDword $LanWksKey 'EnableSecuritySignature' 1
           @{ Action = (@($a | Where-Object { $_ -notmatch '^\S+ already' }) -join '; ') + ' (applies to new sessions)'; Reboot = $false }
       }
    },
    @{ Id = 'SMB1CLIENT'; Name = 'SMBv1 client disabled'; Tier = { 2 }; DataDependent = $true
       Check = {
           $start = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
           $dep = @(Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService')
           $featState = if ($Role.IsServer) { Get-ServerFeatureState 'FS-SMB1-CLIENT' } else { Get-OptionalFeatureState 'SMB1Protocol-Client' }
           $featOn = $featState -in 'Enabled', 'Installed', 'InstallPending'
           $ok = (($null -eq $start) -or ($start -eq 4)) -and ($dep -notcontains 'MRxSmb10') -and -not $featOn
           @{ Compliant = $ok; Evidence = "mrxsmb10 Start=$(Show-Reg $start) (expected 4/absent); LanmanWorkstation depends on MRxSmb10: $($dep -contains 'MRxSmb10'); $(if ($Role.IsServer) { 'server feature FS-SMB1-CLIENT' } else { 'optional feature SMB1Protocol-Client' }): $featState" }
       }
       Usage = {
           $conn = @(); try { $conn = @(Get-SmbConnection -ErrorAction Stop | Where-Object { Test-Smb1Dialect $_.Dialect } | ForEach-Object { "$($_.ServerName)" } | Sort-Object -Unique) } catch {}
           $S = $Coverage.Samples
           $all = @(@($conn) + @($S.Smb1Outbound) | Where-Object { "$_" -ne '' } | Sort-Object -Unique)
           $veeam = if ($Role.HasVeeam) { ' Veeam present: check repository/NAS targets are SMB2+.' } else { '' }
           @{ InUse = (Resolve-InUse $all.Count $Coverage.SampleWindowDays)
              Detail = "Outbound SMB1 connections now: $(Join-List $conn); seen over the audit window: $(Join-List $S.Smb1Outbound) ($(Get-SamplerText $S)).$veeam Old NAS, copiers and embedded devices are the usual SMB1-only targets."
              WindowDays = $Coverage.SampleWindowDays }
       }
       Fix = {
           $a = @(); $rb = $false
           if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10') {
               $r = Set-RegDword 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 4; $a += $r; if ($r -notmatch '^\S+ already') { $rb = $true }
           }
           $dep = @(Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService')
           if ($dep -contains 'MRxSmb10') {
               $newDep = [string[]]@($dep | Where-Object { "$_" -ne 'MRxSmb10' })
               $null = Invoke-Change 'Remove MRxSmb10 from LanmanWorkstation DependOnService' { Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' -Name DependOnService -Value $newDep -Type MultiString -ErrorAction Stop }
               $a += 'MRxSmb10 dependency removed'; $rb = $true
           }
           if ($Role.IsServer) { if ((Get-ServerFeatureState 'FS-SMB1-CLIENT') -in 'Installed', 'InstallPending') { $f = Uninstall-ServerFeatureSafe 'FS-SMB1-CLIENT'; $a += $f.Text; if ($f.Reboot) { $rb = $true } } }
           else { $f = Disable-OptionalFeatureSafe @('SMB1Protocol-Client'); $a += $f.Text; if ($f.Reboot) { $rb = $true } }
           $a += Remove-Smb1ParentIfUnused
           if ($rb) { $script:RebootRequired = $true }
           @{ Action = ($a -join '; '); Reboot = $rb }
       }
    },
    @{ Id = 'SMB1SERVER'; Name = 'SMBv1 server disabled'; Tier = { 2 }; DataDependent = $true
       Check = {
           $en = $null; try { $en = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
           $reg = Get-RegValue $LanSrvKey 'SMB1'
           if ($null -eq $en) { $en = ($reg -ne 0) }        # live query unavailable: use the registry (absent = enabled)
           $featState = if ($Role.IsServer) { Get-ServerFeatureState 'FS-SMB1-SERVER' } else { Get-OptionalFeatureState 'SMB1Protocol-Server' }
           $featOn = $featState -in 'Enabled', 'Installed', 'InstallPending'
           @{ Compliant = ((-not $en) -and -not $featOn); Evidence = "EnableSMB1Protocol=$en; LanmanServer\Parameters\SMB1=$(Show-Reg $reg); $(if ($Role.IsServer) { 'server feature FS-SMB1-SERVER' } else { 'optional feature SMB1Protocol-Server' }): $featState" }
       }
       Usage = {
           $sess = @(); try { $sess = @(Get-SmbSession -ErrorAction Stop | Where-Object { Test-Smb1Dialect $_.Dialect } | ForEach-Object { "$($_.ClientComputerName)" } | Sort-Object -Unique) } catch {}
           $auditAll = @(Get-Smb1AuditEvents -Days $LookbackDays)
           $audit = @($auditAll | Where-Object { -not (Test-IgnoredSource $_.Client) })
           $ignored = $auditAll.Count - $audit.Count
           $clients = Format-Top ($audit | Group-Object Client)
           $span = if ($audit.Count -gt 0) { $t = @($audit | Sort-Object Time); " (first $($t[0].Time.ToString('MM-dd HH:mm')), last $($t[-1].Time.ToString('MM-dd HH:mm')))" } else { '' }
           $smb1On = $true; try { $smb1On = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
           $S = $Coverage.Samples
           $live = @(@($sess) + @($S.Smb1Sessions) | Where-Object { "$_" -ne '' } | Sort-Object -Unique)
           # Event 3000 fires on any SMB1-dialect NEGOTIATE, including scanner probes against a server with SMB1 already off
           $hits = if ($smb1On) { $live.Count + $audit.Count } else { 0 }
           $win = $Coverage.Smb1WindowDays
           $inUse = if (-not $smb1On) { $false } elseif ($Coverage.Smb1AuditOn) { Resolve-InUse $hits $win } else { Resolve-InUse $hits $null }
           @{ InUse = $inUse
              Detail = "SMB1 sessions seen (now + sampler): $(Join-List $live). SMB1 access audit events (3000) last $LookbackDays d: $($audit.Count)$span from [$clients]$(if ($ignored) { " (+$ignored ignored from scanner IPs)" }).$(if (-not $smb1On -and $auditAll.Count -gt 0) { ' SMB1 server is OFF so these are probes/negotiates, not sessions.' }) AuditSmb1Access=$(Show-Reg $Coverage.Smb1AuditOn)$(if ($Coverage.Smb1AuditOn) { ", usable window $(Show-Reg $win) d" } else { ' - run -Mode EnableAudit to collect history' })"
              WindowDays = $win }
       }
       Fix = {
           $a = @(); $rb = $false
           $on = $null; try { $on = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
           if ($on) { $null = Invoke-Change 'Set-SmbServerConfiguration -EnableSMB1Protocol $false' { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false -ErrorAction Stop }; $a += 'SMB1 server protocol disabled' }
           if ($Role.IsServer) { if ((Get-ServerFeatureState 'FS-SMB1-SERVER') -in 'Installed', 'InstallPending') { $f = Uninstall-ServerFeatureSafe 'FS-SMB1-SERVER'; $a += $f.Text; if ($f.Reboot) { $rb = $true } } }
           else { $f = Disable-OptionalFeatureSafe @('SMB1Protocol-Server'); $a += $f.Text; if ($f.Reboot) { $rb = $true } }
           $a += Remove-Smb1ParentIfUnused
           if ($rb) { $script:RebootRequired = $true }
           @{ Action = ($a -join '; '); Reboot = $rb }
       }
    },
    @{ Id = 'TLS12'; Name = 'TLS 1.2 enabled (+ .NET strong crypto)'; Tier = { 1 }; DataDependent = $false
       Check = {
           $t = Get-TlsState '1.2'; $net = Get-DotNetStrongCrypto
           @{ Compliant = ($t.Client.Effective -and $t.Server.Effective -and $net.Count -eq 0)
              Evidence = "Schannel TLS 1.2: Client effective=$($t.Client.Effective), Server effective=$($t.Server.Effective). .NET strong-crypto values missing: $($net.Count)$(if ($net) { ' (SchUseStrongCrypto/SystemDefaultTlsVersions) - set BEFORE disabling TLS 1.0/1.1 or old .NET apps keep negotiating old TLS' })" }
       }
       Usage = { @{ InUse = $false; Detail = 'Enabling is additive; nothing depends on TLS 1.2 being OFF.'; WindowDays = $null } }
       Fix = {
           $a = @(); $rb = $false
           $t = Get-TlsState '1.2'
           if (-not ($t.Client.Effective -and $t.Server.Effective)) { $r = Set-TlsProtocol '1.2' $true; $a += $r.Text; if ($r.Changed) { $rb = $true } }
           foreach ($p in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727') {
               if (-not (Test-Path -LiteralPath $p)) { continue }
               foreach ($n in 'SchUseStrongCrypto', 'SystemDefaultTlsVersions') {
                   $r = Set-RegDword $p $n 1
                   if ($r -notmatch '^\S+ already') { $a += "$(Split-Path $p -Leaf)$(if ($p -match 'WOW6432Node') { '(32-bit)' }) $r"; $rb = $true }
               }
           }
           if ($rb) { $script:RebootRequired = $true }
           @{ Action = $(if ($a) { ($a -join '; ') + ' (.NET values apply to processes started afterwards; reboot recommended)' } else { 'nothing to change' }); Reboot = $rb }
       }
    }
)
foreach ($ver in '1.0', '1.1') {
    $Items += @{ Id = "TLS$($ver -replace '\.', '')"; Name = "TLS $ver disabled"; Ver = $ver; DataDependent = $true
        Tier = { if ($Role.HasSQL -or $Role.HasIIS -or $Role.HasRDSHost -or $Role.HasExchange) { 3 } else { 2 } }
        Check = {
            param($Item)
            $t = Get-TlsState $Item.Ver
            $osDefault = if ($Role.Build -ge 26100) { 'disabled by default on this build per Microsoft' } else { 'ENABLED by default on this build' }
            $show = { param($s) if ($s.Present) { "Enabled=$(Show-Reg $s.Enabled) DisabledByDefault=$(Show-Reg $s.DisabledByDefault)" } else { "key absent ($osDefault)" } }
            @{ Compliant = ($t.Client.ExplicitlyDisabled -and $t.Server.ExplicitlyDisabled)
               Evidence = "Client: $(& $show $t.Client); Server: $(& $show $t.Server). Scanner expects Enabled=0 (and DisabledByDefault=1) on both." }
        }
        Usage = {
            param($Item)
            $allHs = @(Get-HandshakesCached)
            $hs = @($allHs | Where-Object { $_.Protocol -eq "TLS $($Item.Ver)" })
            $sampled = @(Get-SeenSuffixes "tlsold:TLS $($Item.Ver)|")
            $inb = @($hs | Where-Object { $_.Side -eq 'Inbound' }); $outb = @($hs | Where-Object { $_.Side -eq 'Outbound' }); $unk = @($hs | Where-Object { $_.Side -eq 'Unknown' })
            $targets = Format-Top ($outb | Where-Object { $_.Target } | Group-Object Target) 8
            $byProto = Format-Top ($allHs | Group-Object Protocol) 6
            $warn = @()
            if (Get-DotNetStrongCrypto) { $warn += '.NET strong-crypto values not set (TLS12 item fixes this)' }
            foreach ($w in $Workloads) { $warn += "$w present" }
            $logOn = $Coverage.SchannelLoggingOn
            $win = if ($logOn) { Get-TlsWindowDays $allHs } else { $null }
            $logState = if (-not $logOn) { 'OFF - run -Mode EnableAudit and reboot to collect' }
                        elseif ($allHs.Count -eq 0) { 'ON but no 36880 events in the lookback (reboot pending, or just enabled) - NO DATA' }
                        else { "ON, newest $($allHs.Count) handshakes in the log [$byProto], usable window $(Show-Reg $win) d (sampler record: $(Show-Reg $Coverage.TlsSampleWindowDays) d)" }
            @{ InUse = (Resolve-InUse ($hs.Count + $sampled.Count) $win)
               Detail = "Schannel logging $logState. TLS $($Item.Ver) handshakes: inbound $($inb.Count), outbound $($outb.Count) to [$targets]$(if ($unk.Count) { ", direction unknown $($unk.Count)" }); recorded by the sampler: $(Join-List $sampled -Take 8). Cautions: $(if ($warn) { $warn -join '; ' } else { 'none' }). Classic breakers: SQL <2016 or unpatched clients, old RDP clients, legacy LDAPS/web apps, old .NET apps, printers/scanners doing SMTP-TLS, out-of-support management consoles."
               WindowDays = $win }
        }
        Fix = {
            param($Item)
            $t12 = Get-TlsState '1.2'
            if (-not ($t12.Client.Effective -and $t12.Server.Effective)) { return @{ Action = 'SKIPPED: TLS 1.2 is not enabled on this host - remediate TLS12 first (disabling 1.0/1.1 now would break all Schannel TLS)'; Reboot = $false; Skipped = $true } }
            $r = Set-TlsProtocol $Item.Ver $false
            @{ Action = $r.Text; Reboot = $r.Changed }
        }
    }
}
$Items += @{ Id = 'WDIGEST'; Name = 'WDigest plaintext credential caching off'; Tier = { 1 }; DataDependent = $false
    Check = {
        $v = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
        @{ Compliant = ($v -eq 0); Evidence = "UseLogonCredential=$(if ($null -eq $v) { '<absent> (OS default 0 on this build, but scanners want it explicit)' } else { $v }); expected 0" }
    }
    Usage = {
        $digest = $false; if ($Role.IsServer) { $digest = ((Get-ServerFeatureState 'Web-Digest-Auth') -eq 'Installed') }
        @{ InUse = $digest; Detail = "IIS Digest Authentication feature installed: $digest. Otherwise nothing legitimate reads WDigest plaintext credentials; the value only controls credential caching in LSASS (client-side Digest SSO), not server-side Digest authentication."; WindowDays = $null }
    }
    Fix = {
        $r = Set-RegDword 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
        $rb = ($r -notmatch '^\S+ already'); if ($rb) { $script:RebootRequired = $true }
        @{ Action = $r; Reboot = $rb }
    }
}
$Items += @{ Id = 'WINVERIFYTRUST'; Name = 'WinVerifyTrust strict Authenticode padding check (CVE-2013-3900)'; Tier = { 1 }; DataDependent = $false
    Check = {
        $paths = @('HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config'); if ($Role.Is64Bit) { $paths += 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config' }
        $ev = @(); $ok = $true
        foreach ($p in $paths) {
            $v = Get-RegValue $p 'EnableCertPaddingCheck'; $k = Get-RegKind $p 'EnableCertPaddingCheck'
            if (-not ($k -eq 'DWord' -and $v -eq 1)) { $ok = $false }
            $ev += "$(if ($p -match 'WOW6432Node') { '32-bit' } else { '64-bit' }) view=$(Show-Reg $v)$(if ($k -and $k -ne 'DWord') { " [$k - Microsoft now specifies REG_DWORD]" })"
        }
        @{ Compliant = $ok; Evidence = "EnableCertPaddingCheck $($ev -join ', '); expected DWORD 1 in every view" }
    }
    Usage = { @{ InUse = $false; Detail = 'Risk: installers with non-standard Authenticode padding fail signature validation. Rare; Microsoft-recommended since 2014.'; WindowDays = $null } }
    Fix = {
        $a = @((Set-RegDword 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' 1))
        if ($Role.Is64Bit) { $a += (Set-RegDword 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' 1) }
        @{ Action = ($a -join '; '); Reboot = $false }
    }
}
$Items += @{ Id = 'SPECULATIVE'; Name = 'Speculative execution mitigations (Spectre v2, SSBD, MDS, MMIO stale data: SBDR / PSDP)'; Tier = { 2 }; DataDependent = $false
    Check = {
        $mm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
        $o = Get-RegValue $mm 'FeatureSettingsOverride'; $m = Get-RegValue $mm 'FeatureSettingsOverrideMask'
        # 72 (0x48) enables SSBD + MDS/BTI with bits 0/1 (disable BTI / disable KVA shadow) clear; extra bits such as 8192 (HT off) or 0x800000 (BHI) are fine
        $ok = ($null -ne $o) -and ((([int]$o) -band 72) -eq 72) -and -not (([int]$o) -band 3) -and ($m -eq 3)
        $ev = "FeatureSettingsOverride=$(Show-Reg $o) Mask=$(Show-Reg $m); expected 72/3"
        if ($Role.HasHyperV) { $v = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization' 'MinVmVersionForCpuBasedMitigations'; $ok = $ok -and ("$v" -eq '1.0'); $ev += "; Hyper-V host MinVmVersionForCpuBasedMitigations=$(Show-Reg $v) (expected 1.0)" }
        try {
            if (Get-Module -ListAvailable -Name SpeculationControl -ErrorAction SilentlyContinue) {
                Import-Module SpeculationControl -ErrorAction Stop
                $sc = Get-SpeculationControlSettings -Quiet -ErrorAction Stop
                $ev += "; live: BTI hw=$($sc.BTIHardwarePresent) enabled=$($sc.BTIWindowsSupportEnabled), SSBD hw=$($sc.SSBDHardwarePresent) enabled=$($sc.SSBDWindowsSupportEnabledSystemWide)"
                if (-not $sc.BTIHardwarePresent -or -not $sc.SSBDHardwarePresent) { $ev += ' | CPU MICROCODE MISSING: registry alone will not enable the mitigation; BIOS/firmware update required' }
            } else { $ev += '; (SpeculationControl module not installed - live state unknown)' }
        } catch {}
        @{ Compliant = $ok; Evidence = $ev }
    }
    Usage = {
        $cpu = ''; $biosDate = 'unknown'
        try { $cpu = "$((Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1).Name)".Trim() } catch {}
        try { $b = Get-CimInstance Win32_BIOS -ErrorAction Stop; if ($b.ReleaseDate -is [datetime]) { $biosDate = $b.ReleaseDate.ToString('yyyy-MM-dd') } } catch {}
        @{ InUse = $false; Detail = "CPU: $cpu; BIOS date: $biosDate. Needs CPU microcode (BIOS/firmware) to take effect; CPU cost typically 2-8%, higher on syscall-heavy servers (file/SQL). On VMs the hypervisor must expose the mitigations."; WindowDays = $null }
    }
    Fix = {
        $mm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
        $a = @((Set-RegDword $mm 'FeatureSettingsOverride' 72), (Set-RegDword $mm 'FeatureSettingsOverrideMask' 3))
        if ($Role.HasHyperV) { $a += (Set-RegString 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization' 'MinVmVersionForCpuBasedMitigations' '1.0') }
        $rb = (@($a | Where-Object { $_ -notmatch '^\S+ already' }).Count -gt 0); if ($rb) { $script:RebootRequired = $true }
        @{ Action = ($a -join '; '); Reboot = $rb }
    }
}
$Items += @{ Id = 'UNQUOTEDPATHS'; Name = 'Unquoted service paths quoted (CWE-428)'; Tier = { 1 }; DataDependent = $false
    Check = {
        $rows = @(Get-UnquotedServicePaths)
        $script:UnquotedRows = $rows
        $vuln = @($rows | Where-Object { $_.Status -eq 'VULNERABLE' }); $rev = @($rows | Where-Object { $_.Status -eq 'REVIEW' }); $msix = @($rows | Where-Object { $_.Status -eq 'SKIP-MSIX' })
        @{ Compliant = ($vuln.Count -eq 0 -and $rev.Count -eq 0)
           Evidence = "Unquoted service paths with spaces: $($vuln.Count) [$(Join-List @($vuln | ForEach-Object { $_.Service }) -Take 12)]; executable missing (review manually): $($rev.Count) [$(Join-List @($rev | ForEach-Object { $_.Service }) -Take 6)]; MSIX (skipped): $($msix.Count)" }
    }
    Usage = { @{ InUse = $false; Detail = 'Quoting the path changes nothing for the service; it only removes the ambiguity an attacker could exploit. Takes effect on next service start.'; WindowDays = $null } }
    Fix = {
        $a = @()
        foreach ($row in @($script:UnquotedRows | Where-Object { $_.Status -eq 'VULNERABLE' })) { $a += (Repair-UnquotedServicePath $row) }
        foreach ($row in @($script:UnquotedRows | Where-Object { $_.Status -eq 'REVIEW' })) { $a += "$($row.Service) SKIPPED: $($row.Note)" }
        @{ Action = $(if ($a) { $a -join '; ' } else { 'nothing to change' }); Reboot = $false }
    }
}

# ---------------------------------------------------------------- runtimes: .NET, Visual C++ redistributables, SQL Native Client
# End-of-support dates published by Microsoft. A major version that is not listed is treated as supported. Review this table once a year.
$DotNetEol = @{ '1' = '2019-06-27'; '2' = '2021-08-21'; '3' = '2022-12-13'; '5' = '2022-05-10'; '6' = '2024-11-12'; '7' = '2024-05-14'; '8' = '2026-11-10'; '9' = '2026-11-10'; '10' = '2028-11-14' }
function Get-DotNetRuntimes {
    # visible (bundle) registrations of the shared .NET runtimes, with major version, kind, architecture and binary date
    $rows = @()
    foreach ($e in @(Find-Software -Match '^Microsoft (\.NET( Core)? Runtime|Windows Desktop Runtime|ASP\.NET Core|\.NET( Core)? \d+\.\d+\.\d+ - Windows Server Hosting)')) {
        if ($e.Name -notmatch '(\d+)\.(\d+)\.(\d+)') { continue }
        $ver = "$($Matches[1]).$($Matches[2]).$($Matches[3])"; $major = $Matches[1]
        $arch = if ($e.Name -match '\((x64|x86|arm64)\)') { $Matches[1] } else { 'x64' }
        $kind = if ($e.Name -match 'Windows Server Hosting') { 'hosting' } elseif ($e.Name -match 'Windows Desktop') { 'desktop' } elseif ($e.Name -match 'ASP\.NET') { 'aspnet' } else { 'runtime' }
        $root = if ($arch -eq 'x86' -and [Environment]::Is64BitOperatingSystem) { ${env:ProgramFiles(x86)} } else { $env:ProgramFiles }
        $sub = switch ($kind) { 'desktop' { 'Microsoft.WindowsDesktop.App' } 'aspnet' { 'Microsoft.AspNetCore.App' } default { 'Microsoft.NETCore.App' } }
        $built = $null
        try {
            $dir = Join-Path $root "dotnet\shared\$sub\$ver"
            $f = @(Get-ChildItem -LiteralPath $dir -Filter '*.dll' -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
            if ($f.Count -gt 0) { $built = $f[0].LastWriteTime }
        } catch {}
        $eolText = $DotNetEol[$major]; $eol = $false
        if ($eolText) { $eol = ((Get-Date) -gt [datetime]::ParseExact($eolText, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)) }
        $rows += [pscustomobject]@{ Entry = $e; Name = $e.Name; Version = [version]$ver; Major = $major; Kind = $kind; Arch = $arch; Built = $built; Eol = $eol; EolDate = "$eolText" }
    }
    $rows
}
function Get-DotNetState {
    $rt = @(Get-DotNetRuntimes)
    $eol = @($rt | Where-Object { $_.Eol })
    $sup = @($rt | Where-Object { -not $_.Eol })
    # an older patch of a supported major is never used once a newer patch of the same kind/arch is installed (roll-forward)
    $superseded = @(); $current = @()
    foreach ($g in @($sup | Group-Object { "$($_.Major)|$($_.Kind)|$($_.Arch)" })) {
        $sorted = @($g.Group | Sort-Object Version -Descending)
        $current += $sorted[0]
        if ($sorted.Count -gt 1) { $superseded += $sorted[1..($sorted.Count - 1)] }
    }
    $stale = @($current | Where-Object { $_.Built -is [datetime] -and ((Get-Date) - $_.Built).TotalDays -gt $StaleAppDays })
    $unknownUse = @(Get-SeenSuffixes 'net:?|')
    $inUse = @{}
    foreach ($m in @($eol | ForEach-Object { $_.Major } | Sort-Object -Unique)) { $inUse[$m] = @(Get-SeenSuffixes "net:$m|") }
    [pscustomobject]@{ All = $rt; Eol = $eol; Superseded = $superseded; Stale = $stale; Current = $current; EolInUse = $inUse; UnknownUse = $unknownUse }
}
$Items += @{ Id = 'DOTNET'; Name = '.NET runtimes supported and current'; Tier = { 2 }; DataDependent = $false; FixWhenInUse = $true
    Check = {
        $s = Get-DotNetState
        if ($s.All.Count -eq 0) { return @{ Compliant = $true; Evidence = 'No shared .NET (Core) runtime installed.' } }
        $fmt = { param($list) (@($list | ForEach-Object { "$($_.Kind) $($_.Version) $($_.Arch)" } | Sort-Object -Unique) -join ', ') }
        $ev = "Installed: $(& $fmt $s.All)."
        if ($s.Eol.Count) { $ev += " END OF LIFE: $(& $fmt $s.Eol) (support ended $(@($s.Eol | ForEach-Object { "$($_.Major).x $($_.EolDate)" } | Sort-Object -Unique) -join ', '))." }
        if ($s.Superseded.Count) { $ev += " Superseded patch levels still installed: $(& $fmt $s.Superseded)." }
        if ($s.Stale.Count) { $ev += " Likely outdated (binaries older than $StaleAppDays d): $(& $fmt $s.Stale)." }
        @{ Compliant = ($s.Eol.Count -eq 0 -and $s.Superseded.Count -eq 0 -and $s.Stale.Count -eq 0); Evidence = $ev }
    }
    Usage = {
        $s = Get-DotNetState
        $parts = @(); $any = $false
        foreach ($m in @($s.EolInUse.Keys | Sort-Object)) { $p = @($s.EolInUse[$m]); if ($p.Count) { $any = $true }; $parts += ".NET $m loaded by: $(Join-List $p -Empty 'nothing seen' -Take 8)" }
        if ($s.UnknownUse.Count) { $any = $true; $parts += "runtime version unknown for: $(Join-List $s.UnknownUse -Take 8) (blocks removal)" }
        $win = $Coverage.ModuleWindowDays
        $inUse = if ($s.Eol.Count -eq 0) { $false } else { Resolve-InUse ([int]$any) $win }
        @{ InUse = $inUse; Detail = "End-of-life runtimes in use (hourly runtime check, $($Coverage.Samples.ModuleSamples) checks, usable window $(Show-Reg $win) d): $(if ($parts) { $parts -join '; ' } else { 'no end-of-life runtime installed' }). An application that needs a removed runtime fails to start until it is updated or the runtime is reinstalled."; WindowDays = $win }
    }
    Fix = {
        $s = Get-DotNetState; $a = @()
        foreach ($r in @($s.Superseded)) { $a += (Uninstall-SoftwareEntry $r.Entry) }
        $win = $Coverage.ModuleWindowDays
        $dataOk = $script:ItemForce -or ($null -ne $win -and $win -ge $MinDataDays)
        foreach ($m in @($s.Eol | ForEach-Object { $_.Major } | Sort-Object -Unique)) {
            $users = @($s.EolInUse[$m]) + @($s.UnknownUse)
            if ($users.Count -gt 0 -and -not $script:ItemForce) { $a += "MANUAL: .NET $m is end-of-life but in use by $(Join-List $users -Take 6) - update that application first"; continue }
            if (-not $dataOk) { $a += "SKIPPED: .NET $m end-of-life - not enough runtime-usage data yet ($(Show-Reg $win) of $MinDataDays d)"; continue }
            foreach ($r in @($s.Eol | Where-Object { $_.Major -eq $m })) { $a += (Uninstall-SoftwareEntry $r.Entry) }
        }
        $wgKind = @{ runtime = 'Microsoft.DotNet.Runtime'; desktop = 'Microsoft.DotNet.DesktopRuntime'; aspnet = 'Microsoft.DotNet.AspNetCore'; hosting = 'Microsoft.DotNet.HostingBundle' }
        foreach ($r in @($s.Stale)) { $a += (Update-WithWinget "$($wgKind[$r.Kind]).$($r.Major)" ".NET $($r.Kind) $($r.Version) $($r.Arch)") }
        @{ Action = $(if ($a) { $a -join '; ' } else { 'nothing to change' }); Reboot = $false }
    }
}
function New-LegacyRuntimeItem {
    # VC++ 2005-2013 redistributables and SQL Native Client: unsupported runtimes that are only safe to remove when nothing loads them
    param([string]$Id, [string]$Name, [string]$Match, [scriptblock]$KeyOf, [string]$What, [string]$DsnMatch)
    @{ Id = $Id; Name = $Name; Tier = { 3 }; DataDependent = $true; Match = $Match; KeyOf = $KeyOf; What = $What; DsnMatch = $DsnMatch
       Check = {
           param($Item)
           $e = @(Find-Software -Match $Item.Match)
           if ($e.Count -eq 0) { return @{ Compliant = $true; Evidence = "No $($Item.What) installed." } }
           @{ Compliant = $false; Evidence = "Unsupported $($Item.What) installed: $((@($e | ForEach-Object { "$($_.Name) $($_.Version)" } | Sort-Object -Unique) -join '; '))" }
       }
       Usage = {
           param($Item)
           $e = @(Find-Software -Match $Item.Match)
           $keys = @($e | ForEach-Object { & $Item.KeyOf $_ } | Where-Object { $_ } | Sort-Object -Unique)
           $hits = @(); foreach ($k in $keys) { foreach ($p in @(Get-SeenSuffixes "mod:$k|")) { $hits += "$k`:$p" } }
           $dsn = @()
           if ($Item.DsnMatch) {
               foreach ($rk in 'HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources', 'HKLM:\SOFTWARE\WOW6432Node\ODBC\ODBC.INI\ODBC Data Sources') {
                   try { $pp = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop; foreach ($n in $pp.PSObject.Properties) { if ("$($n.Value)" -match $Item.DsnMatch) { $dsn += $n.Name } } } catch {}
               }
           }
           $win = $Coverage.ModuleWindowDays
           $inUse = if ($e.Count -eq 0) { $false } else { Resolve-InUse ($hits.Count + $dsn.Count) $win }
           @{ InUse = $inUse; Detail = "Processes seen with the runtime loaded (hourly check, usable window $(Show-Reg $win) d): $(Join-List $hits -Take 12).$(if ($Item.DsnMatch) { " System ODBC data sources that point at it: $(Join-List $dsn)." }) Caution: a program that is started less often than the audit window is not seen; removal is easy to undo by reinstalling the runtime."; WindowDays = $win }
       }
       Fix = {
           param($Item)
           $a = @()
           foreach ($x in @(Find-Software -Match $Item.Match)) { $a += (Uninstall-SoftwareEntry $x) }
           @{ Action = $(if ($a) { $a -join '; ' } else { 'nothing to change' }); Reboot = $false }
       }
    }
}
$Items += New-LegacyRuntimeItem -Id 'VCREDIST' -Name 'Unsupported Visual C++ redistributables (2005-2013) removed' -What 'Visual C++ redistributable' `
    -Match '^Microsoft Visual C\+\+ (2005|2008|2010|2012|2013)\b.*Redistributable' -KeyOf { param($e) if ($e.Name -match 'C\+\+ (20\d\d)') { "vc$($Matches[1])" } }
$Items += New-LegacyRuntimeItem -Id 'SQLNCLI' -Name 'Unsupported SQL Server Native Client removed' -What 'SQL Server Native Client' `
    -Match '^Microsoft SQL Server (2005|2008( R2)?|2012) Native Client' -KeyOf { param($e) 'sqlncli' } -DsnMatch 'Native Client'
$Items += New-LegacyRuntimeItem -Id 'ACCESSENGINE' -Name 'Unsupported Access Database Engine (2007 / 2010) removed' -What 'Access Database Engine' `
    -Match '^Microsoft (Office )?Access database engine (2007|2010)' -KeyOf { param($e) 'ace' } -DsnMatch 'Microsoft (Access|Excel) Driver'

# ---------------------------------------------------------------- applications from the catalogue
function Get-AppState {
    param($Cat)
    $entries = @(Find-Software -Match $Cat.Match -NotMatch "$($Cat.NotMatch)")
    $exeDate = $null; $exeCreated = $null
    foreach ($x in @($Cat.Exe)) {
        if (-not $x) { continue }
        $p = [Environment]::ExpandEnvironmentVariables($x)
        if ($p -match '%' -or -not (Test-Path -LiteralPath $p)) { continue }
        try { $fi = Get-Item -LiteralPath $p -ErrorAction Stop; if ($null -eq $exeDate -or $fi.LastWriteTime -gt $exeDate) { $exeDate = $fi.LastWriteTime; $exeCreated = $fi.CreationTime } } catch {}
    }
    $age = Get-DaysSince $exeDate
    $confirmed = ConvertFrom-StateTime "$(Get-State "Current_$($Cat.Id)")"      # winget recently said "no newer version"
    $confirmedOk = ($confirmed -is [datetime]) -and (((Get-Date) - $confirmed).TotalDays -lt 30) -and ($exeDate -is [datetime]) -and ($confirmed -gt $exeDate)
    $stale = ($Cat.MaxAge -gt 0) -and ($null -ne $age) -and ($age -gt $Cat.MaxAge) -and -not $confirmedOk
    # --- last use
    $procs = @($Cat.Procs | Where-Object { $_ })
    $running = @(); if ($procs.Count) { $running = @(Get-Process -Name $procs -ErrorAction SilentlyContinue) }
    $last = $null; $src = ''
    $consider = { param($t, $s) if ($t -is [datetime] -and ($null -eq $last -or $t -gt $last)) { Set-Variable -Name last -Value $t -Scope 1; Set-Variable -Name src -Value $s -Scope 1 } }
    if ($running.Count) { & $consider (Get-Date) 'running now' }
    foreach ($n in $procs) { & $consider (Get-SeenLast "proc:$("$n".ToLower())") 'usage sampler' }
    if ($procs.Count) { & $consider (Get-PrefetchTime $procs) 'Prefetch' }
    if ($Cat.UseFiles) { & $consider (Get-NewestFileTime $Cat.UseFiles) 'profile data' }
    if ($Cat.ModKey) { $seenAll = $Coverage.Samples.Seen; foreach ($k in @($seenAll.Keys | Where-Object { $_.StartsWith("mod:$($Cat.ModKey)|") })) { & $consider $seenAll[$k].Last "runtime loaded by $($k.Substring($k.IndexOf('|') + 1))" } }
    $installed = $exeCreated
    $newestCopy = $null
    if ($Cat.UserDirs) {
        foreach ($pr in @(Get-UserProfiles)) { foreach ($d in $Cat.UserDirs) {
            $ux = Join-Path (Join-Path $pr.Path $d) "$($Cat.UserExe)"
            if (Test-Path -LiteralPath $ux) { try { $ud = (Get-Item -LiteralPath $ux -ErrorAction Stop).LastWriteTime; if ($null -eq $newestCopy -or $ud -gt $newestCopy) { $newestCopy = $ud }; if ($null -eq $installed -or $ud -lt $installed) { $installed = $ud } } catch {} }
        } }
        # a per-user install only changes when its owner starts it (it updates itself on launch)
        & $consider $newestCopy 'per-user copy last updated'
    }
    foreach ($e in $entries) { if ($e.InstallDate -is [datetime] -and ($null -eq $installed -or $e.InstallDate -lt $installed)) { $installed = $e.InstallDate } }
    $sampleWin = $Coverage.SampleWindowDays
    $unused = $null; $idle = $null
    if ($last -is [datetime]) { $idle = [int]((Get-Date) - $last).TotalDays; $unused = ($idle -ge $UnusedAppDays) }
    elseif ($procs.Count -gt 0 -and $installed -is [datetime] -and ((Get-Date) - $installed).TotalDays -ge $UnusedAppDays) {
        # no trace of use at all: conclusive on a workstation (Prefetch records every start) or after a full sampling period
        # a runtime can also be loaded inside another program without its own process ever starting: that needs the hourly runtime check
        $modOk = (-not $Cat.ModKey) -or ($null -ne $Coverage.ModuleWindowDays -and $Coverage.ModuleWindowDays -ge $MinDataDays)
        if ($modOk -and ((Test-PrefetchActive) -or ($null -ne $sampleWin -and $sampleWin -ge $UnusedAppDays))) { $unused = $true }
    }
    # --- per-user copies that stopped updating
    $copies = @()
    if ($Cat.UserDirs) {
        foreach ($pr in @(Get-UserProfiles)) {
            foreach ($d in $Cat.UserDirs) {
                $dir = Join-Path $pr.Path $d; $exe = Join-Path $dir "$($Cat.UserExe)"
                if (-not (Test-Path -LiteralPath $exe)) { continue }
                $dt = $null; try { $dt = (Get-Item -LiteralPath $exe -ErrorAction Stop).LastWriteTime } catch {}
                $copies += [pscustomobject]@{ Profile = $pr.Name; Dir = $dir; Exe = $exe; Date = $dt; Stale = ($dt -is [datetime] -and ((Get-Date) - $dt).TotalDays -ge $UnusedAppDays) }
            }
        }
    }
    [pscustomobject]@{ Entries = $entries; ExeDate = $exeDate; AgeDays = $age; Stale = $stale; Running = ($running.Count -gt 0); LastUse = $last; LastUseSource = $src; IdleDays = $idle
                       Installed = $installed; Unused = $unused; Copies = $copies; StaleCopies = @($copies | Where-Object { $_.Stale }) }
}
function Get-AppIssues {
    param($Cat, $State)
    $i = @()
    if ($Cat.Policy -eq 'RemoveAlways' -and $State.Entries.Count) { $i += 'retired product, no supported version exists' }
    if ($State.Stale) { $i += "likely outdated (binary dated $(Format-Date $State.ExeDate), $([int]$State.AgeDays) d old; limit $($Cat.MaxAge) d)" }
    if ($Cat.Policy -eq 'RemoveIfUnused' -and $State.Unused -eq $true) { $i += "unused for $UnusedAppDays+ days ($(if ($State.LastUse) { "last use $(Format-Date $State.LastUse) via $($State.LastUseSource)" } else { "no trace of use since it was installed $(Format-Date $State.Installed)" }))" }
    if ($State.StaleCopies.Count -and $Cat.Policy -notin 'RemoveIfUnused', 'RemoveAlways') { $i += "outdated per-user install in profile(s): $((@($State.StaleCopies | ForEach-Object { $_.Profile } | Sort-Object -Unique) -join ', ')) (update it in that user's session)" }
    elseif ($State.StaleCopies.Count) { $i += "per-user copy not updated for $UnusedAppDays+ days in profile(s): $((@($State.StaleCopies | ForEach-Object { $_.Profile } | Sort-Object -Unique) -join ', '))" }
    if ($Cat.Policy -eq 'Bloat' -and $RemoveBloat -and $State.Entries.Count) { $i += 'OEM utility / trialware selected for removal (-RemoveBloat)' }
    $i
}
foreach ($cat in $AppCatalog) {
    $present = @(Find-Software -Match $cat.Match -NotMatch "$($cat.NotMatch)").Count -gt 0
    if (-not $present -and $cat.UserDirs) {
        foreach ($pr in @(Get-UserProfiles)) { foreach ($d in $cat.UserDirs) { if (Test-Path -LiteralPath (Join-Path (Join-Path $pr.Path $d) "$($cat.UserExe)")) { $present = $true } } }
    }
    if (-not $present) { continue }
    $Items += @{ Id = "APP-$($cat.Id)"; Name = "$($cat.Name) current and in use"; Cat = $cat; Tier = { 1 }; DataDependent = $false; FixWhenInUse = $true
        ReportOnly = ($cat.Policy -eq 'Report' -or ($cat.Policy -eq 'Bloat' -and -not $RemoveBloat))
        Check = {
            param($Item)
            $c = $Item.Cat; $s = Get-AppState $c; $issues = @(Get-AppIssues $c $s)
            $inst = if ($s.Entries.Count) { (@($s.Entries | ForEach-Object { "$($_.Name) $($_.Version)$(if ($_.Scope -eq 'User') { " [user $($_.User)]" })" } | Sort-Object -Unique) -join '; ') } else { 'no machine-wide install' }
            $ev = "Installed: $inst. Policy: $($c.Policy)."
            if ($s.ExeDate) { $ev += " Binary dated $(Format-Date $s.ExeDate)." }
            if ($s.Copies.Count) { $ev += " Per-user copies: $((@($s.Copies | ForEach-Object { "$($_.Profile) ($(Format-Date $_.Date))" }) -join ', '))." }
            if ($c.Note) { $ev += " Note: $($c.Note)." }
            if ($issues.Count) { $ev += " ISSUES: $($issues -join '; ')." }
            @{ Compliant = ($issues.Count -eq 0); Evidence = $ev }
        }
        Usage = {
            param($Item)
            $c = $Item.Cat; $s = Get-AppState $c
            $inUse = if ($null -eq $s.Unused) { $null } else { -not $s.Unused }
            $d = if ($s.LastUse) { "Last use $(Format-Date $s.LastUse) ($($s.IdleDays) d ago, source: $($s.LastUseSource))." }
                 elseif (-not @($c.Procs | Where-Object { $_ }).Count) { 'Use cannot be measured for this product (no user-facing process).' }
                 else { "No trace of use (Prefetch active: $(Test-PrefetchActive); sampler window $(Show-Reg $Coverage.SampleWindowDays) d). Installed $(Format-Date $s.Installed)." }
            @{ InUse = $inUse; Detail = "$d Watched processes: $(Join-List $c.Procs)."; WindowDays = $Coverage.SampleWindowDays }
        }
        Fix = {
            param($Item)
            $c = $Item.Cat; $s = Get-AppState $c; $a = @(); $removed = $false
            $wantRemove = ($c.Policy -eq 'RemoveAlways') -or ($c.Policy -eq 'Bloat' -and $RemoveBloat) -or ($c.Policy -eq 'RemoveIfUnused' -and $s.Unused -eq $true)
            if ($wantRemove -and $s.Entries.Count) {
                if ($c.Policy -eq 'RemoveIfUnused' -and -not ($RemoveUnusedApps -and $script:ItemTier -ge 2)) { $a += 'SKIPPED removal of the unused application: needs -RemoveUnusedApps and MaxTier 2 (or a plan entry)' }
                elseif ($s.Running) { $a += 'SKIPPED removal: the application is running right now' }
                else { foreach ($e in $s.Entries) { $a += (Uninstall-SoftwareEntry $e -SilentArgs "$($c.SilentArgs)" -UninstallIsSilent:([bool]$c.UninstallIsSilent)) }; $removed = $true }
            }
            if (-not $removed -and $s.Stale) {
                $r = Update-WithWinget "$($c.Winget)" $c.Name
                if ($r -like 'CURRENT:*') { Set-State "Current_$($c.Id)" ((Get-Date).ToString('s')) }
                $a += $r
            }
            foreach ($cp in @($s.StaleCopies)) {
                if ($OnlyUser -and -not (Test-NameMatch $cp.Profile $OnlyUser)) { continue }
                if ($c.Policy -notin 'RemoveIfUnused', 'RemoveAlways') { $a += "MANUAL: outdated per-user install in profile $($cp.Profile) - update it in that user's session"; continue }
                if (-not (Test-Path -LiteralPath $cp.Dir)) { continue }
                if (-not ($RemoveUnusedApps -and $script:ItemTier -ge 2)) { $a += "SKIPPED removal of the stale copy in profile $($cp.Profile): needs -RemoveUnusedApps and MaxTier 2 (or a plan entry)"; continue }
                $dirPrefix = $cp.Dir.TrimEnd('\') + '\'
                $busy = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $pp = ''; try { $pp = "$($_.Path)" } catch {}; $pp -and $pp.StartsWith($dirPrefix, [System.StringComparison]::OrdinalIgnoreCase) })
                if ($busy.Count) { $a += "SKIPPED: copy in profile $($cp.Profile) is running"; continue }
                $target = $cp.Dir
                $null = Invoke-Change "Remove stale per-user copy $target" { Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop }
                $a += "removed stale copy in profile $($cp.Profile)"
            }
            @{ Action = $(if ($a) { $a -join '; ' } else { 'nothing to change' }); Reboot = $false }
        }
    }
}

# ---------------------------------------------------------------- Teams classic (retired July 2025), Microsoft Store apps
function Get-TeamsClassicState {
    $msi = @(Find-Software -Match '^Teams Machine-Wide Installer')
    $dirs = @()
    foreach ($pr in @(Get-UserProfiles)) {
        $d = Join-Path $pr.Path 'AppData\Local\Microsoft\Teams'
        if ((Test-Path -LiteralPath (Join-Path $d 'Update.exe')) -or (Test-Path -LiteralPath (Join-Path $d 'current\Teams.exe')) -or (Test-Path -LiteralPath (Join-Path $d 'previous'))) { $dirs += [pscustomobject]@{ Profile = $pr.Name; ProfilePath = $pr.Path; Dir = $d } }
    }
    $running = @(Get-Process -Name 'Teams' -ErrorAction SilentlyContinue | Where-Object { $pp = ''; try { $pp = "$($_.Path)" } catch {}; $pp -match '\\AppData\\Local\\Microsoft\\Teams\\' })
    [pscustomobject]@{ Msi = $msi; Dirs = $dirs; Running = $running }
}
$Items += @{ Id = 'TEAMSCLASSIC'; Name = 'Teams classic leftovers removed'; Tier = { 1 }; DataDependent = $false
    Check = {
        $s = Get-TeamsClassicState
        @{ Compliant = ($s.Msi.Count -eq 0 -and $s.Dirs.Count -eq 0)
           Evidence = "Teams Machine-Wide Installer: $(if ($s.Msi.Count) { (@($s.Msi | ForEach-Object { $_.Version }) -join ',') } else { 'not installed' }); classic per-user installs in profiles: $(Join-List @($s.Dirs | ForEach-Object { $_.Profile })). Teams classic stopped working in July 2025; its bundled browser engine is what scanners flag. New Teams (MSTeams package) is not touched." }
    }
    Usage = {
        $s = Get-TeamsClassicState
        $seen = Get-SeenLast 'proc:teams-classic'
        $recent = ($seen -is [datetime]) -and (((Get-Date) - $seen).TotalDays -le $LookbackDays)
        @{ InUse = ($s.Running.Count -gt 0 -or $recent); Detail = "Classic Teams process running now: $($s.Running.Count -gt 0); last seen by the sampler: $(Format-Date $seen)."; WindowDays = $Coverage.SampleWindowDays }
    }
    Fix = {
        $s = Get-TeamsClassicState; $a = @()
        foreach ($e in $s.Msi) { $a += (Uninstall-SoftwareEntry $e) }
        foreach ($d in $s.Dirs) {
            if ($OnlyUser -and -not (Test-NameMatch $d.Profile $OnlyUser)) { continue }
            $dir = $d.Dir; $prof = $d.ProfilePath
            $null = Invoke-Change "Remove Teams classic from profile $($d.Profile)" {
                Get-Process -Name 'Teams' -ErrorAction SilentlyContinue | Where-Object { $pp = ''; try { $pp = "$($_.Path)" } catch {}; $pp -and $pp.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop
                foreach ($x in 'AppData\Roaming\Microsoft\Teams', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Microsoft Teams classic.lnk', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Microsoft Teams classic (work or school).lnk', 'Desktop\Microsoft Teams classic.lnk') {
                    $t = Join-Path $prof $x
                    if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue }
                }
            }
            $a += "profile $($d.Profile) cleaned"
        }
        $inst = Join-Path ${env:ProgramFiles(x86)} 'Teams Installer'
        if ($inst -and (Test-Path -LiteralPath $inst)) { $null = Invoke-Change "Remove $inst" { Remove-Item -LiteralPath $inst -Recurse -Force -ErrorAction SilentlyContinue }; $a += 'Teams Installer folder removed' }
        @{ Action = $(if ($a) { $a -join '; ' } else { 'nothing to change' }); Reboot = $false }
    }
}
if (-not $Role.IsServer) {
    $Items += @{ Id = 'STOREAPPS'; Name = 'Microsoft Store apps allowed to update'; Tier = { 2 }; DataDependent = $false
        Check = {
            $k = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore'
            $ad = Get-RegValue $k 'AutoDownload'
            @{ Compliant = ($ad -ne 2); Evidence = "Store policy AutoDownload=$(Show-Reg $ad) (2 = automatic app updates off). Built-in Store apps (Paint, HEIF/Raw/Web media extensions ...) only receive security fixes through Store updates." }
        }
        Usage = { @{ InUse = $false; Detail = 'Turning automatic Store updates back on does not change which apps are installed.'; WindowDays = $null } }
        Fix = {
            $a = @((Set-RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' 'AutoDownload' 4))
            $null = Invoke-Change 'Trigger a Microsoft Store update scan' {
                try { Get-CimInstance -Namespace 'root\cimv2\mdm\dmmap' -ClassName 'MDM_EnterpriseModernAppManagement_AppManagement01' -ErrorAction Stop | Invoke-CimMethod -MethodName UpdateScanMethod -ErrorAction Stop | Out-Null }
                catch { Write-Log "  Store update scan could not be triggered: $($_.Exception.Message)" 'DarkYellow' }
            }
            $a += 'Store update scan requested'
            @{ Action = ($a -join '; '); Reboot = $false }
        }
    }
}

# ---------------------------------------------------------------- 3DES cipher suites (Sweet32, CVE-2016-2183)
$Items += @{ Id = 'SWEET32'; Name = '3DES cipher suites disabled (Sweet32)'; DataDependent = $true
    Tier = { if ($Role.HasSQL -or $Role.HasIIS -or $Role.HasRDSHost -or $Role.HasExchange) { 3 } else { 2 } }
    Check = {
        $v = Get-RegValue "$SchannelKey\Ciphers\Triple DES 168" 'Enabled'
        $defaultOff = ($Role.Build -ge 20348)      # Windows 11 / Server 2022 and later no longer offer 3DES suites by default
        @{ Compliant = (($v -eq 0) -or ($null -eq $v -and $defaultOff)); Evidence = "Schannel cipher 'Triple DES 168' Enabled=$(Show-Reg $v); expected 0$(if ($null -eq $v) { if ($defaultOff) { ' (absent, and not offered by default on this build)' } else { ' (absent = 3DES suites are offered on this build)' } })" }
    }
    Usage = {
        $allHs = @(Get-HandshakesCached)
        $hs = @($allHs | Where-Object { $TripleDesSuites -contains $_.Cipher })
        $sampled = @(Get-SeenSuffixes '3des:')
        $win = if ($Coverage.SchannelLoggingOn) { Get-TlsWindowDays $allHs } else { $null }
        $targets = Format-Top ($hs | Where-Object { $_.Target } | Group-Object Target) 8
        @{ InUse = (Resolve-InUse ($hs.Count + $sampled.Count) $win)
           Detail = "Handshakes that negotiated a 3DES suite: $($hs.Count) of the newest $($allHs.Count) in the log (inbound $(@($hs | Where-Object { $_.Side -eq 'Inbound' }).Count), outbound to [$targets]); recorded by the sampler: $(Join-List $sampled -Take 8); usable window $(Show-Reg $win) d. Only very old clients and devices (XP-era, old copiers, old Java) still need 3DES."
           WindowDays = $win }
    }
    Fix = {
        $r = Set-RegDword "$SchannelKey\Ciphers\Triple DES 168" 'Enabled' 0
        $rb = ($r -notmatch '^\S+ already'); if ($rb) { $script:RebootRequired = $true }
        @{ Action = $r; Reboot = $rb }
    }
}

# ---------------------------------------------------------------- remote-access and RMM agents
$RemoteToolPattern = '^(Splashtop|TeamViewer|AnyDesk|LogMeIn|GoToMyPC|GoTo Resolve|GoToAssist|TightVNC|UltraVNC|RealVNC|VNC Server|VNC Connect|ScreenConnect|ConnectWise (Control|Automate)|LabTech|Atera|NinjaRMM|NinjaOne|Kaseya|N-able|SolarWinds (RMM|MSP|Take Control)|Take Control|Syncro|Action1|Pulseway|Zoho Assist|BeyondTrust|Bomgar|DWAgent|DWService|RustDesk|Radmin|Chrome Remote Desktop|Remote Utilities|Supremo|Ammyy|DameWare|ISL (Light|AlwaysOn)|Datto RMM|CentraStage|Level( Agent)?$|Axeda|SimpleHelp|FixMe\.IT|Parsec|NoMachine|MSP360 (Connect|RMM)|ManageEngine (Endpoint|Desktop) Central|Automox|Tactical RMM|MeshCentral|Mesh Agent)'
function Get-RemoteTools {
    $rows = @()
    foreach ($e in @(Find-Software -Match $RemoteToolPattern)) {
        $ok = $false
        foreach ($p in @($SanctionedRemoteTools)) { if ($p -and ($e.Name -like "*$p*" -or $e.Publisher -like "*$p*")) { $ok = $true } }
        $rows += [pscustomobject]@{ Entry = $e; Name = $e.Name; Version = $e.Version; Publisher = $e.Publisher; Installed = $e.InstallDate; Sanctioned = $ok }
    }
    $rows
}
$Items += @{ Id = 'REMOTETOOLS'; Name = 'Only sanctioned remote-access / RMM tools installed'; Tier = { 2 }; DataDependent = $false; FixWhenInUse = $true; ReportOnly = (-not $SanctionedRemoteTools)
    Check = {
        $t = @(Get-RemoteTools)
        if ($t.Count -eq 0) { return @{ Compliant = $true; Evidence = 'No remote-access or RMM tool found in the installed-software list.' } }
        $list = (@($t | ForEach-Object { "$($_.Name) $($_.Version) [$(if ($_.Publisher) { $_.Publisher } else { 'publisher unknown' }), installed $(Format-Date $_.Installed)]$(if ($SanctionedRemoteTools) { if ($_.Sanctioned) { ' = sanctioned' } else { ' = NOT SANCTIONED' } })" }) -join '; ')
        $bad = @($t | Where-Object { -not $_.Sanctioned })
        $hint = if (-not $SanctionedRemoteTools) { ' Set -SanctionedRemoteTools (e.g. the names of your own RMM and remote-control products) to have everything else flagged.' } else { '' }
        @{ Compliant = (-not $SanctionedRemoteTools -or $bad.Count -eq 0); Evidence = "Found: $list.$hint A product name cannot show whose account an agent reports to: two installs of the same product (yours and a client's or a former provider's) look identical here." }
    }
    Usage = { @{ InUse = $null; Detail = 'Remote sessions are not measured. Before removing a tool, confirm with the client that nobody (their staff, a software vendor, a former provider) still relies on it.'; WindowDays = $null } }
    Fix = {
        $bad = @(Get-RemoteTools | Where-Object { -not $_.Sanctioned })
        if (-not $RemoveRemoteTools) { return @{ Action = "MANUAL: not sanctioned: $(Join-List @($bad | ForEach-Object { $_.Name })) - confirm ownership, then remove by hand or re-run with -RemoveRemoteTools"; Reboot = $false; Skipped = $true } }
        $a = @(); foreach ($x in $bad) { $a += (Uninstall-SoftwareEntry $x.Entry) }
        @{ Action = $(if ($a) { $a -join '; ' } else { 'nothing to change' }); Reboot = $false }
    }
}

# ---------------------------------------------------------------- manual items: reported, never changed here
$Items += @{ Id = 'OSPATCH'; Name = 'Windows updates recent'; Tier = { 99 }; DataDependent = $false; Manual = $true
    ManualText = 'Windows updates are installed by the RMM patch policy - check why this device is behind (paused updates, pending reboot, failed installs, out-of-support build).'
    Check = {
        $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $ubr = Get-RegValue $cv 'UBR'; $dv = Get-RegValue $cv 'DisplayVersion'
        $last = $null
        try { foreach ($h in @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop)) { $d = $null; try { $d = [datetime]$h.InstalledOn } catch {}; if ($d -is [datetime] -and ($null -eq $last -or $d -gt $last)) { $last = $d } } } catch {}
        $days = Get-DaysSince $last
        $pending = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
        $paused = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime'
        $up = Get-DaysSince $Role.LastBoot
        $old = ($null -ne $days -and $days -gt $PatchAgeDays)
        $w10 = (-not $Role.IsServer -and $Role.Build -lt 22000)
        $ev = "Build $($Role.Build).$(Show-Reg $ubr) ($(Show-Reg $dv)); last update installed $(Format-Date $last)$(if ($null -ne $days) { " ($([int]$days) d ago, limit $PatchAgeDays)" }); pending reboot: $pending; uptime $(Show-Reg $up) d; updates paused until: $(if ($paused) { $paused } else { 'not paused' })$(if ($w10) { '; Windows 10 is out of support unless ESU is licensed' })"
        @{ Compliant = (-not $old -and -not $w10); Evidence = $ev }
    }
    Usage = { @{ InUse = $false; Detail = 'Operating-system vulnerabilities make up most scanner findings; they close with the monthly cumulative update.'; WindowDays = $null } }
}
$Items += @{ Id = 'FIRMWARE'; Name = 'BIOS / firmware reasonably recent'; Tier = { 99 }; DataDependent = $false; Manual = $true
    ManualText = 'Check the manufacturer for a newer BIOS. Dell: Dell Command | Update (dcu-cli /applyUpdates -updateType=bios); suspend BitLocker first.'
    Check = {
        $date = $null; $ver = ''; $vm = $false
        try { $b = Get-CimInstance Win32_BIOS -ErrorAction Stop; $ver = "$($b.SMBIOSBIOSVersion)"; if ($b.ReleaseDate -is [datetime]) { $date = $b.ReleaseDate } } catch {}
        $model = "$($cs.Manufacturer) $($cs.Model)".Trim()
        if ($model -match 'Virtual|VMware|KVM|Xen|QEMU|HVM|Parallels|Google Compute|Amazon EC2') { $vm = $true }
        $age = Get-DaysSince $date
        @{ Compliant = ($vm -or $null -eq $age -or $age -le 540); Evidence = "$model; BIOS $ver dated $(Format-Date $date)$(if ($null -ne $age) { " ($([int]$age) d old, limit 540)" })$(if ($vm) { ' - virtual machine, firmware belongs to the host' })" }
    }
    Usage = { @{ InUse = $false; Detail = 'Firmware also carries the CPU microcode that the SPECULATIVE item depends on.'; WindowDays = $null } }
}
$Items += @{ Id = 'EVENTLOGCRASHER'; Name = 'Event-Log-Crasher (unpatched DoS PoC)'; Tier = { 99 }; DataDependent = $false; ReportOnly = $true
    Check = { @{ Compliant = $false; Evidence = 'No Microsoft fix exists; scanners recommend a third-party micropatch. Report only - never changed by this script. Suppress in the scanner with reason "no vendor patch".' } }
    Usage = { @{ InUse = $false; Detail = 'Local/domain DoS of the Event Log service only.'; WindowDays = $null } }
}

# ---------------------------------------------------------------- main
if ($Mode -eq 'EnableAudit')  { Enable-AuditSources }
if ($Mode -eq 'DisableAudit') { Disable-AuditSources }

$Coverage = Get-AuditCoverage
Write-CoverageReport $Coverage

function Select-Result {
    # item scriptblocks may leak stray pipeline output; keep the last hashtable they produced
    param($Out)
    $h = @($Out | Where-Object { $_ -is [hashtable] })
    if ($h.Count -gt 0) { $h[-1] } else { $null }
}
$KnownIds = @($Items | ForEach-Object { $_.Id }) + @($AppCatalog | ForEach-Object { "APP-$($_.Id)" }) + @('STOREAPPS') | Select-Object -Unique
foreach ($pat in @($IncludeX) + @($(if ($PlanX) { $PlanX.Items }))) {
    if ($pat -and -not @($KnownIds | Where-Object { $_ -like $pat }).Count) { Write-Log "ERROR: unknown item '$pat'. Valid: $($KnownIds -join ', '); groups: $(@($ItemGroups.Keys | Sort-Object) -join ', ')" 'Red'; exit 2 }
}
foreach ($pat in $ExcludeX) { if (-not @($KnownIds | Where-Object { $_ -like $pat }).Count) { Write-Log "WARNING: unknown item '$pat' in -Exclude ignored" 'DarkYellow' } }
$usePlan = ($Mode -eq 'Remediate' -and $null -ne $PlanX)

$Results = New-Object System.Collections.Generic.List[object]
foreach ($it in $Items) {
    if ($IncludeX.Count -and -not (Test-NameMatch $it.Id $IncludeX)) { continue }
    if ($ExcludeX.Count -and (Test-NameMatch $it.Id $ExcludeX)) { continue }
    $tier = & $it.Tier
    $inPlan = ($usePlan -and $PlanX.Matched -and (Test-NameMatch $it.Id $PlanX.Items))
    $script:ItemForce = [bool]$Force -or ($inPlan -and (Test-NameMatch $it.Id $PlanX.Forced))
    $script:ItemTier  = $(if ($inPlan) { 3 } else { $MaxTier })
    Write-Log "--- [$($it.Id)] $($it.Name)  $(if ($tier -lt 99) { "(tier $tier)" } else { '(manual)' }) ---" 'White'
    $r = [ordered]@{ Host = $Role.Host; Role = $RoleText; Item = $it.Id; Name = $it.Name; Tier = $tier; Compliant = $null; Evidence = ''; InUse = $null; DataDays = $null
                     UsageDetail = ''; Action = 'none'; RebootRequired = $false; Error = ''; ReportOnly = [bool]$it.ReportOnly; Manual = [bool]$it.Manual; DataDependent = [bool]$it.DataDependent }
    try {
        $c = Select-Result (& $it.Check $it)
        if ($null -eq $c) { throw 'Check returned nothing' }
        $r.Compliant = [bool]$c.Compliant; $r.Evidence = "$($c.Evidence)"
        Write-Log ("  Compliant: {0}  | {1}" -f $(if ($it.ReportOnly) { 'info' } else { $r.Compliant }), $r.Evidence) $(if ($it.ReportOnly) { 'DarkGray' } elseif ($r.Compliant) { 'Green' } else { 'Red' })

        $u = Select-Result (& $it.Usage $it)
        if ($null -eq $u) { $u = @{ InUse = $null; Detail = ''; WindowDays = $null } }
        $r.InUse = $u.InUse; $r.UsageDetail = "$($u.Detail)"; $r.DataDays = $u.WindowDays
        $inUseText = if ($null -eq $u.InUse) { if ($it.DataDependent) { 'UNKNOWN (not enough data)' } else { 'n/a' } } elseif ($u.InUse) { 'YES' } else { 'no' }
        Write-Log ("  In use: {0}  | {1}" -f $inUseText, $u.Detail) $(if ($u.InUse -eq $true) { 'Yellow' } elseif ($null -eq $u.InUse -and $it.DataDependent) { 'DarkYellow' } else { 'Gray' })

        if ($Mode -eq 'Remediate' -and -not $r.Compliant -and -not $it.ReportOnly) {
            if ($usePlan -and -not $inPlan) { $r.Action = $(if ($PlanX.Matched) { 'SKIPPED: not in the plan entry for this device' } else { 'SKIPPED: the plan has no entry for this device' }) }
            elseif ($it.Manual) { $r.Action = "MANUAL: $($it.ManualText)" }
            elseif (-not $inPlan -and $tier -gt $MaxTier) { $r.Action = "SKIPPED: tier $tier > MaxTier $MaxTier" }
            elseif (-not $it.FixWhenInUse -and $u.InUse -eq $true -and -not $script:ItemForce) { $r.Action = 'SKIPPED: usage detected (force with -Force, or ITEM! in the plan)' }
            elseif (-not $it.FixWhenInUse -and $it.DataDependent -and $null -eq $u.InUse -and -not $script:ItemForce) { $r.Action = "SKIPPED: not enough audit data ($(if ($null -ne $u.WindowDays) { "$($u.WindowDays) of $MinDataDays days" } else { 'no data' })) - wait, lower -MinDataDays, or force" }
            else {
                $before = $script:RebootRequired
                $f = Select-Result (& $it.Fix $it)
                if ($null -eq $f) { throw 'Fix returned nothing' }
                $r.Action = $(if ($script:WhatIf) { "WHATIF: $($f.Action)" } else { "$($f.Action)" })
                $r.RebootRequired = [bool]($f.Reboot -or ($script:RebootRequired -and -not $before))
                if (-not $script:WhatIf -and -not $f.Skipped) {
                    $c2 = Select-Result (& $it.Check $it)
                    if ($c2) { $r.Compliant = [bool]$c2.Compliant; $r.Evidence = "$($c2.Evidence)" }
                }
            }
            Write-Log "  Action: $($r.Action)" 'Cyan'
        }
    } catch {
        $r.Error = "$($_.Exception.Message)"; Write-Log "  ERROR: $($r.Error) (line $($_.InvocationInfo.ScriptLineNumber))" 'Red'
    }
    $Results.Add([pscustomobject]$r)
}
if ($Results.Count -eq 0) { Write-Log 'ERROR: no items selected (check -Include / -Exclude)' 'Red'; exit 2 }

# ---------------------------------------------------------------- report files
$csv  = Join-Path $ReportPath "Hardening_$($Role.Host)_$Stamp.csv"
$json = Join-Path $ReportPath "Hardening_$($Role.Host)_$Stamp.json"
try {
    $Results | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    $roleOut = [ordered]@{}; foreach ($k in $Role.Keys) { $roleOut[$k] = $(if ($Role[$k] -is [datetime]) { $Role[$k].ToString('s') } else { $Role[$k] }) }
    $covOut = [ordered]@{}
    foreach ($p in $Coverage.PSObject.Properties) {
        if ($p.Name -eq 'Samples') { $covOut[$p.Name] = [ordered]@{ Count = $p.Value.Count; ModuleSamples = $p.Value.ModuleSamples; Days = $p.Value.Days; WindowDays = $p.Value.WindowDays; File = $p.Value.File } }
        elseif ($p.Value -is [datetime]) { $covOut[$p.Name] = $p.Value.ToString('s') }
        else { $covOut[$p.Name] = $p.Value }
    }
    $unqOut = @(); if ($script:UnquotedRows) { $unqOut = @($script:UnquotedRows | Select-Object Service, DisplayName, StartType, Status, ImagePath, NewImagePath, Note) }
    $swOut = @(Get-InstalledSoftware | Where-Object { -not $_.SystemComponent } | Select-Object Name, Version, Publisher, Scope, User, @{ n = 'InstallDate'; e = { if ($_.InstallDate -is [datetime]) { $_.InstallDate.ToString('yyyy-MM-dd') } else { '' } } })
    [pscustomobject]@{ Host = $roleOut; Mode = $Mode; WhatIf = $script:WhatIf; MaxTier = $MaxTier; LookbackDays = $LookbackDays; MinDataDays = $MinDataDays
                       Generated = (Get-Date).ToString('s'); RebootRequired = $script:RebootRequired; Coverage = $covOut; Results = $Results
                       UnquotedServicePaths = $unqOut; InstalledSoftware = $swOut } |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $json -Encoding UTF8 -ErrorAction Stop
} catch { Write-Log "Could not write report files: $($_.Exception.Message)" 'DarkYellow' }
# keep the report folder small: this script's own reports older than 400 days are deleted
try { Get-ChildItem -LiteralPath $ReportPath -Filter 'Hardening_*' -File -ErrorAction Stop | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-400) } | Remove-Item -Force -ErrorAction SilentlyContinue } catch {}

# ---------------------------------------------------------------- console table + machine-readable summary
Write-Host ''
$cols = @('Item', @{ n = 'Tier'; e = { if ($_.Tier -ge 99) { '-' } else { $_.Tier } } },
    @{ n = 'Compliant'; e = { if ($_.ReportOnly) { 'info' } else { $_.Compliant } } },
    @{ n = 'InUse'; e = { if ($null -eq $_.InUse) { if ($_.DataDependent) { 'NO DATA' } else { '?' } } elseif ($_.InUse) { 'YES' } else { 'no' } } },
    @{ n = 'Data(d)'; e = { if ($null -eq $_.DataDays) { '-' } else { [string][math]::Round([double]$_.DataDays, 1) } } })
if ($Mode -eq 'Remediate') { $cols += @{ n = 'Action'; e = { if ($_.Action.Length -gt 70) { $_.Action.Substring(0, 67) + '...' } else { $_.Action } } } }
else { $cols += @{ n = 'Evidence'; e = { if ($_.Evidence.Length -gt 80) { $_.Evidence.Substring(0, 77) + '...' } else { $_.Evidence } } } }
$Results | Select-Object $cols | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

$open    = @($Results | Where-Object { -not $_.Compliant -and -not $_.ReportOnly })
$failing = @($open | Where-Object { -not $_.Manual } | ForEach-Object { $_.Item })
$manual  = @($open | Where-Object { $_.Manual } | ForEach-Object { $_.Item })
$inUse   = @($open | Where-Object { $_.InUse -eq $true } | ForEach-Object { $_.Item })
$noData  = @($open | Where-Object { $_.DataDependent -and $null -eq $_.InUse } | ForEach-Object { $_.Item })
$fixed   = @($Results | Where-Object { $_.Action -notmatch '^(none|SKIPPED|WHATIF|MANUAL)' -and $_.Compliant } | ForEach-Object { $_.Item })
$errors  = @($Results | Where-Object { $_.Error } | ForEach-Object { $_.Item })
$modeTag = if ($script:WhatIf) { "$Mode-WhatIf" } else { $Mode }
$summary = "SUMMARY|host=$($Role.Host)|role=$RoleText|mode=$modeTag|noncompliant=$($failing -join ',')|manual=$($manual -join ',')|inuse=$($inUse -join ',')|nodata=$($noData -join ',')|remediated=$($fixed -join ',')|errors=$($errors -join ',')|reboot=$([int]$script:RebootRequired)|run=$Stamp"

Write-Host '<-Start Result->'
Write-Host "STATUS=$modeTag`: $($failing.Count) open [$(Join-List $failing)], $($manual.Count) manual [$(Join-List $manual)], $($inUse.Count) in use [$(Join-List $inUse)], $($noData.Count) without data [$(Join-List $noData)], $($fixed.Count) remediated, $($errors.Count) errors, reboot=$([int]$script:RebootRequired)"
foreach ($x in @($open | Where-Object { $_.InUse -eq $true }))  { Write-Host "INUSE: $($x.Item) = $($x.UsageDetail)" }
foreach ($x in @($open | Where-Object { $_.DataDependent -and $null -eq $_.InUse })) { Write-Host "NODATA: $($x.Item) = $($x.UsageDetail)" }
foreach ($x in @($Results | Where-Object { $_.Error })) { Write-Host "ERROR: $($x.Item) = $($x.Error)" }
Write-Host '<-End Result->'
# one line per item for ConvertFrom-HardeningOutput.ps1:  ##HRD|2|host|role|mode|item|tier|state|inuse|datadays|action|evidence|usage
$flat = { param($t, $max) $s = ("$t" -replace '[\r\n|]+', ' ').Trim(); if ($s.Length -gt $max) { $s.Substring(0, $max - 3) + '...' } else { $s } }
foreach ($x in $Results) {
    $state = if ($x.Error) { 'ERROR' } elseif ($x.ReportOnly) { 'INFO' } elseif ($x.Compliant) { 'OK' } elseif ($x.Manual) { 'MANUAL' } else { 'OPEN' }
    $iu = if ($null -eq $x.InUse) { if ($x.DataDependent) { 'NODATA' } else { 'NA' } } elseif ($x.InUse) { 'YES' } else { 'NO' }
    Write-Host ("##HRD|2|{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}" -f $Role.Host, $RoleText, $modeTag, $x.Item, $x.Tier, $state, $iu, $(if ($null -eq $x.DataDays) { '' } else { $x.DataDays }), (& $flat $x.Action 300), (& $flat $x.Evidence 600), (& $flat $x.UsageDetail 500))
}
Write-Host $summary
if ($UsageToStdErr) {
    foreach ($x in @($open | Where-Object { $_.InUse -eq $true })) { [Console]::Error.WriteLine("INUSE: $($Role.Host) $($x.Item) = $($x.UsageDetail)") }
    foreach ($x in @($open | Where-Object { $_.DataDependent -and $null -eq $_.InUse })) { [Console]::Error.WriteLine("NODATA: $($Role.Host) $($x.Item) = $($x.UsageDetail)") }
}

# --- state for the next run / RMM custom fields
foreach ($kv in @{ LastRun = (Get-Date).ToString('s'); LastMode = $modeTag; NonCompliant = ($failing -join ','); Manual = ($manual -join ','); InUse = ($inUse -join ','); NoData = ($noData -join ',')
                   Remediated = ($fixed -join ','); RebootRequired = [int]$script:RebootRequired; Summary = $summary }.GetEnumerator()) { Set-State $kv.Key $kv.Value }

# --- RMM custom fields (HKLM\SOFTWARE\CentraStage\CustomN, REG_SZ, max 255 chars; both registry views because the agent may be 32-bit)
if ($DattoUdf -gt 0) {
    $u1 = if ($failing -or $manual) { "open=$(Join-List $failing)|manual=$(Join-List $manual)" } else { 'COMPLIANT' }
    $u2 = if ($inUse -or $noData) { "inuse=$(Join-List $inUse)|nodata=$(Join-List $noData)" } else { 'none' }
    $u3 = "reboot=$([int]$script:RebootRequired)|$modeTag|$(Get-Date -Format 'yyyy-MM-dd HH:mm')|tlsdata=$(Show-Reg $Coverage.SchannelWindowDays)d|samples=$(Show-Reg $Coverage.SampleWindowDays)d"
    $udfKeys = @('HKLM:\SOFTWARE\CentraStage'); if ($Role.Is64Bit) { $udfKeys += 'HKLM:\SOFTWARE\WOW6432Node\CentraStage' }
    foreach ($ck in $udfKeys) {
        try {
            if (-not (Test-Path -LiteralPath $ck)) { New-Item -Path $ck -Force -ErrorAction Stop | Out-Null }
            Set-ItemProperty -LiteralPath $ck -Name "Custom$DattoUdf"        -Value $u1.Substring(0, [Math]::Min(255, $u1.Length)) -Type String -ErrorAction Stop
            Set-ItemProperty -LiteralPath $ck -Name "Custom$($DattoUdf + 1)" -Value $u2.Substring(0, [Math]::Min(255, $u2.Length)) -Type String -ErrorAction Stop
            Set-ItemProperty -LiteralPath $ck -Name "Custom$($DattoUdf + 2)" -Value $u3.Substring(0, [Math]::Min(255, $u3.Length)) -Type String -ErrorAction Stop
        } catch { Write-Log "Could not write RMM custom fields under $ck : $($_.Exception.Message)" 'DarkYellow' }
    }
    Write-Log "RMM custom fields $DattoUdf-$($DattoUdf + 2) updated" 'White'
}

# --- central collection
if ($CollectTo) {
    try {
        $dest = Join-Path (Join-Path $CollectTo $Role.Domain) $Role.Host
        New-Item -Path $dest -ItemType Directory -Force -ErrorAction Stop | Out-Null
        Copy-Item -LiteralPath $csv, $json -Destination $dest -Force -ErrorAction Stop
        Write-Log "Copied report to $dest" 'White'
    } catch { Write-Log "Collection to $CollectTo failed: $($_.Exception.Message)" 'DarkYellow' }
}

if ($script:RebootRequired -and -not $script:WhatIf) { Write-Log 'REBOOT REQUIRED for one or more changes to take effect.' 'Yellow' }
Write-Log "Report: $csv" 'White'
Write-Log "Detail: $json" 'White'
Write-Log "Log:    $($script:LogFile)" 'White'
if ($errors.Count -gt 0) { exit 2 }
if ($script:RebootRequired -and -not $script:WhatIf -and ($Mode -eq 'Remediate' -or ($StrictExit -and $Mode -in 'EnableAudit', 'DisableAudit'))) { exit 3010 }
$attemptFailed = @($Results | Where-Object { -not $_.Compliant -and -not $_.ReportOnly -and $_.Action -notmatch '^(none|SKIPPED|WHATIF|MANUAL)' })
if (-not $script:WhatIf -and (($StrictExit -and $failing.Count -gt 0) -or ($Mode -eq 'Remediate' -and $attemptFailed.Count -gt 0))) { exit 1 }
exit 0
