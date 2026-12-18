#Requires -Version 7.0
<#
    Runs Invoke-EndpointHardening.ps1 against a fake Windows (in-memory registry, files, services, events) and checks
    the outcome of each scenario. Needs PowerShell 7 on any OS; nothing on the machine is changed.
        pwsh ./tests/Invoke-SmokeTests.ps1
#>
param([string]$Script = (Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-EndpointHardening.ps1'))
$here = $PSScriptRoot
$work = Join-Path ([System.IO.Path]::GetTempPath()) "eh-tests-$PID"
$auditData = '$n=Get-Date; $global:Events += [pscustomobject]@{ LogName="System"; ProviderName="Schannel"; Id=36880; TimeCreated=$n.AddDays(-25); Message="An TLS client handshake completed successfully.`r`n Protocol version: TLS 1.2`r`n Target name: example.org"; Properties=@() }; Set-FakeReg "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" "EventLogging" 7; Set-FakeReg "HKLM:\SOFTWARE\EndpointHardening" "Smb1AuditOn" $n.AddDays(-25).ToString("s") "String"; $global:Smb.Server.AuditSmb1Access=$true'
function New-UsageState { param([string]$Dir, [string]$HostName = 'WS01', [hashtable]$Seen = @{})
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $f = (Get-Date).AddDays(-30).ToString('yyyyMMddHHmmss'); $l = (Get-Date).ToString('yyyyMMddHHmmss'); $s = @{}
    foreach ($k in $Seen.Keys) { $s[$k] = @{ F = $f; L = $l; N = $Seen[$k] } }
    @{ Version = 2; First = $f; Last = $l; Samples = 2880; ModuleSamples = 720; TlsFirst = $f; NtlmFirst = $f; EventMark = $l; Seen = $s } | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath (Join-Path $Dir "UsageState_$HostName.json") }
$script:fail = 0; $script:n = 0
function Test-Run { param([string]$Name, [string]$ArgLine, [string]$Extra = '', [hashtable]$Seen, [string]$HostName = 'WS01', [string[]]$Expect, [string[]]$Reject, [int]$ExitCode = 0)
    $script:n++; $dir = Join-Path $work "t$($script:n)"
    if ($Seen) { New-UsageState -Dir $dir -HostName $HostName -Seen $Seen }
    $out = (& pwsh -NoProfile -File (Join-Path $here 'run.ps1') -Script $Script -Scenario (Join-Path $here 'scenario-workstation.ps1') -Extra $Extra -ArgLine $ArgLine -ReportDir $dir -ShowCalls 2>&1 | Out-String)
    $problems = @()
    if ($out -notmatch "EXITCODE=$ExitCode\b") { $problems += "exit code is not $ExitCode" }
    if ($out -notmatch 'ERROR_RECORDS=0') { $problems += 'error records were written' }
    foreach ($e in $Expect) { if ($out -notmatch $e) { $problems += "missing: $e" } }
    foreach ($r in $Reject) { if ($out -match $r) { $problems += "unexpected: $r" } }
    if ($problems) { $script:fail++; Write-Host "FAIL  $Name`n      $($problems -join "`n      ")" -ForegroundColor Red } else { Write-Host "ok    $Name" -ForegroundColor Green } }

Test-Run 'audit, no data'                 '-Mode Audit' -Expect 'STATUS=Audit: \d+ open', 'NODATA: TLS10', '\[ACCESSENGINE\]', '\[REMOTETOOLS\]', 'Compliant: info  \| Found: .*Splashtop Streamer', '\[APP-EDGE\]', '##HRD\|2\|WS01\|Workstation\|Audit\|LLMNR\|1\|OPEN' -Reject '^(RUN|FILE DEL|SVC|FEATURE)'
Test-Run 'audit writes nothing but state' '-Mode Audit' -Expect 'REGISTRY_CHANGED_OUTSIDE_STATE=False'
Test-Run 'enable audit'                   '-Mode EnableAudit -AuditDays 30' -Expect 'TASK REGISTER Endpoint Hardening Usage Sampler', 'EventLogging=7', 'AuditUntil'
Test-Run 'sampler'                        '-Mode Sample -SampleMinutes 60' -Extra ". '$here/extra-processes.ps1'" -Expect 'REGISTRY_CHANGED_OUTSIDE_STATE=False'
Test-Run 'whatif changes nothing'         '-Mode Remediate -MaxTier 3 -RemoveUnusedApps -WhatIf' -Extra $auditData -Seen @{} -Expect 'REGISTRY_CHANGED_OUTSIDE_STATE=False', 'WHATIF: would uninstall Google Chrome' -Reject '(?m)^(RUN|FILE DEL|SVC|FEATURE OFF|CIM|SMBSRV Require)'
Test-Run 'remediate tier 1, no data'      '-Mode Remediate' -ExitCode 3010 -Expect 'SKIPPED: tier 2 > MaxTier 1', 'EnableMulticast set to 0', 'BADSVC quoted' -Reject 'TLS 1\.0.*set to 0', 'RUN .*chrome.*uninstall'
Test-Run 'remediate tier 3 with data'     '-Mode Remediate -MaxTier 3 -RemoveUnusedApps' -Extra $auditData -Seen @{} -ExitCode 3010 -Expect 'RUN .*setup\.exe --uninstall --system-level --force-uninstall', 'RUN .*msiexec\.exe /x \{DDDDDDDD', 'FILE DEL C:\\Users\\oldadmin\\AppData\\Roaming\\Zoom\\bin', 'winget\.exe upgrade --id Mozilla\.Firefox' -Reject 'FILE DEL C:\\Users\\oldadmin\\AppData\\Roaming\\Zoom\r?\n'
Test-Run 'usage blocks removal'           '-Mode Remediate -MaxTier 3 -RemoveUnusedApps' -Extra $auditData -Seen @{ 'net:6|legacyapp.exe' = 50; 'mod:vc2013|oldtool.exe' = 9; 'tcp139:10.0.0.9' = 3; 'proc:chrome' = 40; 'proc:teams-classic' = 2 } -ExitCode 3010 -Expect 'MANUAL: \.NET 6 is end-of-life but in use by legacyapp\.exe', 'winget\.exe upgrade --id Google\.Chrome' -Reject 'RUN .*dotnet-runtime-6', 'RUN .*vcredist', 'RUN .*chrome.*uninstall', 'FILE DEL C:\\Users\\oldadmin\\AppData\\Local\\Microsoft\\Teams', 'CIM SetTcpipNetbios'
Test-Run 'unused Java / Python / Access engine removed' '-Mode Remediate -MaxTier 3 -RemoveUnusedApps -Include APP-JAVA,APP-PYTHON,ACCESSENGINE' -Extra $auditData -Seen @{} -Expect 'RUN .*msiexec\.exe /x \{EEEEEEEE-0000-0000-0000-000000000002\}', 'RUN .*python-3\.11\.4-amd64\.exe /uninstall /quiet', 'RUN .*msiexec\.exe /x \{90140000'
Test-Run 'loaded runtimes are kept'       '-Mode Remediate -MaxTier 3 -RemoveUnusedApps -Include APP-JAVA,APP-PYTHON,ACCESSENGINE' -Extra $auditData -Seen @{ 'mod:jvm|vendorapp.exe' = 20; 'mod:python|tool.exe' = 5; 'mod:ace|lobapp.exe' = 30 } -Expect 'SKIPPED: usage detected' -Reject '(?m)^RUN '
Test-Run 'remote tools: flag unsanctioned' '-Mode Remediate -MaxTier 2 -Include REMOTETOOLS -SanctionedRemoteTools Splashtop,Datto' -Expect 'ScreenConnect Client .* = NOT SANCTIONED', 'Splashtop Streamer .* = sanctioned', 'MANUAL: not sanctioned: ScreenConnect' -Reject '(?m)^RUN '
Test-Run 'remote tools: remove unsanctioned' '-Mode Remediate -MaxTier 2 -Include REMOTETOOLS -SanctionedRemoteTools Splashtop,Datto -RemoveRemoteTools' -Expect 'RUN .*msiexec\.exe /x \{ABABABAB-0000-0000-0000-000000000002\}' -Reject 'msiexec\.exe /x \{ABABABAB-0000-0000-0000-000000000001\}'
$oldUserApp = $auditData + '; Add-FakeFile "C:\Users\alice\AppData\Local\Programs\WinSCP\WinSCP.exe" -Written $n.AddDays(-900); Add-FakeFile "C:\Users\alice\AppData\Local\Programs\WinSCP\unins000.exe"'
Test-Run 'unused per-user install: kept without switch' '-Mode Remediate -MaxTier 2 -Include APP-WINSCP' -Extra $oldUserApp -Seen @{} -Expect 'unused for 180\+ days', 'SKIPPED removal of the unused application' -Reject '(?m)^(RUN|FILE DEL)'
Test-Run 'unused per-user install: removed with switch' '-Mode Remediate -MaxTier 2 -Include APP-WINSCP -RemoveUnusedApps' -Extra $oldUserApp -Seen @{} -Expect 'RUN .*WinSCP\\unins000\.exe /VERYSILENT', 'FILE DEL C:\\Users\\alice\\AppData\\Local\\Programs\\WinSCP'
Test-Run 'SMB signing waits for audit data' '-Mode Remediate -Include SMBSIGNING' -Expect 'SKIPPED: not enough audit data' -Reject 'SMBCLI RequireSecuritySignature'
$shortLog = '$n=Get-Date; $global:Events = @($global:Events | Where-Object { $_.LogName -ne "Security" }); $global:Events += [pscustomobject]@{ LogName="Security"; Id=4624; TimeCreated=$n.AddHours(-6); NtlmV1=$false; Message=""; Properties=@() }; $global:Events += [pscustomobject]@{ LogName="System"; ProviderName="Schannel"; Id=36880; TimeCreated=$n.AddHours(-20); Message="An TLS client handshake completed successfully.`r`n Protocol version: TLS 1.3"; Properties=@() }; Set-FakeReg "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL" "EventLogging" 7'
Test-Run 'short event logs: sampler record carries the window' '-Mode Remediate -MaxTier 2 -Include TLS10,NTLMV1' -Extra $shortLog -Seen @{} -ExitCode 3010 -Expect 'LmCompatibilityLevel set to 5', 'TLS 1\.0\\Server\\Enabled=0', 'sampler event record: TLS handshakes 30 d, NTLMv1 logons 30 d'
Test-Run 'short event logs: sampler-recorded use blocks' '-Mode Remediate -MaxTier 2 -Include TLS10,NTLMV1' -Extra $shortLog -Seen @{ 'tlsold:TLS 1.0|Inbound|' = 4; 'ntlmv1:CORP\olduser|OLDPC/10.0.0.50' = 9 } -Expect 'recorded by the sampler: Inbound\|', 'Recorded by the sampler: CORP\\olduser\|OLDPC/10\.0\.0\.50' -Reject 'LmCompatibilityLevel set to 5', 'Server\\Enabled=0'
Test-Run 'plan: additive, minus, forced'  "-Mode Remediate -Plan '*=PROTOCOLS,REGISTRY;WS*=-TLS10,-TLS11,NBTNS!;WS01=-REGISTRY,WDIGEST;SRV*=NONE'" -Extra $auditData -Seen @{ 'tcp139:10.0.0.9' = 3 } -ExitCode 3010 -Expect 'CIM SetTcpipNetbios', 'UseLogonCredential set to 0' -Reject 'BADSVC quoted', 'Enabled set to 0'
Test-Run 'plan without entry = audit'     "-Mode Remediate -Plan 'SRV*=NTLMV1'" -Expect 'the plan has no entry for this device', 'REGISTRY_CHANGED_OUTSIDE_STATE=False'
Test-Run 'OnlyDevice miss'                '-OnlyDevice PC*,SRV01' -Expect 'SKIPPED\|host=WS01\|reason=not listed in OnlyDevice'
Test-Run 'SkipDevice hit'                 '-Mode Remediate -SkipDevice WS*' -Expect 'SKIPPED\|host=WS01\|reason=listed in SkipDevice', 'REGISTRY_CHANGED_OUTSIDE_STATE=False'
# exit 1 here: the fake winget does not change file dates, so the updated app still looks outdated on the re-check
Test-Run 'OnlyUser limits profile work'   '-Mode Remediate -MaxTier 3 -RemoveUnusedApps -OnlyUser alice -Include APPS' -Extra $auditData -Seen @{} -ExitCode 1 -Expect 'Google Chrome 130.0.1 removed' -Reject 'FILE DEL C:\\Users\\oldadmin'
Test-Run 'unknown item rejected'          '-Include LLMNR,BOGUS' -ExitCode 2 -Expect "unknown item 'BOGUS'"
Test-Run 'bad plan rejected'              "-Mode Remediate -Plan 'garbage'" -ExitCode 2 -Expect 'not in the form HOST=ITEM'
Test-Run 'server: audit'                  '-Mode Audit' -Extra ". '$here/extra-server.ps1'" -Seen @{} -HostName 'DC01' -Expect 'Role: Domain Controller', 'Server feature PowerShell-V2 state: Installed', 'virtual machine' -Reject '\[STOREAPPS\]'
Test-Run 'server: SMB1 + PS2 removal'     '-Mode Remediate -MaxTier 3 -Include PS2,SMB1CLIENT,SMB1SERVER,SPECULATIVE -Force' -Extra ". '$here/extra-server.ps1'" -Seen @{} -HostName 'DC01' -ExitCode 3010 -Expect 'WINFEATURE OFF PowerShell-V2', 'WINFEATURE OFF FS-SMB1', 'mrxsmb10\\Start=4', 'MinVmVersionForCpuBasedMitigations=1\.0'
$tdes = $auditData + '; $global:Events += [pscustomobject]@{ LogName="System"; ProviderName="Schannel"; Id=36880; TimeCreated=$n.AddDays(-3); Message="An TLS server handshake completed successfully.`r`n Protocol version: TLS 1.0`r`n CipherSuite: 0xA"; Properties=@() }'
Test-Run 'server: 3DES in use is kept'    '-Mode Remediate -MaxTier 3 -Include SWEET32' -Extra (". '$here/extra-server.ps1'; " + $tdes) -Seen @{} -HostName 'DC01' -Expect 'negotiated a 3DES suite: 1 of the newest 2', 'SKIPPED: usage detected' -Reject 'Triple DES 168\\Enabled=0'
Test-Run 'server: 3DES unused is disabled' '-Mode Remediate -MaxTier 3 -Include SWEET32' -Extra (". '$here/extra-server.ps1'; " + $auditData) -Seen @{} -HostName 'DC01' -ExitCode 3010 -Expect 'Triple DES 168\\Enabled=0'
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "`n$($script:n - $script:fail) of $($script:n) scenarios passed."
exit $script:fail
