# Fake Windows for running Invoke-EndpointHardening.ps1 under PowerShell 7 on Linux. Test use only.
$global:Reg = @{}        # KEY (upper) -> @{ Name = original; Values = [ordered]@{ name = @{ V; K } } }
$global:Files = @{}      # PATH (upper, backslashes) -> @{ Path; LastWriteTime; CreationTime; IsDir }
$global:Procs = @()      # @{ ProcessName; Id; Path; Modules }
$global:Services = @()   # @{ Name; DisplayName; Status; StartType }
$global:Events = @()     # @{ LogName; Id; ProviderName; TimeCreated; Message; Properties; Xml }
$global:Tasks = @{}
$global:Features = @{}   # optional feature name -> state
$global:Calls = New-Object System.Collections.Generic.List[string]
$global:Smb = @{ Server = @{ RequireSecuritySignature = $false; EnableSecuritySignature = $false; EnableSMB1Protocol = $false; AuditSmb1Access = $false }; Client = @{ RequireSecuritySignature = $false; EnableSecuritySignature = $true } }
$global:Cim = @{}        # class -> objects
$global:Tasklist = @{}   # module pattern -> csv lines
$global:SmbSessions = @(); $global:SmbConnections = @(); $global:SmbShares = @(); $global:NetAdapters = @(); $global:Tcp = @(); $global:Nbtstat = @()

function global:ConvertTo-RegKey { param([string]$p)
    $x = $p -replace '^Microsoft\.PowerShell\.Core\\Registry::', '' -replace '^Registry::', '' -replace '/', '\'
    $x = $x -replace '^HKLM:\\?', 'HKEY_LOCAL_MACHINE\' -replace '^HKCU:\\?', 'HKEY_CURRENT_USER\'
    $x.TrimEnd('\').ToUpper() }
function global:Test-IsReg { param([string]$p) $p -match '^(HKLM:|HKCU:|Registry::|Microsoft\.PowerShell\.Core\\Registry::|HKEY_)' }
function global:Test-IsWinPath { param([string]$p) $p -match '^[A-Za-z]:[\\/]' }
function global:ConvertTo-FileKey { param([string]$p) ($p -replace '/', '\').TrimEnd('\').ToUpper() }
function global:Fail { param([string]$m) if ($global:MockEA -eq 'Stop') { throw $m } }
function global:Set-FakeReg { param([string]$Key, [string]$Name, $Value, [string]$Kind = 'DWord')
    $k = ConvertTo-RegKey $Key
    # create parents
    $parts = $k -split '\\'; for ($i = 1; $i -le $parts.Count; $i++) { $pk = ($parts[0..($i - 1)] -join '\'); if (-not $global:Reg.ContainsKey($pk)) { $global:Reg[$pk] = @{ Name = $pk; Values = [ordered]@{} } } }
    if ($Name) { $global:Reg[$k].Values[$Name] = @{ V = $Value; K = $Kind } } }
function global:Add-FakeFile { param([string]$Path, [datetime]$Written = (Get-Date), [datetime]$Created = (Get-Date), [switch]$Dir)
    $p = ($Path -replace '/', '\').TrimEnd('\')
    $global:Files[$p.ToUpper()] = @{ Path = $p; LastWriteTime = $Written; CreationTime = $Created; IsDir = [bool]$Dir }
    $parent = $p; while ($parent -match '\\[^\\]+$') { $parent = $parent -replace '\\[^\\]+$', ''; if ($parent -match '^[A-Za-z]:$') { break }; if (-not $global:Files.ContainsKey($parent.ToUpper())) { $global:Files[$parent.ToUpper()] = @{ Path = $parent; LastWriteTime = $Written; CreationTime = $Created; IsDir = $true } } } }
function global:New-RegKeyObject { param([string]$k)
    $e = $global:Reg[$k]
    $o = [pscustomobject]@{ PSPath = "Microsoft.PowerShell.Core\Registry::$($e.Name)"; PSChildName = ($e.Name -split '\\')[-1]; Name = $e.Name; _k = $k }
    $o | Add-Member ScriptMethod GetValueNames { @($global:Reg[$this._k].Values.Keys) }
    $o | Add-Member ScriptMethod GetValueKind { param($n) $v = $global:Reg[$this._k].Values[$n]; if ($null -eq $v) { throw 'value not found' }; [Microsoft.Win32.RegistryValueKind]$v.K }
    $o | Add-Member ScriptMethod GetValue { param($n, $d, $opt) $v = $global:Reg[$this._k].Values[$n]; if ($null -eq $v) { $d } else { $v.V } }
    $o }
function global:New-FileObject { param($f) [pscustomobject]@{ FullName = $f.Path; Name = ($f.Path -split '\\')[-1]; LastWriteTime = $f.LastWriteTime; CreationTime = $f.CreationTime; PSIsContainer = $f.IsDir } }
function global:Get-FakeFilesLike { param([string]$pattern) $pk = ConvertTo-FileKey $pattern
    $rx = '^' + ([regex]::Escape($pk) -replace '\\\*', '[^\\]*' -replace '\\\?', '[^\\]') + '$'
    @($global:Files.Keys | Where-Object { $_ -match $rx } | Sort-Object | ForEach-Object { New-FileObject $global:Files[$_] }) }

function global:Test-Path { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath)
    $p = if ($LiteralPath) { $LiteralPath } else { $Path }
    if (Test-IsReg $p) { return $global:Reg.ContainsKey((ConvertTo-RegKey $p)) }
    if (Test-IsWinPath $p) { return $global:Files.ContainsKey((ConvertTo-FileKey $p)) }
    Microsoft.PowerShell.Management\Test-Path -LiteralPath $p }
function global:Join-Path { param([Parameter(Position = 0)][string]$Path, [Parameter(Position = 1)][string]$ChildPath)
    if ((Test-IsReg $Path) -or (Test-IsWinPath $Path)) { return ($Path.TrimEnd('\', '/') + '\' + $ChildPath.TrimStart('\', '/')) }
    Microsoft.PowerShell.Management\Join-Path $Path $ChildPath }
function global:Split-Path { param([Parameter(Position = 0)][string]$Path, [switch]$Leaf)
    if (Test-IsWinPath $Path) { $x = $Path.TrimEnd('\'); if ($Leaf) { return ($x -split '\\')[-1] } else { return ($x -replace '\\[^\\]+$', '') } }
    if ($Leaf) { Microsoft.PowerShell.Management\Split-Path $Path -Leaf } else { Microsoft.PowerShell.Management\Split-Path $Path } }
function global:Get-ItemProperty { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [string]$Name)
    $global:MockEA = $ErrorActionPreference
    $p = if ($LiteralPath) { $LiteralPath } else { $Path }
    $k = ConvertTo-RegKey $p
    if (-not $global:Reg.ContainsKey($k)) { Fail "Cannot find path '$p'"; return }
    $vals = $global:Reg[$k].Values
    if ($Name -and -not $vals.Contains($Name)) { Fail "Property $Name does not exist at path $p"; return }
    $o = [ordered]@{}
    foreach ($n in $vals.Keys) { if (-not $Name -or $n -eq $Name) { $o[$n] = $vals[$n].V } }
    $o['PSPath'] = "Microsoft.PowerShell.Core\Registry::$($global:Reg[$k].Name)"
    [pscustomobject]$o }
function global:Get-Item { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath)
    $global:MockEA = $ErrorActionPreference
    $p = if ($LiteralPath) { $LiteralPath } else { $Path }
    if (Test-IsReg $p) { $k = ConvertTo-RegKey $p; if (-not $global:Reg.ContainsKey($k)) { Fail "Cannot find path '$p'"; return }; return (New-RegKeyObject $k) }
    if (Test-IsWinPath $p) { $r = @(Get-FakeFilesLike $p); if (-not $r.Count) { Fail "Cannot find path '$p'"; return }; return $r }
    Microsoft.PowerShell.Management\Get-Item -LiteralPath $p }
function global:Get-ChildItem { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$LiteralPath, [string]$Filter, [switch]$Directory, [switch]$File)
    $global:MockEA = $ErrorActionPreference
    $p = if ($LiteralPath) { $LiteralPath } else { $Path }
    if (Test-IsReg $p) { $k = ConvertTo-RegKey $p; if (-not $global:Reg.ContainsKey($k)) { Fail "Cannot find path '$p'"; return }
        return @($global:Reg.Keys | Where-Object { $_.StartsWith("$k\") -and ($_.Substring($k.Length + 1) -notmatch '\\') } | Sort-Object | ForEach-Object { New-RegKeyObject $_ }) }
    if (Test-IsWinPath $p) { if (-not $global:Files.ContainsKey((ConvertTo-FileKey $p))) { Fail "Cannot find path '$p'"; return }
        $r = @(Get-FakeFilesLike ($p.TrimEnd('\', '/') + '\' + $(if ($Filter) { $Filter } else { '*' })))
        if ($Directory) { $r = @($r | Where-Object PSIsContainer) }; if ($File) { $r = @($r | Where-Object { -not $_.PSIsContainer }) }
        return $r }
    $a = @{ LiteralPath = $p }; if ($Filter) { $a.Filter = $Filter }; if ($File) { $a.File = $true }
    Microsoft.PowerShell.Management\Get-ChildItem @a }
function global:New-Item { [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [string]$ItemType, [switch]$Force)
    if (Test-IsReg $Path) { $global:Calls.Add("REG NEWKEY $Path"); Set-FakeReg $Path; return (New-RegKeyObject (ConvertTo-RegKey $Path)) }
    if (Test-IsWinPath $Path) { Add-FakeFile $Path -Dir; return }
    Microsoft.PowerShell.Management\New-Item -Path $Path -ItemType $ItemType -Force:$Force }
function global:New-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Name, $Value, [string]$PropertyType, [switch]$Force)
    $global:Calls.Add("REG SET $LiteralPath\$Name=$Value [$PropertyType]"); Set-FakeReg $LiteralPath $Name $Value $PropertyType }
function global:Set-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Name, $Value, [string]$Type = 'String')
    $global:Calls.Add("REG SET $LiteralPath\$Name=$Value [$Type]"); Set-FakeReg $LiteralPath $Name $Value $Type }
function global:Remove-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Name)
    $k = ConvertTo-RegKey $LiteralPath; if ($global:Reg.ContainsKey($k)) { $global:Calls.Add("REG DEL $LiteralPath\$Name"); $global:Reg[$k].Values.Remove($Name) } }
function global:Remove-Item { [CmdletBinding()] param([Parameter(Position = 0, ValueFromPipeline = $true)]$Path, [string]$LiteralPath, [switch]$Recurse, [switch]$Force)
    process { $p = if ($LiteralPath) { $LiteralPath } elseif ($Path.FullName) { $Path.FullName } else { "$Path" }
        if (Test-IsWinPath $p) { $k = ConvertTo-FileKey $p; $global:Calls.Add("FILE DEL $p"); foreach ($x in @($global:Files.Keys | Where-Object { $_ -eq $k -or $_.StartsWith("$k\") })) { $global:Files.Remove($x) }; return }
        Microsoft.PowerShell.Management\Remove-Item -LiteralPath $p -Recurse:$Recurse -Force:$Force } }
function global:Get-CimInstance { [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Filter, [string]$Namespace)
    $global:MockEA = $ErrorActionPreference
    if (-not $global:Cim.ContainsKey($ClassName)) { Fail "Invalid class $ClassName"; return }
    $r = @($global:Cim[$ClassName]); if ($Filter -match 'IPEnabled') { $r = @($r | Where-Object IPEnabled) }; $r }
function global:Invoke-CimMethod { [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, [string]$MethodName, $Arguments)
    process { $global:Calls.Add("CIM $MethodName"); if ($MethodName -eq 'SetTcpipNetbios') { $InputObject.TcpipNetbiosOptions = 2; Set-FakeReg "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_$($InputObject.SettingID)" 'NetbiosOptions' 2 }; [pscustomobject]@{ ReturnValue = 0 } } }
function global:Get-Service { [CmdletBinding()] param([Parameter(Position = 0)][string]$Name)
    if ($Name) { @($global:Services | Where-Object { $_.Name -like $Name }) } else { @($global:Services) } }
function global:Stop-Service { [CmdletBinding()] param([string]$Name, [switch]$Force) $global:Calls.Add("SVC STOP $Name"); ($global:Services | Where-Object Name -eq $Name) | ForEach-Object { $_.Status = 'Stopped' } }
function global:Set-Service { [CmdletBinding()] param([string]$Name, [string]$StartupType) $global:Calls.Add("SVC SET $Name $StartupType") }
function global:Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable, $FilterXml, [string]$ListLog, [switch]$Oldest, [int]$MaxEvents = 100000)
    if ($ListLog) { return [pscustomobject]@{ MaximumSizeInBytes = 20MB } }
    $ev = @($global:Events)
    if ($FilterXml) { $ev = @($ev | Where-Object { $_.LogName -eq 'Security' -and $_.Id -eq 4624 -and $_.NtlmV1 }) }
    else { $h = $FilterHashtable; $ev = @($ev | Where-Object { $_.LogName -eq $h.LogName -and (-not $h.Id -or @($h.Id) -contains $_.Id) -and (-not $h.StartTime -or $_.TimeCreated -ge $h.StartTime) }) }
    if (-not $ev.Count) { throw 'No events were found that match the specified selection criteria.' }
    $ev = if ($Oldest) { @($ev | Sort-Object TimeCreated) } else { @($ev | Sort-Object TimeCreated -Descending) }
    $ev | Select-Object -First $MaxEvents }
function global:Get-SmbServerConfiguration { [CmdletBinding()] param() [pscustomobject]$global:Smb.Server }
function global:Get-SmbClientConfiguration { [CmdletBinding()] param() [pscustomobject]$global:Smb.Client }
function global:Set-SmbServerConfiguration { [CmdletBinding()] param($RequireSecuritySignature, $EnableSecuritySignature, $EnableSMB1Protocol, $AuditSmb1Access, [switch]$Force, [switch]$Confirm)
    foreach ($k in 'RequireSecuritySignature', 'EnableSecuritySignature', 'EnableSMB1Protocol', 'AuditSmb1Access') { if ($PSBoundParameters.ContainsKey($k)) { $global:Smb.Server[$k] = [bool]$PSBoundParameters[$k]; $global:Calls.Add("SMBSRV $k=$($PSBoundParameters[$k])") } } }
function global:Set-SmbClientConfiguration { [CmdletBinding()] param($RequireSecuritySignature, $EnableSecuritySignature, [switch]$Force, [switch]$Confirm)
    foreach ($k in 'RequireSecuritySignature', 'EnableSecuritySignature') { if ($PSBoundParameters.ContainsKey($k)) { $global:Smb.Client[$k] = [bool]$PSBoundParameters[$k]; $global:Calls.Add("SMBCLI $k=$($PSBoundParameters[$k])") } } }
function global:Get-SmbSession { [CmdletBinding()] param() $global:SmbSessions }
function global:Get-SmbConnection { [CmdletBinding()] param() $global:SmbConnections }
function global:Get-SmbShare { [CmdletBinding()] param($Special) $global:SmbShares }
function global:Get-NetAdapter { [CmdletBinding()] param([switch]$IncludeHidden) $global:NetAdapters }
function global:Get-NetTCPConnection { [CmdletBinding()] param($State) $global:Tcp }
function global:Get-NetUDPEndpoint { [CmdletBinding()] param($LocalPort) @() }
function global:Get-WindowsOptionalFeature { [CmdletBinding()] param([switch]$Online, [string]$FeatureName)
    if (-not $global:Features.ContainsKey($FeatureName)) { throw "Feature name $FeatureName is unknown." }; [pscustomobject]@{ State = $global:Features[$FeatureName] } }
function global:Disable-WindowsOptionalFeature { [CmdletBinding()] param([switch]$Online, [string]$FeatureName, [switch]$NoRestart)
    $global:Calls.Add("FEATURE OFF $FeatureName"); $global:Features[$FeatureName] = 'DisablePending'; [pscustomobject]@{ RestartNeeded = $true } }
function global:Get-WindowsFeature { [CmdletBinding()] param([string]$Name) $null }
function global:Uninstall-WindowsFeature { [CmdletBinding()] param([string]$Name) $global:Calls.Add("WINFEATURE OFF $Name"); [pscustomobject]@{ Success = $true; RestartNeeded = 'No' } }
function global:New-ScheduledTaskAction { param($Execute, $Argument) @{ Execute = $Execute; Argument = $Argument } }
function global:New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval, $RepetitionDuration) @{ } }
function global:New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) @{ UserId = $UserId } }
function global:New-ScheduledTaskSettingsSet { param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$StartWhenAvailable, $ExecutionTimeLimit, $MultipleInstances, [switch]$Hidden, $Priority) @{ } }
function global:Register-ScheduledTask { [CmdletBinding()] param($TaskName, $Action, $Trigger, $Principal, $Settings, [switch]$Force) $global:Calls.Add("TASK REGISTER $TaskName :: $($Action.Argument)"); $global:Tasks[$TaskName] = $Action; $Action }
function global:Get-ScheduledTask { [CmdletBinding()] param($TaskName) if ($global:Tasks.ContainsKey($TaskName)) { $global:Tasks[$TaskName] } }
function global:Unregister-ScheduledTask { [CmdletBinding()] param($TaskName, [switch]$Confirm) $global:Calls.Add("TASK REMOVE $TaskName"); $global:Tasks.Remove($TaskName) }
function global:Get-Process { [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Name, [int]$Id)
    $global:MockEA = $ErrorActionPreference
    if ($PSBoundParameters.ContainsKey('Id')) { $r = @($global:Procs | Where-Object Id -eq $Id); if (-not $r.Count) { Fail "no process $Id" }; return $r }
    if ($Name) { return @($global:Procs | Where-Object { $_.ProcessName -in $Name }) }
    @($global:Procs) }
function global:Stop-Process { [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, [switch]$Force) process { $global:Calls.Add("PROC KILL $($InputObject.ProcessName)") } }
function global:auditpol.exe { $global:Calls.Add("EXE auditpol $args") }
function global:wevtutil.exe { $global:Calls.Add("EXE wevtutil $args") }
function global:nbtstat.exe { @($global:Nbtstat) }
function global:tasklist.exe { $m = $args[1]; if ($global:Tasklist.ContainsKey($m)) { @($global:Tasklist[$m]) } else { 'INFO: No tasks are running which match the specified criteria.' } }
