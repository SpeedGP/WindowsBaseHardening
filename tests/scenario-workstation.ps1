# A Windows 11 workstation with a representative mix of findings
$env:COMPUTERNAME = 'WS01'; $env:ProgramFiles = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'
$env:SystemRoot = 'C:\Windows'; $env:WINDIR = 'C:\Windows'; $env:ProgramData = 'C:\ProgramData'
$now = Get-Date
$global:Cim['Win32_ComputerSystem'] = [pscustomobject]@{ DomainRole = 1; PartOfDomain = $true; Domain = 'corp.example'; Manufacturer = 'Dell Inc.'; Model = 'Latitude 5440' }
$global:Cim['Win32_OperatingSystem'] = [pscustomobject]@{ Caption = 'Microsoft Windows 11 Pro'; BuildNumber = '26200'; Version = '10.0.26200'; ProductType = 1; LastBootUpTime = $now.AddDays(-3) }
$global:Cim['Win32_UserProfile'] = @(
    [pscustomobject]@{ LocalPath = 'C:\Users\alice'; SID = 'S-1-5-21-1-1001'; Loaded = $true; Special = $false; LastUseTime = $now },
    [pscustomobject]@{ LocalPath = 'C:\Users\oldadmin'; SID = 'S-1-5-21-1-1002'; Loaded = $false; Special = $false; LastUseTime = $now.AddDays(-300) },
    [pscustomobject]@{ LocalPath = 'C:\Windows\ServiceProfiles\LocalService'; SID = 'S-1-5-19'; Loaded = $true; Special = $true; LastUseTime = $now })
$global:Cim['Win32_BIOS'] = [pscustomobject]@{ SMBIOSBIOSVersion = '1.9.0'; ReleaseDate = $now.AddDays(-800) }
$global:Cim['Win32_Processor'] = [pscustomobject]@{ Name = ' Intel(R) Core(TM) i7 ' }
$global:Cim['Win32_QuickFixEngineering'] = @([pscustomobject]@{ HotFixID = 'KB1'; InstalledOn = $now.AddDays(-70) }, [pscustomobject]@{ HotFixID = 'KB2'; InstalledOn = $null })
$global:Cim['Win32_NetworkAdapterConfiguration'] = @([pscustomobject]@{ IPEnabled = $true; SettingID = '{11111111-2222-3333-4444-555555555555}'; Description = 'Intel Ethernet'; TcpipNetbiosOptions = 0; WINSPrimaryServer = $null })
$global:NetAdapters = @([pscustomobject]@{ InterfaceGuid = '{11111111-2222-3333-4444-555555555555}'; Name = 'Ethernet' })
$global:Services = @([pscustomobject]@{ Name = 'Dnscache'; DisplayName = 'DNS Client'; Status = 'Running'; StartType = 'Automatic' }, [pscustomobject]@{ Name = 'BadSvc'; DisplayName = 'Bad Service'; Status = 'Running'; StartType = 'Automatic' })
$global:Features = @{ 'MicrosoftWindowsPowerShellV2Root' = 'Enabled'; 'MicrosoftWindowsPowerShellV2' = 'Enabled'; 'SMB1Protocol-Client' = 'Disabled'; 'SMB1Protocol-Server' = 'Disabled'; 'SMB1Protocol' = 'Disabled' }
$global:WingetRc = @{}
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{11111111-2222-3333-4444-555555555555}' 'NetbiosOptions' 0
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{99999999-2222-3333-4444-555555555555}' 'NetbiosOptions' 0
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\BadSvc' 'ImagePath' 'C:\Program Files\Bad Vendor\bad svc.exe -run' 'ExpandString'
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\GoodSvc' 'ImagePath' '"C:\Program Files\Good\good.exe"' 'ExpandString'
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService' @('Bowser', 'MRxSmb20', 'NSI') 'MultiString'
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'
Set-FakeReg 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319'
Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR' 7171
Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'DisplayVersion' '25H2' 'String'
Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck' '1' 'String'
Add-FakeFile 'C:\Program Files\Bad Vendor\bad svc.exe'
$U = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; $U32 = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
function Add-Sw { param($Root, $Key, $Name, $Ver, $Uninst, $Quiet, [switch]$Msi, [switch]$Sys, $Date)
    Set-FakeReg "$Root\$Key" 'DisplayName' $Name 'String'; Set-FakeReg "$Root\$Key" 'DisplayVersion' $Ver 'String'
    if ($Uninst) { Set-FakeReg "$Root\$Key" 'UninstallString' $Uninst 'String' }; if ($Quiet) { Set-FakeReg "$Root\$Key" 'QuietUninstallString' $Quiet 'String' }
    if ($Msi) { Set-FakeReg "$Root\$Key" 'WindowsInstaller' 1 }; if ($Sys) { Set-FakeReg "$Root\$Key" 'SystemComponent' 1 }; if ($Date) { Set-FakeReg "$Root\$Key" 'InstallDate' $Date 'String' } }
Add-Sw $U 'Google Chrome' 'Google Chrome' '130.0.1' '"C:\Program Files\Google\Chrome\Application\130.0.1\Installer\setup.exe" --uninstall --system-level' -Date $now.AddDays(-400).ToString('yyyyMMdd')
Add-FakeFile 'C:\Program Files\Google\Chrome\Application\130.0.1\Installer\setup.exe'
Add-FakeFile 'C:\Program Files\Google\Chrome\Application\chrome.exe' -Written $now.AddDays(-380) -Created $now.AddDays(-380)
Add-FakeFile 'C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\History' -Written $now.AddDays(-300)
Add-Sw $U 'Mozilla Firefox 150.0 (x64 en-US)' 'Mozilla Firefox (x64 en-US)' '150.0' '"C:\Program Files\Mozilla Firefox\uninstall\helper.exe"'
Add-FakeFile 'C:\Program Files\Mozilla Firefox\uninstall\helper.exe'
Add-FakeFile 'C:\Program Files\Mozilla Firefox\firefox.exe' -Written $now.AddDays(-90) -Created $now.AddDays(-90)
Add-FakeFile 'C:\Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\places.sqlite' -Written $now.AddDays(-1)
Add-Sw $U32 'Skype_is1' 'Skype version 8.88' '8.88' '"C:\Program Files (x86)\Microsoft\Skype for Desktop\unins000.exe"'
Add-FakeFile 'C:\Program Files (x86)\Microsoft\Skype for Desktop\unins000.exe'
Add-Sw $U '{AAAAAAAA-0000-0000-0000-000000000001}' 'Teams Machine-Wide Installer' '1.6.0' 'MsiExec.exe /I{AAAAAAAA-0000-0000-0000-000000000001}' -Msi
Add-FakeFile 'C:\Users\oldadmin\AppData\Local\Microsoft\Teams\previous\Teams.exe' -Written $now.AddDays(-900)
Add-FakeFile 'C:\Users\oldadmin\AppData\Roaming\Zoom\bin\Zoom.exe' -Written $now.AddDays(-500)
Add-Sw $U '{BBBBBBBB-0000-0000-0000-000000000006}' 'Microsoft .NET Runtime - 6.0.36 (x64)' '6.0.36' '"C:\ProgramData\Package Cache\{b6}\dotnet-runtime-6.0.36-win-x64.exe"  /uninstall' '"C:\ProgramData\Package Cache\{b6}\dotnet-runtime-6.0.36-win-x64.exe" /uninstall /quiet'
Add-FakeFile 'C:\ProgramData\Package Cache\{b6}\dotnet-runtime-6.0.36-win-x64.exe'
Add-Sw $U '{BBBBBBBB-0000-0000-0000-000000000014}' 'Microsoft .NET Runtime - 10.0.1 (x64)' '10.0.1' '"C:\ProgramData\Package Cache\{b101}\dotnet-runtime-10.0.1-win-x64.exe"  /uninstall' '"C:\ProgramData\Package Cache\{b101}\dotnet-runtime-10.0.1-win-x64.exe" /uninstall /quiet'
Add-FakeFile 'C:\ProgramData\Package Cache\{b101}\dotnet-runtime-10.0.1-win-x64.exe'
Add-Sw $U '{BBBBBBBB-0000-0000-0000-000000000022}' 'Microsoft .NET Runtime - 10.0.11 (x64)' '10.0.11' '"C:\ProgramData\Package Cache\{b1011}\dotnet-runtime-10.0.11-win-x64.exe"  /uninstall' '"C:\ProgramData\Package Cache\{b1011}\dotnet-runtime-10.0.11-win-x64.exe" /uninstall /quiet'
Add-FakeFile 'C:\ProgramData\Package Cache\{b1011}\dotnet-runtime-10.0.11-win-x64.exe'
Add-FakeFile 'C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.11\coreclr.dll' -Written $now.AddDays(-120)
Add-Sw $U '{BBBBBBBB-0000-0000-0000-0000000000FF}' 'Microsoft .NET Host - 10.0.11 (x64)' '10.0.11' 'MsiExec.exe /X{BBBBBBBB-0000-0000-0000-0000000000FF}' -Msi -Sys
Add-Sw $U32 '{CCCCCCCC-0000-0000-0000-000000002013}' 'Microsoft Visual C++ 2013 Redistributable (x86) - 12.0.40664' '12.0.40664.0' '"C:\ProgramData\Package Cache\{vc13}\vcredist_x86.exe"  /uninstall' '"C:\ProgramData\Package Cache\{vc13}\vcredist_x86.exe" /uninstall /quiet'
Add-FakeFile 'C:\ProgramData\Package Cache\{vc13}\vcredist_x86.exe'
Add-Sw $U32 '{CCCCCCCC-0000-0000-0000-00000000201A}' 'Microsoft Visual C++ 2013 x86 Minimum Runtime - 12.0.40664' '12.0.40664' 'MsiExec.exe /X{CCCCCCCC-0000-0000-0000-00000000201A}' -Msi -Sys
Add-Sw $U '{DDDDDDDD-0000-0000-0000-000000002012}' 'Microsoft SQL Server 2012 Native Client ' '11.4.7001.0' 'MsiExec.exe /I{DDDDDDDD-0000-0000-0000-000000002012}' -Msi
Add-Sw $U '{EEEEEEEE-0000-0000-0000-000000000001}' 'Dell SupportAssist' '4.0.0' 'MsiExec.exe /X{EEEEEEEE-0000-0000-0000-000000000001}' -Msi
Add-Sw $U '{EEEEEEEE-0000-0000-0000-000000000002}' 'Eclipse Temurin JRE with Hotspot 11.0.18+10 (x64)' '11.0.18.10' 'MsiExec.exe /I{EEEEEEEE-0000-0000-0000-000000000002}' -Msi
Add-Sw "Registry::HKEY_USERS\S-1-5-21-1-1001\Software\Microsoft\Windows\CurrentVersion\Uninstall" 'winscp3_is1' 'WinSCP 6.3.2' '6.3.2' '"C:\Users\alice\AppData\Local\Programs\WinSCP\unins000.exe"'
Add-FakeFile 'C:\Users\alice\AppData\Local\Programs\WinSCP\WinSCP.exe' -Written $now.AddDays(-20)
Add-FakeFile 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.26.430.0_x64__8wekyb3d8bbwe\winget.exe'
Add-FakeFile 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.9.1.0_x64__8wekyb3d8bbwe\winget.exe'
Add-FakeFile 'C:\Program Files (x86)\Teams Installer\Teams.exe'
1..25 | ForEach-Object { Add-FakeFile "C:\Windows\Prefetch\APP$_.EXE-0000$_.pf" -Written $now.AddDays(-$_) }
Add-FakeFile 'C:\Windows\Prefetch\FIREFOX.EXE-ABCDEF12.pf' -Written $now.AddHours(-5)
$global:Events = @(
    [pscustomobject]@{ LogName = 'Security'; Id = 4624; TimeCreated = $now.AddDays(-40); NtlmV1 = $false; Message = ''; Properties = @() },
    [pscustomobject]@{ LogName = 'Windows PowerShell'; Id = 400; TimeCreated = $now.AddDays(-60); Message = "EngineVersion=5.1`r`nHostApplication=powershell.exe"; Properties = @() })
# --- second data set: Access engine, Python, Edge, remote tools
Add-Sw $U32 '{90140000-00D1-0409-0000-0000000FF1CE}' 'Microsoft Access database engine 2010 (English)' '14.0.7015.1000' 'MsiExec.exe /X{90140000-00D1-0409-0000-0000000FF1CE}' -Msi
Add-Sw $U '{FFFFFFFF-0000-0000-0000-000000000311}' 'Python 3.11.4 (64-bit)' '3.11.4150.0' '"C:\ProgramData\Package Cache\{py311}\python-3.11.4-amd64.exe"  /uninstall' '"C:\ProgramData\Package Cache\{py311}\python-3.11.4-amd64.exe" /uninstall /quiet' -Date $now.AddDays(-500).ToString('yyyyMMdd')
Add-FakeFile 'C:\ProgramData\Package Cache\{py311}\python-3.11.4-amd64.exe'
Set-FakeReg "$U\{EEEEEEEE-0000-0000-0000-000000000002}" 'InstallDate' $now.AddDays(-500).ToString('yyyyMMdd') 'String'
Add-Sw $U32 '{ABABABAB-0000-0000-0000-000000000001}' 'Splashtop Streamer' '3.7.2.0' 'MsiExec.exe /X{ABABABAB-0000-0000-0000-000000000001}' -Msi
Set-FakeReg "$U32\{ABABABAB-0000-0000-0000-000000000001}" 'Publisher' 'Splashtop Inc.' 'String'
Add-Sw $U '{ABABABAB-0000-0000-0000-000000000002}' 'ScreenConnect Client (0123456789abcdef)' '23.9.8' 'MsiExec.exe /X{ABABABAB-0000-0000-0000-000000000002}' -Msi
Add-Sw $U32 'Microsoft Edge' 'Microsoft Edge' '150.0.1' '"C:\Program Files (x86)\Microsoft\Edge\Application\150.0.1\Installer\setup.exe" --uninstall --system-level'
Add-FakeFile 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' -Written $now.AddDays(-100)
