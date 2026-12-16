$env:COMPUTERNAME = 'DC01'
$global:Cim['Win32_OperatingSystem'] = [pscustomobject]@{ Caption = 'Microsoft Windows Server 2016 Standard'; BuildNumber = '14393'; Version = '10.0.14393'; ProductType = 2; LastBootUpTime = (Get-Date).AddDays(-30) }
$global:Cim['Win32_ComputerSystem'] = [pscustomobject]@{ DomainRole = 5; PartOfDomain = $true; Domain = 'corp.example'; Manufacturer = 'VMware, Inc.'; Model = 'VMware Virtual Platform' }
$global:WinFeatures = @{ 'PowerShell-V2' = 'Installed'; 'FS-SMB1' = 'Installed'; 'RDS-RD-Server' = 'Available' }
function global:Get-WindowsFeature { [CmdletBinding()] param([string]$Name) if ($global:WinFeatures.ContainsKey($Name)) { [pscustomobject]@{ Name = $Name; InstallState = $global:WinFeatures[$Name]; Installed = ($global:WinFeatures[$Name] -eq 'Installed') } } }
function global:Uninstall-WindowsFeature { [CmdletBinding()] param([string]$Name) $global:Calls.Add("WINFEATURE OFF $Name"); $global:WinFeatures[$Name] = 'Available'; [pscustomobject]@{ Success = $true; RestartNeeded = 'Yes' } }
$global:Smb.Server.EnableSMB1Protocol = $true
$global:Features = @{}
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 2
Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService' @('Bowser', 'MRxSmb10', 'MRxSmb20', 'NSI') 'MultiString'
$global:SmbShares = @([pscustomobject]@{ Name = 'Data' })
$global:Services += [pscustomobject]@{ Name = 'vmms'; DisplayName = 'Hyper-V'; Status = 'Running'; StartType = 'Automatic' }
