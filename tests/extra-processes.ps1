$global:Procs = @(
  [pscustomobject]@{ ProcessName = 'firefox'; Id = 100; Path = 'C:\Program Files\Mozilla Firefox\firefox.exe'; Modules = @() },
  [pscustomobject]@{ ProcessName = 'LegacyApp'; Id = 200; Path = 'C:\LOB\LegacyApp.exe'; Modules = @([pscustomobject]@{ ModuleName = 'coreclr.dll'; FileName = 'C:\Program Files\dotnet\shared\Microsoft.NETCore.App\6.0.36\coreclr.dll' }) },
  [pscustomobject]@{ ProcessName = 'Teams'; Id = 300; Path = 'C:\Users\oldadmin\AppData\Local\Microsoft\Teams\current\Teams.exe'; Modules = @() })
$global:Tasklist['msvcr120.dll'] = @('"OldTool.exe","400","msvcr120.dll"')
$global:Tasklist['coreclr.dll'] = @('"LegacyApp.exe","200","coreclr.dll"')
$global:SmbSessions = @([pscustomobject]@{ Dialect = '1.5'; ClientComputerName = '10.0.0.77' }, [pscustomobject]@{ Dialect = '3.1.1'; ClientComputerName = '10.0.0.5' })
$global:SmbConnections = @([pscustomobject]@{ Dialect = '3.1.1'; ServerName = 'nas01'; Signed = $false; Encrypted = $false })
$global:Nbtstat = @('    OLDPRN         <20>  UNIQUE          192.168.1.50        420')
