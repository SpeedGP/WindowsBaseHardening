# injected after the script's own helper functions: replaces process launching with a simulation
function Invoke-ProcessWithTimeout { param([string]$FilePath, [string]$Arguments, [int]$TimeoutSec = 900)
    $global:Calls.Add("RUN $FilePath $Arguments")
    if ($FilePath -match 'winget') { if ($global:WingetRc.ContainsKey(($Arguments -split ' ')[2])) { return $global:WingetRc[($Arguments -split ' ')[2]] }; return 0 }
    # simulate an uninstaller: drop the matching Uninstall key
    foreach ($k in @($global:Reg.Keys | Where-Object { $_ -match '\\UNINSTALL\\[^\\]+$' })) {
        $v = $global:Reg[$k].Values; $guid = ($k -split '\\')[-1]
        $hit = ($Arguments -match [regex]::Escape($guid)) -or ($v['UninstallString'] -and "$($v['UninstallString'].V)".ToUpper().Contains($FilePath.ToUpper())) -or ($v['QuietUninstallString'] -and "$($v['QuietUninstallString'].V)".ToUpper().Contains($FilePath.ToUpper()))
        if ($hit) { $global:Reg.Remove($k) }
    }
    0 }
