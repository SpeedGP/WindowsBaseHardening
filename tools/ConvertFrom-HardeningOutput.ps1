#Requires -Version 5.1
<#
.SYNOPSIS
    Turns the StdOut of Invoke-EndpointHardening.ps1 from many devices into one spreadsheet and a suggested remediation plan.

.DESCRIPTION
    Save the job StdOut of each device as a text file (any names, one folder), or paste several outputs into one file.
    Only the lines that start with "##HRD|" are read, so the rest of the output can stay in the file.

    Output (in -OutDir):
        Hardening-Items.csv    one row per device and item (state, in use, data days, evidence, usage detail)
        Hardening-Fleet.csv    one row per item: how many devices are OK / open / in use / without data
        Hardening-Plan.txt     a -Plan string for the remediation run, built only from items that are
                               open, measured as not in use and at or below -MaxTier (review it before use)

.EXAMPLE
    .\ConvertFrom-HardeningOutput.ps1 -Path C:\Temp\audit-output -OutDir C:\Temp\audit-report
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$Path,          # files or folders that contain saved StdOut
    [string]$OutDir = '.',
    [ValidateRange(1, 3)][int]$MaxTier = 2,                  # items above this tier are left out of the suggested plan
    [string[]]$PlanExclude = @()                             # further items to leave out of the suggested plan
)
$files = @()
foreach ($p in $Path) {
    if (Test-Path -LiteralPath $p -PathType Container) { $files += @(Get-ChildItem -LiteralPath $p -File -Recurse | ForEach-Object { $_.FullName }) }
    elseif (Test-Path -LiteralPath $p) { $files += (Resolve-Path -LiteralPath $p).Path }
    else { Write-Warning "not found: $p" }
}
if (-not $files.Count) { throw 'No input files.' }
$rows = New-Object System.Collections.Generic.List[object]
foreach ($f in $files) {
    foreach ($line in [System.IO.File]::ReadAllLines($f)) {
        $i = $line.IndexOf('##HRD|')
        if ($i -lt 0) { continue }
        $c = $line.Substring($i).Split('|')
        if ($c.Count -lt 13 -or $c[1] -ne '2') { continue }
        $rows.Add([pscustomobject]@{ Host = $c[2]; Role = $c[3]; Mode = $c[4]; Item = $c[5]; Tier = $c[6]; State = $c[7]; InUse = $c[8]; DataDays = $c[9]; Action = $c[10]; Evidence = $c[11]; Usage = ($c[12..($c.Count - 1)] -join '|'); Source = (Split-Path -Path $f -Leaf) })
    }
}
if (-not $rows.Count) { throw 'No "##HRD|" lines found in the input.' }
# keep the last record per device and item (files are read in order; a later run of the same device replaces an earlier one)
$latest = [ordered]@{}
foreach ($r in $rows) { $latest["$($r.Host)|$($r.Item)"] = $r }
$items = @($latest.Values)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$items | Sort-Object Host, Item | Export-Csv -LiteralPath (Join-Path $OutDir 'Hardening-Items.csv') -NoTypeInformation -Encoding UTF8
$fleet = foreach ($g in ($items | Group-Object Item | Sort-Object Name)) {
    $open = @($g.Group | Where-Object { $_.State -eq 'OPEN' })
    [pscustomobject]@{
        Item = $g.Name; Devices = $g.Count
        OK = @($g.Group | Where-Object { $_.State -eq 'OK' }).Count; Open = $open.Count; Manual = @($g.Group | Where-Object { $_.State -eq 'MANUAL' }).Count
        OpenInUse = @($open | Where-Object { $_.InUse -eq 'YES' }).Count; OpenNoData = @($open | Where-Object { $_.InUse -eq 'NODATA' }).Count
        OpenReady = @($open | Where-Object { $_.InUse -in 'NO', 'NA' }).Count
        InUseOn = (@($open | Where-Object { $_.InUse -eq 'YES' } | ForEach-Object { $_.Host } | Sort-Object) -join ' ')
        NoDataOn = (@($open | Where-Object { $_.InUse -eq 'NODATA' } | ForEach-Object { $_.Host } | Sort-Object) -join ' ')
    }
}
$fleet | Export-Csv -LiteralPath (Join-Path $OutDir 'Hardening-Fleet.csv') -NoTypeInformation -Encoding UTF8
# plan: per device the open items that were measured as not in use; devices with the same list share one entry
$byHost = @{}
foreach ($r in $items) {
    if ($r.State -ne 'OPEN' -or $r.InUse -notin 'NO', 'NA' -or $r.Item -in $PlanExclude) { continue }
    $tierNo = 0; if (-not [int]::TryParse("$($r.Tier)", [ref]$tierNo) -or $tierNo -gt $MaxTier) { continue }
    if (-not $byHost.ContainsKey($r.Host)) { $byHost[$r.Host] = @() }
    $byHost[$r.Host] += $r.Item
}
$sets = @{}
foreach ($h in $byHost.Keys) { $k = (@($byHost[$h] | Sort-Object) -join ','); if (-not $sets.ContainsKey($k)) { $sets[$k] = @() }; $sets[$k] += $h }
$plan = (@($sets.Keys | Sort-Object | ForEach-Object { "$((@($sets[$_] | Sort-Object)) -join ',')=$_" }) -join ';')
Set-Content -LiteralPath (Join-Path $OutDir 'Hardening-Plan.txt') -Value $plan -Encoding ASCII
$hostCount = @($items | ForEach-Object { $_.Host } | Sort-Object -Unique).Count
Write-Host "Read $($rows.Count) item records from $($files.Count) file(s): $hostCount device(s)."
$fleet | Format-Table Item, Devices, OK, Open, OpenReady, OpenInUse, OpenNoData, Manual -AutoSize | Out-String -Width 160 | Write-Host
Write-Host "Written: Hardening-Items.csv, Hardening-Fleet.csv, Hardening-Plan.txt in $((Resolve-Path -LiteralPath $OutDir).Path)"
Write-Host "Plan length: $($plan.Length) characters. Left out of the plan: items above tier $MaxTier, anything in use or without data$(if ($PlanExclude) { ", and $($PlanExclude -join ', ')" })."
