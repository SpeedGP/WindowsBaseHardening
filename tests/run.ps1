param([string]$Script, [string]$Scenario, [string]$Extra, [string]$ArgLine, [string]$ReportDir, [switch]$ShowCalls, [switch]$Quiet)
$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $PSCommandPath
$copy = Join-Path $ReportDir '_under_test.ps1'
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
$src = Get-Content -LiteralPath $Script -Raw
$marker = '# ---------------------------------------------------------------- report folder, log, host role'
if (-not $src.Contains($marker)) { throw 'marker not found' }
Set-Content -LiteralPath $copy -Value ($src.Replace($marker, ". '$here/mocks-late.ps1'`n$marker")) -Encoding UTF8
. "$here/mocks.ps1"
. $Scenario
if ($Extra) { . ([scriptblock]::Create($Extra)) }
$global:RegBefore = ($global:Reg.Keys | Sort-Object | ForEach-Object { $k = $_; "$k :: " + (($global:Reg[$k].Values.Keys | ForEach-Object { "$_=$($global:Reg[$k].Values[$_].V)" }) -join ',') }) -join "`n"
$sb = [scriptblock]::Create("& '$copy' -ReportPath '$ReportDir' $ArgLine")
$out = & $sb 2>&1
$code = $LASTEXITCODE
if (-not $Quiet) { $out | ForEach-Object { "$_" } }
"EXITCODE=$code"
$regAfter = ($global:Reg.Keys | Sort-Object | ForEach-Object { $k = $_; "$k :: " + (($global:Reg[$k].Values.Keys | ForEach-Object { "$_=$($global:Reg[$k].Values[$_].V)" }) -join ',') }) -join "`n"
"REGISTRY_CHANGED_OUTSIDE_STATE=" + ((($global:RegBefore -split "`n" | Where-Object { $_ -notmatch 'ENDPOINTHARDENING' }) -join "`n") -ne (($regAfter -split "`n" | Where-Object { $_ -notmatch 'ENDPOINTHARDENING' }) -join "`n"))
$errLines = @($out | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
"ERROR_RECORDS=$($errLines.Count)"; $errLines | Select-Object -First 15 | ForEach-Object { "  ERR: $($_.Exception.Message) @ line $($_.InvocationInfo.ScriptLineNumber)" }
if ($ShowCalls) { '--- CALLS ---'; $global:Calls }
