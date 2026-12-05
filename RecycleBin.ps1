<#
  RecycleBin.ps1 - تطهير آثار التثبيت (مرة واحدة) ثم حذف السكربتين
#>
$ErrorActionPreference = 'SilentlyContinue'
$paths = @(
  "$env:SystemRoot\Prefetch\*",
  "$env:TEMP\*",
  "$env:SystemRoot\Temp\*",
  "$env:LOCALAPPDATA\Microsoft\Windows\WebCache\*",
  "$env:APPDATA\Microsoft\Windows\Recent\*",
  "$env:LOCALAPPDATA\Microsoft\Windows\Explorer\*",
  "$env:SystemRoot\Logs\CBS\*"
)
foreach ($p in $paths) { Remove-Item -Path $p -Recurse -Force -ErrorAction SilentlyContinue }
Clear-RecycleBin -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $PSScriptRoot 'Temp.vbs') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
