# Czujka uninstaller for Windows. Removes autostart, tray, shortcut, the binary and its PATH entry.
# User data (database, settings, logs) stays unless -Purge is given.
#   powershell -ExecutionPolicy Bypass -File scripts\uninstall.ps1 [-Purge]
[CmdletBinding()]
param([switch]$Purge)
$ErrorActionPreference = 'Stop'

$installDir = Join-Path $env:LOCALAPPDATA 'Programs\Czujka'
$dest = Join-Path $installDir 'czujka.exe'
$dataHome = if ($env:CZUJKA_HOME) { $env:CZUJKA_HOME } else { Join-Path $env:LOCALAPPDATA 'HEXART\Czujka' }

if (Test-Path -LiteralPath $dest) {
  try { & $dest service uninstall | Out-Null } catch { Write-Warning "service uninstall: $_" }
  try { & $dest stop | Out-Null } catch { }
}

# PATH entry.
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath) {
  $kept = @($userPath -split ';' | Where-Object { $_ -ne '' -and $_.TrimEnd('\') -ine $installDir.TrimEnd('\') })
  if ($kept.Count -ne @($userPath -split ';' | Where-Object { $_ -ne '' }).Count) {
    [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
  }
}

# Binary folder (only our files).
if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force }
if ((Test-Path -LiteralPath $installDir) -and -not (Get-ChildItem -LiteralPath $installDir -Force)) { Remove-Item -LiteralPath $installDir -Force }

$installJson = Join-Path $dataHome 'install.json'
if (Test-Path -LiteralPath $installJson) { Remove-Item -LiteralPath $installJson -Force }

if ($Purge -and (Test-Path -LiteralPath $dataHome)) {
  Remove-Item -LiteralPath $dataHome -Recurse -Force
  Write-Host "Removed data: $dataHome"
} else {
  Write-Host "Data kept: $dataHome (use -Purge to remove it)"
}
Write-Host 'Czujka removed.'
