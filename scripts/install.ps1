# Czujka installer for Windows. No administrator rights. Safe to run again (upgrade or repair).
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 [-Source <czujka.exe>] [-NoStart] [-SkipVerify]
# The binary must match its line in SHA256SUMS next to it (S-15). -SkipVerify installs without that check (your
# own build you trust); it prints a warning.
# Copies the binary to %LOCALAPPDATA%\Programs\Czujka, records its SHA-256 in install.json (self-check
# binary.hash), adds the folder to the user PATH, installs autostart and the tray, starts the daemon.
[CmdletBinding()]
param(
  [string]$Source = '',
  [switch]$NoStart,
  [switch]$SkipVerify
)
$ErrorActionPreference = 'Stop'

# Started from PowerShell 7, Windows PowerShell inherits a PSModulePath with version 7 modules and cannot load its
# own (ConvertFrom-Json "not recognized"). Point it back at the modules of this edition.
if ($PSVersionTable.PSVersion.Major -lt 6) {
  $env:PSModulePath = @(
    (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules'),
    (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'),
    (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules')
  ) -join ';'
}

# SHA-256 through .NET, not Get-FileHash: that cmdlet lives in a module Windows PowerShell cannot load when it is
# started from PowerShell 7 (inherited PSModulePath), and the installer must not depend on how it was launched.
function Get-Sha256([string]$Path) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $stream = [System.IO.File]::OpenRead($Path)
  try { return ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant() }
  finally { $stream.Dispose(); $sha.Dispose() }
}

$installDir = Join-Path $env:LOCALAPPDATA 'Programs\Czujka'
$dest = Join-Path $installDir 'czujka.exe'
$dataHome = if ($env:CZUJKA_HOME) { $env:CZUJKA_HOME } else { Join-Path $env:LOCALAPPDATA 'HEXART\Czujka' }

# 1. Find the binary: explicit path, next to this script (release zip), or dist\ in the repository.
if (-not $Source) {
  $candidates = @(
    (Join-Path $PSScriptRoot 'czujka.exe'),
    (Join-Path $PSScriptRoot 'czujka-windows-x64.exe'),
    (Join-Path $PSScriptRoot '..\dist\czujka-windows-x64.exe')
  )
  $Source = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $Source -or -not (Test-Path -LiteralPath $Source)) { throw 'czujka.exe not found. Build it with: bun scripts/build.ts --target bun-windows-x64' }
$Source = (Resolve-Path -LiteralPath $Source).Path

# 2. Verify against SHA256SUMS next to the binary. Missing file or missing line: refuse unless -SkipVerify.
$sumsFile = Join-Path (Split-Path -Parent $Source) 'SHA256SUMS'
$srcHash = Get-Sha256 $Source
$name = Split-Path -Leaf $Source
$line = $null
if (Test-Path -LiteralPath $sumsFile) {
  $line = Get-Content -LiteralPath $sumsFile | Where-Object { $_ -match ('\s\*?' + [regex]::Escape($name) + '$') } | Select-Object -First 1
}
if ($line) {
  if ($line.Split(' ')[0].ToLowerInvariant() -ne $srcHash) { throw "Checksum mismatch for $name. Download again." }
} elseif ($SkipVerify) {
  Write-Warning '!!! SHA256SUMS check SKIPPED (-SkipVerify). Install only a binary you built yourself or verified another way. !!!'
} else {
  throw "No SHA256SUMS line for $name next to the binary. Use the files of the release as they are, or -SkipVerify for your own build."
}

# 3. Stop a running copy before replacing it.
if (Test-Path -LiteralPath $dest) {
  try { & $dest stop | Out-Null } catch { }
}

# 4. Copy atomically (temporary file in the same folder, then rename).
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
New-Item -ItemType Directory -Force -Path $dataHome | Out-Null
$tmp = Join-Path $installDir ('.czujka.' + [guid]::NewGuid().ToString('N') + '.tmp')
Copy-Item -LiteralPath $Source -Destination $tmp -Force
# Copies left aside by an earlier update: removed once no process runs from them.
Get-ChildItem -LiteralPath $installDir -Filter 'czujka.exe.old-*' -ErrorAction SilentlyContinue | ForEach-Object {
  try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop } catch { }
}
try {
  Move-Item -LiteralPath $tmp -Destination $dest -Force -ErrorAction Stop
} catch {
  # The file is in use: an AI client keeps "czujka mcp" running from it. Windows lets a running program be renamed,
  # so the old copy steps aside and the new one takes its place. Those clients use the old copy until they restart.
  $aside = Join-Path $installDir ('czujka.exe.old-' + [guid]::NewGuid().ToString('N'))
  Rename-Item -LiteralPath $dest -NewName (Split-Path -Leaf $aside) -ErrorAction Stop
  try {
    Move-Item -LiteralPath $tmp -Destination $dest -Force -ErrorAction Stop
  } catch {
    Rename-Item -LiteralPath $aside -NewName (Split-Path -Leaf $dest)
    throw
  }
  Write-Warning 'An AI client is using the previous version (czujka mcp). Restart that client to switch it to the new one.'
}
$hash = Get-Sha256 $dest
if ($hash -ne $srcHash) { throw 'Copy verification failed.' }

# 5. install.json for the self-check (data folder, user-only).
$version = (& $dest version --json | ConvertFrom-Json).version
$info = [ordered]@{ name = 'czujka'; version = $version; path = $dest; sha256 = $hash; installedAt = (Get-Date).ToUniversalTime().ToString('o') }
$infoTmp = Join-Path $dataHome ('.install.' + [guid]::NewGuid().ToString('N') + '.tmp')
[System.IO.File]::WriteAllText($infoTmp, ($info | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
Move-Item -LiteralPath $infoTmp -Destination (Join-Path $dataHome 'install.json') -Force

# 6. User PATH (HKCU\Environment), only when missing.
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$parts = @($userPath -split ';' | Where-Object { $_ -ne '' })
if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $installDir.TrimEnd('\') })) {
  [Environment]::SetEnvironmentVariable('Path', (($parts + $installDir) -join ';'), 'User')
  Write-Host "Added to PATH: $installDir (new terminals)"
}

# 7. Autostart, tray, Start menu shortcut; then the daemon.
& $dest service install
if ($LASTEXITCODE -ne 0) { throw "czujka service install failed ($LASTEXITCODE)" }
if (-not $NoStart) {
  & $dest start
  if ($LASTEXITCODE -ne 0) { throw "czujka start failed ($LASTEXITCODE)" }
}
Write-Host "Czujka $version installed: $dest"
