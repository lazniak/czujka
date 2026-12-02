# Czujka tray helper (Windows PowerShell 5.1). Installed to <home>\app\tray.ps1 with a UTF-8 BOM and started at
# logon by `czujka tray` (which checks this file first). Polls /api/v1/overview every 30 s with the local token,
# sent only after the daemon proved it holds the token (Test-Czujka, S-05).
# All texts are fixed; values from the daemon are shown only as numbers.
param(
  [Parameter(Mandatory = $true)][string]$CzujkaHome,
  [Parameter(Mandatory = $true)][string]$Exe,
  [string]$ExeArg = '',
  [string]$Lang = 'en'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$created = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\HEXART.Czujka.Tray', [ref]$created)
if (-not $created) { exit 0 }

$runDir = Join-Path $CzujkaHome 'run'
$appDir = Join-Path $CzujkaHome 'app'
$stopFile = Join-Path $runDir 'tray.stop'
$pidFile = Join-Path $runDir 'tray.pid'
if (Test-Path -LiteralPath $stopFile) { Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue }
Set-Content -LiteralPath $pidFile -Value $PID -Encoding ASCII

$texts = @{
  pl = @{
    open = 'Otwórz panel'; check = 'Sprawdź teraz'; status = 'Stan'; quit = 'Zakończ'
    ok = 'Czujka: wszystko w porządku'; warn = 'Czujka: są luki do naprawy'; alert = 'Czujka: pilne luki (P1)'
    down = 'Czujka: demon nie działa'; unknown = 'Czujka: brak skanu'
    checking = 'Pobieranie danych rozpoczęte. Wynik pojawi się w panelu.'
    alertBody = 'Nowe pilne znaleziska. Otwórz panel.'
    statusBody = 'Otwarte: P1 {0}, P2 {1}, P3 {2}, P4 {3}. Po terminie: {4}.'
  }
  en = @{
    open = 'Open panel'; check = 'Check now'; status = 'Status'; quit = 'Quit'
    ok = 'Czujka: all clear'; warn = 'Czujka: vulnerabilities to fix'; alert = 'Czujka: urgent vulnerabilities (P1)'
    down = 'Czujka: daemon is not running'; unknown = 'Czujka: not scanned yet'
    checking = 'Data update started. Results will appear in the panel.'
    alertBody = 'New urgent findings. Open the panel.'
    statusBody = 'Open: P1 {0}, P2 {1}, P3 {2}, P4 {3}. Overdue: {4}.'
  }
}
if ($Lang -ne 'pl') { $Lang = 'en' }
$L = $texts[$Lang]

function Get-Daemon {
  $port = 47650
  $info = Join-Path $runDir 'daemon.json'
  if (Test-Path -LiteralPath $info) {
    try { $j = Get-Content -LiteralPath $info -Raw | ConvertFrom-Json; if ($j.port) { $port = [int]$j.port } } catch { }
  }
  $token = $null
  $tf = Join-Path $runDir 'token'
  if (Test-Path -LiteralPath $tf) { $token = (Get-Content -LiteralPath $tf -Raw).Trim() }
  return @{ port = $port; token = $token }
}

function ConvertTo-B64Url([byte[]]$Bytes) {
  return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

# Only 127.0.0.1, never a proxy. Returns the parsed JSON body (or $null).
function Send-Local([int]$Port, [string]$Method, [string]$Path, [string]$Body, [string]$Token) {
  $req = [System.Net.HttpWebRequest]::Create('http://127.0.0.1:' + $Port + $Path)
  $req.Method = $Method
  $req.Proxy = $null
  $req.Timeout = 5000
  $req.Accept = 'application/json'
  if ($Token) { $req.Headers.Add('Authorization', 'Bearer ' + $Token) }
  if ($Method -ne 'GET') {
    $req.Headers.Add('X-Czujka', '1')
    $req.ContentType = 'application/json'
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $req.ContentLength = $bytes.Length
    $s = $req.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
  }
  $resp = $req.GetResponse()
  try {
    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
    $text = $reader.ReadToEnd()
  } finally { $resp.Close() }
  if ($text) { return ($text | ConvertFrom-Json) }
  return $null
}

# S-05: the token goes only to a daemon that proves it holds it. The tray sends a random nonce and expects
# base64url(HMAC-SHA256(key = token, msg = 'czujka-ping|' + nonce + '|' + port)); a program that took the port
# cannot compute it, so it never receives the token.
function Test-Czujka($D) {
  if (-not $D.token) { return $false }
  $nb = New-Object byte[] 32
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($nb) } finally { $rng.Dispose() }
  $nonce = ConvertTo-B64Url $nb
  try { $j = Send-Local $D.port 'GET' ('/api/v1/ping?nonce=' + $nonce) '' $null } catch { return $false }
  if (-not $j -or [string]$j.name -ne 'czujka' -or -not ($j.proof -is [string])) { return $false }
  $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, [System.Text.Encoding]::UTF8.GetBytes($D.token))
  try { $want = ConvertTo-B64Url ($hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('czujka-ping|' + $nonce + '|' + $D.port))) }
  finally { $hmac.Dispose() }
  $got = [string]$j.proof
  if ($got.Length -ne $want.Length) { return $false }
  $diff = 0
  for ($i = 0; $i -lt $want.Length; $i++) { $diff = $diff -bor ([int][char]$want[$i] -bxor [int][char]$got[$i]) }
  return ($diff -eq 0)
}

function Invoke-Czujka([string]$Method, [string]$Path, [string]$Body) {
  $d = Get-Daemon
  if (-not (Test-Czujka $d)) { throw 'daemon not verified' }
  return Send-Local $d.port $Method $Path $Body $d.token
}

function Start-Czujka([string[]]$CmdArgs) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $Exe
  $all = @()
  if ($ExeArg) { $all += $ExeArg }
  $all += $CmdArgs
  $psi.Arguments = ($all | ForEach-Object { '"' + $_ + '"' }) -join ' '
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  [void][System.Diagnostics.Process]::Start($psi)
}

$size = [System.Windows.Forms.SystemInformation]::SmallIconSize
function Get-TrayIcon([string]$Name) {
  return New-Object System.Drawing.Icon -ArgumentList (Join-Path $appDir ('tray-' + $Name + '.ico')), $size
}
$icons = @{ ok = (Get-TrayIcon 'ok'); warn = (Get-TrayIcon 'warn'); alert = (Get-TrayIcon 'alert') }

$ni = New-Object System.Windows.Forms.NotifyIcon
$ni.Icon = $icons.ok
$ni.Text = 'Czujka'
$ni.Visible = $true

$script:last = ''
$script:overview = $null
function Update-State {
  $state = 'down'
  $ov = $null
  try { $ov = Invoke-Czujka 'GET' '/api/v1/overview' ''; $state = [string]$ov.light } catch { $state = 'down' }
  if ($state -eq 'alert') { $ni.Icon = $icons.alert }
  elseif ($state -eq 'ok') { $ni.Icon = $icons.ok }
  else { $ni.Icon = $icons.warn }
  $text = $L[$state]
  if (-not $text) { $text = $L['unknown'] }
  $ni.Text = $text.Substring(0, [Math]::Min(63, $text.Length))
  if ($state -eq 'alert' -and $script:last -ne 'alert') {
    $ni.ShowBalloonTip(8000, 'Czujka', $L['alertBody'], [System.Windows.Forms.ToolTipIcon]::Error)
  }
  $script:last = $state
  $script:overview = $ov
}

function Show-Status {
  Update-State
  $o = $script:overview
  if ($o) { $msg = [string]::Format($L['statusBody'], [int]$o.open.P1, [int]$o.open.P2, [int]$o.open.P3, [int]$o.open.P4, [int]$o.overdue) }
  else { $msg = $L['down'] }
  $ni.ShowBalloonTip(6000, 'Czujka', $msg, [System.Windows.Forms.ToolTipIcon]::Info)
}

function Stop-Tray {
  $timer.Stop()
  $ni.Visible = $false
  $ni.Dispose()
  Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $stopFile -Force -ErrorAction SilentlyContinue
  [System.Windows.Forms.Application]::Exit()
}

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$miOpen = $menu.Items.Add($L['open'])
$miOpen.Font = New-Object System.Drawing.Font($miOpen.Font, [System.Drawing.FontStyle]::Bold)
$miOpen.add_Click({ try { Start-Czujka @('open') } catch { } })
$miCheck = $menu.Items.Add($L['check'])
$miCheck.add_Click({
  try { [void](Invoke-Czujka 'POST' '/api/v1/feeds/update' '{}'); $ni.ShowBalloonTip(4000, 'Czujka', $L['checking'], [System.Windows.Forms.ToolTipIcon]::Info) }
  catch { $ni.ShowBalloonTip(4000, 'Czujka', $L['down'], [System.Windows.Forms.ToolTipIcon]::Warning) }
})
$miStatus = $menu.Items.Add($L['status'])
$miStatus.add_Click({ try { Show-Status } catch { } })
[void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$miQuit = $menu.Items.Add($L['quit'])
$miQuit.add_Click({ try { Start-Czujka @('stop') } catch { }; Stop-Tray })
$ni.ContextMenuStrip = $menu
$ni.add_DoubleClick({ try { Start-Czujka @('open') } catch { } })

$script:ticks = 0
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 2000
$timer.add_Tick({
  try {
    if (Test-Path -LiteralPath $stopFile) { Stop-Tray; return }
    $script:ticks++
    if ($script:ticks -ge 15) { $script:ticks = 0; Update-State }
  } catch { }
})

try { Update-State } catch { }
$timer.Start()
[System.Windows.Forms.Application]::Run()
try { $mutex.ReleaseMutex() } catch { }
