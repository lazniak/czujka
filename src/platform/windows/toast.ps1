# Czujka: one OS notification. Fixed script; all data arrives in environment variables (never in the script text).
# CZUJKA_N_TITLE, CZUJKA_N_BODY, CZUJKA_N_LEVEL, CZUJKA_N_APPID, CZUJKA_N_ICON
$ErrorActionPreference = 'Stop'
$title = [string]$env:CZUJKA_N_TITLE
$body = [string]$env:CZUJKA_N_BODY
$appId = [string]$env:CZUJKA_N_APPID
$icon = [string]$env:CZUJKA_N_ICON
$level = [string]$env:CZUJKA_N_LEVEL
try {
  $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
  $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
  $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
  $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text></text><text></text></binding></visual></toast>')
  $nodes = $xml.GetElementsByTagName('text')
  $null = $nodes.Item(0).AppendChild($xml.CreateTextNode($title))
  $null = $nodes.Item(1).AppendChild($xml.CreateTextNode($body))
  $toast = New-Object Windows.UI.Notifications.ToastNotification $xml
  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
} catch {
  # Fallback: balloon from a temporary tray icon.
  Add-Type -AssemblyName System.Windows.Forms
  Add-Type -AssemblyName System.Drawing
  $ni = New-Object System.Windows.Forms.NotifyIcon
  if ($icon -and (Test-Path -LiteralPath $icon)) { $ni.Icon = New-Object System.Drawing.Icon -ArgumentList $icon }
  else { $ni.Icon = [System.Drawing.SystemIcons]::Information }
  $ni.Text = 'Czujka'
  $ni.Visible = $true
  $tip = [System.Windows.Forms.ToolTipIcon]::Info
  if ($level -eq 'alert') { $tip = [System.Windows.Forms.ToolTipIcon]::Error } elseif ($level -eq 'warn') { $tip = [System.Windows.Forms.ToolTipIcon]::Warning }
  $ni.ShowBalloonTip(8000, $title, $body, $tip)
  Start-Sleep -Seconds 9
  $ni.Dispose()
}
