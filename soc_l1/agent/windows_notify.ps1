# Muestra una notificacion de Windows. Sin admin. Lo lanza notify.py, que manda el texto en JSON por la entrada: nunca por la linea de comandos.
param([string]$Mark)
$env:PSModulePath = "$PSHOME\Modules"  # ningun modulo de carpetas que otro programa pueda modificar
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
$me = [Diagnostics.Process]::GetCurrentProcess()
[Console]::WriteLine("soy $PID $($me.StartTime.ToFileTimeUtc())"); [Console]::Out.Flush()

$m = [Console]::In.ReadToEnd() | ConvertFrom-Json
if ($m.url -notmatch '^http://127\.0\.0\.1:\d{1,5}/(#alerta=\d{1,12})?$') { 'enlace no valido'; exit 1 }
# Con este nombre figura en Windows, y ahi mismo se puede silenciar. Solo para este usuario.
$key = 'HKCU:\Software\Classes\AppUserModelId\TollWatch'
if (-not (Test-Path $key)) { [void](New-Item $key -Force) }
Set-ItemProperty $key DisplayName 'TollWatch'

[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml('<toast activationType="protocol"><visual><binding template="ToastGeneric"><text/><text/><text placement="attribution"/></binding></visual><actions><action content="Ver alerta" activationType="protocol" arguments=""/><action content="Cerrar" activationType="system" arguments="dismiss"/></actions></toast>')
$toast = $x.DocumentElement
$toast.SetAttribute('launch', $m.url)
if ($m.urgent) { $toast.SetAttribute('scenario', 'reminder') }  # queda en pantalla hasta que alguien la cierre
$texts = $x.GetElementsByTagName('text')
# El texto se agrega como texto: nada de lo que diga puede convertirse en un boton o un enlace
$i = 0; foreach ($t in @($m.title, $m.body, $m.note)) { [void]$texts.Item($i).AppendChild($x.CreateTextNode([string]$t)); $i++ }
$x.GetElementsByTagName('action').Item(0).SetAttribute('arguments', $m.url)
$audio = $x.CreateElement('audio')
if ($m.sound) { $audio.SetAttribute('src', 'ms-winsoundevent:Notification.Default') } else { $audio.SetAttribute('silent', 'true') }
[void]$toast.AppendChild($audio)

$n = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('TollWatch')
$n.Show((New-Object Windows.UI.Notifications.ToastNotification $x))
Start-Sleep -Milliseconds 400  # si el proceso termina antes, Windows puede descartarla
if ("$($n.Setting)" -in 'Enabled', '') { 'enviada' } else { 'apagadas' }
