# Activa o revierte la inspeccion HTTP(S) SOLO para el usuario actual (HKCU). No requiere admin.
param([Parameter(Mandatory)][ValidateSet('on', 'off')][string]$Action, [int]$Port = 8900)
# Si nos lanzan desde PowerShell 7 heredamos sus modulos, incompatibles con 5.1.
$env:PSModulePath = "$PSHOME\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
$ErrorActionPreference = 'Stop'
$inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$own = 'HKCU:\Software\SOC-L1'
$pac = "http://127.0.0.1:$Port/proxy.pac"
$now = (Get-ItemProperty $inet).AutoConfigURL

if ($Action -eq 'on') {
    try { [void](Invoke-WebRequest $pac -UseBasicParsing -TimeoutSec 5) }
    catch { Write-Host 'El SOC no esta corriendo. Abri SOC.cmd primero.'; exit 1 }
    try { $pem = [Text.Encoding]::ASCII.GetString((Invoke-WebRequest "http://127.0.0.1:$Port/mitmproxy-ca.pem" -UseBasicParsing).RawContentStream.ToArray()) }
    catch { Write-Host 'No hay certificado de mitmproxy: instala mitmproxy y reinicia el SOC.'; exit 1 }
    # Otro programa podria estar ocupando el puerto: el certificado tiene que ser igual al archivo de este usuario.
    $files = @()
    $local = Join-Path $env:USERPROFILE '.mitmproxy\mitmproxy-ca-cert.pem'
    if (Test-Path $local) { $files += [IO.File]::ReadAllText($local) }
    if (Get-Command wsl.exe -ErrorAction SilentlyContinue) { $files += (& wsl.exe -e sh -c 'cat ~/.mitmproxy/mitmproxy-ca-cert.pem' 2>$null) -join '' }
    if (@($files | ForEach-Object { $_ -replace '\s', '' }) -cnotcontains ($pem -replace '\s', '')) {
        Write-Host 'El certificado recibido no coincide con el de mitmproxy de este usuario. No se instalo nada.'; exit 1
    }
    $b64 = $pem -replace '-----[A-Z ]+-----', '' -replace '\s', ''
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [Convert]::FromBase64String($b64))
    if (-not (Test-Path $own)) { [void](New-Item $own) }
    if (-not (Test-Path "Cert:\CurrentUser\Root\$($cert.Thumbprint)")) {
        Write-Host 'Windows va a pedir confirmacion para confiar en el certificado de mitmproxy. Huella SHA1:'
        Write-Host "  $($cert.Thumbprint)"
        $store = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'CurrentUser')
        $store.Open('ReadWrite')
        try { $store.Add($cert) } finally { $store.Close() }
        Set-ItemProperty $own -Name Cert -Value $cert.Thumbprint
    }
    if ($now -ne $pac) {
        Set-ItemProperty $own -Name PreviousPac -Value ([string]$now)
        Set-ItemProperty $inet -Name AutoConfigURL -Value $pac
    }
    Write-Host 'Inspeccion HTTPS ACTIVADA para este usuario. Reinicia el navegador.'
} else {
    $saved = Get-ItemProperty $own -ErrorAction SilentlyContinue
    if ($now -eq $pac) {
        if ($saved.PreviousPac) { Set-ItemProperty $inet -Name AutoConfigURL -Value $saved.PreviousPac }
        else { Remove-ItemProperty $inet -Name AutoConfigURL }
    }
    # Solo se quita el certificado si lo instalo este script.
    if ($saved.Cert -and (Test-Path "Cert:\CurrentUser\Root\$($saved.Cert)")) {
        Write-Host 'Windows va a pedir confirmacion para quitar el certificado.'
        Remove-Item "Cert:\CurrentUser\Root\$($saved.Cert)"
    }
    Remove-Item $own -ErrorAction SilentlyContinue
    Write-Host 'Inspeccion HTTPS DESACTIVADA.'
}
# Avisar a los programas abiertos que cambio la configuracion de red del usuario.
$api = Add-Type -Name WinInet -Namespace Soc -PassThru -MemberDefinition '[DllImport("wininet.dll")] public static extern bool InternetSetOption(System.IntPtr h, int o, System.IntPtr b, int l);'
[void]$api::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
[void]$api::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
