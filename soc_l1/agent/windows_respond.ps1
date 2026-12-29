# Pausa, reanuda o termina procesos de este usuario. Sin admin. Lo lanza response.py y responde "pid resultado" por linea.
param([Parameter(Mandatory)][ValidateSet('terminar', 'pausar', 'reanudar')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^\d+:\d+(,\d+:\d+)*$')][string]$Targets, [string]$Mark)
$env:PSModulePath = "$PSHOME\Modules"  # ningun modulo de carpetas que otro programa pueda modificar
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
$me = [Diagnostics.Process]::GetCurrentProcess()
[Console]::WriteLine("soy $PID $($me.StartTime.ToFileTimeUtc())"); [Console]::Out.Flush()

if ($Action -ne 'terminar') {
    $nt = Add-Type -Name Nt -Namespace Soc -PassThru -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(System.IntPtr h); [DllImport("ntdll.dll")] public static extern int NtResumeProcess(System.IntPtr h);'
}
foreach ($t in $Targets.Split(',')) {
    $id, $start = $t.Split(':')
    try {
        try { $p = [Diagnostics.Process]::GetProcessById([int]$id); $h = $p.Handle }
        catch [ArgumentException] { "$id ya no existe"; continue }
        # Con el proceso abierto, Windows no reutiliza su numero. Si la hora no coincide es otro programa.
        if ($p.StartTime.ToFileTimeUtc() -ne [long]$start) { "$id ya no existe"; continue }
        if ($Action -eq 'terminar') {
            # La consola de un programa se cierra sola con el, y mientras tanto Windows niega el acceso
            try { $p.Kill() } catch { if (-not $p.WaitForExit(3000)) { throw } }
            if ($p.WaitForExit(5000)) { "$id ok" } else { "$id sigue abierto" }
        } else {
            $rc = if ($Action -eq 'pausar') { $nt::NtSuspendProcess($h) } else { $nt::NtResumeProcess($h) }
            if ($rc -eq 0) { "$id ok" } else { "$id error 0x{0:X8}" -f $rc }
        }
    } catch {
        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
        "$id $($e.Message -replace '\s+', ' ')"
    }
}
