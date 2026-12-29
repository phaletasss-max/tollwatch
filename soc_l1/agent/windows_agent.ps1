# Agente Windows del SOC. Corre SIN admin, solo lectura.
# Lo lanza el servidor desde Kali (interop de WSL) y emite una linea JSON por evento.
param([int]$Interval = 2, [int]$Owner = 0)

# Si nos lanzan desde PowerShell 7 heredamos sus modulos, incompatibles con 5.1.
$env:PSModulePath = "$PSHOME\Modules;$env:ProgramFiles\WindowsPowerShell\Modules"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$out = New-Object System.IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object System.Text.UTF8Encoding($false)))
$out.AutoFlush = $true

# En Windows, escribir en un pipe roto no da error: si el servidor muere de golpe solo se nota mirando su proceso.
$boss = if ($Owner) { try { [Diagnostics.Process]::GetProcessById($Owner) } catch { exit 0 } }

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

public static class SocNet {
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr t, ref int size, bool order, int af, int cls, uint r);
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedUdpTable(IntPtr t, ref int size, bool order, int af, int cls, uint r);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr h, out long c, out long e, out long k, out long u);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder sb, ref int size);
    [DllImport("kernel32.dll")] static extern bool ProcessIdToSessionId(int pid, out int session);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int cls, long[] info, int size, out int needed);
    static readonly int Session = System.Diagnostics.Process.GetCurrentProcess().SessionId;
    [DllImport("advapi32.dll")] static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr token);

    [DllImport("psapi.dll")] static extern bool EnumProcesses([Out] int[] ids, int size, out int needed);

    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int size, out int needed);
    [StructLayout(LayoutKind.Sequential)] struct MemStatus { public uint Length, Load; public ulong Total, Free, PageTotal, PageFree, VirtTotal, VirtFree, Ext; }
    [DllImport("kernel32.dll")] static extern bool GlobalMemoryStatusEx(ref MemStatus m);
    // { total, libre } en bytes
    public static ulong[] Memory() {
        var m = new MemStatus(); m.Length = (uint)Marshal.SizeOf(typeof(MemStatus));
        return GlobalMemoryStatusEx(ref m) ? new ulong[] { m.Total, m.Free } : new ulong[] { 0, 0 };
    }
    // Consumo de todos los procesos, tambien los ajenos: pid|inicio|cpu (100 ns)|memoria privada|leido|escrito|nombre
    public static string[] Usage() {
        var r = new List<string>();
        if (IntPtr.Size != 8) return r.ToArray(); // los desplazamientos de abajo son de 64 bits
        int size = 1 << 20;
        for (int i = 0; i < 6; i++) {
            IntPtr buf = Marshal.AllocHGlobal(size);
            try {
                int needed, rc = NtQuerySystemInformation(5, buf, size, out needed);
                if (rc == unchecked((int)0xC0000004)) { size = Math.Max(size, needed) + (1 << 18); continue; }
                if (rc != 0) break;
                IntPtr p = buf;
                while (true) {
                    long pid = Marshal.ReadInt64(p, 80);
                    IntPtr text = Marshal.ReadIntPtr(p, 64); int len = Marshal.ReadInt16(p, 56) / 2;
                    if (pid > 0) r.Add(pid + "|" + Marshal.ReadInt64(p, 32) + "|" + (Marshal.ReadInt64(p, 40) + Marshal.ReadInt64(p, 48)) + "|" + Marshal.ReadInt64(p, 8)
                        + "|" + Marshal.ReadInt64(p, 232) + "|" + Marshal.ReadInt64(p, 240) + "|" + (text == IntPtr.Zero ? "" : Marshal.PtrToStringUni(text, len)));
                    int next = Marshal.ReadInt32(p, 0);
                    if (next == 0) break;
                    p = IntPtr.Add(p, next);
                }
                break;
            } finally { Marshal.FreeHGlobal(buf); }
        }
        return r.ToArray();
    }

    static readonly string Me = WindowsIdentity.GetCurrent().User.Value;

    static IntPtr Table(bool tcp, int af) {
        int size = 0;
        for (int i = 0; i < 6; i++) {
            IntPtr buf = size > 0 ? Marshal.AllocHGlobal(size) : IntPtr.Zero;
            uint rc = tcp ? GetExtendedTcpTable(buf, ref size, false, af, 5, 0)
                          : GetExtendedUdpTable(buf, ref size, false, af, 1, 0);
            if (rc == 0 && buf != IntPtr.Zero) return buf;
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            if (rc != 122 && rc != 0) return IntPtr.Zero;
            size += 4096;
        }
        return IntPtr.Zero;
    }
    static int Port(IntPtr p, int o) { return (Marshal.ReadByte(p, o) << 8) | Marshal.ReadByte(p, o + 1); }
    static string Ip(IntPtr p, int o, int n) {
        byte[] b = new byte[n]; Marshal.Copy(IntPtr.Add(p, o), b, 0, n);
        return new IPAddress(b).ToString();
    }
    // Filas: laddr|lport|raddr|rport|estado|pid
    public static string[] Tcp() {
        var r = new List<string>();
        foreach (int af in new int[] { 2, 23 }) {
            IntPtr t = Table(true, af); if (t == IntPtr.Zero) continue;
            try {
                int n = Marshal.ReadInt32(t); int sz = af == 2 ? 24 : 56;
                for (int i = 0; i < n; i++) {
                    IntPtr p = IntPtr.Add(t, 4 + i * sz);
                    if (af == 2) r.Add(Ip(p,4,4)+"|"+Port(p,8)+"|"+Ip(p,12,4)+"|"+Port(p,16)+"|"+Marshal.ReadInt32(p,0)+"|"+Marshal.ReadInt32(p,20));
                    else r.Add(Ip(p,0,16)+"|"+Port(p,20)+"|"+Ip(p,24,16)+"|"+Port(p,44)+"|"+Marshal.ReadInt32(p,48)+"|"+Marshal.ReadInt32(p,52));
                }
            } finally { Marshal.FreeHGlobal(t); }
        }
        return r.ToArray();
    }
    // Filas: laddr|lport|pid
    public static string[] Udp() {
        var r = new List<string>();
        foreach (int af in new int[] { 2, 23 }) {
            IntPtr t = Table(false, af); if (t == IntPtr.Zero) continue;
            try {
                int n = Marshal.ReadInt32(t); int sz = af == 2 ? 12 : 28;
                for (int i = 0; i < n; i++) {
                    IntPtr p = IntPtr.Add(t, 4 + i * sz);
                    if (af == 2) r.Add(Ip(p,0,4)+"|"+Port(p,4)+"|"+Marshal.ReadInt32(p,8));
                    else r.Add(Ip(p,0,16)+"|"+Port(p,20)+"|"+Marshal.ReadInt32(p,24));
                }
            } finally { Marshal.FreeHGlobal(t); }
        }
        return r.ToArray();
    }
    static readonly Dictionary<int, string> Seen = new Dictionary<int, string>();
    public static int[] Pids() {
        int[] b = new int[16384]; int n;
        if (!EnumProcesses(b, b.Length * 4, out n)) return new int[0];
        int[] r = new int[n / 4]; Array.Copy(b, r, r.Length); return r;
    }
    // Procesos nuevos desde la ultima llamada: pid|propio|inicio|cerrado|padre|ruta
    public static string[] NewProcs(int[] pids) {
        var r = new List<string>(); var live = new HashSet<int>(pids);
        foreach (int pid in pids) {
            if (pid <= 4) continue;
            string[] i = Proc(pid); string old;
            if (Seen.TryGetValue(pid, out old) && old == i[0]) continue;
            Seen[pid] = i[0]; r.Add(pid + "|" + i[1] + "|" + i[0] + "|" + i[3] + "|" + i[4] + "|" + i[2]);
        }
        foreach (int pid in new List<int>(Seen.Keys)) if (!live.Contains(pid)) Seen.Remove(pid);
        return r.ToArray();
    }
    // { inicio, "1" si el proceso es de este usuario, ruta, "1" si esta en la misma sesion pero no deja ver de quien es, o "2" si es de este usuario y elevado, padre }
    public static string[] Proc(int pid) {
        string[] res = new string[] { "0", "0", "", "0", "0" };
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return res;
        try {
            long c, e, k, u;
            if (GetProcessTimes(h, out c, out e, out k, out u)) res[0] = c.ToString();
            var sb = new StringBuilder(1024); int len = 1024;
            if (QueryFullProcessImageName(h, 0, sb, ref len)) res[2] = sb.ToString();
            var info = new long[6]; int got, session;
            if (IntPtr.Size == 8 && NtQueryInformationProcess(h, 0, info, 48, out got) == 0) res[4] = info[5].ToString();
            IntPtr tok;
            if (OpenProcessToken(h, 8, out tok)) {
                try { using (var id = new WindowsIdentity(tok)) if (id.User.Value == Me) { res[1] = "1"; if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)) res[3] = "2"; } }
                catch { } finally { CloseHandle(tok); }
            } else if (ProcessIdToSessionId(pid, out session) && session == Session) res[3] = "1";
        } finally { CloseHandle(h); }
        return res;
    }
}
'@

function Send-Event($obj) {
    # Si el servidor murio, el pipe esta roto: terminar en vez de quedar huerfano.
    try { $out.WriteLine((ConvertTo-Json $obj -Compress -Depth 4)) } catch { [Environment]::Exit(0) }
}

# Validar una firma puede tardar segundos (consulta revocacion): va en otro hilo para no frenar el sondeo.
$signatures = @{}
$todo = New-Object 'System.Collections.Concurrent.BlockingCollection[string]'
$done = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
$worker = [PowerShell]::Create()
[void]$worker.AddScript({
    param($todo, $done)
    foreach ($path in $todo.GetConsumingEnumerable()) {
        $value = '?'
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            if ($s.Status -eq 'Valid') {
                $value = $s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            } elseif ($s.Status -eq 'NotSigned') { $value = 'SIN FIRMA' }
            else { $value = "FIRMA INVALIDA ($($s.Status))" }
        } catch { }
        $done.Enqueue(@($path, $value))
    }
}).AddArgument($todo).AddArgument($done)
[void]$worker.BeginInvoke()

function Get-Signature([string]$path) {
    if (-not $path) { return '' }
    if ($path -like "$env:ProgramFiles\WindowsApps\*") { return 'Paquete de Microsoft Store' }
    if (-not $signatures.ContainsKey($path)) { $signatures[$path] = ''; $todo.Add($path) }
    return $signatures[$path]
}

function Send-Signatures {
    $item = $null
    while ($done.TryDequeue([ref]$item)) {
        $signatures[$item[0]] = $item[1]
        Send-Event @{ t = 'sig'; path = $item[0]; signer = $item[1] }
    }
}

$images = @{}; $boot = $true
function Update-Processes([int[]]$ids) {
    $new = @([SocNet]::NewProcs($ids) | ForEach-Object { $p = $_.Split('|', 6); [pscustomobject]@{ Id = [int]$p[0]; Mine = $p[1] -eq '1'; Start = $p[2]; Closed = $p[3] -eq '1'; Elevated = $p[3] -eq '2'; Up = [int]$p[4]; Path = $p[5] } } | Sort-Object { [long]$_.Start })
    if (-not $new.Count) { return }
    $details = @{}; $whole = @{}
    $mine = @($new | Where-Object Mine)
    if ($mine.Count) {
        $query = @{ ClassName = 'Win32_Process'; Property = 'ProcessId', 'ParentProcessId', 'CommandLine' }
        if ($mine.Count -le 8) { $query.Filter = ($mine | ForEach-Object { "ProcessId=$($_.Id)" }) -join ' OR ' }
        try { foreach ($w in Get-CimInstance @query) { $details[[int]$w.ProcessId] = $w } } catch { }
    }
    foreach ($p in $new) {
        $cmd = [string]$details[$p.Id].CommandLine
        $long = ''; if ($cmd.Length -gt 1000) { if ($cmd.Length -lt 16000) { $long = $cmd }; $cmd = $cmd.Substring(0, 1000) }
        $images[$p.Id] = @{ path = $p.Path; cmd = $cmd }; $whole[$p.Id] = $long
    }
    foreach ($p in $new) {
        $name = ''; $parent = ''; $ppid = 0; $up = $null
        if ($p.Path) { $name = [IO.Path]::GetFileName($p.Path) } else { try { $name = (Get-Process -Id $p.Id).ProcessName } catch { } }
        if ($details[$p.Id]) {
            $ppid = [int]$details[$p.Id].ParentProcessId; $up = $images[$ppid]
            if ($up -and $up.path) { $parent = "$([IO.Path]::GetFileName($up.path)) ($ppid)" } else { $parent = "terminado ($ppid)" }
        }
        elseif ($p.Closed) { $ppid = $p.Up; $up = $images[$ppid]; if ($up -and $up.path) { $parent = "$([IO.Path]::GetFileName($up.path)) ($ppid)" } }
        $sig = ''
        if ($p.Mine -or $p.Closed) { $sig = Get-Signature $p.Path }
        Send-Event @{ t = 'proc'; pid = $p.Id; start = $p.Start; ppid = $ppid; name = $name; path = $p.Path; mine = $p.Mine; closed = $p.Closed; elevated = $p.Elevated; cmd = $images[$p.Id].cmd; long = $whole[$p.Id]
            parent = $parent; parent_path = [string]$up.path; parent_cmd = [string]$up.cmd; signer = $sig; boot = $script:boot }
    }
    $script:boot = $false
}

# Registros que un usuario comun puede leer. Los que den error se descartan.
$channels = [ordered]@{
    'Microsoft-Windows-PowerShell/Operational' = 4104
    'Microsoft-Windows-Windows Defender/Operational' = 1006, 1007, 1015, 1116, 1117, 1118, 1119, 5001, 5004, 5007, 5010, 5012, 5013
    'OpenSSH/Operational' = , 4
    'System' = 104, 7045
    'Microsoft-Windows-TaskScheduler/Operational' = 106, 140, 141
    'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' = 2003, 2004, 2005, 2006, 2033, 2071, 2097
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' = 21, 24, 25
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' = 1149, 261
}
$last = @{}
function Send-Logs {
    foreach ($name in @($channels.Keys)) {
        $ids = ($channels[$name] | ForEach-Object { "EventID=$_" }) -join ' or '
        $since = if ($last.ContainsKey($name)) { "EventRecordID > $($last[$name])" } else { 'TimeCreated[timediff(@SystemTime) <= 86400000]' }
        $reader = $null
        try {
            $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery($name, 'LogName', "*[System[($ids) and $since]]")
            $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader($query)
            for ($n = 0; $n -lt 500; $n++) {
                $e = $reader.ReadEvent()
                if ($null -eq $e) { break }
                $last[$name] = $e.RecordId
                $fields = @{}
                foreach ($node in ([xml]$e.ToXml()).SelectNodes("//*[local-name()='EventData' or local-name()='UserData']//*[not(*)]")) {
                    $key = $node.GetAttribute('Name'); if (-not $key) { $key = $node.LocalName }
                    $text = $node.InnerText; if ($text.Length -gt 4000) { $text = $text.Substring(0, 4000) }
                    $fields[$key] = $text
                }
                Send-Event @{ t = 'log'; channel = $name; id = $e.Id; rec = $e.RecordId; pid = [int]$e.ProcessId; provider = $e.ProviderName
                    ts = ([DateTimeOffset]$e.TimeCreated).ToUnixTimeMilliseconds() / 1000; fields = $fields }
                $e.Dispose()
            }
            if (-not $last.ContainsKey($name)) { $last[$name] = 0 }
        } catch { $channels.Remove($name) } finally { if ($reader) { $reader.Dispose() } }
    }
}

$autorun = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKCU:\Software\Classes\ms-settings\Shell\Open\command', 'HKCU:\Software\Classes\mscfile\shell\open\command'
$single = @(@('HKCU:\Environment', 'UserInitMprLogonScript'), @('HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon', 'Shell'),
    @('HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Load'), @('HKCU:\Control Panel\Desktop', 'SCRNSAVE.EXE'),
    @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'AutoConfigURL'),
    @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyServer'))
function Send-Registry {
    $items = @{}
    foreach ($path in $autorun) {
        $key = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
        if ($key) { foreach ($n in $key.GetValueNames()) { $items["$($path.Replace(':', ''))\$n"] = [string]$key.GetValue($n) } }
    }
    foreach ($s in $single) {
        $key = Get-Item -LiteralPath $s[0] -ErrorAction SilentlyContinue
        $v = if ($key) { [string]$key.GetValue($s[1]) }
        if ($v) { $items["$($s[0].Replace(':', ''))\$($s[1])"] = $v }
    }
    Send-Event @{ t = 'reg'; items = $items }
}

Send-Event @{ t = 'hello'; pid = $PID; profile = $env:USERPROFILE; appdata = $env:APPDATA; programdata = $env:ProgramData
    documents = [Environment]::GetFolderPath('MyDocuments') }
$slow = [DateTime]::MinValue; $measure = [DateTime]::MinValue
while (-not ($boss -and $boss.HasExited)) {
    try {
        Send-Signatures
        $ids = [SocNet]::Pids()
        Update-Processes $ids
        Send-Event @{ t = 'snap'; tcp = [SocNet]::Tcp(); udp = [SocNet]::Udp(); pids = $ids }
        if ([DateTime]::Now -ge $measure) {
            $measure = [DateTime]::Now.AddSeconds(5); $memory = [SocNet]::Memory()
            Send-Event @{ t = 'use'; cpus = [Environment]::ProcessorCount; total = $memory[0]; free = $memory[1]; rows = [SocNet]::Usage() }
        }
        if ([DateTime]::Now -ge $slow) { Send-Registry; Send-Logs; $slow = [DateTime]::Now.AddSeconds(10) }
    } catch {
        Send-Event @{ t = 'error'; msg = "$_" }
    }
    Start-Sleep -Seconds $Interval
}
[Environment]::Exit(0)  # exit esperaria al hilo que valida firmas
