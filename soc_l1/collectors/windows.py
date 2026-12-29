"""Windows: lanza el agente PowerShell (nativo o desde WSL) y traduce sus eventos."""
import hashlib
import json
import ntpath
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path

from ..identity import ai_of
from ..net import clean_ip
from .base import NO_PROC, Collector
from .logs import ssh_fields
from .files import registry_events

STATES = {2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2",
          8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}
CHANNELS = {"Microsoft-Windows-PowerShell/Operational": "powershell", "Microsoft-Windows-Windows Defender/Operational": "windefend",
            "OpenSSH/Operational": "openssh", "System": "system", "Microsoft-Windows-TaskScheduler/Operational": "taskscheduler",
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall": "firewall-as",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": "terminalservices-localsessionmanager",
            "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational": "terminalservices-remoteconnectionmanager"}
AGENT = Path(__file__).resolve().parent.parent / "agent/windows_agent.ps1"


def in_wsl():
    try:
        return "microsoft" in Path("/proc/version").read_text().lower()
    except OSError:
        return False


def powershell():
    """Ruta de powershell.exe, o None si este equipo no tiene Windows accesible."""
    if os.name == "nt" or in_wsl():
        found = shutil.which("powershell.exe")
        fallback = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
        return found or (fallback if os.path.exists(fallback) else None)
    return None


def local_path(win_path):
    """Ruta de Windows vista desde donde corre el SOC."""
    if os.name == "nt":
        return Path(win_path)
    return Path(subprocess.check_output(["wslpath", "-u", win_path], text=True).strip())


def seen_from_here(path):
    """Como local_path, pero sin lanzar un proceso: C:\\x -> /mnt/c/x."""
    text = str(path)
    if os.name == "nt":
        return Path(text)
    drive = re.match(r"^([A-Za-z]):[\\/](.*)$", text, re.S)
    if drive:
        return Path(f"/mnt/{drive[1].lower()}", drive[2].replace("\\", "/"))
    share = re.match(r"^\\\\wsl(?:\.localhost|\$)\\([^\\]+)\\(.*)$", text, re.S)
    if share and share[1] == os.environ.get("WSL_DISTRO_NAME"):
        return Path("/", share[2].replace("\\", "/"))
    raise ValueError("ruta no accesible desde el SOC")


# powershell.exe [opciones que no ejecutan nada] -File "script" …
# Windows separa solo con espacio y tabulador; con otro espacio Unicode, lo que se ve acá no sería lo que se ejecuta
PS_FILE = re.compile(r'^(?:"[^"]*"|[^ "]+)((?: +-(?:NoProfile|NonInteractive|NoLogo|Sta|Mta|(?:WindowStyle|ExecutionPolicy) +[a-z]+))*) +-File +(?:"([^"]+)"|([^ "]+))(?= |$)(.*)$', re.I | re.A)
PS_ARGS = re.compile(r"(?: +-?[\w.]{1,40})* *", re.A)  # un argumento más complejo podría ser código


def ps_script(p):
    """Script que ejecuta un PowerShell, con su huella, para poder permitir ese contenido exacto. Vacío ante cualquier duda."""
    cmd = p["cmd"].replace("\t", " ")
    # El agente corta las órdenes en 1000 unidades UTF-16 (un emoji son dos): de una más larga no se sabe cómo sigue
    m = None if len(cmd.encode("utf-16-le", "surrogatepass")) >= 2000 or re.search(r"[^\S ]|[\x00-\x1f]", cmd) else PS_FILE.match(cmd)
    shell = re.sub(r"^/mnt/([a-z])/", r"\1:/", (powershell() or "").replace("\\", "/"), flags=re.I).lower()
    if not m or not shell or p["path"].replace("\\", "/").lower() != shell:  # otro programa con ese nombre podría ejecutar cualquier cosa
        return {}
    path = m[2] or m[3]
    if not re.match(r"^[A-Za-z]:[\\/]", path) or ntpath.normpath(path) != path.replace("/", "\\"):  # con «..» no se sabe a simple vista dónde está
        return {}
    try:
        with open(seen_from_here(path), "rb") as f:
            data, st = f.read(5_000_001), os.fstat(f.fileno())
    except (OSError, ValueError):
        return {"Script": path}
    started = int(p.get("start") or 0) / 1e7 - 11644473600
    # Cambiado después de arrancar: lo que hay ahora puede no ser lo que se ejecutó. Es una ayuda, no una prueba: las fechas se pueden falsificar
    # Sin -NoProfile también corre el perfil, que no está en la huella
    if len(data) > 5_000_000 or max(st.st_mtime, st.st_ctime) >= started or not PS_ARGS.fullmatch(m[4]) or "-noprofile" not in m[1].lower():
        return {"Script": path}
    return {"Script": path, "ScriptHash": hashlib.sha256(data).hexdigest()}


class Helper:
    """El PowerShell que ejecuta una respuesta o muestra un aviso, hasta que el recolector lo ve pasar."""

    def __init__(self):
        self.who, self.ready, self.until = None, threading.Event(), time.time() + 120


class WindowsCollector(Collector):
    def __init__(self, tracker, cfg, store, on_ready):
        super().__init__("Windows", 5)
        self.tracker, self.cfg, self.store, self.on_ready = tracker, cfg, store, on_ready
        self.procs, self.proxy_clients, self.child, self.agent = {}, {}, None, 0
        self.helpers = {}  # orden exacta de cada PowerShell que lanza la respuesta -> quién dijo ser

    def tick(self):
        script = str(AGENT) if os.name == "nt" else subprocess.check_output(["wslpath", "-w", str(AGENT)], text=True).strip()
        self.procs, tail = {}, ""
        self.child = subprocess.Popen(
            [powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
             "-Interval", str(self.cfg["interval"]), *(["-Owner", str(os.getpid())] if os.name == "nt" else [])],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
            cwd=None if os.name == "nt" else "/mnt/c", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for line in self.child.stdout:
            try:
                ev = json.loads(line)
            except ValueError:
                tail = line.strip() or tail
                continue
            self.handle(ev)
        raise RuntimeError(f"el agente se detuvo: {tail or self.child.wait()}")

    def handle(self, ev):
        getattr(self, "on_" + ev["t"])(ev)

    def on_hello(self, ev):
        self.agent = ev["pid"]
        self.tracker.own_pids = {ev["pid"]}
        self.status.update(ok=False, msg="cargando")
        self.on_ready(ev["profile"], ev["appdata"], ev["programdata"], ev["documents"])

    def on_error(self, ev):
        self.status.update(ok=False, msg=ev["msg"])

    def on_proc(self, ev):
        p = {k: ev[k] or "" for k in ("name", "path", "cmd", "parent", "parent_path", "parent_cmd", "signer")}
        parent = self.procs.get(ev["ppid"]) or {}
        if int(parent.get("start") or 0) > int(ev.get("start") or 0):
            parent = {}  # el número del padre se reutilizó
        # Windows no deja que un programa común mire a uno elevado: si está en esta sesión y lo abrió uno del usuario, corre como administrador
        elevated = ev.get("closed") and parent.get("owner") in ("usuario", "admin")
        p["owner"] = "usuario" if ev["mine"] else "admin" if elevated else "sistema"
        p.update(start=ev.get("start", ""), ppid=ev["ppid"], parent_id=parent.get("id"), local=seen_from_here, ai=ai_of(p, parent), elevated=ev.get("elevated"))
        p["shown"] = ps_script(p)
        p["full"] = ev.get("long") or p["cmd"] + ("…" if len(p["cmd"]) >= 1000 else "")  # cortada: el final no se conoce
        self.procs[ev["pid"]] = p
        if ev["pid"] != self.agent:
            self.tracker.own_pids.discard(ev["pid"])  # es un proceso nuevo: si el número era nuestro, se reutilizó
        if ev["ppid"] in self.tracker.own_pids and p["name"].lower() in ("conhost.exe", "csc.exe", "cvtres.exe"):  # consola y compilador del agente
            self.tracker.own_pids.add(ev["pid"])
        if self.helpers and p["path"] and p["path"].lower() == (self.procs.get(self.agent) or {}).get("path", "").lower():  # el mismo PowerShell que el agente
            helper = self.helpers.get(" ".join(p["cmd"].replace('"', "").split()).partition(" ")[2])
            if helper and helper.ready.wait(10) and helper.who == (ev["pid"], str(ev.get("start"))):  # puede verse antes de que se presente
                self.tracker.own_pids.add(ev["pid"])
        self.tracker.process(p, ev["pid"], replay=ev["boot"])

    def on_sig(self, ev):
        for p in self.procs.values():
            if p["path"] == ev["path"]:
                p["signer"] = ev["signer"]
        self.tracker.signed(ev["path"], ev["signer"])

    def on_reg(self, ev):
        for e in registry_events(self.store, ev["items"] or {}):
            self.tracker.detector.event({**self.tracker.base("registry_set"), **e})

    def on_log(self, ev):
        """El agente reenvía las últimas 24 h al arrancar; el marcador evita contar dos veces."""
        mark = "log:" + ev["channel"]
        if ev["rec"] <= int(self.store.setting(mark) or 0):
            return
        self.store.set_setting(mark, ev["rec"])
        if ev["pid"] in self.tracker.own_pids:
            return
        fields = {k: v for k, v in (ev["fields"] or {}).items() if v}
        cat = "ps_script" if ev["id"] == 4104 else "log"
        if fields.get("payload"):  # OpenSSH: el usuario y el origen vienen dentro del texto
            fields.update(ssh_fields(fields["payload"]))
        message = fields.get("payload") or "; ".join(f"{k}={v}" for k, v in fields.items())[:600]
        self.tracker.detector.event({**self.tracker.base(cat), "_services": (CHANNELS[ev["channel"]],), **fields, "EventID": ev["id"],
                                     "Provider": ev["provider"], "Channel": ev["channel"], "Message": message}, ev["ts"])

    def on_snap(self, ev):
        conns, listens, proxied = [], [], {}
        for row in ev["tcp"] or []:
            la, lp, ra, rp, st, pid = row.split("|")
            la, ra, lp, rp, pid = clean_ip(la), clean_ip(ra), int(lp), int(rp), int(pid)
            if st == "2":
                listens.append(("tcp", la, lp, pid))
                continue
            conns.append(("tcp", la, lp, ra, rp, STATES.get(int(st), st), pid))
            if rp == self.cfg["proxy_port"] and ra == "127.0.0.1" and pid > 4:
                proxied[lp] = self.proc(pid)
        for row in ev["udp"] or []:
            la, lp, pid = row.split("|")
            listens.append(("udp", clean_ip(la), int(lp), int(pid)))
        self.proxy_clients = proxied
        self.tracker.snapshot(conns, listens, self.proc)
        live = set(ev["pids"])
        self.procs = {k: v for k, v in self.procs.items() if k in live}
        self.status.update(ok=True, msg="activo", last=time.time())

    def on_use(self, ev):
        rows = {}
        for row in ev["rows"] or []:
            pid, start, cpu, mem, read, write, name = row.split("|", 6)
            rows[int(pid)] = (start, int(cpu) / 1e7, int(mem), int(read), int(write), name)
        self.tracker.usage.sample(rows, lambda pid: {**self.proc(pid), "owner": self.proc(pid)["owner"].replace("desconocido", "sistema")}, ev["cpus"], ev["total"], ev["total"] - ev["free"])

    def helper(self, script, args, data=None, seconds=60):
        """Ejecuta un script propio y devuelve lo que dijo. data va en JSON por la entrada, no en la línea de comandos."""
        native = os.name == "nt"
        path = str(script) if native else subprocess.check_output(["wslpath", "-w", str(script)], text=True).strip()
        args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path, *args, "-Mark", secrets.token_hex(8)]
        # El ayudante dice quién es por su propia salida: el recolector exime a ese proceso y a ninguno más, aunque copien la orden
        helper = Helper()
        self.helpers = {**{k: h for k, h in self.helpers.items() if h.until > time.time()}, " ".join(" ".join(args).split()): helper}
        r = subprocess.Popen([powershell(), *args], stdin=subprocess.DEVNULL if data is None else subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
                             cwd=None if native else "/mnt/c", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        limit = threading.Timer(seconds, r.kill)
        limit.start()
        try:
            with r:
                m = re.match(r"\ufeff?soy (\d+) (\d+)\s*$", r.stdout.readline())
                helper.who = (int(m[1]), m[2]) if m else None
                helper.ready.set()
                if data is not None:
                    try:
                        r.stdin.write(json.dumps(data))
                        r.stdin.close()
                    except OSError:  # terminó antes de leerlo
                        pass
                return r.stdout.read()
        finally:
            limit.cancel()
            helper.ready.set()

    def proc(self, pid):
        if pid == 4:
            return {**NO_PROC, "name": "System", "owner": "sistema"}
        return self.procs.get(pid, NO_PROC)

    def stop(self):
        super().stop()
        if self.child and self.child.poll() is None:
            self.child.terminate()
