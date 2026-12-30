"""SOC de demostración: datos inventados, sin recolectores ni proxy."""
import json
import math
import os
import random
import sys
import tempfile
import threading
import time
from pathlib import Path

os.environ["SOC_DATA"] = tempfile.mkdtemp(prefix="soc-demo-")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from soc_l1 import analyst, server
from soc_l1.collectors.base import NO_PROC
from soc_l1.collectors.logs import log_event

random.seed(4)
now = time.time()


class Fake:
    every = 5
    def __init__(self, name): self.name = name
    @property
    def status(self): return {"name": self.name, "ok": True, "msg": "activo", "last": time.time()}
    def start(self): pass
    def stop(self): pass


def discover(self):
    self.collectors = [Fake("Windows"), Fake("Linux"), Fake("Registros Linux"), Fake("Suricata")]
    w, l = self._tracker("Windows", "windows"), self._tracker("Linux", "linux")
    self.iocs.add("203.0.113.66", "demo")
    d, base = self.detector, {"src": "Windows", "proto": "tcp", "dir": "out", "laddr": "192.0.2.5", "lport": 50000, "raddr": "198.51.100.8", "rport": 443,
        "scope": "publica", "host": "", "ptr": "", "pid": 10, "proc": "chrome.exe", "path": r"C:\App\a.exe", "cmd": "", "parent": "explorer.exe (4)", "signer": "Acme", "owner": "usuario", "state": "CERRADA"}
    P = [("chrome.exe", "a.example.net", 30), ("chrome.exe", "x.example.org", 8), ("Teams.exe", "b.example.com", 12), ("code.exe", "c.example.dev", 6), ("node.exe", "e.example.io", 5), ("raro.exe", "f.example.net", 2)]
    # Programas inventados con lo que los distingue: con qué corren, qué IA los abrió y si son de administrador
    who = lambda name, **more: self.store.add_proc({**NO_PROC, "src": "Windows", "pid": 99999900, "ppid": 4, "ts": now, "name": name, "owner": "usuario", "tokens": "[]", **more})
    L = [("python.exe", "paquetes.example", who("python.exe", ai="claude")), ("java.exe", "repo.example", who("java.exe")), ("powershell.exe", "descargas.example", who("powershell.exe", admin=1)),
         ("cmd.exe", "archivos.example", who("cmd.exe", ai="opencode", admin=1)), ("claude.exe", "api.example", who("claude.exe", ai="claude")), ("python.exe", "datos.example", who("python.exe"))]
    for proc, ptr, pid in L:
        self.store.add_flow({**base, "proc": proc, "ptr": ptr, "proc_id": pid, "start": now - 200, "end": now - 190})
    for _ in range(500):
        proc, ptr, _w = random.choices(P, [p[2] for p in P])[0]
        st = now - random.random() ** 2 * 3500
        self.store.add_flow({**base, "proc": proc, "ptr": ptr, "start": st, "end": st + 5})
    ev = {**w.base("network_connection"), "ProcessName": "raro.exe", "Image": r"C:\Users\x\Downloads\raro.exe", "CommandLine": "raro.exe", "Initiated": "true", "Scope": "publica",
          "Remote": "203.0.113.66", "RemoteIp": "203.0.113.66", "RemotePort": 4444, "Port": 4444, "Arrow": "→", "SignatureStatus": "unsigned", "Owner": "usuario"}
    # Un proceso inventado para la ficha. Su hora de inicio no existe: responder no alcanza a ningún programa real.
    odd = {**NO_PROC, "name": "raro.exe", "path": ev["Image"], "cmd": "raro.exe --silencioso", "parent": "explorer.exe (4)", "owner": "usuario", "ppid": 4, "start": "1", "signer": "sin firma"}
    child = {**odd, "name": "cmd.exe", "path": r"C:\Windows\System32\cmd.exe", "cmd": "cmd.exe /c whoami", "parent": "raro.exe (99999991)", "ppid": 99999991, "signer": "Acme"}
    w.process(odd, 99999991, replay=True)
    w.process(child, 99999992, replay=True)
    self.collectors[0].procs, self.collectors[0].tracker = {99999991: odd, 99999992: child}, w
    ev["_proc"] = odd["id"]
    for i in range(5):
        t = now - random.random() * 3400
        fid = self.store.add_flow({**base, "proc": "raro.exe", "path": ev["Image"], "raddr": "203.0.113.66", "rport": 4444, "start": t, "end": t + 3})
        d.event(ev, t, flow_id=fid)
        d.event({**ev, "_proc": None, "ProcessName": "svchost.exe", "Image": r"C:\Windows\System32\svchost.exe", "Initiated": "false", "Scope": "lan", "RemoteIp": "192.0.2.77", "Remote": "192.0.2.77", "LocalPort": 3389, "SignatureStatus": "valid", "RemotePort": 50100, "Arrow": "←"}, t)
    p = lambda img, cmd, parent: d.event({**w.base("process_creation"), "Image": img, "ProcessName": img.split("\\")[-1], "CommandLine": cmd, "ParentImage": parent, "ParentName": parent.split("\\")[-1], "Owner": "usuario"}, now - random.random() * 3000)
    ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    p(ps, "powershell -w hidden -ep bypass -enc " + "QUJD" * 20, r"C:\Office\WINWORD.EXE")
    p(ps, "powershell -c \"iwr <img src=x onerror=alert(1)> | iex\"", r"C:\Windows\explorer.exe")
    d.event({**w.base("registry_set"), "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Actualizador", "Details": r"C:\Users\x\AppData\Local\raro.exe", "Action": "creado"}, now - 900)
    for i in range(12):
        d.event({**l.base("log"), **log_event("sshd", f"Failed password for invalid user u{i} from 198.51.100.23 port 4{i} ssh2")}, now - 1500 + i * 5)
    d.event({**l.base("file_event"), "TargetFilename": "/home/x/.ssh/authorized_keys", "Action": "modificado"}, now - 1300)
    d.event({**l.base("suricata"), "Signature": "Demo: posible explotación web", "AlertSeverity": 2, "SourceIp": "198.51.100.23", "DestinationIp": "192.0.2.5", "DestinationPort": 80}, now - 1200)
    programs = [("chrome.exe", r"C:\App\chrome.exe", 14, .06, 160, "usuario"), ("Teams.exe", r"C:\App\Teams.exe", 5, .05, 210, "usuario"), ("code.exe", r"C:\App\code.exe", 8, .07, 170, "usuario"),
                ("MsMpEng.exe", "", 1, .2, 260, "sistema"), ("node.exe", r"C:\App\node.exe", 3, .04, 120, "usuario"), ("explorer.exe", r"C:\Windows\explorer.exe", 1, .03, 140, "usuario"),
                ("raro.exe", r"C:\Users\x\Downloads\raro.exe", 1, .05, 60, "usuario")]
    procs, used, rows = {}, {}, {}
    for n, (name, path, count, *_, owner) in enumerate(programs):
        for i in range(count):
            procs[1000 + n * 100 + i * 4] = {**NO_PROC, "name": name, "path": path, "cmd": f'"{path}"' if path else "", "owner": owner, "signer": "SIN FIRMA" if name == "raro.exe" else "Acme"}

    def measure(t):
        for pid in procs:
            name, _, count, cpu, mem, _ = programs[(pid - 1000) // 100]
            hot = 5 if name == "raro.exe" and t > now - 900 else cpu * (1 + math.sin(t / 400 + pid)) * random.uniform(.5, 1.5)
            used[pid] = used.get(pid, 0) + hot * 5
            rows[pid] = ("1", used[pid], mem * (1 + .1 * math.sin(t / 900 + pid)) * 1048576, 0, used[pid] * 200000, name)
        w.usage.sample(dict(rows), procs.get, 12, 32 << 30, (13 + math.sin(t / 700)) * (1 << 30), t)
    for i in range(1800, -1, -1):
        measure(now - i * 5)

    def usage():
        while True:
            time.sleep(5)
            measure(time.time())
    threading.Thread(target=usage, daemon=True).start()
    self.store.triage(2, "escalada", "Revisar origen con el router")
    self.store.triage(4, "en_curso", "")

    def traffic():
        rng = random.Random()
        while True:
            time.sleep(rng.random() * 1.6)
            t, roll = time.time(), rng.random()
            if roll > .45 and roll < .82:
                proc, ptr, pid = rng.choice(L)
                self.store.add_flow({**base, "proc": proc, "ptr": ptr, "proc_id": pid, "start": t, "end": t + 1})
            elif roll < .82:
                proc, ptr, _ = rng.choice(P[:5])
                inbound = roll < .18
                self.store.add_flow({**base, "proc": "svchost.exe" if inbound else proc, "dir": "in" if inbound else "out", "scope": "lan" if inbound else "publica",
                                     "lport": 445 if inbound else 50000, "raddr": "192.0.2.30" if inbound else base["raddr"], "ptr": "" if inbound else ptr, "start": t, "end": t + 1})
            elif roll < .85:
                fid = self.store.add_flow({**base, "proc": "raro.exe", "path": ev["Image"], "raddr": "203.0.113.66", "rport": 4444, "start": t, "end": t + 1})
                d.event(ev, t, flow_id=fid)
            elif roll < .89:
                p(ps, "powershell -w hidden -ep bypass -enc " + "QUJD" * 20, r"C:\Office\WINWORD.EXE")
            elif roll < .95:
                rdp = {**base, "proc": "svchost.exe", "dir": "in", "scope": "lan", "raddr": "192.0.2.77", "lport": 3389, "rport": 50100, "start": t, "end": t + 1}
                d.event({**ev, "_proc": None, "ProcessName": "svchost.exe", "Image": r"C:\Windows\System32\svchost.exe", "Initiated": "false", "Scope": "lan", "RemoteIp": "192.0.2.77",
                         "Remote": "192.0.2.77", "LocalPort": 3389, "SignatureStatus": "valid", "RemotePort": 50100, "Arrow": "←"}, t, flow_id=self.store.add_flow(rdp))
            else:
                d.event({**l.base("log"), **log_event("sshd", "Accepted publickey for ana from 192.0.2.40 port 50022 ssh2")}, t)
    threading.Thread(target=traffic, daemon=True).start()


def fake_ai(provider, key, model, system, text, schema):
    """Respuesta de ejemplo: la demostración no envía nada."""
    alerts = json.loads(text[text.index("{"):text.rindex("</datos>")])["alertas"]
    by = {a["regla"]: a["id"] for a in reversed(alerts)}
    out, acts = [], []
    for rule, verdict, why, act, reason in (
            ("IOC-001", "peligroso", "raro.exe, sin firma y en Descargas, habla con una dirección que está en una lista de amenazas.", "pausar", "Frena la conexión mientras averiguás de dónde salió. Se puede reanudar."),
            ("PROC-004", "peligroso", "Word abrió PowerShell oculto. Un documento normal no hace eso.", "escalar", "Conviene que lo vea alguien con más experiencia."),
            ("AUTH-002", "sospechoso", "Alguien probó doce usuarios seguidos por SSH. No hay señales de que haya entrado.", "nota", "Bloquear esa dirección en el router y no aceptar contraseñas por SSH.")):
        if rule in by:
            out.append({"id": by[rule], "veredicto": verdict, "confianza": "alta", "explicacion": why})
            acts.append({"alerta": by[rule], "tipo": act, "motivo": reason})
    time.sleep(1)
    ids = lambda *rules: [by[r] for r in rules if r in by]
    if "hallazgos" in schema["properties"]:
        return json.dumps({
            "titulo": "Informe de seguridad semanal", "resumen": "Hubo un incidente grave: raro.exe, un programa sin firma, se conectó varias veces con una dirección de una lista de amenazas y se instaló para arrancar solo.\n\nTambién hubo intentos de adivinar un usuario por SSH. No hay señales de que hayan entrado.",
            "hallazgos": [{"titulo": "Un programa sin firma habla con una dirección peligrosa", "gravedad": "critica", "alertas": ids("IOC-001"), "que_paso": "raro.exe se ejecutó desde Descargas y se comunicó por el puerto 4444. Además se agregó al inicio de Windows.", "que_hacer": "Pausarlo, ponerlo en cuarentena y quitarlo del inicio. Cambiar las contraseñas usadas en esta PC."},
                          {"titulo": "Word abrió PowerShell oculto", "gravedad": "alta", "alertas": ids("PROC-004"), "que_paso": "Un documento lanzó una consola escondida con una orden codificada.", "que_hacer": "Buscar qué documento fue, no volver a abrirlo y borrarlo."},
                          {"titulo": "Intentos de entrar por SSH", "gravedad": "media", "alertas": ids("AUTH-002"), "que_paso": "Una dirección probó doce usuarios seguidos.", "que_hacer": "Usar claves en lugar de contraseñas y cerrar el puerto en el router."}],
            "recomendaciones": ["Aislar raro.exe hoy.", "Encontrar el documento de Word y borrarlo.", "Desactivar las contraseñas en SSH."], "limites": "No se sabe cómo llegó raro.exe a la carpeta Descargas."}), 4820, 610
    if "ajustes" in schema["properties"]:
        tweak = lambda kind, k, v, why: {"tipo": kind, "clave": k, "valor": v, "motivo": why}
        return json.dumps({"resumen": "Te propongo tres cambios. Con los dos primeros te enterás antes de lo peligroso, y con el tercero dejás de recibir avisos de un programa conocido.\n\n¿Usás escritorio remoto en esta PC? Si no lo usás, conviene vigilar también el puerto 3389.",
                           "alertas": [], "acciones": [], "ajustes": [tweak("avisos", "", "7", "Te llega una notificación también por lo sospechoso."), tweak("puertos_estrictos", "", "si", "Si un programa nuevo abre un puerto a la red, te enterás enseguida."),
                                                                      tweak("permitir_programa", "Teams.exe", "", "Es un programa firmado que abrís todos los días.")]}), 6350, 290
    said = "Hay algo urgente: raro.exe se conecta con un equipo peligroso y se instaló para arrancar solo. Empezá por pausarlo.\n\nDespués mirá qué documento de Word abrió PowerShell. Los intentos por SSH no parecen haber entrado."
    return json.dumps({"resumen": said, "alertas": out, "acciones": acts}), 4210, 380


analyst.call = fake_ai
analyst.Analyst.key = lambda self, provider: "demostración" if provider == "anthropic" else ""
server.Soc._discover = discover
sys.argv = ["soc", "--sin-proxy", "--sin-avisos"]
sys.exit(server.main())
