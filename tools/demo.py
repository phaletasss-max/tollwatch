"""SOC de demostración: datos inventados, sin recolectores ni proxy."""
import os
import random
import sys
import tempfile
import threading
import time
from pathlib import Path

os.environ["SOC_DATA"] = tempfile.mkdtemp(prefix="soc-demo-")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from soc_l1 import server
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
    P = [("chrome.exe", "a.example.net", 30), ("chrome.exe", "x.example.org", 8), ("Teams.exe", "b.example.com", 12), ("code.exe", "c.example.dev", 6), ("node.exe", "e.example.io", 5), ("raro.exe", "f.vps-x.net", 2)]
    for _ in range(500):
        proc, ptr, _w = random.choices(P, [p[2] for p in P])[0]
        st = now - random.random() ** 2 * 3500
        self.store.add_flow({**base, "proc": proc, "ptr": ptr, "start": st, "end": st + 5})
    ev = {**w.base("network_connection"), "ProcessName": "raro.exe", "Image": r"C:\Users\x\Downloads\raro.exe", "CommandLine": "raro.exe", "Initiated": "true", "Scope": "publica",
          "Remote": "203.0.113.66", "RemoteIp": "203.0.113.66", "RemotePort": 4444, "Port": 4444, "Arrow": "→", "SignatureStatus": "unsigned", "Owner": "usuario"}
    for i in range(5):
        t = now - random.random() * 3400
        fid = self.store.add_flow({**base, "proc": "raro.exe", "path": ev["Image"], "raddr": "203.0.113.66", "rport": 4444, "start": t, "end": t + 3})
        d.event(ev, t, flow_id=fid)
        d.event({**ev, "ProcessName": "svchost.exe", "Image": r"C:\Windows\System32\svchost.exe", "Initiated": "false", "Scope": "lan", "RemoteIp": "192.0.2.77", "Remote": "192.0.2.77", "LocalPort": 3389, "SignatureStatus": "valid", "RemotePort": 50100, "Arrow": "←"}, t)
    p = lambda img, cmd, parent: d.event({**w.base("process_creation"), "Image": img, "ProcessName": img.split("\\")[-1], "CommandLine": cmd, "ParentImage": parent, "ParentName": parent.split("\\")[-1], "Owner": "usuario"}, now - random.random() * 3000)
    ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    p(ps, "powershell -w hidden -ep bypass -enc " + "QUJD" * 20, r"C:\Office\WINWORD.EXE")
    p(ps, "powershell -c \"iwr <img src=x onerror=alert(1)> | iex\"", r"C:\Windows\explorer.exe")
    d.event({**w.base("registry_set"), "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Actualizador", "Details": r"C:\Users\x\AppData\Local\raro.exe", "Action": "creado"}, now - 900)
    for i in range(12):
        d.event({**l.base("log"), **log_event("sshd", f"Failed password for invalid user u{i} from 198.51.100.23 port 4{i} ssh2")}, now - 1500 + i * 5)
    d.event({**l.base("file_event"), "TargetFilename": "/home/x/.ssh/authorized_keys", "Action": "modificado"}, now - 1300)
    d.event({**l.base("suricata"), "Signature": "Demo: posible explotación web", "AlertSeverity": 2, "SourceIp": "198.51.100.23", "DestinationIp": "192.0.2.5", "DestinationPort": 80}, now - 1200)
    self.store.triage(2, "escalada", "Revisar origen con el router")
    self.store.triage(4, "en_curso", "")

    def traffic():
        rng = random.Random()
        while True:
            time.sleep(rng.random() * 1.6)
            t, roll = time.time(), rng.random()
            if roll < .82:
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
                d.event({**ev, "ProcessName": "svchost.exe", "Image": r"C:\Windows\System32\svchost.exe", "Initiated": "false", "Scope": "lan", "RemoteIp": "192.0.2.77",
                         "Remote": "192.0.2.77", "LocalPort": 3389, "SignatureStatus": "valid", "RemotePort": 50100, "Arrow": "←"}, t, flow_id=self.store.add_flow(rdp))
            else:
                d.event({**l.base("log"), **log_event("sshd", "Accepted publickey for ana from 192.0.2.40 port 50022 ssh2")}, t)
    threading.Thread(target=traffic, daemon=True).start()


server.Soc._discover = discover
sys.argv = ["soc", "--sin-proxy"]
sys.exit(server.main())
