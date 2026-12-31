"""Piezas comunes: ciclo de sondeo y conversión de fotos de sockets en conexiones con inicio, fin y dirección."""
import json
import re
import threading
import time
from pathlib import Path

from .. import scripts, tokens
from ..decode import decoded
from ..net import scope_of
from ..usage import Usage

RULE_TEXT = 32768  # lo que las reglas leen de una orden: lo máximo que admite Windows. A la base van 1000 caracteres
BLANK = re.compile(r"\s{9,}")  # relleno: separa las partes de un ataque y hace lentas a las reglas
NO_PROC = {"name": "", "path": "", "cmd": "", "parent": "", "parent_path": "", "parent_cmd": "", "signer": "", "owner": "desconocido"}


def file_name(path):
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def signature_status(signer):
    if not signer:
        return ""
    return "unsigned" if signer == "SIN FIRMA" else "invalid" if signer.startswith("FIRMA INVALIDA") else "unknown" if signer == "?" else "valid"


def process_fields(p, pid):
    return {"Image": p["path"] or p["name"], "ProcessName": p["name"], "CommandLine": p["cmd"], "ParentImage": p["parent_path"],
            "ParentName": p["parent"].rsplit(" (", 1)[0], "ParentCommandLine": p["parent_cmd"], "ProcessId": pid if pid > 0 else "",
            "Owner": p["owner"], "_proc": p.get("id"), "Signature": p["signer"], "SignatureStatus": signature_status(p["signer"])}


class Collector(threading.Thread):
    """Repite tick() cada `every` segundos. Un error queda visible en la web y se reintenta."""

    def __init__(self, name, every):
        super().__init__(daemon=True, name=name)
        self.every, self.stopping = every, threading.Event()
        self.status = {"name": name, "ok": False, "msg": "iniciando", "last": 0}
        self.limit = ""  # qué no deja ver el sistema; el resto sigue funcionando

    def run(self):
        while not self.stopping.is_set():
            try:
                self.tick()
                self.status.update(ok=True, msg=self.limit or "activo", limited=bool(self.limit), last=time.time())
            except Exception as e:
                self.status.update(ok=False, msg=f"{type(e).__name__}: {e}"[:200])
            self.idle()

    def idle(self):
        self.stopping.wait(self.every)

    def tick(self):
        raise NotImplementedError

    def stop(self):
        self.stopping.set()


class Tracker:
    """Estado de red de un origen (Windows, Linux o macOS)."""

    def __init__(self, src, product, store, detector, hosts=None, ptr=None):
        self.src, self.product, self.store, self.detector = src, product, store, detector
        self.hosts, self.ptr = hosts if hosts is not None else {}, ptr or {}
        self.active, self.ports, self.first = {}, {}, True
        self.port_events = {}  # para volver a evaluarlos si cambia la configuración
        self.own_pids = set()  # procesos del propio SOC: se registran, pero no generan alertas
        self.usage = Usage(self)
        self.unsigned = {}  # ruta -> flujos que esperan el resultado de la firma

    def base(self, category):
        return {"_cat": category, "_src": self.src, "_product": self.product}

    def flow_event(self, f, p):
        inbound = f["dir"] == "in"
        local, remote = (f["laddr"], f["lport"]), (f["raddr"], f["rport"])
        source, dest = (remote, local) if inbound else (local, remote)  # igual que Sysmon: destino = quien recibe
        return {**self.base("network_connection"), **process_fields(p, f["pid"]), "Protocol": f["proto"],
                "Initiated": "false" if inbound else "true", "SourceIp": source[0], "SourcePort": source[1],
                "DestinationIp": dest[0], "DestinationPort": dest[1], "DestinationHostname": "" if inbound else f["host"] or f["ptr"],
                "RemoteIp": f["raddr"], "RemotePort": f["rport"], "Remote": f["host"] or f["ptr"] or f["raddr"],
                "LocalPort": f["lport"], "Scope": f["scope"], "Port": f["lport"] if inbound else f["rport"], "Arrow": "←" if inbound else "→"}

    def snapshot(self, conns, listens, proc_of):
        """conns: (proto,laddr,lport,raddr,rport,state,pid)  listens: (proto,addr,port,pid)"""
        now = time.time()
        own = {c[1] for c in conns} | {l[1] for l in listens}
        tcp_ports = {(l[1], l[2]) for l in listens if l[0] == "tcp"}
        any_ports = {p for a, p in tcp_ports if a in ("0.0.0.0", "::")}

        ports, events = {}, {}
        for proto, addr, port, pid in listens:
            p, key = proc_of(pid), (proto, addr, port, pid)
            exposed = addr in ("0.0.0.0", "::") or scope_of(addr) != "loopback"
            ports[key] = {"src": self.src, "proto": proto, "addr": addr, "port": port, "pid": pid, "proc": p["name"],
                          "path": p["path"], "owner": p["owner"], "scope": "red" if exposed else "loopback"}
            if pid in self.own_pids:
                continue
            events[key] = self.port_events.get(key) or {
                **self.base("listening_port"), **process_fields(p, pid), "Protocol": proto, "LocalIp": addr, "LocalPort": port,
                "Scope": ports[key]["scope"], "PortGroup": port if port < 32768 else "dinámico"}
            if key not in self.ports:
                self.detector.event(events[key], now, replay=self.first)
        self.ports, self.port_events = ports, events

        seen = set()
        for proto, laddr, lport, raddr, rport, state, pid in conns:
            scope = scope_of(raddr, own)
            if scope in ("loopback", "propio"):
                continue
            key = (proto, laddr, lport, raddr, rport)
            current = self.active.get(key)
            if current:
                seen.add(key)
                changes = {"state": state} if current["state"] != state else {}
                for field, names in (("host", self.hosts), ("ptr", self.ptr)):
                    if not current[field] and names.get(raddr):
                        changes[field] = names.get(raddr)
                if changes:
                    current.update(changes)
                    self.store.update_flow(current["id"], **changes)
                continue
            inbound = lport in any_ports or (laddr, lport) in tcp_ports
            p = proc_of(pid)
            # Alcance: lo que sale de este usuario + todo lo que entra desde afuera.
            if not inbound and p["owner"] == "sistema":
                continue
            seen.add(key)
            flow = {"src": self.src, "proto": proto, "dir": "in" if inbound else "out", "laddr": laddr, "lport": lport,
                    "raddr": raddr, "rport": rport, "scope": scope, "host": self.hosts.get(raddr) or "", "ptr": self.ptr.get(raddr) or "",
                    "pid": pid, "proc": p["name"], "path": p["path"], "cmd": p["cmd"], "parent": p["parent"], "signer": p["signer"],
                    "owner": p["owner"], "state": state, "start": now, "end": None, "proc_id": p.get("id")}
            flow["id"] = self.store.add_flow(flow)
            self.active[key] = flow
            if pid in self.own_pids:
                continue
            if self.product == "windows" and p["path"] and not p["signer"] and p["owner"] in ("usuario", "admin"):
                self.unsigned.setdefault(p["path"], []).append((flow, p))
            self.detector.event(self.flow_event(flow, p), now, flow_id=flow["id"], replay=self.first)
        for key in set(self.active) - seen:
            self.store.update_flow(self.active.pop(key)["id"], end=now, state="CERRADA")
        self.first = False

    def signed(self, path, signer):
        """La firma llega después que la conexión: completar y evaluar solo las reglas que la usan."""
        for flow, p in self.unsigned.pop(path, []):
            flow["signer"] = signer
            self.store.update_flow(flow["id"], signer=signer)
            self.detector.event(self.flow_event(flow, {**p, "signer": signer}), flow["start"], flow_id=flow["id"], only="SignatureStatus")

    def process(self, p, pid, replay=False):
        if pid in self.own_pids or p["owner"] not in ("usuario", "admin"):
            return
        p["admin"] = int(p["owner"] == "admin" or bool(p.get("elevated")))
        report = None
        if scripts.is_python(p["name"]):
            argv = p.pop("argv", None) or scripts.split_windows(p["cmd"])
            try:
                report = scripts.inspect(argv, p.get("cwd", ""), p.get("stdin", ""), p.get("local", Path))
            except Exception as e:  # un script armado para romper el análisis no puede ocultar el proceso: avisa PY-019
                report = scripts.failed(argv, e)
        full = p.pop("full", p["cmd"])
        found = tokens.find(full, "línea de comandos") + p.pop("env_tokens", []) + (report["tokens"] if report else [])
        full = BLANK.sub(lambda m: "\n" if "\n" in m[0] or "\r" in m[0] else " ", full)
        inside, size = tokens.redact(decoded(full)), len(full)
        full = tokens.redact(full)  # puede quedar más larga
        omitted = max(int(p.pop("cut", 0)), size - RULE_TEXT, len(full) - RULE_TEXT, 0)
        if len(full) > RULE_TEXT:  # solo pasa fuera de Windows: el principio y el final, y avisa NIX-035
            full = f"{full[:RULE_TEXT * 3 // 4]}\n…\n{full[-RULE_TEXT // 4:]}"
        p["cmd"] = tokens.redact(p["cmd"])[:1000]  # a la base no llega ningún valor secreto
        p["parent_cmd"] = tokens.redact(p["parent_cmd"])[:1000]
        p["id"] = self.store.add_proc({**p, "src": self.src, "pid": pid, "ts": time.time(), "tokens": json.dumps(tokens.safe(found), ensure_ascii=False),
                                       "script": json.dumps(tokens.safe(report), ensure_ascii=False) if report else None})
        ev = {**self.base("process_creation"), **process_fields(p, pid), **p.get("shown", {}), "CommandLine": full, "Omitted": omitted or ""}
        if inside:  # las reglas leen también lo que venía codificado
            ev.update(Decoded=inside, CommandLine=f"{full}\n{inside}")
        self.detector.event(ev, replay=replay)
        if report:
            self.detector.event(self.script_event(p, pid, report), replay=replay)

    def script_event(self, p, pid, r):
        lines = "; ".join(f"{f['file'] + ' ' if f['file'] else ''}línea {f['line']}: {f['code']}" for f in r["findings"] if f["code"])
        return {**self.base("script_execution"), **process_fields(p, pid), "Script": r["path"] or f"código en la línea de comandos ({r['sha256'][:12]})",
                "ScriptName": file_name(r["path"]) or "Código escrito en la línea de comandos", "ScriptHash": r["identity"], "ScriptKind": r["kind"],
                "Indicators": " ".join(f["id"] for f in r["findings"]), "Lines": lines, "Hosts": " ".join(r["hosts"]), "Origin": p.get("origin", "")}
