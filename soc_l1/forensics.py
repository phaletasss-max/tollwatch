"""Ficha de un movimiento: de dónde vino, huellas digitales, tokens, el otro equipo e historial. Se arma recién cuando alguien la pide."""
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from .collectors.windows import in_wsl, seen_from_here
from .net import scope_of

MAX_HASH = 400_000_000
MAC = re.compile(r"\b([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})\b", re.I)
_hashes = {}


def file_print(path, src):
    """SHA-256 del archivo tal como está ahora en el disco."""
    if not path or path.endswith(" (deleted)"):
        return {"path": path, "error": "el archivo ya no existe" if path else "sin ruta: el proceso es de otro usuario o ya terminó"}
    try:
        local = seen_from_here(path) if src == "Windows" else Path(path)
        st = local.stat()
        key = (str(local), st.st_mtime_ns, st.st_size)
        if st.st_size > MAX_HASH or not local.is_file():
            return {"path": path, "error": "archivo demasiado grande para calcular la huella"}
        if key not in _hashes:
            h = hashlib.sha256()
            with open(local, "rb") as f:
                while block := f.read(1 << 20):
                    h.update(block)
            _hashes[key] = h.hexdigest()
        return {"path": path, "sha256": _hashes[key], "size": st.st_size, "modified": st.st_mtime}
    except (OSError, ValueError) as e:
        return {"path": path, "error": f"no se pudo leer: {getattr(e, 'strerror', None) or e}"}


def mac_of(ip):
    """Dirección física, solo para equipos de la misma red."""
    try:
        for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
            f = line.split()
            if f[0] == ip and f[3] != "00:00:00:00:00:00":
                return f[3].lower()
    except OSError:
        pass
    arp = shutil.which("arp.exe") or ("/mnt/c/Windows/System32/ARP.EXE" if in_wsl() else shutil.which("arp"))
    if not arp:
        return ""
    try:
        text = subprocess.run([arp, "-a" if arp.lower().endswith(".exe") else "-n", str(ipaddress.ip_address(ip))], capture_output=True, text=True,
                              errors="replace", timeout=5, cwd="/mnt/c" if in_wsl() else None).stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""
    m = MAC.search(text)
    return m[1].lower().replace("-", ":") if m else ""


def remote_of(ev, flow, http):
    if flow:
        return flow["raddr"], flow["host"] or flow["ptr"], "" if flow["host"] else "DNS inverso: lo define el otro lado, es una pista"
    if http:
        return http["ip"], http["host"], ""
    for f in ("RemoteIp", "SourceIp", "Address", "Param3"):
        try:
            return str(ipaddress.ip_address(ev.get(f) or "")), "", ""
        except ValueError:
            continue
    return "", "", ""


def build(soc, kind, rid):
    s = soc.store
    rows = {t: None for t in ("alerts", "flows", "http")}
    if kind not in rows:
        raise ValueError(kind)
    rows[kind] = next(iter(s.query(f"SELECT * FROM {kind} WHERE id=?", rid)), None)
    if not rows[kind]:
        return None
    alert = rows["alerts"]
    if alert:
        rows["flows"] = s.get("flows", alert["flow_id"]) if alert["flow_id"] else None
        rows["http"] = s.get("http", alert["http_id"]) if alert["http_id"] else None
    flow, http = rows["flows"], rows["http"]
    ev = json.loads(alert["evidence"] or "{}") if alert else {}
    if http and http.get("proc_id") is None and flow is None and http["ip"]:
        flow_like = s.query("SELECT proc_id FROM flows WHERE raddr=? AND proc_id IS NOT NULL ORDER BY ABS(start-?) LIMIT 1", http["ip"], http["ts"])
        http["proc_id"] = flow_like[0]["proc_id"] if flow_like else None

    # Programa y sus antecesores, del más cercano al más lejano
    pid = next((r["proc_id"] for r in (flow, http, alert) if r and r.get("proc_id")), None)
    chain = []
    while pid and len(chain) < 12:
        p = next(iter(s.query("SELECT * FROM procs WHERE id=?", pid)), None)
        if not p or any(p["id"] == c["id"] for c in chain):
            break
        p["tokens"], p["script"] = json.loads(p["tokens"] or "[]"), json.loads(p["script"] or "null")
        chain.append(p)
        pid = p["parent_id"]
    me = chain[0] if chain else None
    script = next((p["script"] for p in chain[:3] if p["script"]), None)  # el shell que abre un script hereda su ficha
    path, src = (me["path"], me["src"]) if me else (flow["path"], flow["src"]) if flow else (ev.get("Image", ""), alert["src"] if alert else "")
    signer = (flow or {}).get("signer") or ev.get("Signature") or (me or {}).get("signer") or ""

    tokens = [t for p in chain[:1] for t in p["tokens"]] + (json.loads(http["tokens"] or "[]") if http else [])
    if script and me and not me["script"]:
        tokens += script["tokens"]

    ip, name, hint = remote_of(ev, flow, http)
    remote = None
    if ip:
        scope = scope_of(ip)
        seen = s.query("SELECT COUNT(*) n, MIN(start) first, MAX(start) last FROM flows WHERE raddr=?", ip)[0]
        remote = {"ip": ip, "name": name, "hint": hint, "scope": scope, "mac": mac_of(ip) if scope == "lan" else "", "ioc": soc.iocs.ip(ip) or soc.iocs.domain(name) or "",
                  "count": seen["n"], "first": seen["first"], "last": seen["last"],
                  "programs": [r["proc"] for r in s.query("SELECT proc, COUNT(*) n FROM flows WHERE raddr=? AND proc!='' GROUP BY proc ORDER BY n DESC LIMIT 6", ip)],
                  "ports": [f"{r['port']} {'entra' if r['dir'] == 'in' else 'sale'}" for r in s.query(
                      "SELECT dir, CASE dir WHEN 'in' THEN lport ELSE rport END port, COUNT(*) n FROM flows WHERE raddr=? GROUP BY dir, port ORDER BY n DESC LIMIT 8", ip)],
                  "alerts": s.query("SELECT id,title,level,sev,count,last FROM alerts WHERE evidence LIKE ? AND id!=? ORDER BY level DESC, last DESC LIMIT 6",
                                    f'%"{ip}"%', alert["id"] if alert else -1)}

    if alert:
        times = [r["ts"] for r in s.query("SELECT ts FROM events WHERE alert_id=? ORDER BY ts DESC LIMIT 12", alert["id"])]
    else:
        base = flow or http
        times = [r["t"] for r in s.query("SELECT start t FROM flows WHERE raddr=? AND proc=? ORDER BY start DESC LIMIT 12", ip, base["proc"])] if flow else [http["ts"]]
    return {
        "now": time.time(), "alert": alert and {k: alert[k] for k in ("id", "rule", "level", "sev", "title", "status")},
        "chain": [{k: p[k] for k in ("pid", "ts", "name", "path", "cmd", "user", "cwd", "tty", "origin", "parent", "src", "ai", "admin")} for p in chain],
        "origin": next((p["origin"] for p in chain if p["origin"]), "") or ev.get("Origin", ""),
        "exe": {**file_print(path, src), "signer": signer} if path or me else None, "script": script, "tokens": tokens,
        "tls": json.loads(http["tls"]) if http and http.get("tls") else None,
        "ssh": {"user": ev.get("User", ""), "print": ev["KeyFingerprint"], "type": ev.get("KeyType", ""), "port": ev.get("SourcePort", "")} if ev.get("KeyFingerprint") else None,
        "login": {"user": ev.get("User") or ev.get("Param1") or "", "machine": ev.get("Param2", "") if ev.get("EventID") == "1149" else ""} if (alert or {}).get("cat") == "log" else None,
        "remote": remote, "times": times}
