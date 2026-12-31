"""TollWatch: servidor web local, recolectores y proxy."""
import argparse
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__, forensics
from .access import Access, Keyring, TlsServer, lan_ip
from .analyst import Analyst, Problem, models
from .collectors import files, logs, unix, windows
from .collectors.base import Tracker
from .detector import Detector
from .mitre import TECHNIQUES, pairs
from .net import Iocs, ReverseDns
from .notify import Notifier
from .policy import validate
from .response import Refused, Responder
from .sigma import RuleSet, severity
from .store import HTTP_COLS, Store

PKG = Path(__file__).resolve().parent
ROOT = PKG.parent


def data_dir():
    if os.environ.get("SOC_DATA"):
        return Path(os.environ["SOC_DATA"])
    if os.name == "nt":  # se conserva el nombre original de la carpeta para no perder los datos
        return Path(os.environ["LOCALAPPDATA"]) / "soc-l1"
    return Path.home() / ".local/share/soc-l1"


DATA = data_dir()
STATIC = {"/": ("index.html", "text/html"), "/panel": ("index.html", "text/html"), "/overpass.woff2": ("overpass.woff2", "font/woff2"), "/app.js": ("app.js", "text/javascript"),
          "/charts.js": ("charts.js", "text/javascript"), "/panel.js": ("panel.js", "text/javascript"), "/usage.js": ("usage.js", "text/javascript"),
          "/carretera": ("road.html", "text/html"), "/road.js": ("road.js", "text/javascript"), "/road.css": ("road.css", "text/css"),
          "/forensics.js": ("forensics.js", "text/javascript"), "/config": ("config.html", "text/html"),
          "/config.js": ("config.js", "text/javascript"), "/config.css": ("config.css", "text/css"),
          "/neural.js": ("neural.js", "text/javascript"), "/logos.js": ("logos.js", "text/javascript"), "/style.css": ("style.css", "text/css"),
          "/aprender": ("aprender.html", "text/html"), "/aprender.js": ("aprender.js", "text/javascript"), "/aprender.css": ("aprender.css", "text/css"),
          "/claude.js": ("claude.js", "text/javascript"), "/session.js": ("session.js", "text/javascript"),
          "/ia": ("ia.html", "text/html"), "/ia.js": ("ia.js", "text/javascript"), "/ia.css": ("ia.css", "text/css")}
PUBLIC = {"/login": ("login.html", "text/html"), "/login.js": ("login.js", "text/javascript"), "/style.css": STATIC["/style.css"], "/overpass.woff2": STATIC["/overpass.woff2"]}
SLA_MINUTES = {"critica": 15, "alta": 60, "media": 480, "baja": 1440}
FEEDS = {"feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
         "spamhaus-drop": "https://www.spamhaus.org/drop/drop.txt",
         "ipsum": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt",
         "phishing-army": "https://phishing.army/download/phishing_army_blocklist.txt"}
PAC = """function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || host === "127.0.0.1" || host === "[::1]" || shExpMatch(host, "*.local") ||
      shExpMatch(host, "10.*") || shExpMatch(host, "192.168.*") || shExpMatch(host, "172.1[6-9].*") ||
      shExpMatch(host, "172.2?.*") || shExpMatch(host, "172.3[01].*")) return "DIRECT";
  return "PROXY 127.0.0.1:%d; DIRECT";
}
"""


def load_config():
    """Valores por defecto + config.json del repositorio + config.json de la carpeta de datos."""
    cfg = json.loads((PKG / "config.default.json").read_text("utf-8"))
    for p in (ROOT / "config.json", DATA / "config.json"):
        if p.is_file():
            cfg.update(json.loads(p.read_text("utf-8")))
    cfg["sla_minutes"] = {**SLA_MINUTES, **cfg["sla_minutes"]}
    return cfg


def load_rules(cfg):
    return RuleSet(PKG / "rules", DATA / "rules", *(os.path.expanduser(d) for d in cfg["rule_dirs"]))


def system():
    """linux | android | macos | bsd | windows"""
    if hasattr(sys, "getandroidapilevel") or "ANDROID_ROOT" in os.environ:
        return "android"
    return {"darwin": "macos", "win32": "windows"}.get(sys.platform, "bsd" if "bsd" in sys.platform else "linux")


def linux_name():
    try:
        lines = Path("/etc/os-release").read_text("utf-8", "replace").splitlines()
    except OSError:
        return "Linux"
    return next((l[5:].strip("\"'") for l in lines if l.startswith("NAME=")), "Linux").replace(" GNU/Linux", "")


class Soc:
    def __init__(self, cfg, use_proxy=True, notify=True):
        self.cfg, self.use_proxy = cfg, use_proxy
        self.boot, self.token = secrets.token_hex(8), secrets.token_hex(24)
        self.store = Store(DATA / "soc.db")
        self.iocs = Iocs(DATA / "iocs")
        self.rules = load_rules(cfg)
        self.detector = Detector(self.store, self.rules, self.iocs)
        self.defaults = {"sla_minutes": dict(cfg["sla_minutes"]), "retention_days": cfg["retention_days"]}
        self._apply_settings()
        self.hosts = {}  # IP -> dominio visto por el proxy; solo vale para conexiones del propio proxy
        self.ptr = ReverseDns() if cfg["reverse_dns"] else None
        self.trackers, self.collectors, self.win = [], [], None
        self.proxy, self.last_http, self.stopped = None, 0, False
        self._discover()
        self.responder, self.notifier = Responder(self, DATA), Notifier(self, notify)
        self.analyst = Analyst(self, DATA)

    def _apply_settings(self):
        p = self.detector.policy.data
        self.cfg["sla_minutes"] = {**self.defaults["sla_minutes"], **p["sla_minutes"]}
        self.cfg["retention_days"] = p["retention_days"] or self.defaults["retention_days"]

    def set_policy(self, data):
        """Guarda la configuración de la web y la aplica también a lo que ya está abierto."""
        data = validate(data)
        with self.detector.lock:
            self.detector.policy.set(data, save=True)
            self._apply_settings()
            closed = self.detector.recheck([e for t in self.trackers for e in list(t.port_events.values())])
        return {**self.policy_view(), "closed": closed}

    def policy_view(self):
        policy, ports = self.detector.policy, {}
        for t in self.trackers:
            for (proto, *_), ev in list(t.port_events.items()):
                if proto == "tcp" and ev["Scope"] == "red":
                    allowed, watched = policy.matching(ev)
                    ports[(ev["_src"], ev["LocalPort"])] = {"port": ev["LocalPort"], "proc": ev["ProcessName"], "src": ev["_src"], "rule": (watched or allowed or [None])[0]}
        rules = [r for r in self.rule_list()["rules"] if r["level"]]
        return {"policy": policy.data, "ports": sorted(ports.values(), key=lambda p: p["port"]), "web_port": self.cfg["web_port"], "sla": self.cfg["sla_minutes"],
                "retention_days": self.cfg["retention_days"], "strict_level": next((r["level"] for r in rules if r["key"] == "POL-002"), 8),
                "rules": sorted(rules, key=lambda r: r["key"]), "notified": self.notifier.last}

    def _tracker(self, src, product, hosts=None):
        t = Tracker(src, product, self.store, self.detector, hosts, self.ptr)
        self.trackers.append(t)
        return t

    def _discover(self):
        """Activa lo que exista en este equipo."""
        cfg, extra = self.cfg, self.cfg["watch_files"]
        local, kind = None, system()
        if kind in ("linux", "android"):
            local = self._tracker("Android" if kind == "android" else linux_name(), "linux", self.hosts)
            self.collectors.append(unix.LinuxCollector(local.src, local, cfg))
            if cfg["logs"] and logs.AuthLogCollector.available():
                self.collectors.append(logs.AuthLogCollector(local, self.store))
        elif kind in ("macos", "bsd"):
            local = self._tracker("macOS" if kind == "macos" else "BSD", kind, self.hosts)
            self.collectors.append(unix.LsofCollector(local.src, local, cfg))
        if local:
            self.collectors.append(files.FileCollector(local, self.store, files.unix_patterns(extra), "archivos"))
        if windows.powershell():
            tracker = self._tracker("Windows", "windows")

            def ready(*paths):
                """El agente informa las carpetas del usuario: recién ahí se pueden vigilar."""
                if self.stopped or any(c.name == "Archivos Windows" for c in self.collectors):
                    return
                c = files.FileCollector(tracker, self.store, files.windows_patterns(*map(windows.local_path, paths), extra), "archivos-windows")
                self.collectors.append(c)
                c.start()
            self.win = windows.WindowsCollector(tracker, cfg, self.store, ready)
            self.collectors.append(self.win)
            local = local or tracker
        if local and os.access(cfg["suricata_eve"], os.R_OK):
            self.collectors.append(logs.SuricataCollector(local, cfg["suricata_eve"]))

    def start(self):
        for c in list(self.collectors):
            c.start()
        threading.Thread(target=self._purge, daemon=True).start()
        if self.use_proxy and shutil.which("mitmdump"):
            cmd = [shutil.which("mitmdump"), "-q", "--listen-host", "127.0.0.1", "-p", str(self.cfg["proxy_port"]),
                   "-s", str(PKG / "mitm_addon.py"), "--set", "stream_large_bodies=5m"]
            for host in self.cfg["tls_passthrough"]:
                cmd += ["--ignore-hosts", host]
            env = {**os.environ, "SOC_TOKEN": self.token,
                   "SOC_INGEST": f"http://127.0.0.1:{self.cfg['web_port']}/api/ingest"}
            with open(DATA / "proxy.log", "w") as log:
                self.proxy = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)

    def _purge(self):
        while True:
            self.store.purge(self.cfg["retention_days"])
            time.sleep(3600)

    def stop(self):
        self.stopped = True
        for c in self.collectors:
            c.stop()
        if self.proxy:
            self.proxy.terminate()

    def ingest(self, row):
        h = {c: row.get(c) for c in HTTP_COLS}
        client = self.win.proxy_clients.get(row.get("client_port"), {}) if self.win else {}
        h["proc"], h["proc_id"] = client.get("name", ""), client.get("id")
        if h["ip"]:
            self.hosts[h["ip"]] = h["host"]
        hid = self.store.add_http(h)
        self.last_http = time.time()
        agent = next((v for k, v in json.loads(h["req_headers"]) if k.lower() == "user-agent"), "")
        self.detector.event({"_cat": "proxy", "_src": "Proxy", "_product": "", "c-uri": f"{h['scheme']}://{h['host']}{h['path']}",
                             "cs-uri-path": h["path"].split("?")[0], "cs-uri-scheme": h["scheme"], "cs-method": h["method"], "cs-host": h["host"],
                             "sc-status": h["status"], "sc-content-type": h["ctype"], "sc-bytes": h["size"], "c-useragent": agent,
                             "DestinationIp": h["ip"], "DestinationPort": h["port"], "Flags": h["flags"], "ProcessName": h["proc"], "_proc": h["proc_id"]}, h["ts"], http_id=hid)

    def rule_list(self):
        hits, off = self.store.rule_hits(), self.detector.disabled
        level = self.detector.policy.level
        return {"rules": [{**r.info(), "level": level(r), "sev": severity(level(r)), "default": r.level, "matrix": pairs(r.tactics, r.techniques), "enabled": r.key not in off, "hits": hits.get(r.key, 0)} for r in self.rules.rules],
                "errors": self.rules.errors, "techniques": TECHNIQUES}

    def usage(self, rid=None):
        if rid:
            return next((d for t in self.trackers for d in [t.usage.detail(rid)] if d), None)
        views = [t.usage.view() for t in self.trackers]
        return {"sources": [v["source"] for v in views], "rows": [r for v in views for r in v["rows"]]}

    def state(self, q):
        def rev(name):
            return int(q.get(name, ["0"])[0])
        proxy_ok = bool(self.proxy and self.proxy.poll() is None)
        return {
            "boot": self.boot, "now": time.time(),
            "flows": self.store.since("flows", rev("flows")),
            "http": self.store.since("http", rev("http")),
            "alerts": self.store.since("alerts", rev("alerts")),
            "ports": [p for t in self.trackers for p in list(t.ports.values())],
            "web_port": self.cfg["web_port"],
            "status": {"sources": [{**c.status, "every": c.every} for c in list(self.collectors)],
                       "proxy": {"name": "Proxy", "ok": proxy_ok, "last": self.last_http, "port": self.cfg["proxy_port"], "off": not self.proxy,
                                 "msg": "activo" if proxy_ok else "detenido (ver proxy.log)" if self.proxy else "desactivado"},
                       "iocs": len(self.iocs), "rules": len(self.rules.rules), "load": [x for t in self.trackers for x in [t.usage.load()] if x], "odd_usage": sum(t.usage.odd() for t in self.trackers), "sla": self.cfg["sla_minutes"]}}


def make_handler(soc, access=None, port=None, lock=None):
    """access: exige sesión, para el servidor que atiende a otros dispositivos. lock: pide la clave también en este equipo."""
    keys = access or lock
    static = {**STATIC, "/": STATIC["/carretera"]} if port else STATIC  # la carretera tiene su propio puerto
    port = port or soc.cfg["web_port"]
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version, sys_version = "SOC", ""
        timeout = 30 if access else None

        def log_message(self, *args):
            pass

        def handle(self):
            try:
                super().handle()
            except ConnectionError:  # el navegador cerró la pestaña
                pass

        def send(self, code, body, ctype="application/json", extra=()):
            data = body if isinstance(body, bytes) else body.encode("utf-8", "replace")
            self.send_response(code)
            for k, v in (("Content-Type", f"{ctype}; charset=utf-8"), ("Content-Length", str(len(data))),
                         ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                         ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"),
                         ("Referrer-Policy", "no-referrer"), *extra):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def json(self, code, obj):
            self.send(code, json.dumps(obj, ensure_ascii=False))

        def allowed(self):
            if not access and self.headers.get("Host") not in allowed_hosts:  # frena DNS rebinding
                self.close_connection = True
                self.json(403, {"error": "host no permitido"})
                return False
            if keys and not (lock and self.path in ("/proxy.pac", "/api/ingest")):  # los usa el navegador y el proxy propio, que lleva su token
                path = urlsplit(self.path).path
                page = self.command == "GET" and (path in static or path in ("/favicon.ico", "/mitmproxy-ca.pem"))  # sin datos; todo lo demás pide el segundo secreto
                if keys.session(self.headers.get("Cookie")) and (page or keys.page_ok(self.headers.get("X-SOC-Page"))):
                    return True
                self.close_connection = True
                if self.command == "GET" and (self.path == "/" or lock and self.path in ("/carretera", "/config", "/aprender", "/ia")):
                    self.send(303, b"", "text/plain", [("Location", "/login")])
                else:
                    self.json(401, {"error": "hace falta iniciar sesión"})
                return False
            return True

        def do_GET(self):
            url = urlsplit(self.path)
            if keys and url.path in PUBLIC and (access or self.headers.get("Host") in allowed_hosts):
                name, ctype = PUBLIC[url.path]
                return self.send(200, (PKG / "web" / name).read_bytes(), ctype)
            if not self.allowed():
                return
            try:
                if url.path in static:
                    name, ctype = static[url.path]
                    self.send(200, (PKG / "web" / name).read_bytes(), ctype)
                elif url.path == "/favicon.ico":
                    self.send(204, b"")
                elif url.path == "/proxy.pac":
                    self.send(200, PAC % soc.cfg["proxy_port"], "application/x-ns-proxy-autoconfig")
                elif url.path == "/api/state":
                    self.json(200, soc.state(parse_qs(url.query)))
                elif url.path == "/mitmproxy-ca.pem":  # certificado público, sin la clave privada
                    self.send(200, (Path.home() / ".mitmproxy/mitmproxy-ca-cert.pem").read_bytes(), "application/x-pem-file")
                elif url.path == "/api/rules":
                    self.json(200, soc.rule_list())
                elif url.path == "/api/stats":
                    self.json(200, soc.store.stats(parse_qs(url.query)["range"][0]))
                elif url.path == "/api/policy":
                    self.json(200, soc.policy_view())
                elif url.path == "/api/usage":
                    d = soc.usage(parse_qs(url.query).get("id", [None])[0])
                    self.json(200 if d else 404, d)
                elif url.path == "/api/forensics":
                    q = parse_qs(url.query)
                    d = forensics.build(soc, q["kind"][0], int(q["id"][0]))
                    self.json(200 if d else 404, d)
                elif url.path.startswith("/api/ia") and access:  # gasta saldo y muestra datos: solo desde el propio equipo
                    self.json(403, {"error": "el analista con IA solo se usa desde el propio equipo"})
                elif url.path == "/api/ia":
                    self.json(200, soc.analyst.view())
                elif url.path == "/api/ia/informe":
                    q = parse_qs(url.query)
                    text, ctype, name = soc.analyst.document(int(q["id"][0]), q["formato"][0])
                    self.send(200, text, ctype, [("Content-Disposition", f'attachment; filename="{name}"')])
                elif url.path in ("/api/respond", "/api/actions"):
                    q = parse_qs(url.query)
                    d = soc.responder.view() if url.path == "/api/actions" else soc.responder.info(q["kind"][0], int(q["id"][0]))
                    self.json(200, {**d, "local": not access})
                elif url.path == "/api/history":
                    self.json(200, soc.store.history(int(parse_qs(url.query)["id"][0])))
                elif url.path in ("/api/flows", "/api/http"):
                    row = soc.store.get(url.path[5:], int(parse_qs(url.query)["id"][0]))
                    self.json(200 if row else 404, row)
                elif url.path == "/api/export":
                    dump = {t: soc.store.since(t, 0, 100000) for t in ("alerts", "flows", "http")}
                    self.send(200, json.dumps(dump, ensure_ascii=False, indent=1), extra=[
                        ("Content-Disposition", f'attachment; filename="soc-{time.strftime("%Y%m%d-%H%M")}.json"')])
                else:
                    self.json(404, {"error": "no existe"})
            except (ValueError, KeyError):
                self.json(400, {"error": "parámetros inválidos"})
            except FileNotFoundError:
                self.json(404, {"error": "no existe"})
            except (BrokenPipeError, ConnectionResetError):
                pass

        def analyst(self, d):
            if access:
                return self.json(403, {"error": "el analista con IA solo se usa desde el propio equipo"})
            ia, what = soc.analyst, self.path[8:]
            try:
                if what == "config":
                    return self.json(200, ia.configure(d))
                if what == "clave":
                    return self.json(200, ia.set_key(d["provider"], d["key"]))
                if what == "modelos":
                    if not ia.key(d["provider"]):
                        raise Problem("Falta la clave de API.")
                    return self.json(200, {"models": models(d["provider"], ia.key(d["provider"]))})
                if what == "aplicar":
                    return self.json(200, ia.apply(d["run"], d["index"]))
                if what in ("previa", "consulta"):
                    q = d.get("kind", "revisar"), d.get("question", ""), d.get("ids"), d.get("days", 7)
                    if q[0] == "auto":
                        raise ValueError("consulta inválida")
                    if what == "previa":
                        text, ids = ia.prepare(*q)
                        return self.json(200, {"text": text, "sent": len(ids)})
                    return self.json(200, ia.ask(*q))
            except Problem as e:
                return self.json(502, {"error": str(e)})
            except ValueError as e:
                return self.json(400, {"error": str(e)})
            self.json(404, {"error": "no existe"})

        def login(self):
            size = self.headers.get("Content-Length") or ""
            self.close_connection = True
            if self.headers.get("X-SOC") != "1" or not size.isdecimal() or int(size) > 1000:
                return self.json(403, {"error": "pedido inválido"})
            try:
                token = keys.login(json.loads(self.rfile.read(int(size)))["key"])
            except (ValueError, KeyError, TypeError):
                return self.json(400, {"error": "datos inválidos"})
            if not token:
                return self.json(401, {"error": "clave incorrecta"})
            self.send(200, json.dumps({"page": keys.page()}), extra=[("Set-Cookie", f"soc={token}; Path=/; HttpOnly;{' Secure;' if access else ''} SameSite=Strict")])

        def do_POST(self):
            if keys and self.path == "/login" and (access or self.headers.get("Host") in allowed_hosts):
                return self.login()
            if not self.allowed():
                return
            size = self.headers.get("Content-Length") or "0"
            size = int(size) if size.isdecimal() else 1 << 30
            if size > 1_000_000:
                self.close_connection = True
                return self.json(413, {"error": "demasiado grande"})
            body = self.rfile.read(size)
            try:
                if self.path == "/api/ingest" and not access:
                    if not secrets.compare_digest(self.headers.get("X-SOC-Token", ""), soc.token):
                        return self.json(403, {"error": "token inválido"})
                    soc.ingest(json.loads(body))
                    return self.json(200, {"ok": True})
                # Cabecera propia: otra página web no puede enviarla sin CORS.
                if self.headers.get("X-SOC") != "1":
                    return self.json(403, {"error": "origen no permitido"})
                if self.path == "/logout" and keys:
                    keys.logout(keys.session(self.headers.get("Cookie")), self.headers.get("X-SOC-Page"))
                    return self.json(200, {"ok": True})
                if self.path == "/api/alert":
                    d = json.loads(body)
                    row = soc.store.triage(int(d["id"]), d["status"], d.get("note", ""), d.get("tier"))
                    if row and d.get("alike") and d["status"] == "cerrada":
                        soc.store.close_alike(row["rule"], row["note"], {int(i): int(level) for i, level in d["alike"]})
                    return self.json(200 if row else 404, row)
                if self.path == "/api/notify/test":
                    return self.json(403, {"error": "la prueba solo se hace desde el propio equipo"}) if access else self.json(200, soc.notifier.test())
                if self.path.startswith("/api/ia/"):
                    return self.analyst(json.loads(body))
                if self.path in ("/api/respond", "/api/restore"):
                    if access:
                        return self.json(403, {"error": "por seguridad, las respuestas solo se dan desde el propio equipo"})
                    d = json.loads(body)
                    try:
                        return self.json(200, soc.responder.restore(int(d["id"])) if self.path == "/api/restore" else soc.responder.act(d["action"], d["kind"], int(d["id"])))
                    except Refused as e:
                        return self.json(409, {"error": str(e)})
                if self.path in ("/api/policy", "/api/policy/add"):
                    d = json.loads(body)
                    if access and self.path == "/api/policy" and any(validate(d)[k] != soc.detector.policy.data[k] for k in ("auto", "notify")):
                        return self.json(403, {"error": "la respuesta automática y los avisos solo se cambian desde el propio equipo"})
                    if self.path.endswith("add"):
                        old = soc.detector.policy.data
                        d = {**old, "lists": [*old["lists"], d]}
                    try:
                        return self.json(200, soc.set_policy(d))
                    except ValueError as e:
                        return self.json(400, {"error": str(e)})
                if self.path == "/api/rule":
                    d = json.loads(body)
                    ok = soc.detector.set_enabled(d["key"], bool(d["enabled"]))
                    return self.json(200 if ok else 404, {"ok": ok})
                self.json(404, {"error": "no existe"})
            except (ValueError, KeyError, TypeError):
                self.json(400, {"error": "datos inválidos"})

    return Handler


def update_iocs():
    target = DATA / "iocs"
    target.mkdir(exist_ok=True)
    failed = 0
    for name, url in FEEDS.items():
        try:
            req = urllib.request.Request(url, headers={"User-Agent": f"tollwatch/{__version__}"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read(50_000_000)
            (target / f"{name}.txt").write_bytes(data)
            print(f"  {name}: {len(data) // 1024} KB")
        except OSError as e:
            failed += 1
            print(f"  {name}: ERROR {e}")
    print(f"Indicadores cargados: {len(Iocs(target))}. Reiniciá el SOC para aplicarlos.")
    return 1 if failed else 0


def check_rules(rules):
    for origin, title, error in rules.errors:
        print(f"  {origin}: {title or '(sin título)'}: {error}")
    print(f"{len(rules.rules)} reglas válidas, {len(rules.errors)} con problemas.")
    return 1 if rules.errors else 0


def open_browser(url):
    """Desde WSL abre el navegador de Windows; en el resto, el predeterminado."""
    ps, termux = windows.powershell(), shutil.which("termux-open-url")
    if termux:
        subprocess.Popen([termux, url], stdin=subprocess.DEVNULL)
    elif ps:
        subprocess.Popen([ps, "-NoProfile", "-Command", f"Start-Process '{url}'"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        webbrowser.open(url)


def main():
    ap = argparse.ArgumentParser(prog="tollwatch", description="Monitor de seguridad local para un usuario sin privilegios.")
    ap.add_argument("--sin-proxy", action="store_true", help="no iniciar mitmproxy")
    ap.add_argument("--sin-avisos", action="store_true", help="no mostrar notificaciones del sistema")
    ap.add_argument("--abrir", action="store_true", help="abrir el panel en el navegador")
    ap.add_argument("--red", nargs="?", const="0.0.0.0", metavar="IP", help="permitir que otros dispositivos de la red abran el panel, con HTTPS y clave")
    ap.add_argument("--clave", action="store_true", help="pedir la clave también en este equipo, si lo comparten varias cuentas")
    ap.add_argument("--nueva-clave", action="store_true", help="con --red o --clave: cambiar la clave de acceso")
    ap.add_argument("--update-iocs", action="store_true", help="descargar listas de IPs y dominios maliciosos")
    ap.add_argument("--check-rules", nargs="*", metavar="CARPETA", help="validar las reglas instaladas, o las de otras carpetas")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    os.umask(0o077)
    DATA.mkdir(parents=True, exist_ok=True)
    if args.update_iocs:
        return update_iocs()
    cfg = load_config()
    if args.check_rules is not None:
        return check_rules(RuleSet(*args.check_rules) if args.check_rules else load_rules(cfg))
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer.allow_reuse_address = os.name != "nt"  # en Windows permitiría dos instancias a la vez
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", cfg["web_port"]), BaseHTTPRequestHandler)
    except OSError as e:
        print(f"No se pudo abrir el puerto {cfg['web_port']}: {e}. ¿El SOC ya está corriendo?")
        return 1
    lan = None
    if args.nueva_clave:
        (DATA / "access.key").unlink(missing_ok=True)
    lock = Keyring(DATA) if args.clave or cfg["local_key"] else None
    if args.red:
        try:
            access = Access(DATA, cfg["tls_cert"], cfg["tls_key"])
            lan = TlsServer((args.red, cfg["lan_port"]), BaseHTTPRequestHandler, access)
        except (OSError, RuntimeError, ValueError) as e:
            print(f"No se pudo habilitar el acceso desde la red: {e}")
            return 1
    road = None
    if cfg["road_port"]:
        try:
            road = ThreadingHTTPServer(("127.0.0.1", cfg["road_port"]), BaseHTTPRequestHandler)
        except OSError as e:
            print(f"El puerto {cfg['road_port']} está ocupado ({e}). La carretera queda en http://127.0.0.1:{cfg['web_port']}/carretera")
            if lock:  # quien lo ocupa podría imitar la pantalla de la clave
                print("Con --clave no se abre así: cerrá lo que usa ese puerto, o cambiá road_port.")
                return 1
    soc = Soc(cfg, not args.sin_proxy, not args.sin_avisos)
    httpd.RequestHandlerClass = make_handler(soc, lock=lock)
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: threading.Thread(target=httpd.shutdown).start())
    soc.start()
    start_url = f"http://127.0.0.1:{cfg['web_port']}"
    print(f"TollWatch en {start_url}")
    print(f"  {len(soc.rules.rules)} reglas, {len(soc.iocs)} indicadores. Datos en {DATA}")
    if soc.rules.errors:
        print(f"  {len(soc.rules.errors)} reglas no se pudieron cargar: detalle con --check-rules")
    if road:
        road.RequestHandlerClass = make_handler(soc, port=cfg["road_port"], lock=lock)
        threading.Thread(target=road.serve_forever, daemon=True).start()
        start_url = f"http://127.0.0.1:{cfg['road_port']}"
        print(f"Carretera en {start_url}")
    if lan:
        lan.RequestHandlerClass = make_handler(soc, access)
        threading.Thread(target=lan.serve_forever, daemon=True).start()
        print(f"Desde otros dispositivos: https://{lan_ip() if args.red == '0.0.0.0' else args.red}:{cfg['lan_port']}")
        print(f"  Clave: {access.key}")
        if windows.in_wsl():
            print("  Desde WSL, el firewall de Windows suele bloquear la entrada. Si no abre, ver «Desde el celular» en docs/USO.md")
        print(f"  El navegador va a avisar que no conoce el certificado. Su huella SHA-256 tiene que ser:\n  {access.fingerprint}")
    if lock:
        print(f"Este equipo también pide la clave: {lock.key}")
    print("Ctrl+C para detener.", flush=True)
    if args.abrir:
        open_browser(start_url)
    try:
        httpd.serve_forever()
    finally:
        soc.stop()
    return 0
