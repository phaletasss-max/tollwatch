"""Addon de mitmproxy: manda metadatos HTTP al SOC. No guarda cuerpos ni valores de credenciales."""
import json
import os
import queue
import re
import sys
import threading
import urllib.request
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from soc_l1.tokens import find, fingerprint, redact  # noqa: E402

SECRET = re.compile(r"pass|pwd|token|secret|auth|key|sig|session|code|jwt|credential", re.I)
SECRET_HEADERS = re.compile(r"cookie|authorization|token|secret|api-?key|session|csrf|xsrf", re.I)
LOGIN = re.compile(r"^(pass(word|wd)?|pwd|contrase(ñ|n)a|clave)$", re.I)
EXE_TYPES = ("application/x-msdownload", "application/x-msdos-program", "application/x-dosexec",
             "application/vnd.microsoft.portable-executable", "application/x-msi", "application/hta")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def redact_path(path):
    parts = urlsplit(path)
    if not parts.query:
        return redact(parts.path)[:2000]
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    query = "&".join(f"{quote(k)}={'[oculto]' if SECRET.search(k) else quote(v)}" for k, v in pairs)
    return redact(f"{parts.path}?{query}")[:2000]


def header_value(v):
    """Referer y Location llevan direcciones completas, con sus parámetros."""
    if "?" in v and re.match(r"https?://|/", v, re.I):
        base, _, query = v.partition("?")
        v = base + redact_path("?" + query.partition("#")[0])
    return redact(v)[:500]


def headers(message):
    return json.dumps([[k, "[oculto]" if SECRET_HEADERS.search(k) else header_value(v)]
                       for k, v in message.headers.items()], ensure_ascii=False)


def credentials(rq):
    """Qué credenciales lleva la petición: tipo y huella, nunca el valor."""
    out = find(rq.path, "dirección de la petición")
    for k, v in rq.headers.items():
        if k.lower() == "cookie":
            out.append({"kind": f"{v.count('=')} cookies", "where": "cabecera Cookie", "sample": "", "print": ""})
        elif SECRET_HEADERS.search(k):
            scheme = v.split(" ")[0] if k.lower() == "authorization" and " " in v else ""
            out += find(v, f"cabecera {k}")[:1] or [{"kind": scheme or "Token", "where": f"cabecera {k}", "sample": "",
                                                    "print": fingerprint(v) if len(v) >= 32 and scheme.lower() != "basic" else ""}]
    return json.dumps(out[:20], ensure_ascii=False)


def certificate(conn):
    """Huella del certificado que presentó el servidor."""
    if not conn.certificate_list:
        return ""
    c = conn.certificate_list[0]
    return json.dumps({"sha256": c.fingerprint().hex(), "subject": c.cn or "", "issuer": dict(c.issuer).get("O") or dict(c.issuer).get("CN") or "",
                       "until": c.notafter.strftime("%Y-%m-%d"), "version": conn.tls_version or "", "sni": conn.sni or ""}, ensure_ascii=False)


class SocAddon:
    def __init__(self):
        self.q = queue.Queue(maxsize=5000)
        threading.Thread(target=self.sender, daemon=True).start()

    def response(self, flow):
        self.record(flow)

    def error(self, flow):
        self.record(flow)

    def record(self, flow):
        rq, rs = flow.request, flow.response
        flags = []
        if rq.headers.get("authorization", "").lower().startswith("basic "):
            flags.append("credenciales")
        elif "urlencoded" in rq.headers.get("content-type", "") and any(LOGIN.match(k) for k in rq.urlencoded_form):
            flags.append("credenciales")
        ctype = rs.headers.get("content-type", "").split(";")[0].strip().lower() if rs else ""
        if ctype in EXE_TYPES or (rs and (rs.raw_content or b"")[:2] == b"MZ"):
            flags.append("ejecutable")
        end = rs.timestamp_end if rs else None
        row = {"ts": rq.timestamp_start, "method": rq.method, "scheme": rq.scheme, "host": rq.pretty_host,
               "port": rq.port, "path": redact_path(rq.path), "status": rs.status_code if rs else 0,
               "ctype": ctype, "size": len(rs.raw_content or b"") if rs else 0,
               "ms": round((end - rq.timestamp_start) * 1000) if end else None,
               "ip": flow.server_conn.peername[0] if flow.server_conn.peername else "",
               "client_port": flow.client_conn.peername[1], "req_headers": headers(rq),
               "resp_headers": headers(rs) if rs else "[]", "flags": " ".join(flags), "tokens": credentials(rq), "tls": certificate(flow.server_conn)}
        try:
            self.q.put_nowait(row)
        except queue.Full:
            pass

    def sender(self):
        while True:
            row = self.q.get()
            try:
                opener.open(urllib.request.Request(
                    os.environ["SOC_INGEST"], json.dumps(row).encode(),
                    {"Content-Type": "application/json", "X-SOC-Token": os.environ["SOC_TOKEN"]}), timeout=5).close()
            except OSError as e:
                print(f"SOC: no se pudo registrar una petición: {e}")


addons = [SocAddon()]
