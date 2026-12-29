"""Configuración que se edita desde la web: niveles de las reglas y listas de puertos, IPs y programas permitidos o vigilados."""
import fnmatch
import ipaddress
import json
import re

KINDS, ACTIONS = ("puerto", "ip", "programa"), ("permitir", "avisar")
DIRS = {"todas": None, "escucha": "listening_port", "entra": "false", "sale": "true"}
AUTO_MODES = ("apagado", "prueba", "real")
# Solo reglas que casi no se equivocan: miran lo que hace el código o el proceso, no palabras sueltas en un comando
AUTO = {"mode": "prueba", "rules": ["PY-001", "PY-007", "PY-021"]}
NOTIFY = {"on": True, "level": 12, "sound": True}  # desde qué nivel avisa el sistema
EMPTY = {"levels": {}, "lists": [], "strict_ports": False, "sla_minutes": {}, "retention_days": None, "auto": AUTO, "notify": NOTIFY}
PORT_FIELDS = {"LocalPort", "RemotePort"}
ALWAYS = {"ioc_ip", "ioc_http", "politica"}  # una lista de amenazas pesa más que un permiso


def _entry(e):
    kind, action, value = e.get("kind"), e.get("action"), str(e.get("value") or "").strip()
    if kind not in KINDS or action not in ACTIONS or not value or len(value) > 300:
        raise ValueError("regla incompleta")
    direction = e.get("dir") or "todas"
    if direction not in DIRS:
        raise ValueError("sentido inválido")
    if kind == "puerto":
        m = re.fullmatch(r"(\d{1,5})(?:\s*-\s*(\d{1,5}))?", value)
        low, high = (int(m[1]), int(m[2] or m[1])) if m else (0, 0)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"puerto inválido: {value}")
        value = str(low) if low == high else f"{low}-{high}"
    elif kind == "ip":
        try:
            value = str(ipaddress.ip_network(value, strict=False)).replace("/32", "" if "." in value else "/32").replace("/128", "")
        except ValueError:
            value = value.lower().strip(".")
            if not re.fullmatch(r"(\*\.)?[\w-]+(\.[\w-]+)+", value):
                raise ValueError(f"IP o dominio inválido: {value}") from None
    level = int(e.get("level") or 8)
    if not 1 <= level <= 15:
        raise ValueError("el nivel va de 1 a 15")
    return {"kind": kind, "value": value, "dir": direction if kind == "puerto" else "todas", "action": action, "level": level, "note": str(e.get("note") or "")[:200]}


def validate(d):
    if not isinstance(d, dict):
        raise ValueError("configuración inválida")
    levels = {str(k)[:80]: int(v) for k, v in (d.get("levels") or {}).items()}
    if any(not 1 <= v <= 15 for v in levels.values()):
        raise ValueError("el nivel va de 1 a 15")
    lists = {}
    for e in d.get("lists") or []:
        e = _entry(e)
        lists[(e["kind"], e["value"], e["dir"])] = e  # la última gana
    if len(lists) > 1000:
        raise ValueError("demasiadas reglas")
    sla = {k: int(v) for k, v in (d.get("sla_minutes") or {}).items() if k in ("critica", "alta", "media", "baja")}
    days = d.get("retention_days")
    if any(not 1 <= v <= 525600 for v in sla.values()) or (days is not None and not 1 <= int(days) <= 3650):
        raise ValueError("plazo fuera de rango")
    auto = {**AUTO, **(d.get("auto") or {})}
    if auto["mode"] not in AUTO_MODES or not isinstance(auto["rules"], list) or len(auto["rules"]) > 500:
        raise ValueError("respuesta automática inválida")
    notify = {**NOTIFY, **(d.get("notify") or {})}
    if notify["level"] not in (7, 12, 15):
        raise ValueError("nivel de aviso inválido")
    return {"notify": {"on": bool(notify["on"]), "level": notify["level"], "sound": bool(notify["sound"])}, "auto": {"mode": auto["mode"], "rules": sorted({str(k)[:80] for k in auto["rules"]})}, "levels": levels, "lists": list(lists.values()), "strict_ports": bool(d.get("strict_ports")), "sla_minutes": sla,
            "retention_days": None if days is None else int(days)}


class Policy:
    def __init__(self, store):
        self.store = store
        self.set(json.loads(store.setting("policy") or "{}"))

    def set(self, data, save=False):
        self.data = validate({**EMPTY, **data})
        if save:
            self.store.set_setting("policy", json.dumps(self.data, ensure_ascii=False))
        self.tests = [(e, self._test(e)) for e in self.data["lists"]]

    def level(self, rule):
        return self.data["levels"].get(rule.key, rule.level) if rule.level else 0

    @staticmethod
    def _test(e):
        value = e["value"]
        if e["kind"] == "puerto":
            low, _, high = value.partition("-")
            low, high, want = int(low), int(high or low), DIRS[e["dir"]]

            def port(ev):
                if ev["_cat"] == "listening_port":
                    return want in (None, "listening_port") and low <= int(ev.get("LocalPort") or 0) <= high
                if ev["_cat"] != "network_connection" or want == "listening_port" or want not in (None, ev.get("Initiated")):
                    return False
                return low <= int(ev.get("LocalPort" if ev.get("Initiated") == "false" else "RemotePort") or 0) <= high
            return port
        if e["kind"] == "ip":
            try:
                net = ipaddress.ip_network(value)
            except ValueError:
                domain = value.replace("*.", "")

                def host(ev):
                    # El nombre de una conexión puede venir del DNS inverso, que controla el otro lado: sirve para avisar, no para permitir.
                    names = [ev.get("cs-host")] + ([ev.get("DestinationHostname"), ev.get("Remote")] if e["action"] == "avisar" else [])
                    return any(n == domain or n.endswith("." + domain) for n in (str(x or "").lower().strip(".") for x in names))
                return host

            def ip(ev):
                for f in ("RemoteIp", "SourceIp", "Address", "Param3") if ev["_cat"] != "network_connection" else ("RemoteIp",):
                    try:
                        if ipaddress.ip_address(str(ev.get(f) or "")) in net:
                            return True
                    except ValueError:
                        continue
                return False
            return ip
        low = value.lower().replace("\\", "/")

        def program(ev):
            if re.fullmatch(r"[0-9a-f]{64}", low):
                return ev.get("ScriptHash") == low
            names = [str(ev.get(f) or "").lower().replace("\\", "/") for f in ("ProcessName", "Image", "Script")]
            return any(n and fnmatch.fnmatchcase(n, low) for n in names)
        return program

    def matching(self, ev):
        """(permisos, avisos) que corresponden a este evento."""
        hits = [e for e, test in self.tests if test(ev)]
        return [e for e in hits if e["action"] == "permitir"], [e for e in hits if e["action"] == "avisar"]

    @staticmethod
    def mutes(rule, allowed):
        """Permitir un puerto calla las reglas que miran puertos; permitir una IP o un programa calla todas menos las listas de amenazas."""
        if rule.builtin in ALWAYS:
            return False
        by_port = rule.builtin == "puerto_no_permitido" or rule.source == "listening_port" or bool(PORT_FIELDS & (rule.fields or set()))
        return any(e["kind"] != "puerto" or by_port for e in allowed)
