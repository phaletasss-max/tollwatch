"""Motor de reglas en formato Sigma (https://sigmahq.io), subconjunto documentado en docs/REGLAS.md.

Lo que no se soporta se rechaza al cargar y se informa: una regla nunca queda "a medias" en silencio.
"""
import ipaddress
import re
from collections import defaultdict, deque
from pathlib import Path

import yaml

Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
CATEGORIES = {"network_connection", "process_creation", "listening_port", "proxy", "file_event", "registry_set",
              "ps_script", "suricata", "script_execution", "process_behavior", "resource_usage"}
SERVICES = {"sshd", "sudo", "su", "auth", "useradd", "cron", "pkexec", "windefend", "openssh", "system", "powershell",
            "firewall-as", "terminalservices-localsessionmanager", "terminalservices-remoteconnectionmanager",
            "taskscheduler"}
SIGMA_LEVELS = {"informational": 1, "low": 4, "medium": 8, "high": 12, "critical": 15}
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class RuleError(ValueError):
    pass


def severity(level):
    """Tramos de Wazuh: 0-6 baja, 7-11 media, 12-14 alta, 15 crítica."""
    return "critica" if level >= 15 else "alta" if level >= 12 else "media" if level >= 7 else "baja"


def glob_pattern(text):
    """Comodines Sigma: * y ?, con \\ como escape solo delante de *, ? o \\."""
    out, i = [], 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(re.escape(text[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def _number(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _matcher(value, mods):
    if value is None:
        return lambda v: v is None or v == ""
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)

        def in_net(v):
            try:
                addr = ipaddress.ip_address(str(v))
            except ValueError:
                return False
            return addr.version == net.version and addr in net
        return in_net
    for op, fn in (("gt", float.__gt__), ("gte", float.__ge__), ("lt", float.__lt__), ("lte", float.__le__)):
        if op in mods:
            limit = float(value)
            return lambda v: (n := _number(v)) is not None and fn(n, limit)
    flags = re.S if "cased" in mods else re.S | re.I
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.S if "s" in mods else 0) | (re.M if "m" in mods else 0)
        rx = re.compile(str(value), flags)
        return lambda v: v is not None and rx.search(str(v)) is not None
    body = glob_pattern(str(value).lower() if isinstance(value, bool) else str(value))
    if "contains" in mods:
        rx = re.compile(body, flags)
        return lambda v: v is not None and rx.search(str(v)) is not None
    if "startswith" in mods:
        rx = re.compile(body, flags)
        return lambda v: v is not None and rx.match(str(v)) is not None
    rx = re.compile(("(?:.*)" if "endswith" in mods else "") + body, flags)
    return lambda v: v is not None and rx.fullmatch(str(v)) is not None


KNOWN_MODS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "gt", "gte", "lt", "lte", "exists",
              "windash", "cased"}


def _field_test(key, value, fields):
    name, *mods = key.split("|")
    unknown = set(mods) - KNOWN_MODS
    if unknown:
        raise RuleError(f"modificador no soportado: {', '.join(sorted(unknown))}")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise RuleError(f"lista vacía en {key}")
    if name:
        fields.add(name)
    if "exists" in mods:
        return lambda ev: (ev.get(name) not in (None, "")) == bool(value)
    if "windash" in mods:
        groups = [[re.sub(r"(^|\s)[-/]", lambda m, d=d: m[1] + d, str(v), count=1) for d in "-/–—"] for v in values]
    else:
        groups = [[v] for v in values]
    tests = [[_matcher(v, mods) for v in g] for g in groups]
    combine = all if "all" in mods else any
    if not name:
        return lambda ev: combine(any(t(v) for t in g for k, v in ev.items() if k[0] != "_") for g in tests)

    def test(ev):
        v = ev.get(name)
        return combine(any(t(v) for t in g) for g in tests)
    return test


def _selection(spec, fields):
    if isinstance(spec, dict):
        tests = [_field_test(str(k), v, fields) for k, v in spec.items()]
        return lambda ev: all(t(ev) for t in tests)
    if isinstance(spec, list):
        if all(isinstance(x, dict) for x in spec):
            tests = [_selection(x, fields) for x in spec]
        elif not any(isinstance(x, (dict, list)) for x in spec):
            tests = [_field_test("|contains", x, fields) for x in spec]
        else:
            raise RuleError("selección con tipos mezclados")
        return lambda ev: any(t(ev) for t in tests)
    if isinstance(spec, (str, int)):
        return _field_test("|contains", spec, fields)
    raise RuleError("selección inválida")


def _condition(text, sels):
    toks = re.findall(r"\(|\)|[^\s()]+", text)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        if pos >= len(toks):
            raise RuleError("condición incompleta")
        pos += 1
        return toks[pos - 1]

    def either():
        parts = [both()]
        while peek() == "or":
            take()
            parts.append(both())
        return parts[0] if len(parts) == 1 else lambda ev: any(p(ev) for p in parts)

    def both():
        parts = [unary()]
        while peek() == "and":
            take()
            parts.append(unary())
        return parts[0] if len(parts) == 1 else lambda ev: all(p(ev) for p in parts)

    def unary():
        tok = take()
        low = tok.lower()
        if low == "not":
            inner = unary()
            return lambda ev: not inner(ev)
        if tok == "(":
            inner = either()
            if take() != ")":
                raise RuleError("falta un paréntesis")
            return inner
        if (low == "all" or low.isdigit()) and peek() == "of":
            take()
            pattern = take()
            rx = re.compile(glob_pattern(pattern))
            chosen = [f for n, f in sels.items() if (pattern.lower() == "them" and not n.startswith("_")) or rx.fullmatch(n)]
            if not chosen:
                raise RuleError(f"ninguna selección coincide con {pattern}")
            need = len(chosen) if low == "all" else int(low)
            return lambda ev: sum(1 for f in chosen if f(ev)) >= need
        if tok not in sels:
            raise RuleError(f"selección desconocida: {tok}")
        return sels[tok]

    result = either()
    if pos != len(toks):
        raise RuleError(f"condición no entendida cerca de «{toks[pos]}»")
    return result


def _tags(tags):
    tactics, techniques = [], []
    for t in tags or []:
        t = str(t).lower()
        if not t.startswith("attack."):
            continue
        t = t[7:]
        if re.fullmatch(r"t\d{4}(\.\d{3})?", t):
            techniques.append(t.upper())
        elif not re.match(r"[gs]\d{4}", t):
            tactics.append(t.replace("_", "-"))
    return tactics, techniques


class Rule:
    def __init__(self, doc, origin):
        self.title = str(doc.get("title") or "").strip()
        if not self.title:
            raise RuleError("falta title")
        soc = doc.get("soc") or {}
        self.origin, self.name = origin, doc.get("name")
        self.key = str(soc.get("key") or doc.get("id") or doc.get("name") or self.title)
        self.description = " ".join(str(doc.get("description") or "").split())
        self.false_positives = [str(x) for x in doc.get("falsepositives") or []]
        self.level = int(soc.get("level", SIGMA_LEVELS.get(str(doc.get("level", "medium")).lower(), 8)))
        if not 0 <= self.level <= 15:
            raise RuleError("soc.level debe estar entre 0 y 15")
        self.sev = severity(self.level)
        self.template = str(soc.get("title") or self.title)
        self.group, self.playbook, self.builtin = soc.get("group"), soc.get("playbook"), soc.get("builtin")
        self.tactics, self.techniques = _tags(doc.get("tags"))
        self.fields, self.test, self.silent = set(), None, False
        self.source, self.product = "", None
        self.correlation = None
        if "correlation" in doc:
            self._correlate(doc["correlation"])
        elif self.builtin:
            self.source = "integrada"
        else:
            self._detect(doc)

    def _detect(self, doc):
        src = doc.get("logsource") or {}
        self.product = src.get("product")
        self.source = src.get("category") or src.get("service") or ""
        if self.source not in CATEGORIES | SERVICES:
            raise RuleError(f"fuente no disponible: {self.source or src.get('product') or 'sin logsource'}")
        det = dict(doc.get("detection") or {})
        cond = det.pop("condition", None)
        det.pop("timeframe", None)
        if not cond or not det:
            raise RuleError("falta detection o condition")
        sels = {str(k): _selection(v, self.fields) for k, v in det.items()}
        tests = [_condition(str(c), sels) for c in (cond if isinstance(cond, list) else [cond])]
        self.test = lambda ev: any(t(ev) for t in tests)

    def _correlate(self, c):
        self.source = "correlación"
        if c.get("type") not in ("event_count", "value_count"):
            raise RuleError(f"correlación no soportada: {c.get('type')}")
        span = re.fullmatch(r"(\d+)([smhd])", str(c.get("timespan") or ""))
        cond = c.get("condition") or {}
        ops = [k for k in cond if k in ("gte", "gt")]
        if not span or len(ops) != 1:
            raise RuleError("correlación: se requiere timespan y una condición gte o gt")
        field = cond.get("field")
        if (c["type"] == "value_count") != bool(field):
            raise RuleError("correlación: value_count requiere condition.field")
        rules = c.get("rules")
        self.correlation = {"rules": rules if isinstance(rules, list) else [rules], "by": c.get("group-by") or [], "field": field,
                            "span": int(span[1]) * UNITS[span[2]], "min": int(cond[ops[0]]) + (ops[0] == "gt"),
                            "generate": bool(c.get("generate"))}
        self.windows = defaultdict(deque)

    def feed(self, ev, ts):
        """Devuelve la cantidad acumulada si se alcanza el umbral."""
        c = self.correlation
        if len(self.windows) > 5000:
            for k in [k for k, q in self.windows.items() if ts - q[-1][0] > c["span"]]:
                del self.windows[k]
        q = self.windows[(ev.get("_src"), *(str(ev.get(f)) for f in c["by"]))]
        q.append((ts, str(ev.get(c["field"])) if c["field"] else None))
        while ts - q[0][0] > c["span"] or len(q) > 5000:
            q.popleft()
        n = len({v for _, v in q}) if c["field"] else len(q)
        return n if n >= c["min"] else 0

    def info(self):
        return {"key": self.key, "title": self.title, "description": self.description, "level": self.level, "sev": self.sev,
                "source": self.source, "product": self.product or "", "tactics": self.tactics, "techniques": self.techniques,
                "falsepositives": self.false_positives, "origin": self.origin, "silent": self.silent}


class RuleSet:
    def __init__(self, *dirs):
        self.rules, self.errors, keys = [], [], {}
        for d in dirs:
            base = Path(d)
            for f in sorted([*base.rglob("*.yml"), *base.rglob("*.yaml")]):
                try:
                    docs = [x for x in yaml.load_all(f.read_text("utf-8"), Loader) if x]
                except (yaml.YAMLError, OSError, UnicodeDecodeError) as e:
                    self.errors.append((f.name, "", f"no se pudo leer: {str(e).splitlines()[0]}"))
                    continue
                for doc in docs:
                    title = str(doc.get("title", "")) if isinstance(doc, dict) else ""
                    try:
                        if not isinstance(doc, dict):
                            raise RuleError("no es un objeto YAML")
                        rule = Rule(doc, f.name)
                        if rule.key in keys:
                            raise RuleError(f"clave repetida: {rule.key} (ya está en {keys[rule.key]})")
                        keys[rule.key] = f.name
                        self.rules.append(rule)
                    except (RuleError, ValueError, TypeError, AttributeError, re.error) as e:
                        self.errors.append((f.name, title, str(e)))
        self.builtin = {r.builtin: r for r in self.rules if r.builtin}
        self.by_source, self.followers = defaultdict(list), defaultdict(list)
        names = {n: r for r in self.rules for n in (r.name, r.key) if n and r.test}
        for r in list(self.rules):
            if r.test:
                self.by_source[r.source].append(r)
            if r.correlation:
                missing = [n for n in r.correlation["rules"] if n not in names]
                if missing:
                    self.errors.append((r.origin, r.title, f"correlación con regla inexistente: {', '.join(map(str, missing))}"))
                    self.rules.remove(r)
                    continue
                for n in r.correlation["rules"]:
                    self.followers[names[n].key].append(r)
                    if not r.correlation["generate"]:
                        names[n].silent = True

    def match(self, ev):
        for source in dict.fromkeys((ev["_cat"], *ev.get("_services", ()))):
            for r in self.by_source.get(source, ()):
                if (not r.product or r.product == ev["_product"]) and r.test(ev):
                    yield r
