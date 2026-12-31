"""Une eventos, reglas Sigma y detecciones integradas (IOC y balizas), y genera alertas."""
import json
import re
import statistics
import threading
import time
from collections import defaultdict, deque

from .mitre import TECHNIQUES
from .playbooks import DEFAULT, PLAYBOOKS
from .policy import Policy
from .sigma import severity
from .tokens import redact, safe

GROUPS = {"network_connection": ["ProcessName", "RemoteIp"], "process_creation": ["ProcessName", "ParentName"],
          "listening_port": ["ProcessName", "PortGroup"], "proxy": ["cs-host"], "file_event": ["TargetFilename"],
          "registry_set": ["TargetObject"], "ps_script": ["ScriptBlockId"], "suricata": ["Signature", "SourceIp"],
          "script_execution": ["Script"], "process_behavior": ["ProcessName", "RemoteIp"],
          "resource_usage": ["ProcessName", "Image"]}
SUMMARY = {"network_connection": "{ProcessName} {Arrow} {Remote}:{Port}. {CommandLine}", "process_creation": "{CommandLine} (padre: {ParentName})",
           "listening_port": "Escucha en {LocalIp} puerto {LocalPort}. {Image}", "proxy": "{cs-method} {c-uri}",
           "file_event": "{Action}: {TargetFilename}", "registry_set": "{Action}: {TargetObject} = {Details}",
           "ps_script": "{ScriptBlockText}", "suricata": "{Signature}: {SourceIp} → {DestinationIp}:{DestinationPort}",
           "script_execution": "{Script}. {Lines}", "process_behavior": "{CommandLine} (padre: {ParentName})",
           "resource_usage": "CPU {CpuPercent} %, memoria {MemoryMB} MB, escribe {WriteMBs} MB/s, {Processes} procesos. {Image}"}

KIND = {"puerto": "Puerto", "ip": "IP", "programa": "Programa"}


def render(template, ev):
    return re.sub(r"\{([\w -]+)\}", lambda m: str(ev.get(m[1]) or ""), template)


class Detector:
    def __init__(self, store, rules, iocs):
        self.store, self.rules, self.iocs = store, rules, iocs
        self.lock = threading.RLock()
        self.disabled = store.disabled_rules()
        self.policy = Policy(store)
        self.on_alert = None  # la respuesta automática se engancha acá
        self.on_new = None  # y acá los avisos: solo alertas nuevas o reabiertas
        self.starts = defaultdict(lambda: deque(maxlen=12))

    def set_enabled(self, key, enabled):
        if key not in {r.key for r in self.rules.rules}:
            return False
        self.store.set_rule(key, enabled)
        with self.lock:
            (self.disabled.discard if enabled else self.disabled.add)(key)
        return True

    def event(self, ev, ts=None, flow_id=None, http_id=None, replay=False, only=None):
        """replay: ya existía al arrancar, no cuenta para correlaciones. only: evaluar solo reglas que usan ese campo."""
        ts, ev = ts or time.time(), {**safe(ev), "_replay": replay}
        with self.lock:
            allowed, watched = self.policy.matching(ev)
            hits = [r for r in self.rules.match(ev) if r.key not in self.disabled and not (only and only not in r.fields) and not self.policy.mutes(r, allowed)]
            if ev["_cat"] == "script_execution":  # un script, una alerta: la más grave
                hits = sorted(hits, key=self.policy.level)[-1:]
            for rule in hits:
                if not rule.silent:
                    self._fire(rule, ev, ts, flow_id, http_id)
                if replay:
                    continue
                for corr in self.rules.followers.get(rule.key, ()):
                    n = corr.key not in self.disabled and corr.feed(ev, ts)
                    if n:
                        self._fire(corr, {**ev, "Count": n}, ts, flow_id, http_id)
            if not only:
                self._builtin(ev, ts, flow_id, http_id, replay, allowed)
                self._policy(ev, ts, flow_id, http_id, allowed, watched)

    def _policy(self, ev, ts, flow_id, http_id, allowed, watched):
        rule, strict = self.rules.builtin.get("politica"), self.rules.builtin.get("puerto_no_permitido")
        for e in watched:
            if rule and rule.key not in self.disabled:
                name = f"{KIND[e['kind']]} {e['value']} en vigilancia"
                subject = render(SUMMARY.get(ev["_cat"], "{Message}"), ev).strip()[:160]
                self._fire(rule, {**ev, "Policy": name, "Subject": subject, "Note": e["note"]}, ts, flow_id, http_id, e["level"])
        if self.policy.data["strict_ports"] and strict and strict.key not in self.disabled and ev["_cat"] == "listening_port" \
                and ev.get("Protocol") == "tcp" and ev.get("Scope") == "red" and not allowed:
            self._fire(strict, ev, ts, flow_id, http_id)

    def recheck(self, port_events):
        """Después de cambiar la configuración: niveles y permisos sobre lo que ya está abierto. Devuelve cuántas alertas cerró."""
        with self.lock:
            by_key = {r.key: r for r in self.rules.rules}

            def level_of(key):
                rule = by_key.get(key)
                return (self.policy.level(rule), severity(self.policy.level(rule))) if rule and rule.builtin != "politica" else None

            def permitted(a):
                rule = by_key.get(a["rule"])
                if not rule or not a["cat"]:
                    return False
                ev = {**json.loads(a["evidence"] or "{}"), "_cat": a["cat"]}
                allowed, watched = self.policy.matching(ev)
                if rule.builtin == "politica":
                    return not watched
                return self.policy.mutes(rule, allowed) or (rule.builtin == "puerto_no_permitido" and not self.policy.data["strict_ports"])
            closed = self.store.close_allowed(permitted)
            self.store.relevel(level_of)
            for ev in port_events:
                self._policy(ev, time.time(), None, None, *self.policy.matching(ev))
            return closed

    def _builtin(self, ev, ts, flow_id, http_id, replay, allowed):
        def fire(name, **extra):
            rule = self.rules.builtin.get(name)
            if rule and rule.key not in self.disabled and not self.policy.mutes(rule, allowed):
                self._fire(rule, {**ev, **extra}, ts, flow_id, http_id)
        if ev["_cat"] == "network_connection":
            hit = self.iocs.ip(ev["RemoteIp"])
            if hit:
                fire("ioc_ip", List=hit)
            if ev["Initiated"] == "true" and ev["Scope"] == "publica" and ev["ProcessName"] and not replay:
                beat = self._beacon(ev, ts)
                if beat:
                    fire("beacon_firmado" if ev["SignatureStatus"] == "valid" else "beacon", **beat)
        elif ev["_cat"] == "proxy":
            hit = self.iocs.domain(ev["cs-host"]) or self.iocs.ip(ev.get("DestinationIp") or "")
            if hit:
                fire("ioc_http", List=hit)

    def _beacon(self, ev, now):
        q = self.starts[(ev["_src"], ev["ProcessName"], ev["RemoteIp"], ev["RemotePort"])]
        if q and now - q[-1] < 3:  # ráfaga de conexiones paralelas = un solo contacto
            return None
        q.append(now)
        if len(q) < 7:
            return None
        gaps = [b - a for a, b in zip(q, list(q)[1:])]
        mean = statistics.mean(gaps)
        # El sondeo es cada 2 s: por debajo de 15 s el jitter medido no es fiable.
        if mean < 15 or statistics.pstdev(gaps) / mean > 0.15:
            return None
        return {"Count": len(q), "Interval": round(mean)}

    @staticmethod
    def _fragment(rule, ev):
        """En una orden larga, la parte que hizo saltar la regla: si no, la alerta mostraría solo el principio, que puede ser relleno."""
        cmd = str(ev.get("CommandLine") or "")
        if len(cmd) <= 1000 or not rule.test or "CommandLine" not in rule.fields or rule.test({**ev, "CommandLine": cmd[:1000]}):
            return {}
        low, high = 1000, len(cmd)
        while high - low > 20:
            mid = (low + high) // 2
            low, high = (low, mid) if rule.test({**ev, "CommandLine": cmd[:mid]}) else (mid, high)
        return {"Fragment": cmd[max(0, high - 400):high + 200]}

    def _fire(self, rule, ev, ts, flow_id, http_id, level=None):
        level = level or self.policy.level(rule)
        group = rule.group or (rule.correlation and rule.correlation["by"]) or GROUPS.get(ev["_cat"], ["Provider", "EventID", "Message"])
        summary = render(SUMMARY.get(ev["_cat"], "{Message}"), ev).strip()
        prefix = f"{ev['Count']} eventos. " if rule.correlation else ""
        ev = {**ev, **self._fragment(rule, ev)}
        evidence = {k: redact(str(v))[:1500] for k, v in ev.items() if k[0] != "_" and v not in ("", None)}
        fp = "|".join([rule.key, ev["_src"], *(redact(str(ev.get(g) or "")).lower() for g in group)])
        title = redact(render(rule.template, ev))[:300]
        fresh = self.store.add_alert({
            "fp": fp,
            "rule": rule.key, "sev": severity(level), "level": level, "src": ev["_src"], "cat": ev["_cat"], "proc_id": ev.get("_proc"),
            "title": title, "detail": redact(f"{prefix}{summary}")[:1500],
            "description": rule.description,
            "mitre": ", ".join(f"{t} {TECHNIQUES.get(t.split('.')[0], '')}".strip() for t in rule.techniques),
            "playbook": PLAYBOOKS[rule.playbook or DEFAULT.get(ev["_cat"], "LOG")],
            "evidence": json.dumps(evidence, ensure_ascii=False)}, ts, flow_id, http_id)
        if fresh and self.on_new:
            self.on_new({"id": fresh, "level": level, "sev": severity(level), "title": title, "src": ev["_src"]})
        if self.on_alert:
            self.on_alert(rule, ev, fp)
