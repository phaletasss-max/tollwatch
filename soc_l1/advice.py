"""Cambios de configuración que la IA puede proponer en el chat. La IA elige de esta lista; el texto que lee la persona, los límites y el riesgo salen de acá.

Nada se aplica sin un clic. La IA pudo haber leído algo que escribió un atacante: por eso lo que baja la protección se marca, y lo muy amplio se rechaza."""
import copy
import ipaddress
import re

from .policy import KINDS as LIST_KINDS
from .policy import validate

KINDS = {
    "nivel_regla": "cambiar el nivel de una regla. clave: código de la regla; valor: 1 a 15",
    "apagar_regla": "clave: código de la regla; valor vacío",
    "encender_regla": "clave: código de la regla; valor vacío",
    "permitir_puerto": "que un puerto deje de avisar. clave: puerto o rango; valor: escucha, entra, sale o todas",
    "avisar_puerto": "que un puerto avise siempre. clave: puerto o rango; valor: escucha, entra, sale o todas",
    "permitir_ip": "que una IP o red deje de avisar. clave: IP o red; valor vacío",
    "avisar_ip": "que una IP o dominio avise siempre. clave: IP, red o dominio; valor vacío",
    "permitir_programa": "que un programa deje de avisar. clave: nombre, ruta o SHA-256; valor vacío",
    "avisar_programa": "que un programa avise siempre. clave: nombre, ruta o SHA-256; valor vacío",
    "quitar_de_la_lista": "borrar un permiso o vigilancia de «listas». clave: el valor exacto; valor vacío",
    "avisos": "desde qué nivel sale una notificación del sistema. clave vacía; valor: apagados, 7, 12 o 15",
    "sonido": "clave vacía; valor: si o no",
    "puertos_estrictos": "avisar de todo puerto abierto que no esté permitido. clave vacía; valor: si o no",
    "plazo": "minutos para atender una alerta. clave: critica, alta, media o baja; valor: minutos",
    "dias_guardados": "días que se guardan los registros. clave vacía; valor: días",
    "respuesta_automatica": "clave vacía; valor: apagado o prueba. El modo real lo activa solo la persona, en Configuración",
}
WAYS = {"todas": "", "escucha": " abierto en este equipo", "entra": " en conexiones que entran", "sale": " en conexiones que salen"}
THING = {"puerto": "el puerto", "ip": "la dirección", "programa": "el programa"}
FROM = {7: "lo sospechoso y lo más grave (desde nivel 7)", 12: "las amenazas y lo crítico (desde nivel 12)", 15: "solo lo crítico (nivel 15)"}


SHARED = {"appdata", "local", "roaming", "locallow", "temp", "tmp", "downloads", "descargas", "desktop", "escritorio", "documents", "documentos"}


def _too_wide(kind, value):
    """Un permiso propuesto por la IA tiene que nombrar algo puntual. A mano, en Configuración, se puede poner cualquiera."""
    if kind == "puerto":
        low, _, high = value.partition("-")
        return int(high or low) - int(low) > 100
    if kind == "ip":
        try:
            net = ipaddress.ip_network(value)
        except ValueError:  # un dominio puede abarcar miles de sitios
            return True
        return net.prefixlen < (16 if net.version == 4 else 48)
    if not re.search(r"[*?\[]", value):
        return False
    # Con comodín, solo «todo lo de esta carpeta», y que sea una carpeta propia y profunda
    path = value.replace("\\", "/").lower()
    m = re.fullmatch(r"(?:[a-z]:|/mnt/[a-z](?=/))?((?:/[^/*?\[\]]+){3,})/\*", path)
    folders = m[1].strip("/").split("/") if m else []
    return not folders or folders[-1] in SHARED or bool({".", ".."} & set(folders)) or folders[0] == "mnt"


def _number(v):
    if not re.fullmatch(r"[0-9]{1,6}", v):
        raise ValueError("falta un número")
    return int(v)


def _yes(v):
    v = v.lower().replace("í", "i")
    if v not in ("si", "no"):
        raise ValueError("tiene que ser si o no")
    return v == "si"


def resolve(soc, kind, key, value):
    """(qué hace, por qué es riesgoso o vacío, función que lo aplica). ValueError si no se puede, es demasiado amplio o ya está así."""
    key, value = str(key).strip(), str(value).strip()
    if kind not in KINDS or not (key + value).isprintable() or len(key) > 300 or len(value) > 40:
        raise ValueError("cambio inválido")
    detector = soc.detector
    old, new, risk = detector.policy.data, copy.deepcopy(detector.policy.data), ""
    rules = {r.key: r for r in detector.rules.rules if r.level}
    action, _, what = kind.partition("_")
    if what == "regla":
        if key not in rules:
            raise ValueError("esa regla no existe")
        rule = rules[key]
        name = f"«{rule.info()['title']}» ({key})"
        if action != "nivel":
            on = action == "encender"
            if on == (key not in detector.disabled):
                raise ValueError("ya está así")
            return f"{'Encender' if on else 'Apagar'} la regla {name}", "" if on else "Deja de detectar esto por completo.", lambda: detector.set_enabled(key, on)
        if key == "POL-001":
            raise ValueError("el nivel de esa regla se elige en cada entrada de la lista")
        now, want = detector.policy.level(rule), _number(value)
        new["levels"][key] = want
        if want == rule.level:
            del new["levels"][key]
        text, risk = f"Cambiar el nivel de {name}: de {now} a {want}", "Va a avisar con menos urgencia." if want < now else ""
    elif what in LIST_KINDS:
        way = (value.lower() or "escucha") if what == "puerto" else "todas"
        entry = validate({"lists": [{"kind": what, "value": key, "dir": way, "action": action, "note": "Propuesto en el chat"}]})["lists"][0]
        if action == "permitir" and _too_wide(what, entry["value"]):
            raise ValueError("ese permiso es demasiado amplio")

        def same(e):
            return (e["kind"], e["value"], e["dir"]) == (what, entry["value"], entry["dir"])
        was = next((e for e in old["lists"] if same(e)), None)
        if was and was["action"] == action:
            raise ValueError("ya está así")
        new["lists"] = [e for e in old["lists"] if not same(e)] + [entry]
        text = f"{'Permitir' if action == 'permitir' else 'Avisar siempre por'} {THING[what]} {entry['value']}{WAYS[entry['dir']] if what == 'puerto' else ''}"
        if action == "permitir":
            risk = "Se cierran sus alertas abiertas y no vuelve a avisar" + (" por usar ese puerto." if what == "puerto" else ", salvo que aparezca en una lista de amenazas.") + (" Hoy lo tenés en vigilancia." if was else "")
    elif kind == "quitar_de_la_lista":
        gone = [e for e in old["lists"] if e["value"] == key]
        if not gone:
            raise ValueError("no está en la lista")
        new["lists"] = [e for e in old["lists"] if e["value"] != key]
        text = f"Quitar {key} de tu lista ({' y '.join(sorted({'permitido' if e['action'] == 'permitir' else 'en vigilancia' for e in gone}))})"
        risk = "Deja de avisar siempre por esto." if any(e["action"] == "avisar" for e in gone) else ""
    elif kind == "avisos":
        if value.lower() == "apagados":
            new["notify"]["on"], text, risk = False, "Apagar las notificaciones del sistema", "No te vas a enterar de algo grave con la página cerrada."
        else:
            level = _number(value)
            if level not in FROM:
                raise ValueError("nivel de aviso inválido")
            new["notify"].update(on=True, level=level)
            text, risk = f"Notificar {FROM[level]}", "Vas a recibir menos avisos." if old["notify"]["on"] and level > old["notify"]["level"] else ""
    elif kind == "sonido":
        new["notify"]["sound"] = _yes(value)
        text = "Notificaciones con sonido" if new["notify"]["sound"] else "Notificaciones sin sonido"
    elif kind == "puertos_estrictos":
        new["strict_ports"] = _yes(value)
        text, risk = ("Avisar de todo puerto abierto a la red que no permitiste", "") if new["strict_ports"] else ("Dejar de avisar por cada puerto abierto sin permiso", "Un puerto nuevo puede pasar sin aviso.")
    elif kind == "plazo":
        if key not in ("critica", "alta", "media", "baja"):
            raise ValueError("esa gravedad no existe")
        new["sla_minutes"][key] = _number(value)
        text = f"Plazo para atender una alerta {key.replace('critica', 'crítica')}: {_number(value)} minutos"
    elif kind == "dias_guardados":
        days, now = _number(value), soc.cfg["retention_days"]
        new["retention_days"] = days
        text, risk = f"Guardar los registros {days} días (ahora {now})", "Borra lo más viejo, y no se puede recuperar." if days < now else ""
    else:
        if value not in ("apagado", "prueba"):
            raise ValueError("ese modo solo se activa en Configuración")
        now, new["auto"]["mode"] = old["auto"]["mode"], value
        text = f"Respuesta automática: de {now} a {value}"
        risk = "Deja de cortar programas peligrosos por su cuenta." if now == "real" else "Deja de anotar qué habría cortado." if value == "apagado" else ""
    if validate(new) == old:
        raise ValueError("ya está así")
    return text, risk, lambda: soc.set_policy(new)


def snapshot(soc):
    """La configuración actual, para que la IA sepa de qué parte."""
    policy, disabled = soc.detector.policy, soc.detector.disabled
    p = policy.data
    ports = {(t.src, ev["LocalPort"], ev["ProcessName"]) for t in getattr(soc, "trackers", []) for (proto, *_), ev in list(t.port_events.items()) if proto == "tcp" and ev["Scope"] == "red"}
    return {"notificaciones": f"desde nivel {p['notify']['level']}, {'con' if p['notify']['sound'] else 'sin'} sonido" if p["notify"]["on"] else "apagadas",
            "respuesta_automatica": p["auto"], "puertos_estrictos": p["strict_ports"], "plazos_minutos": soc.cfg.get("sla_minutes", {}), "dias_guardados": soc.cfg["retention_days"],
            "listas": [f"{e['action']} {e['kind']} {e['value']} ({e['dir']})" for e in p["lists"][:100]],
            "puertos_abiertos_a_la_red": [f"{port} {name or '(del sistema)'} en {src}" for src, port, name in sorted(ports, key=str)[:60]],
            "reglas_apagadas": sorted(disabled), "reglas": [f"{r.key} nivel {policy.level(r)}: {r.info()['title']}" for r in soc.detector.rules.rules if r.level]}
