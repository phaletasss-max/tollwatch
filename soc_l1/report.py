"""Informe de seguridad. Las cifras y la tabla las calcula TollWatch; la IA escribe el texto. Se descarga como página para imprimir o como Markdown."""
import re
import time
from html import escape

DAYS = (1, 7, 30)
SEV = {"critica": "Crítica", "alta": "Alta", "media": "Media", "baja": "Baja"}
STATUS = {"nueva": "Nueva", "en_curso": "En curso", "escalada": "Escalada", "cerrada": "Cerrada", "falso_positivo": "Falso positivo"}
CSS = """body{font:16px/1.6 system-ui,sans-serif;color:#1c2430;background:#fff;max-width:820px;margin:0 auto;padding:40px 24px}h1{font-size:28px;line-height:1.25;margin:0 0 6px}
h2{font-size:20px;margin:34px 0 10px}h3{font-size:16px;margin:0 0 4px}p{margin:6px 0;white-space:pre-line}.dim{color:#5a6472;font-size:14px}
.nums{display:flex;flex-wrap:wrap;gap:14px 28px;margin:22px 0;padding:14px 0;border:solid #d5dae1;border-width:1px 0;font-size:14px}.nums b{display:block;font-size:26px;line-height:1.2}
.f{border-left:4px solid #8a94a3;padding:2px 0 2px 14px;margin:18px 0;break-inside:avoid;overflow-wrap:anywhere}.critica{border-color:#b3142b}.alta{border-color:#c8540a}.media{border-color:#9a7400}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:6px 12px 6px 0;border-bottom:1px solid #d5dae1;vertical-align:top}td:nth-child(2){overflow-wrap:anywhere}tr{break-inside:avoid}li{margin:4px 0}
@media print{body{padding:0;max-width:none}}"""


def facts(soc, days):
    """Lo que pasó en el período, contado de la base."""
    now, q = time.time(), soc.store.query
    since = now - days * 86400
    rows = q("SELECT id,title,level,sev,status,count,last,rule FROM alerts WHERE last>=? ORDER BY level DESC, last DESC", since)
    count = lambda field, names: {k: sum(r[field] == k for r in rows) for k in names}
    traffic = {r["dir"]: r["n"] for r in q("SELECT dir, COUNT(*) n FROM flows WHERE start>=? GROUP BY dir", since)}
    return {"dias": days, "desde": since, "hasta": now, "total": len(rows), "gravedad": count("sev", SEV), "estado": count("status", STATUS), "entran": traffic.get("in", 0), "salen": traffic.get("out", 0),
            "respuestas": q("SELECT COUNT(*) n FROM actions WHERE ts>=? AND ok=1 AND mode!='prueba'", since)[0]["n"], "guardado": soc.cfg["retention_days"],
            "fuentes": [{"nombre": s["name"], "activa": bool(s["ok"])} for s in (c.status for c in list(soc.collectors))], "alertas": rows[:50]}


def digest(soc, since):
    """(las que conviene que la IA lea enteras, un renglón por regla con todas). Las cerradas no pueden tapar a las que faltan atender."""
    rows = soc.store.query("SELECT id,rule,level,status FROM alerts WHERE last>=? ORDER BY level DESC, last DESC", since)
    opened, closed = [[r for r in rows if (r["status"] in ("cerrada", "falso_positivo")) == done] for done in (False, True)]
    first = opened[:max(20, 30 - len(closed))] + closed[:max(10, 30 - len(opened))]
    names, rules = {r.key: r.info()["title"] for r in soc.detector.rules.rules}, {}
    for r in rows:
        one = rules.setdefault(r["rule"], {"abiertas": 0, "total": 0, "nivel": r["level"]})
        one["total"] += 1
        one["abiertas"] += r["status"] not in ("cerrada", "falso_positivo")
    return [r["id"] for r in first][:30], [f"{k} «{names.get(k, '')}», nivel {v['nivel']}: {v['abiertas']} abiertas de {v['total']}" for k, v in rules.items()]


def _day(t):
    return time.strftime("%d/%m/%Y %H:%M", time.localtime(t))


def _parts(run):
    r = run["informe"]
    d = r["datos"]
    g, sent = d["gravedad"], run["sent"]
    nums = [(d["total"], "alertas"), (g["critica"], "críticas"), (g["alta"], "altas"), (d["estado"]["cerrada"] + d["estado"]["falso_positivo"], "resueltas"),
            (d["entran"], "conexiones entrantes"), (d["salen"], "conexiones salientes"), (d["respuestas"], "respuestas aplicadas")]
    notes = [f"Las cifras y la tabla las calculó TollWatch. El resto lo escribió una IA ({run['model']}) y puede tener errores."]
    if d["total"] > sent:
        notes.append(f"La IA leyó el detalle de {sent} de las {d['total']} alertas, primero las abiertas más graves, y de las demás un resumen por regla.")
    if d["guardado"] < d["dias"]:
        notes.append(f"Los registros se guardan {d['guardado']} días: las conexiones de antes no están contadas.")
    off = [s["nombre"] for s in d["fuentes"] if not s["activa"]]
    if off:
        notes.append("Al crear el informe no estaban activas estas fuentes: " + ", ".join(off) + ".")
    notes.append("Sin permisos de administrador, TollWatch solo ve lo que hace un usuario. Que no haya alertas no prueba que no haya ataques.")
    return r, d, f"Del {_day(d['desde'])} al {_day(d['hasta'])}", nums, notes + ([r["limites"]] if r["limites"] else [])


def _from(h):
    """«Gravedad alta. Alertas 3, 7»"""
    return f"Gravedad {SEV[h['gravedad']].lower()}" + (f". {'Alertas' if len(h['alertas']) > 1 else 'Alerta'} {', '.join(map(str, h['alertas']))}" if h["alertas"] else "")


def html(run):
    r, d, period, nums, notes = _parts(run)
    e = lambda v: escape(str(v))
    out = [f"<h1>{e(r['titulo'])}</h1><p class='dim'>{e(period)}</p><div class='nums'>", *(f"<div><b>{n}</b>{e(t)}</div>" for n, t in nums), f"</div><h2>Resumen</h2><p>{e(run['resumen'])}</p>"]
    if r["hallazgos"]:
        out += ["<h2>Hallazgos</h2>", *(f"<div class='f {e(h['gravedad'])}'><h3>{e(h['titulo'])}</h3><p class='dim'>{e(_from(h))}</p><p>{e(h['que_paso'])}</p><p><b>Qué hacer:</b> {e(h['que_hacer'])}</p></div>" for h in r["hallazgos"])]
    if r["recomendaciones"]:
        out += ["<h2>Recomendaciones</h2><ol>", *(f"<li>{e(x)}</li>" for x in r["recomendaciones"]), "</ol>"]
    if d["alertas"]:
        out += ["<h2>Alertas del período</h2>", f"<p class='dim'>Las {len(d['alertas'])} más graves de {d['total']}.</p>" if d["total"] > len(d["alertas"]) else "",
                "<table><thead><tr><th>N.º</th><th>Alerta</th><th>Gravedad</th><th>Estado</th><th>Veces</th><th>Última</th></tr></thead><tbody>",
                *(f"<tr><td>{a['id']}</td><td>{e(a['title'])}</td><td>{e(SEV[a['sev']])} ({a['level']})</td><td>{e(STATUS[a['status']])}</td><td>{a['count']}</td><td>{_day(a['last'])}</td></tr>" for a in d["alertas"]), "</tbody></table>"]
    out += ["<h2>Alcance y límites</h2><ul>", *(f"<li>{e(n)}</li>" for n in notes), "</ul>"]
    return ("<!doctype html>\n<html lang='es'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{e(r['titulo'])}</title><style>{CSS}</style></head><body>{''.join(out)}</body></html>\n")


def markdown(run):
    r, d, period, nums, notes = _parts(run)
    e = lambda v: re.sub(r"([\\`*_\[\]<>#|~!])", r"\\\1", " ".join(str(v).split()))
    out = [f"# {e(r['titulo'])}", period, "\n".join(f"- {t[0].upper() + t[1:]}: {n}" for n, t in nums), "## Resumen", *map(e, filter(str.strip, run["resumen"].split("\n")))]
    if r["hallazgos"]:
        out.append("## Hallazgos")
        for h in r["hallazgos"]:
            out += [f"### {e(h['titulo'])}", _from(h), e(h["que_paso"]), f"**Qué hacer:** {e(h['que_hacer'])}"]
    if r["recomendaciones"]:
        out += ["## Recomendaciones", "\n".join(f"{i}. {e(x)}" for i, x in enumerate(r["recomendaciones"], 1))]
    if d["alertas"]:
        rows = [f"| {a['id']} | {e(a['title'])} | {SEV[a['sev']]} ({a['level']}) | {STATUS[a['status']]} | {a['count']} | {_day(a['last'])} |" for a in d["alertas"]]
        out += ["## Alertas del período", "\n".join(["| N.º | Alerta | Gravedad | Estado | Veces | Última |", "|---|---|---|---|---|---|", *rows])]
    out += ["## Alcance y límites", "\n".join(f"- {e(n)}" for n in notes)]
    return "\n\n".join(out) + "\n"
