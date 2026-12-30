"""Persistencia SQLite. Cada cambio incrementa `rev`, así la web pide solo lo nuevo."""
import json
import sqlite3
import threading
import time
from collections import Counter

from .tokens import safe

FLOW_COLS = ("src proto dir laddr lport raddr rport scope host ptr pid proc path cmd parent "
             "signer owner state start end proc_id").split()
HTTP_COLS = ("ts method scheme host port path status ctype size ms ip proc req_headers "
             "resp_headers flags tokens tls proc_id").split()
PROC_COLS = "src pid ppid parent_id ts name path cmd parent owner user cwd tty origin tokens script signer ai admin".split()
ACTION_COLS = "ts action mode src proc_id pid name detail alert_id rule ok path vault sha256 perms restored".split()
STATUSES = ("nueva", "en_curso", "escalada", "falso_positivo", "cerrada")
REOPEN_AFTER = 3600
RANGES = {"1h": (60, 60), "24h": (1800, 48), "7d": (14400, 42)}  # paso en segundos, cantidad de tramos


def ptr_domain(name):
    """ec2-1-2-3-4.compute-1.amazonaws.com -> amazonaws.com"""
    parts = name.split(".")
    n = 3 if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else 2
    return ".".join(parts[-n:])


class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")  # sin esperar al disco en cada fila: con cientos de procesos frenaba la detección
            self.db.execute(f"CREATE TABLE IF NOT EXISTS flows(id INTEGER PRIMARY KEY, rev INT, {','.join(FLOW_COLS)})")
            self.db.execute(f"CREATE TABLE IF NOT EXISTS http(id INTEGER PRIMARY KEY, rev INT, {','.join(HTTP_COLS)})")
            self.db.execute("""CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, rev INT,
                fp TEXT UNIQUE, rule, sev, level INT, title, detail, mitre, playbook, flow_id, http_id,
                status DEFAULT 'nueva', note DEFAULT '', count DEFAULT 1, first, last,
                tier INT DEFAULT 1, opened, acked, closed, src, description, evidence)""")
            have = {r["name"] for r in self.db.execute("PRAGMA table_info(alerts)")}
            for col in {"src", "description", "evidence"} - have:  # base creada por una versión anterior
                self.db.execute(f"ALTER TABLE alerts ADD COLUMN {col}")
            self.db.execute(f"CREATE TABLE IF NOT EXISTS procs(id INTEGER PRIMARY KEY, {','.join(PROC_COLS)})")
            # `alert`: la de mayor nivel que produjo cada movimiento
            for t, cols in (("flows", (*FLOW_COLS, "alert INT")), ("http", (*HTTP_COLS, "alert INT")), ("alerts", ("proc_id INT", "cat")), ("procs", PROC_COLS)):
                have = {r["name"] for r in self.db.execute(f"PRAGMA table_info({t})")}
                for col in cols:
                    if col.split()[0] not in have:  # base creada por una versión anterior
                        self.db.execute(f"ALTER TABLE {t} ADD COLUMN {col}")
            self.db.execute(f"CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY, {','.join(ACTION_COLS)})")
            self.db.execute("CREATE TABLE IF NOT EXISTS settings(k PRIMARY KEY, v)")
            self.db.execute("CREATE TABLE IF NOT EXISTS baseline(grp, k, v, PRIMARY KEY(grp, k))")
            self.db.execute("CREATE TABLE IF NOT EXISTS usage(src, program, samples, ts, PRIMARY KEY(src, program))")
            self.db.execute("CREATE TABLE IF NOT EXISTS events(ts, alert_id INT, sev)")
            self.db.execute("CREATE TABLE IF NOT EXISTS history(alert_id INT, ts, action)")
            self.db.execute("CREATE INDEX IF NOT EXISTS flows_start ON flows(start)")
            self.db.execute("CREATE INDEX IF NOT EXISTS events_ts ON events(ts)")
            for t in ("flows", "http", "alerts"):
                self.db.execute(f"CREATE INDEX IF NOT EXISTS {t}_rev ON {t}(rev)")
            self.db.execute("UPDATE flows SET end=?, state='SOC reiniciado' WHERE end IS NULL", (time.time(),))
        self.rev = max(self.db.execute(f"SELECT COALESCE(MAX(rev),0) FROM {t}").fetchone()[0]
                       for t in ("flows", "http", "alerts"))

    def _next(self):
        self.rev += 1
        return self.rev

    def _insert(self, table, cols, row):
        with self.lock, self.db:
            cur = self.db.execute(
                f"INSERT INTO {table}(rev,{','.join(cols)}) VALUES({','.join('?' * (len(cols) + 1))})",
                [self._next()] + [safe(row.get(c)) for c in cols])
            return cur.lastrowid

    def add_flow(self, flow):
        return self._insert("flows", FLOW_COLS, flow)

    def add_http(self, row):
        return self._insert("http", HTTP_COLS, row)

    def add_proc(self, row):
        with self.lock, self.db:
            return self.db.execute(f"INSERT INTO procs({','.join(PROC_COLS)}) VALUES({','.join('?' * len(PROC_COLS))})",
                                   [safe(row.get(c)) for c in PROC_COLS]).lastrowid

    def add_action(self, row, text):
        """Lo que hizo el SOC sobre un proceso o archivo. Si salió de una alerta, también queda en su historial."""
        with self.lock, self.db:
            rid = self.db.execute(f"INSERT INTO actions({','.join(ACTION_COLS)}) VALUES({','.join('?' * len(ACTION_COLS))})", [safe(row.get(c)) for c in ACTION_COLS]).lastrowid
            if row.get("alert_id"):
                self._log(row["alert_id"], safe(text))
        return self.query("SELECT * FROM actions WHERE id=?", rid)[0]

    def restored(self, rid):
        with self.lock, self.db:
            self.db.execute("UPDATE actions SET restored=? WHERE id=?", (time.time(), rid))
        row = self.query("SELECT * FROM actions WHERE id=?", rid)[0]
        if row["alert_id"]:
            with self.lock, self.db:
                self._log(row["alert_id"], f"Restaurado de la cuarentena: {row['path']}"[:300])
        return row

    def query(self, sql, *args):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def relevel(self, level_of):
        """Aplica los niveles configurados a las alertas abiertas. level_of(clave) -> (nivel, severidad) o None."""
        with self.lock, self.db:
            for a in self.db.execute("SELECT id,rule,level FROM alerts WHERE status IN ('nueva','en_curso','escalada')").fetchall():
                want = level_of(a["rule"])
                if want and want[0] != a["level"]:
                    self.db.execute("UPDATE alerts SET rev=?,level=?,sev=? WHERE id=?", (self._next(), *want, a["id"]))
                    self._log(a["id"], f"Nivel {a['level']} → {want[0]} por la configuración")

    def close_allowed(self, allowed):
        """Cierra las alertas abiertas que la configuración ahora permite."""
        now, n = time.time(), 0
        with self.lock, self.db:
            for a in self.db.execute("SELECT * FROM alerts WHERE status IN ('nueva','en_curso','escalada')").fetchall():
                if allowed(dict(a)):
                    self.db.execute("UPDATE alerts SET rev=?,status='cerrada',acked=COALESCE(acked,?),closed=? WHERE id=?", (self._next(), now, now, a["id"]))
                    self._log(a["id"], "Cerrada: ahora está permitido en la configuración")
                    n += 1
        return n

    def update_flow(self, fid, **fields):
        assert set(fields) <= set(FLOW_COLS)
        with self.lock, self.db:
            self.db.execute(f"UPDATE flows SET rev=?,{','.join(k + '=?' for k in fields)} WHERE id=?",
                            [self._next(), *map(safe, fields.values()), fid])

    def add_alert(self, a, ts=None, flow_id=None, http_id=None):
        """Agrupa por huella. Un falso positivo queda silenciado; una cerrada se reabre si reaparece. Devuelve su id si es nueva o se reabrió, o 0."""
        now = time.time()
        ts = ts or now
        with self.lock, self.db:
            old = self.db.execute("SELECT * FROM alerts WHERE fp=?", (a["fp"],)).fetchone()
            if old:
                status, fresh = old["status"], 0
                # Desde que se cerró, no desde la última vez: si no, algo que se repite cada minuto no volvería a avisar nunca
                if status == "cerrada" and (now - (old["closed"] or old["last"]) > REOPEN_AFTER or a["level"] > old["level"]):
                    status, fresh = "nueva", old["id"]
                    self.db.execute("UPDATE alerts SET tier=1,opened=?,acked=NULL,closed=NULL WHERE id=?", (now, old["id"]))
                    self._log(old["id"], "Reabierta: volvió a ocurrir")
                self.db.execute(
                    "UPDATE alerts SET rev=?,count=count+1,last=?,status=?,detail=?,evidence=?,level=?,sev=?,proc_id=COALESCE(?,proc_id),"
                    "flow_id=COALESCE(?,flow_id),http_id=COALESCE(?,http_id) WHERE id=?",
                    (self._next(), max(ts, old["last"]), status, a["detail"], a["evidence"], a["level"], a["sev"], a.get("proc_id"), flow_id, http_id, old["id"]))
                self.db.execute("INSERT INTO events VALUES(?,?,?)", (ts, old["id"], a["sev"]))
                self._mark(old["id"], a["level"], flow_id, http_id)
                return fresh
            cur = self.db.execute(
                "INSERT INTO alerts(rev,fp,rule,sev,level,title,detail,mitre,playbook,flow_id,http_id,first,last,opened,"
                "src,description,evidence,proc_id,cat) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (self._next(), a["fp"], a["rule"], a["sev"], a["level"], a["title"], a["detail"], a["mitre"],
                 json.dumps(a["playbook"], ensure_ascii=False), flow_id, http_id, ts, ts, now,
                 a["src"], a["description"], a["evidence"], a.get("proc_id"), a.get("cat")))
            self.db.execute("INSERT INTO events VALUES(?,?,?)", (ts, cur.lastrowid, a["sev"]))
            self._log(cur.lastrowid, "Alerta creada")
            self._mark(cur.lastrowid, a["level"], flow_id, http_id)
            return cur.lastrowid

    def _mark(self, aid, level, flow_id, http_id):
        for table, rid in (("flows", flow_id), ("http", http_id)):
            if rid:
                self.db.execute(f"UPDATE {table} SET rev=?,alert=? WHERE id=? AND COALESCE((SELECT level FROM alerts WHERE id={table}.alert),-1)<?",
                                (self._next(), aid, rid, level))

    def _log(self, aid, action):
        self.db.execute("INSERT INTO history VALUES(?,?,?)", (aid, time.time(), action))

    def triage(self, aid, status, note, tier=None):
        if status not in STATUSES or tier not in (None, 1, 2, 3):
            raise ValueError("estado o nivel inválido")
        now, note = time.time(), str(note)[:5000]
        with self.lock, self.db:
            old = self.db.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
            if not old:
                return None
            tier = tier or old["tier"]
            if status == "escalada" and tier == 1:
                tier = 2
            if tier != old["tier"]:
                self._log(aid, f"{'Escalada' if tier > old['tier'] else 'Devuelta'} de N{old['tier']} a N{tier}")
            if status != old["status"]:
                self._log(aid, f"Estado: {old['status'].replace('_', ' ')} → {status.replace('_', ' ')}")
            if note != old["note"]:
                self._log(aid, "Nota actualizada")
            acked = None if status == "nueva" else old["acked"] or now
            closed = (old["closed"] or now) if status in ("cerrada", "falso_positivo") else None
            self.db.execute("UPDATE alerts SET rev=?,status=?,note=?,tier=?,acked=?,closed=? WHERE id=?",
                            (self._next(), status, note, tier, acked, closed, aid))
            return dict(self.db.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone())

    def close_alike(self, rule, note, seen):
        """Cierra otras abiertas de una regla: solo las que la persona vio, y si no se agravaron desde entonces. `seen`: {id: nivel}."""
        rows = [r for r in self.query("SELECT id, note, level FROM alerts WHERE rule=? AND status IN ('nueva','en_curso','escalada')", rule) if r["level"] <= seen.get(r["id"], -1)]
        for r in rows:
            self.triage(r["id"], "cerrada", r["note"] or note)
        return len(rows)

    def setting(self, k):
        with self.lock:
            row = self.db.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
        return row["v"] if row else None

    def set_setting(self, k, v):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))

    def disabled_rules(self):
        with self.lock:
            return {r["k"][5:] for r in self.db.execute("SELECT k FROM settings WHERE k LIKE 'rule:%' AND v=0")}

    def set_rule(self, key, enabled):
        self.set_setting("rule:" + key, int(enabled))

    def diff_baseline(self, group, current):
        """Compara con lo último conocido y lo guarda. La primera vez todo figura como «existente»."""
        with self.lock, self.db:
            first = self.setting("baseline:" + group) is None
            old = {r["k"]: r["v"] for r in self.db.execute("SELECT k,v FROM baseline WHERE grp=?", (group,))}
            out = [("existente" if first else "creado" if k not in old else "modificado", k, v)
                   for k, v in current.items() if old.get(k) != v]
            out += [("eliminado", k, old[k]) for k in old.keys() - current.keys()]
            for action, k, v in out:
                if action == "eliminado":
                    self.db.execute("DELETE FROM baseline WHERE grp=? AND k=?", (group, k))
                else:
                    self.db.execute("INSERT OR REPLACE INTO baseline VALUES(?,?,?)", (group, k, v))
            if first:
                self.db.execute("INSERT INTO settings VALUES(?,1)", ("baseline:" + group,))
        return out

    def usage_known(self, src):
        """Consumo habitual de cada programa: {programa: [[núcleos, MB], ...]}"""
        return {r["program"]: json.loads(r["samples"]) for r in self.query("SELECT program,samples FROM usage WHERE src=?", src)}

    def save_usage(self, src, programs, ts):
        with self.lock, self.db:
            self.db.executemany("INSERT OR REPLACE INTO usage VALUES(?,?,?,?)", [(src, safe(k), json.dumps(v), ts) for k, v in programs.items()])

    def rule_hits(self):
        with self.lock:
            return {r["rule"]: r["n"] for r in self.db.execute("SELECT rule,SUM(count) n FROM alerts GROUP BY rule")}

    def history(self, aid):
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT ts,action FROM history WHERE alert_id=? ORDER BY ts,rowid", (aid,))]

    def stats(self, name, now=None):
        step, n = RANGES[name]
        now = now or time.time()
        start = (int(now // step) - n + 1) * step
        buckets = [{"t": start + i * step, "in": 0, "out": 0, "critica": 0, "alta": 0, "media": 0, "baja": 0}
                   for i in range(n)]
        with self.lock:
            flows = self.db.execute(
                "SELECT CAST((start-?)/? AS INT) b,dir,proc,host,ptr,raddr,owner,COUNT(*) n FROM flows"
                " WHERE start>=? GROUP BY b,dir,proc,host,ptr,raddr,owner", (start, step, start)).fetchall()
            events = self.db.execute(
                "SELECT CAST((e.ts-?)/? AS INT) b,e.sev,COUNT(*) n FROM events e JOIN alerts a ON a.id=e.alert_id"
                " WHERE e.ts>=? AND a.status!='falso_positivo' GROUP BY b,e.sev", (start, step, start)).fetchall()
            times = self.db.execute(
                "SELECT AVG(CASE WHEN acked>=? THEN acked-opened END) mtta,"
                " AVG(CASE WHEN closed>=? THEN closed-opened END) mttr FROM alerts", (start, start)).fetchone()
        links = Counter()
        for r in flows:
            if 0 <= r["b"] < n:
                buckets[r["b"]][r["dir"]] += r["n"]
            proc = r["proc"] or ("(ya cerrado)" if r["owner"] == "desconocido" else "(sistema)")
            remote = r["host"] or (ptr_domain(r["ptr"]) if r["ptr"] else r["raddr"])
            links[(r["dir"], proc, remote)] += r["n"]
        for r in events:
            if 0 <= r["b"] < n:
                buckets[r["b"]][r["sev"]] += r["n"]
        return {"range": name, "step": step, "buckets": buckets, "mtta": times["mtta"], "mttr": times["mttr"],
                "links": [[*k, v] for k, v in links.most_common()][:2000]}

    def since(self, table, rev, limit=3000):
        assert table in ("flows", "http", "alerts")
        with self.lock:
            rows = self.db.execute(
                f"SELECT t.*, p.ai, p.admin, p.name AS program FROM (SELECT * FROM {table} WHERE rev>? ORDER BY rev DESC LIMIT ?) t LEFT JOIN procs p ON p.id=t.proc_id ORDER BY t.rev",
                (rev, limit)).fetchall()
        return [dict(r) for r in rows]

    def get(self, table, rid):
        assert table in ("flows", "http")
        with self.lock:
            row = self.db.execute(f"SELECT * FROM {table} WHERE id=?", (rid,)).fetchone()
        return dict(row) if row else None

    def purge(self, days):
        limit = time.time() - days * 86400
        with self.lock, self.db:
            self.db.execute("DELETE FROM flows WHERE end IS NOT NULL AND end<?", (limit,))
            self.db.execute("DELETE FROM http WHERE ts<?", (limit,))
            self.db.execute("DELETE FROM events WHERE ts<?", (limit,))
            self.db.execute("DELETE FROM usage WHERE ts<?", (limit,))
            self.db.execute("DELETE FROM actions WHERE ts<? AND NOT (action='cuarentena' AND restored IS NULL)", (limit,))
            self.db.execute("DELETE FROM procs WHERE ts<? AND id NOT IN (SELECT proc_id FROM flows WHERE proc_id IS NOT NULL"
                            " UNION SELECT proc_id FROM alerts WHERE proc_id IS NOT NULL)", (limit,))
