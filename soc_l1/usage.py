"""Consumo de CPU, memoria y disco por programa, comparado con lo que ese programa usa habitualmente en este equipo."""
import hashlib
import re
import threading
import time
from collections import deque

from .tokens import redact, safe

EVERY = 5  # segundos entre mediciones
BUCKET, KEEP = 30, 120  # el gráfico: una hora en tramos de 30 s
WINDOW = 300  # lo habitual y las alertas se calculan sobre promedios de 5 minutos
SAMPLES, LEARN = 144, 12  # tramos que se recuerdan (12 h de uso) y mínimo para opinar (1 h)
CORE, TIMES_CPU, TIMES_MEM, BIG_MB = 0.9, 3, 2, 1500
GROWTH_MB = 500
ODD_EVERY = 12  # de lo anómalo se aprende un tramo por hora: si no, un minero pasaría a ser «habitual» en minutos
MB = 1 << 20
TEMP = re.compile(r"[\\/](te?mp|downloads|descargas|shm)[\\/]", re.I)


def p95(values):
    """Percentil 95: con pocas muestras deja afuera la más alta, que suele ser el arranque del programa."""
    return sorted(values)[int((len(values) - 1) * .95)]


class Program:
    def __init__(self, name, path, samples):
        self.name, self.path, self.samples = name, path, samples
        self.owner, self.signer, self.soc, self.procs, self.seen = "", "", False, [], 0
        self.cpu = self.mem = self.read = self.write = 0  # núcleos, MB, MB/s, MB/s
        self.minute, self.history, self.windows, self.busy = deque(maxlen=60 // EVERY), deque(maxlen=KEEP), deque(maxlen=7), None
        self.odd_windows = 0
        self.bucket, self.window = [0, 0, 0, 0], [0, 0, 0, 0, 0]
        self.learn()

    def learn(self):
        ok = len(self.samples) >= LEARN
        self.usual_cpu, self.usual_mem = (p95([s[0] for s in self.samples]), p95([s[1] for s in self.samples])) if ok else (None, None)

    def times_cpu(self, cores):
        return None if self.usual_cpu is None else cores / max(self.usual_cpu, .05)

    def times_mem(self, mb):
        return None if self.usual_mem is None else mb / max(self.usual_mem, 50)

    @property
    def lately(self):
        """Núcleos en promedio durante el último minuto: un pico de unos segundos no dice nada."""
        return sum(self.minute) / len(self.minute) if len(self.minute) >= 30 // EVERY else 0

    @property
    def growth(self):
        """MB que creció sin bajar nunca en la última media hora, o 0."""
        w = list(self.windows)
        return round(w[-1] - w[0]) if len(w) == 7 and all(b > a for a, b in zip(w, w[1:])) and w[-1] - w[0] >= GROWTH_MB else 0

    def state(self, memory):
        cores, reasons = self.lately, []
        if (self.times_cpu(cores) or 0) >= TIMES_CPU and cores >= CORE:
            reasons.append(f"Usa {self.times_cpu(cores):.0f} veces su CPU habitual")
        if (self.times_mem(self.mem) or 0) >= TIMES_MEM and self.mem >= BIG_MB:
            reasons.append(f"Usa {self.times_mem(self.mem):.1f} veces su memoria habitual".replace(".", ","))
        if self.growth:
            reasons.append(f"Su memoria no deja de crecer: {self.growth} MB en media hora")
        if cores >= CORE and TEMP.search(self.path):
            reasons.append("Usa mucha CPU y está en una carpeta temporal o de descargas")
        if reasons:
            return "anomalo", reasons
        if cores >= CORE:
            reasons.append(f"Usa {cores:.1f} núcleos completos".replace(".", ","))
        if memory and self.mem >= memory / 4:
            reasons.append(f"Ocupa el {100 * self.mem / memory:.0f} % de la memoria")
        if self.write >= 50:
            reasons.append(f"Escribe {self.write:.0f} MB por segundo")
        return ("alto", reasons) if reasons else ("aprendiendo" if self.usual_cpu is None else "normal", [])


class Usage:
    """Mediciones de un origen. rows: {pid: (inicio, segundos de CPU, bytes de memoria, bytes leídos, bytes escritos, nombre)}"""

    def __init__(self, tracker):
        self.tracker, self.lock = tracker, threading.Lock()
        self.known = tracker.store.usage_known(tracker.src)
        self.cpus, self.memory, self.used, self.at, self.opened = 1, 0, None, 0, 0
        self.prev, self.programs, self.total, self.bucket = {}, {}, deque(maxlen=KEEP), [0, 0, 0, 0]

    def due(self):
        return not 0 <= time.time() - self.at < EVERY

    def sample(self, rows, proc_of, cpus, memory=0, used=None, now=None):
        now = now or time.time()
        with self.lock:
            events = self._sample(rows, proc_of, cpus, memory, used, now)
        for ev in events:
            self.tracker.detector.event(ev, now)

    def _sample(self, rows, proc_of, cpus, memory, used, now):
        prev, dt, first = self.prev, now - self.at, not self.at
        self.prev, self.at, self.cpus = rows, now, cpus or 1
        self.memory, self.used = memory / MB, None if used is None else used / MB
        if not first and not 0 < dt <= 60:  # el equipo estuvo suspendido o cambió la hora
            first = True
        if first:
            self.opened = now
            for g in self.programs.values():
                g.minute.clear()
                g.window, g.busy = [0, 0, 0, 0, 0], None
        now_running = {}
        for pid, row in rows.items():
            old = prev.get(pid)
            same = old and old[0] == row[0]
            delta = [0, 0, 0] if first or (not same and row[1] > dt * self.cpus) else \
                [max(0, row[i] - (old[i] if same else 0)) / dt for i in (1, 3, 4)]
            p = proc_of(pid)
            name, own = (p["path"] and p["name"]) or row[5] or p["name"] or "(sin nombre)", pid in self.tracker.own_pids
            # Un programa que se actualiza cambia de carpeta (…\1.2.3\…): sigue siendo el mismo
            key = "|".join((name, re.sub(r"\d+(\.\d+)+", "*", p["path"]), "soc" * own))
            now_running.setdefault(key, []).append({"pid": pid, "cpu": min(delta[0], self.cpus), "mem": row[2] / MB, "read": delta[1] / MB, "write": delta[2] / MB, "p": p, "name": name, "own": own})
        for key, procs in now_running.items():
            g = self.programs.get(key)
            if not g:
                g = self.programs[key] = Program(procs[0]["name"], procs[0]["p"]["path"], self.known.setdefault(key, []))
            procs.sort(key=lambda x: (-x["cpu"], -x["mem"]))
            lead = procs[0]["p"]
            g.procs, g.owner, g.signer, g.soc, g.seen = procs, lead["owner"], lead["signer"], procs[0]["own"], now
            g.path = lead["path"] or g.path
            for f in ("cpu", "mem", "read", "write"):
                setattr(g, f, sum(x[f] for x in procs))
            if first:
                continue
            g.minute.append(g.cpu)
            g.busy = (g.busy or now - 60) if g.lately >= .7 else None
            for i, v in enumerate((g.cpu, g.mem, g.read, g.write)):
                g.window[i] += v * dt
            g.window[4] += dt
            self._bucket(g.bucket, g.history, now, dt, g.cpu, g.mem)
        for key in [k for k, g in self.programs.items() if now - g.seen > 600]:
            del self.programs[key]
        for g in self.programs.values():
            if g.seen < now:
                g.procs, g.busy, g.cpu, g.mem, g.read, g.write = [], None, 0, 0, 0, 0
                g.minute.clear()
        if first:
            return []
        alive = [g for g in self.programs.values() if g.procs]
        self._bucket(self.bucket, self.total, now, dt, sum(g.cpu for g in alive), self.used if self.used is not None else sum(g.mem for g in alive))
        return self._close(now) if now - self.opened >= WINDOW else []

    @staticmethod
    def _bucket(b, out, now, dt, cpu, mem):
        t = int(now // BUCKET) * BUCKET
        if b[0] != t:
            if b[3]:
                out.append((b[0], b[1] / b[3], b[2] / b[3]))
            b[:] = [t, 0, 0, 0]
        b[1] += cpu * dt
        b[2] += mem * dt
        b[3] += dt

    def _close(self, now):
        """Cada 5 minutos: avisa lo que se sale de lo habitual y recién después lo incorpora."""
        self.opened, events, changed = now, [], {}
        for key, g in self.programs.items():
            cpu, mem, read, write, secs = g.window
            g.window = [0, 0, 0, 0, 0]
            if secs < WINDOW / 2:
                continue
            cpu, mem, read, write = cpu / secs, mem / secs, read / secs, write / secs
            g.windows.append(mem)
            if g.procs and g.owner in ("usuario", "admin") and not g.soc and (cpu >= .5 or mem >= 500 or write >= 5 or g.growth):
                events.append(self._event(g, cpu, mem, read, write, now))
            if self._odd(g, cpu, mem):
                g.odd_windows += 1
                if g.odd_windows % ODD_EVERY:
                    continue
            g.samples.append([round(cpu, 3), round(mem, 1)])
            del g.samples[:-SAMPLES]
            g.learn()
            changed[key] = g.samples
        self.tracker.store.save_usage(self.tracker.src, changed, now)
        return events

    @staticmethod
    def _odd(g, cpu, mem):
        return (cpu >= CORE and (g.times_cpu(cpu) or 0) >= TIMES_CPU) or (mem >= BIG_MB and (g.times_mem(mem) or 0) >= TIMES_MEM)

    def _event(self, g, cpu, mem, read, write, now):
        from .collectors.base import process_fields
        top, n = g.procs[0], len(g.procs)
        times = {"CpuTimes": g.times_cpu(cpu), "MemoryTimes": g.times_mem(mem)}
        ev = {**self.tracker.base("resource_usage"), **process_fields({**top["p"], "name": g.name}, top["pid"]), "CpuCores": round(cpu, 2), "CpuPercent": round(100 * cpu / self.cpus, 1),
              "BusyMinutes": round((now - g.busy) / 60) if g.busy else 0, "MemoryMB": round(mem), "MemoryPercent": round(100 * mem / self.memory, 1) if self.memory else 0,
              "MemoryGrowthMB": g.growth, "ReadMBs": round(read, 1), "WriteMBs": round(write, 1), "Processes": n, **{k: round(v, 1) for k, v in times.items() if v is not None}}
        if g.usual_cpu is not None:
            ev.update(CpuUsual=round(100 * g.usual_cpu / self.cpus, 1), MemoryUsualMB=round(g.usual_mem))
        return ev

    def load(self):
        """Lo que muestra la carretera. programs: [nombre, % de CPU del equipo, MB, fuera de lo habitual]"""
        with self.lock:
            if not self.at:
                return None
            pct, names = 100 / self.cpus, {}
            for g in self.programs.values():
                if g.procs:
                    x = names.setdefault(g.name, [0, 0, False])
                    x[0] += g.cpu * pct
                    x[1] += g.mem
                    x[2] |= g.state(self.memory)[0] == "anomalo"
            return safe({"src": self.tracker.src, "cpu": round(sum(x[0] for x in names.values()), 1),
                         "programs": [[n, round(c, 1), round(m), odd] for n, (c, m, odd) in names.items()]})

    def odd(self):
        with self.lock:
            return sum(bool(g.procs) and g.state(self.memory)[0] == "anomalo" for g in self.programs.values())

    def _id(self, key):
        return hashlib.sha256(f"{self.tracker.src}|{key}".encode("utf-8", "replace")).hexdigest()[:16]

    def _row(self, key, g):
        state, why = g.state(self.memory)
        pct = 100 / self.cpus
        return {"id": self._id(key), "src": self.tracker.src, "name": g.name, "path": g.path, "owner": g.owner, "signer": g.signer, "soc": g.soc, "n": len(g.procs),
                "cpu": round(g.cpu * pct, 1), "mem": round(g.mem, 1), "mem_pct": round(100 * g.mem / self.memory, 1) if self.memory else 0, "read": round(g.read, 2), "write": round(g.write, 2),
                "usual_cpu": None if g.usual_cpu is None else round(g.usual_cpu * pct, 1), "usual_mem": None if g.usual_mem is None else round(g.usual_mem, 1),
                "learned": min(100, round(100 * len(g.samples) / LEARN)), "state": state, "why": why}

    def _points(self, points):
        return [{"t": t, "cpu": round(100 * c / self.cpus, 1), "mem": round(m)} for t, c, m in points]

    def view(self):
        with self.lock:
            rows = [self._row(k, g) for k, g in self.programs.items() if g.procs]
            return safe({"rows": rows, "source": {"src": self.tracker.src, "ready": bool(self.at), "cpus": self.cpus, "cpu": round(sum(r["cpu"] for r in rows), 1), "memory": round(self.memory),
                                                  "used": None if self.used is None else round(self.used), "history": self._points(self.total)}})

    def detail(self, rid):
        with self.lock:
            for key, g in self.programs.items():
                if self._id(key) == rid:
                    procs = [{"pid": x["pid"], "id": None if x["own"] else x["p"].get("id"), "cpu": round(100 * x["cpu"] / self.cpus, 1), "mem": round(x["mem"], 1), "read": round(x["read"], 2), "write": round(x["write"], 2),
                              "cmd": redact(x["p"]["cmd"][:2000])[:300], "parent": x["p"]["parent"]} for x in g.procs[:30]]
                    return safe({**self._row(key, g), "history": self._points(g.history), "procs": procs, "cores": self.cpus})
        return None
