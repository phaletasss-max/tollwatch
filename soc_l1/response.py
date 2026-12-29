"""Respuesta: pausar o terminar procesos de este usuario y poner archivos en cuarentena. Sin administrador.

Un número de proceso se reutiliza: antes de actuar se comprueba que siga siendo el mismo programa, por su hora de inicio."""
import hashlib
import json
import os
import queue
import re
import secrets
import signal
import stat
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

from .collectors.windows import powershell, seen_from_here
from .tokens import redact

PKG = Path(__file__).resolve().parent
SCRIPT = PKG / "agent/windows_respond.ps1"
ACTIONS = ("terminar", "pausar", "reanudar", "cuarentena")
DONE = {"terminar": "Terminado", "pausar": "Pausado", "reanudar": "Reanudado", "cuarentena": "En cuarentena"}
MAX_FILE = 400_000_000
MASK = bytes(i ^ 0xA5 for i in range(256))  # guardado así, el archivo no se puede ejecutar por accidente
BRAKE, BRAKE_SECONDS = 5, 600  # si el modo automático corta tanto en tan poco, algo anda mal: deja de actuar
# Sin estos la sesión se cae. El nombre solo no alcanza: tienen que estar en una carpeta que el usuario no puede modificar.
CRITICAL = {"explorer.exe", "sihost.exe", "dwm.exe", "csrss.exe", "winlogon.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "taskhostw.exe", "ctfmon.exe", "fontdrvhost.exe",
            "runtimebroker.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe", "applicationframehost.exe", "wsl.exe", "wslhost.exe", "wslrelay.exe", "wslservice.exe", "vmmemwsl",
            "systemd", "init", "launchd", "dbus-daemon", "dbus-broker", "xorg", "xwayland", "xtigervnc", "gnome-shell", "plasmashell", "kwin_wayland", "loginwindow", "windowserver", "finder"}
# Dónde vive exactamente cada uno de los anteriores en Windows. En otra carpeta, aunque sea del sistema, es un impostor
HOMES = re.compile(r"windows/explorer\.exe|windows/systemapps/[^/]+/(shell|startmenu)experiencehost\.exe"
                   r"|windows/system32/((sihost|dwm|csrss|winlogon|wininit|services|lsass|svchost|taskhostw|ctfmon|fontdrvhost|runtimebroker|applicationframehost|wsl)|lxss/wslhost)\.exe"
                   r"|program files/(wsl|windowsapps/microsoftcorporationii\.windowssubsystemforlinux_[^/]+)/wsl(host|relay|service)?\.exe", re.I)
SYSTEM = re.compile(r"^(/usr/|/s?bin/|/lib(32|64|x32)?/|/etc/|/boot/|/init$|/system/|/library/)", re.I)
WINDOWS = re.compile(r"^(?:/mnt/([a-z])|([a-z]):)/(windows|program files(?: \(x86\))?)/(.*)$", re.I)
# Dentro de Windows, pero cualquier usuario puede escribir ahí
# (en WSL además se comprueban los permisos reales)
OPEN_TO_ALL = re.compile(r"^(temp|tasks|tracing|debug|tasks_migrated|registration/crmlog|servicing/(packages|sessions)|(system32|syswow64)/(tasks|tasks_migrated|com/dmp|fxstmp|spool/(drivers/color|printers|servers)|microsoft/crypto/rsa/machinekeys))/", re.I)


class Refused(Exception):
    """No se puede actuar, con el motivo para mostrar."""


def slashes(path):
    return str(path or "").replace("\\", "/")


def in_system(path):
    """En una carpeta del sistema donde este usuario no puede escribir."""
    path = slashes(path)
    m = WINDOWS.match(path)
    if m:  # solo la unidad donde está Windows: en las demás cualquiera puede crear una carpeta con ese nombre
        drive = re.match(r"^(?:/mnt/([a-z])|([a-z]):)/", slashes(powershell()), re.I)
        letter = (m[1] or m[2]).lower()
        if ":" in m[4]:  # flujo alternativo de NTFS: «Tasks:x.exe» no está dentro de esa carpeta
            return False
        if letter != ((drive[1] or drive[2]).lower() if drive else "c") or (m[3].lower() == "windows" and OPEN_TO_ALL.match(m[4])):
            return False
        return os.name == "nt" or not ours(f"/mnt/{letter}/{m[3]}/{m[4]}", f"/mnt/{letter}")
    if not SYSTEM.match(path):
        return False
    return os.name == "nt" or not ours(path, "/", owner=True)  # /usr/local suele ser del usuario en macOS


def ours(path, top, owner=False):
    """Este usuario puede cambiar el archivo o alguna de sus carpetas. Lo que ya no existe se juzga por la carpeta que lo contenía."""
    me = os.geteuid()
    while path != top and path != "/":
        try:
            if (os.access(path, os.W_OK) or owner and os.stat(path).st_uid == me) and me:
                return True
        except FileNotFoundError:
            pass
        except OSError:
            return True
        path = os.path.dirname(path)
    return False


def vital(p):
    """La sesión depende de este proceso, y es el verdadero."""
    if p["name"].lower() not in CRITICAL:
        return False
    m = WINDOWS.match(slashes(p["path"]))
    return not p["path"] or in_system(p["path"]) and (not m or bool(HOMES.fullmatch(f"{m[3]}/{m[4]}")))


def start_of(p):
    return int(p["start"]) if str(p.get("start") or "").isdigit() else 0


def unix_start(pid):
    """Hora de inicio con el mismo formato que usa el recolector, o None si ya no existe."""
    try:
        return Path(f"/proc/{pid}/stat").read_text(errors="replace").rpartition(")")[2].split()[19]
    except (OSError, IndexError):
        if Path("/proc/self/stat").exists():
            return None
    r = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
    return " ".join(r.stdout.split()) or None


def unix_signal(pid, start, sig):
    """'ok', 'ya no existe' o el error. Con pidfd el sistema garantiza que la señal llega al proceso comprobado."""
    fd = None
    try:
        if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                return "ya no existe"
            except OSError:  # núcleo viejo o contenedor que no lo permite
                fd = None
        if unix_start(pid) != start:
            return "ya no existe"
        if fd is None:
            os.kill(pid, sig)
        else:
            signal.pidfd_send_signal(fd, sig)
        return "ok"
    except ProcessLookupError:
        return "ya no existe"
    except OSError as e:
        return e.strerror or str(e)
    finally:
        if fd is not None:
            os.close(fd)


class Helper:
    """El PowerShell que ejecuta una respuesta, hasta que el recolector lo ve pasar."""

    def __init__(self):
        self.who, self.ready, self.until = None, threading.Event(), time.time() + 120


class Responder:
    def __init__(self, soc, data):
        self.soc, self.store, self.vault = soc, soc.store, Path(data) / "cuarentena"
        self.lock, self.todo, self.recent, self.handled = threading.RLock(), queue.Queue(), deque(), deque(maxlen=500)
        soc.detector.on_alert = self.alert
        threading.Thread(target=self._work, daemon=True, name="respuesta").start()

    # --- A quién ---
    def _collector(self, src):
        return next((c for c in list(self.soc.collectors) if hasattr(c, "procs") and c.tracker.src == src), None)

    def _row(self, kind, rid):
        """Fila de `procs` que corresponde a una alerta, conexión, petición o proceso."""
        if kind not in ("alerts", "flows", "http", "procs"):
            raise ValueError(kind)
        if kind != "procs":
            found = self.store.query(f"SELECT proc_id FROM {kind} WHERE id=?", rid)
            if not found or not found[0]["proc_id"]:
                return None
            rid = found[0]["proc_id"]
        return next(iter(self.store.query("SELECT * FROM procs WHERE id=?", rid)), None)

    def _tree(self, row):
        """(recolector, [(pid, proceso)]) con el proceso y todo lo que abrió, los padres primero."""
        c = self._collector(row["src"])
        procs = dict(c.procs) if c else {}
        roots = [pid for pid, p in procs.items() if p.get("id") == row["id"]]
        if not roots:  # el SOC se reinició: el mismo proceso tiene otra ficha
            p = procs.get(row["pid"])
            if p and p.get("id") and (p["path"], p["cmd"]) == (row["path"], row["cmd"]):
                roots = [row["pid"]]
        found = {pid: procs[pid] for pid in roots}
        grew = True
        while grew:
            grew, ids = False, {p.get("id") for p in found.values()} - {None}
            for pid, p in procs.items():
                up = found.get(p.get("ppid"))
                if pid not in found and p["owner"] == "usuario" and ((up and start_of(p) >= start_of(up)) or p.get("parent_id") in ids):
                    found[pid], grew = p, True
        return c, list(found.items())

    def _untouchable(self, c):
        """El SOC, lo que usa y los programas desde los que se abrió."""
        out, pid = set(c.tracker.own_pids), os.getpid()
        if c is not self.soc.win or os.name == "nt":
            while pid and pid not in out - {os.getpid()}:
                out.add(pid)
                pid = (c.procs.get(pid) or {}).get("ppid", 0)
        return out

    def _targets(self, row):
        c, tree = self._tree(row)
        if not tree:
            raise Refused("El proceso ya terminó.")
        own, keep = self._untouchable(c), []
        for i, (pid, p) in enumerate(tree):
            why = "es parte de TollWatch o lo abrió" if pid in own else "corre como administrador y TollWatch no tiene ese permiso" if p["owner"] == "admin" else "es de otro usuario" if p["owner"] != "usuario" else \
                "el sistema lo necesita para tu sesión" if vital(p) else ""
            if not why:
                keep.append((pid, p))
            elif i == 0:
                raise Refused(f"No se puede actuar sobre {p['name'] or pid}: {why}.")
        return c, keep

    def _file(self, row):
        """El archivo culpable: el script si es un intérprete, o el programa."""
        script = json.loads(row["script"] or "null") or {}
        if script.get("path") and script.get("sha256"):
            path = Path(script["path"])
            if not path.is_absolute():
                raise Refused("No se conoce la ruta completa del script.")
        elif script or not row["path"]:
            raise Refused("No hay un archivo suelto que aislar.")
        else:
            try:
                path = seen_from_here(row["path"]) if row["src"] == "Windows" else Path(row["path"])
            except ValueError as e:
                raise Refused(f"No se puede aislar: {e}.") from None
        try:
            real = path.resolve(strict=True)
        except OSError:
            raise Refused("El archivo ya no existe.") from None
        if in_system(real):
            raise Refused(f"{real} es del sistema o de un programa instalado: no se aísla.")
        if PKG.parent in real.parents or self.vault.parent.resolve() in real.parents:
            raise Refused("Es un archivo de TollWatch.")
        if not real.is_file() or real.stat().st_size > MAX_FILE:
            raise Refused("No es un archivo común, o es demasiado grande.")
        return real

    def info(self, kind, rid):
        """Qué se podría hacer, para mostrarlo antes de pedir la confirmación."""
        row = self._row(kind, rid)
        out = {"name": row["name"] if row else "", "procs": [], "why": "", "paused": False, "file": "", "file_why": ""}
        if not row:
            return {**out, "why": "No se sabe qué proceso fue."}
        try:
            _, targets = self._targets(row)
            out["procs"] = [{"pid": pid, "name": p["name"], "cmd": redact(p["cmd"])[:200]} for pid, p in targets]
            last = self.store.query("SELECT action FROM actions WHERE src=? AND pid=? AND name=? AND ok=1 AND action IN ('pausar','reanudar') ORDER BY id DESC LIMIT 1",
                                    row["src"], targets[0][0], targets[0][1]["name"])
            out["paused"] = bool(last) and last[0]["action"] == "pausar"
        except Refused as e:
            out["why"] = str(e)
        try:
            out["file"] = str(self._file(row))
            if out["why"].startswith("No se puede"):  # no se aísla el archivo de algo que no se puede terminar
                out["file"], out["file_why"] = "", out["why"]
        except Refused as e:
            out["file_why"] = str(e)
        return out

    # --- Acciones ---
    def act(self, action, kind, rid, mode="manual", rule="", alert=None):
        """Hace lo pedido y lo deja anotado. Devuelve la fila de `actions`."""
        if action not in ACTIONS:
            raise ValueError(action)
        with self.lock:
            row, alert = self._row(kind, rid), rid if kind == "alerts" else alert
            if not row:
                raise Refused("No se sabe qué proceso fue.")
            if kind in ("flows", "http"):  # para que quede en el historial de su alerta
                alert = self.store.query(f"SELECT alert FROM {kind} WHERE id=?", rid)[0]["alert"]
            if action == "cuarentena":
                return self._quarantine(row, alert, mode, rule)
            c, targets = self._targets(row)
            results = self._apply(c, action, targets)
            good = [f"{p['name']} ({pid})" for pid, p in targets if results[pid] == "ok"]
            bad = [f"{p['name']} ({pid}): {results[pid]}" for pid, p in targets if results[pid] not in ("ok", "ya no existe")]
            detail = ". ".join(x for x in (f"{DONE[action]}: {', '.join(good)}" if good else "", f"No se pudo: {', '.join(bad)}" if bad else "") if x) or "El proceso ya había terminado"
            return self._log(action, mode, row, targets[0][0], detail, alert, rule, ok=bool(good) and not bad)

    def _apply(self, c, action, targets):
        if c is self.soc.win:
            return self._windows(c, action, targets)
        if action == "terminar":  # primero se congelan todos, para que ninguno vuelva a abrir a otro
            for pid, p in targets:
                unix_signal(pid, p["start"], signal.SIGSTOP)
        sig = {"terminar": signal.SIGKILL, "pausar": signal.SIGSTOP, "reanudar": signal.SIGCONT}[action]
        return {pid: unix_signal(pid, p["start"], sig) for pid, p in targets}

    @staticmethod
    def _windows(c, action, targets):
        native = os.name == "nt"
        script = str(SCRIPT) if native else subprocess.check_output(["wslpath", "-w", str(SCRIPT)], text=True).strip()
        args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Action", action,
                "-Targets", ",".join(f"{pid}:{start_of(p)}" for pid, p in targets), "-Mark", secrets.token_hex(8)]
        # El ayudante dice quién es por su propia salida: el recolector exime a ese proceso y a ninguno más, aunque copien la orden
        helper = Helper()
        c.helpers = {k: h for k, h in c.helpers.items() if h.until > time.time()}
        c.helpers[" ".join(" ".join(args).split())] = helper
        r = subprocess.Popen([powershell(), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
                             cwd=None if native else "/mnt/c", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        limit = threading.Timer(60, r.kill)
        limit.start()
        try:
            with r:
                m = re.match(r"\ufeff?soy (\d+) (\d+)\s*$", r.stdout.readline())
                helper.who = (int(m[1]), m[2]) if m else None
                helper.ready.set()
                text = r.stdout.read()
        finally:
            limit.cancel()
            helper.ready.set()
        said = dict(re.findall(r"^(\d+) (.+?)\s*$", text, re.M))
        return {pid: said.get(str(pid), "Windows no respondió") for pid, _ in targets}

    def _quarantine(self, row, alert, mode, rule):
        path, pid = self._file(row), row["pid"]
        try:
            c, targets = self._targets(row)
            pid = targets[0][0]
            left = [r for r in self._apply(c, "terminar", targets).values() if r not in ("ok", "ya no existe")]
            if left:
                raise Refused(f"No se pudo terminar el proceso: {left[0]}")
        except Refused as e:
            if not str(e).startswith("El proceso ya"):
                raise
        self.vault.mkdir(mode=0o700, exist_ok=True)
        name = f"{int(time.time())}-{secrets.token_hex(6)}.cuarentena"
        safe, h = self.vault / name, hashlib.sha256()
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
            with os.fdopen(fd, "rb") as src, open(safe, "xb") as dst:
                was = os.fstat(src.fileno())
                while block := src.read(1 << 20):
                    h.update(block)
                    dst.write(block.translate(MASK))
            now = os.lstat(path)
            if (now.st_ino, now.st_size, now.st_mtime_ns) != (was.st_ino, was.st_size, was.st_mtime_ns):
                raise OSError(0, "el archivo cambió mientras se copiaba")
            for attempt in range(10):  # Windows tarda un instante en soltar un programa que acaba de terminar
                try:
                    path.unlink()
                    break
                except PermissionError:
                    if attempt == 9:
                        raise
                    time.sleep(.3)
        except OSError as e:
            safe.unlink(missing_ok=True)
            raise Refused(f"No se pudo aislar el archivo: {e.strerror or e}") from None
        return self._log("cuarentena", mode, row, pid, f"En cuarentena: {path}", alert, rule, True, path=str(path), vault=name, sha256=h.hexdigest(), perms=stat.S_IMODE(was.st_mode))

    def restore(self, aid):
        """Devuelve un archivo a su lugar, si sigue libre."""
        with self.lock:
            a = next(iter(self.store.query("SELECT * FROM actions WHERE id=? AND action='cuarentena' AND restored IS NULL", aid)), None)
            if not a:
                raise Refused("Ese archivo ya no está en cuarentena.")
            safe, path, h, made = self.vault / Path(a["vault"]).name, Path(a["path"]), hashlib.sha256(), False
            try:
                with open(safe, "rb") as src, open(path, "xb") as dst:
                    made = True
                    while block := src.read(1 << 20):
                        block = block.translate(MASK)
                        h.update(block)
                        dst.write(block)
                if h.hexdigest() != a["sha256"]:
                    raise OSError(0, "la copia guardada está dañada")
                os.chmod(path, a["perms"])
            except FileExistsError:
                raise Refused(f"Ya hay otro archivo en {path}.") from None
            except OSError as e:
                if made:
                    path.unlink(missing_ok=True)
                raise Refused(f"No se pudo restaurar: {e.strerror or e}") from None
            safe.unlink(missing_ok=True)
            return self.store.restored(aid)

    def _log(self, action, mode, row, pid, detail, alert, rule, ok, **extra):
        text = detail if mode != "auto" else f"{detail} (automático)"
        return self.store.add_action({"ts": time.time(), "action": action, "mode": mode, "src": row["src"], "proc_id": row["id"], "pid": pid, "name": row["name"], "detail": detail[:1000],
                                      "alert_id": alert, "rule": rule, "ok": int(ok), **extra}, text[:300])

    # --- Automático ---
    def alert(self, rule, ev, fp):
        """La llama el detector con cada aviso. No puede demorar: solo encola."""
        auto = self.soc.detector.policy.data["auto"]
        if auto["mode"] == "apagado" or rule.key not in auto["rules"] or ev.get("_replay", True) or not ev.get("_proc"):
            return  # lo que ya corría al abrir el SOC se decide a mano
        if ev.get("Initiated") == "false" or (rule.key, ev["_proc"]) in self.handled:
            return
        self.handled.append((rule.key, ev["_proc"]))
        self.todo.put((rule.key, fp, ev["_proc"]))

    def _work(self):
        while True:
            key, fp, proc = self.todo.get()
            try:
                self.automatic(key, fp, proc)
            except Exception as e:  # una respuesta fallida no puede frenar las siguientes
                print(f"Respuesta automática a {key}: {type(e).__name__}: {e}")

    def automatic(self, key, fp, proc):
        """proc: el proceso que disparó el aviso. La alerta agrupa varios y solo recuerda el último."""
        a = next(iter(self.store.query("SELECT id,status FROM alerts WHERE fp=?", fp)), None)
        auto = self.soc.detector.policy.data["auto"]
        row = a and a["status"] != "falso_positivo" and key in auto["rules"] and self._row("procs", proc)
        if not row or auto["mode"] == "apagado":
            return None
        try:
            if auto["mode"] == "real":
                now = time.time()
                while self.recent and now - self.recent[0] > BRAKE_SECONDS:
                    self.recent.popleft()
                if len(self.recent) < BRAKE:
                    self.recent.append(now)
                    return self.act("terminar", "procs", proc, "auto", key, a["id"])
                return self._log("terminar", "freno", row, row["pid"], f"No se terminó {row['name']}: ya hubo {BRAKE} cortes en {BRAKE_SECONDS // 60} minutos", a["id"], key, False)
            _, targets = self._targets(row)
            return self._log("terminar", "prueba", row, targets[0][0], "Habría terminado: " + ", ".join(f"{p['name']} ({pid})" for pid, p in targets), a["id"], key, True)
        except Refused as e:
            return self._log("terminar", auto["mode"].replace("real", "auto"), row, row["pid"], f"No se habría cortado: {e}" if auto["mode"] == "prueba" else str(e), a["id"], key, False)

    def view(self):
        return {"actions": self.store.query("SELECT a.*, r.title FROM actions a LEFT JOIN alerts r ON r.id=a.alert_id ORDER BY a.id DESC LIMIT 200"),
                "trial": {r["rule"]: r["n"] for r in self.store.query("SELECT rule, COUNT(*) n FROM actions WHERE mode='prueba' AND ok=1 GROUP BY rule")}}

