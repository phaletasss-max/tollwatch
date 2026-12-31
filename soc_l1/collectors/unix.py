"""Linux y Android (ss o /proc), macOS y BSD (lsof + ps). Sin privilegios: se ven los procesos del usuario actual."""
import ctypes
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

try:
    import pwd
except ImportError:  # Windows
    pwd = None

from .. import tokens
from ..identity import ai_of
from ..net import clean_ip
from .base import NO_PROC, Collector, file_name, process_fields

SS_STATES = {"ESTAB": "ESTABLISHED", "SYN-SENT": "SYN_SENT", "SYN-RECV": "SYN_RCVD", "TIME-WAIT": "TIME_WAIT",
             "CLOSE-WAIT": "CLOSE_WAIT", "FIN-WAIT-1": "FIN_WAIT1", "FIN-WAIT-2": "FIN_WAIT2", "LAST-ACK": "LAST_ACK"}
PROC_STATES = {1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RCVD", 4: "FIN_WAIT1", 5: "FIN_WAIT2", 6: "TIME_WAIT", 8: "CLOSE_WAIT",
               9: "LAST_ACK", 11: "CLOSING", 12: "SYN_RCVD"}
PROC_NET = Path("/proc/net")
CONSOLES = re.compile(r"^(python|pypy|perl|ruby|php|node|lua)[\d.]*$|^(ba|z|da|k|a|fi)?sh$|^(nc|ncat|netcat|socat)", re.I)  # en macOS el intérprete se llama «Python»
MAX_CMD = 131_072
HELPERS = {"ss", "lsof", "ps", "journalctl", "openssl", "arp", "init"}  # init: así se ve desde WSL un programa de Windows lanzado por el SOC


def user_name():
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except (AttributeError, KeyError):  # Windows, o un usuario sin nombre dentro de un contenedor
        return ""


USER = user_name()
FAST = 0.25  # un script malicioso puede durar menos que el sondeo normal


def run(*cmd, ok=(0,)):
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=20)
    if r.returncode not in ok:
        raise RuntimeError(f"{cmd[0]}: {r.stderr.strip()[:150]}")
    return r.stdout


def real_path(pid, lib=[]):
    """macOS: el programa que ejecuta un proceso, según el sistema. Lo que muestra ps lo puede inventar el propio programa. Vacío si no se sabe."""
    if sys.platform != "darwin":
        return ""
    try:
        if not lib:
            lib.append(ctypes.CDLL("/usr/lib/libproc.dylib"))
        buf = ctypes.create_string_buffer(4096)
        return os.fsdecode(buf.value) if lib[0].proc_pidpath(pid, buf, 4096) > 0 else ""
    except (OSError, AttributeError):
        return ""


class UnixCollector(Collector):
    """Sondea procesos y sockets; las subclases dicen cómo leerlos."""

    def __init__(self, name, tracker, cfg):
        super().__init__(name, cfg["interval"])
        self.tracker, self.procs, self.booted = tracker, {}, False
        self.strangers = {}  # procesos de root que no abrió este usuario -> hasta cuándo ignorarlos
        tracker.own_pids = {os.getpid()}

    def scan(self):
        current = self.processes()
        fresh = [pid for pid, p in current.items() if self.procs.get(pid) is not p and (pid not in self.procs or "new" in p or self.procs[pid]["start"] != p["start"])]
        before, self.procs, self.tracker.own_pids = self.procs, current, self.own(current)
        for pid in sorted(fresh, key=lambda x: (current[x].get("ticks", 0), x)):  # primero los padres
            p, parent = current[pid], current.get(current[pid]["ppid"])
            p.pop("new", None)
            old = before.get(pid) or {}
            p["ai"] = ai_of(p, parent) or (old.get("ai", "") if old.get("start") == p["start"] else "")
            if pid in self.tracker.own_pids:
                continue
            if parent:
                p.update(parent=f"{parent['name']} ({p['ppid']})", parent_path=parent["path"], parent_cmd=parent["cmd"], parent_id=parent.get("id"))
                if parent.get("raw") and p["path"] and (parent["path"], parent["raw"]) == (p["path"], p.get("raw")):
                    p["id"] = parent.get("id")  # copia del padre (fork), no un programa nuevo
                    p["cmd"] = parent["cmd"]
                    continue
            self.tracker.process(p, pid, replay=not self.booted)
        self.booted = True

    @staticmethod
    def own(current):
        """El SOC y las herramientas que usa. Otros programas que cuelguen de él, como el navegador que abre, se vigilan igual."""
        me, addon = os.getpid(), str(Path(__file__).resolve().parent.parent / "mitm_addon.py")
        mine = {pid for pid, p in current.items() if p["ppid"] == me and (
            p["name"] in HELPERS or addon in p["cmd"] or (p.get("raw") and p["raw"] == current.get(me, {}).get("raw")))}
        return mine | {me} | {pid for pid, p in current.items() if p["ppid"] in mine and addon in p["cmd"]}

    def measure(self):
        """El consumo es un agregado: si no se puede medir, lo demás sigue."""
        if self.tracker.usage.due():
            try:
                rows, memory, used = self.consumption()
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                return
            self.tracker.usage.sample(rows, lambda pid: self.procs.get(pid) or {**NO_PROC, "owner": "sistema"}, os.cpu_count(), memory, used)

    def tick(self):
        self.scan()
        self.measure()
        try:
            conns, listens = self.sockets()
        except PermissionError:
            self.limit = "solo procesos y archivos: el sistema no deja ver las conexiones"
            return
        except FileNotFoundError as e:
            self.limit = f"solo procesos y archivos: falta {e.filename}"
            return
        self.limit = ""
        self.tracker.snapshot(conns, listens, self.proc)

    def console(self, p, pid, local, remote):
        p["wired"] = True
        self.tracker.detector.event({**self.tracker.base("process_behavior"), **process_fields(p, pid), "Behavior": "consola_en_red", "LocalIp": local[0],
                                     "LocalPort": local[1], "RemoteIp": remote[0], "RemotePort": remote[1], "Remote": remote[0], "Origin": p.get("origin", "")})

    def proc(self, pid):
        if pid < 0:  # socket de otro usuario: -1 - uid
            return {**NO_PROC, "owner": "usuario" if -1 - pid == os.getuid() else "sistema"}
        return self.procs.get(pid) or ({**NO_PROC, "owner": "usuario"} if pid else NO_PROC)


class LinuxCollector(UnixCollector):
    def idle(self):
        end = time.monotonic() + self.every
        while not self.stopping.wait(FAST) and time.monotonic() < end:
            try:
                self.scan()
            except Exception:  # el próximo tick() lo informa si persiste
                return

    def tick(self):
        super().tick()
        self.consoles()

    def consoles(self):
        """Intérpretes con la entrada y la salida conectadas a una máquina remota: consola inversa, sin importar el código."""
        suspects = {}
        for pid, p in self.procs.items():
            if pid in self.tracker.own_pids or p.get("wired") or not CONSOLES.match(p["name"]):
                continue
            try:
                ends = {os.readlink(f"/proc/{pid}/fd/{n}") for n in (0, 1)}
            except OSError:
                continue
            if len(ends) == 1 and next(iter(ends)).startswith("socket:["):
                suspects[pid] = next(iter(ends))[8:-1]
        if not suspects:
            return
        links = {}
        for name in ("tcp", "tcp6"):
            try:
                rows = (PROC_NET / name).read_text().splitlines()[1:]
            except OSError:
                continue
            links.update({f[9]: (f[1], f[2]) for f in map(str.split, rows) if len(f) > 9})
        for pid, inode in suspects.items():
            if inode in links:  # los sockets internos (journald, etc.) no figuran
                self.console(self.procs[pid], pid, *map(self.address, links[inode]))

    @staticmethod
    def address(text):
        raw, port = text.split(":")
        packed = b"".join(struct.pack("=I", int(raw[i:i + 8], 16)) for i in range(0, len(raw), 8))
        return clean_ip(socket.inet_ntop(socket.AF_INET if len(packed) == 4 else socket.AF_INET6, packed)), int(port, 16)

    USERS = re.compile(r'users:\(\("(?:[^"\\]|\\.)*",pid=(\d+)')
    UID = re.compile(r"\buid:(\d+)")

    def processes(self):
        out, me = {}, os.getuid()
        if len(self.strangers) > 5000:
            self.strangers.clear()
        for base in Path("/proc").iterdir():
            if not base.name.isdigit():
                continue
            try:
                uid, pid = base.stat().st_uid, int(base.name)
                if uid != me and (uid or not me or self.strangers.get(pid, 0) > time.monotonic()):
                    continue
                name, _, rest = (base / "stat").read_text(errors="replace").partition("(")[2].rpartition(")")
                fields, old = rest.split(), self.procs.get(pid)
                if uid != me and not (old and old["start"] == fields[19] and old["owner"] == "admin"):
                    up = self.procs.get(int(fields[1])) or out.get(int(fields[1]))
                    if not up or "Uid:\t" not in (status := (base / "status").read_text(errors="replace")) or status.split("Uid:\t")[1].split()[1] != "0":
                        self.strangers[pid] = time.monotonic() + 1  # del sistema: no hace falta volver a mirarlo enseguida
                        continue
                try:
                    path = os.readlink(base / "exe")
                except OSError:
                    path = ""
                same = old and old["start"] == fields[19] and old["path"] == path
                # Un proceso nace como copia de su padre y recién después carga su programa: los primeros segundos se vuelve a mirar.
                # Si es de root no se ve su ruta, y sudo cambia de programa cuando se escribe la clave: ese se mira siempre.
                if same and path and time.monotonic() - old["seen"] > 3:
                    out[pid] = old
                    continue
                raw = (base / "cmdline").read_bytes()
                raw, cut = raw[:MAX_CMD], max(0, len(raw) - MAX_CMD)
                if same and raw == old["raw"] and (path or name == old["comm"]):
                    out[pid] = old
                    continue
                argv = os.fsdecode(raw).rstrip("\0").split("\0")
                out[pid] = {**NO_PROC, "name": file_name(path.removesuffix(" (deleted)")) or name, "path": path, "cmd": " ".join(argv).strip(),
                            "ppid": int(fields[1]), "start": fields[19], "owner": "usuario" if uid == me else "admin", "elevated": uid == 0, "ticks": int(fields[19]), "seen": time.monotonic(), "raw": raw, "comm": name,
                            "argv": argv, "new": True, "cut": cut, "tty": self.terminal(int(fields[4])), **self.surroundings(base)}
            except (OSError, IndexError, ValueError):
                continue  # terminó mientras se leía
        return out

    @staticmethod
    def consumption():
        rows, page, hz = {}, os.sysconf("SC_PAGE_SIZE"), os.sysconf("SC_CLK_TCK")
        for base in Path("/proc").iterdir():
            if not base.name.isdigit():
                continue
            try:
                name, _, rest = (base / "stat").read_text(errors="replace").partition("(")[2].rpartition(")")
                f, m = rest.split(), (base / "statm").read_text().split()
                cpu, start = (int(f[11]) + int(f[12])) / hz, f[19]
                own = max(0, int(m[1]) - int(m[2])) * page  # sin lo que comparte con otros procesos, que se contaría varias veces
            except (OSError, IndexError, ValueError):
                continue  # terminó mientras se leía
            if m[0] == "0":
                continue  # hilo del núcleo
            io = {}
            try:
                io = dict(x.split(": ") for x in (base / "io").read_text().splitlines())
            except (OSError, ValueError):  # de otro usuario
                pass
            rows[int(base.name)] = (start, cpu, own, int(io.get("read_bytes", 0)), int(io.get("write_bytes", 0)), name)
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            mem[k] = int(v.split()[0]) * 1024
        return rows, mem["MemTotal"], mem["MemTotal"] - mem.get("MemAvailable", mem["MemFree"])

    @staticmethod
    def terminal(dev):
        major, minor = dev >> 8 & 0xFFF, dev & 0xFF | dev >> 12 & 0xFFF00
        return f"pts/{(major - 136) * 256 + minor}" if 136 <= major <= 143 else f"tty{minor}" if major == 4 else ""

    @staticmethod
    def surroundings(base):
        """De dónde viene un proceso: carpeta, sesión remota y nombres de variables con secretos."""
        out = {"user": USER, "cwd": "", "stdin": "", "origin": "", "env_tokens": []}
        for key, link in (("cwd", "cwd"), ("stdin", "fd/0")):
            try:
                out[key] = os.readlink(base / link)
            except OSError:
                pass
        try:
            pairs = (base / "environ").read_bytes()[:200_000].decode("utf-8", "replace").split("\0")
        except OSError:
            return out
        env = dict(x.split("=", 1) for x in pairs if "=" in x)
        ssh = env.get("SSH_CONNECTION", "").split()
        if ssh:
            out["origin"] = f"SSH desde {ssh[0]}"
        elif env.get("SSH_CLIENT"):
            out["origin"] = f"SSH desde {env['SSH_CLIENT'].split()[0]}"
        elif env.get("TERM_PROGRAM"):
            out["origin"] = f"Terminal de {env['TERM_PROGRAM'][:40]}"
        elif env.get("INVOCATION_ID"):
            out["origin"] = "Servicio de systemd"
        out["env_tokens"] = tokens.in_env(env)
        return out

    def sockets(self):
        if shutil.which("ss"):
            try:
                return self.parse(run("ss", "-Htunape"))
            except RuntimeError:  # sin permiso de netlink, o una versión que no conoce las opciones
                pass
        return self.proc_net()

    def proc_net(self):
        """Lo mismo sin `ss`: Alpine, BusyBox, muchos NAS y routers."""
        tables = {}
        for name in ("tcp", "tcp6", "udp", "udp6"):
            try:
                tables[name] = (PROC_NET / name).read_text()
            except FileNotFoundError:  # equipo sin IPv6
                continue
        if not tables:
            raise FileNotFoundError(2, "no existe", "/proc/net/tcp")
        owners = {}
        for pid in self.procs:
            try:
                for fd in os.scandir(f"/proc/{pid}/fd"):
                    target = os.readlink(fd.path)
                    if target.startswith("socket:["):
                        owners.setdefault(target[8:-1], pid)
            except OSError:
                continue  # terminó mientras se leía
        return self.parse_proc_net(tables, owners)

    @staticmethod
    def parse_proc_net(tables, owners):
        address = LinuxCollector.address
        conns, listens = [], []
        for name, text in tables.items():
            proto = name[:3]
            for line in text.splitlines()[1:]:
                f = line.split()
                if len(f) < 10:
                    continue
                local, remote, state = address(f[1]), address(f[2]), int(f[3], 16)
                pid = owners.get(f[9]) or (0 if state == 6 else -1 - int(f[7]))
                if state == 10 or (proto == "udp" and state == 7):
                    listens.append((proto, *local, pid))
                elif remote[1]:
                    conns.append((proto, *local, *remote, PROC_STATES.get(state, str(state)), pid))
        return conns, listens

    def parse(self, text):
        conns, listens = [], []
        for line in text.splitlines():
            f = line.split(None, 6)
            if len(f) < 6:
                continue
            proto, state, rest = f[0], f[1], f[6] if len(f) > 6 else ""
            la, _, lp = f[4].rpartition(":")
            ra, _, rp = f[5].rpartition(":")
            user, uid = self.USERS.search(rest), self.UID.search(rest)
            # ss omite uid cuando el dueño es root
            pid = int(user[1]) if user else 0 if state == "TIME-WAIT" else -1 - int(uid[1] if uid else 0)
            if state in ("LISTEN", "UNCONN"):
                listens.append((proto, clean_ip(la), int(lp), pid))
            elif rp != "*":
                conns.append((proto, clean_ip(la), int(lp), clean_ip(ra), int(rp), SS_STATES.get(state, state), pid))
        return conns, listens


class LsofCollector(UnixCollector):
    def processes(self):
        return self.known(self.parse_ps(run("ps", "-axo", "pid=,ppid=,uid=,lstart=,command=", "-ww"), run("ps", "-axo", "pid=,comm=", "-ww"), os.getuid()))

    def known(self, current):
        """El que ya se había visto conserva su ficha: quién lo abrió, su número en la base y si ya avisó."""
        for pid, p in current.items():
            path = real_path(pid)
            if path:
                p.update(path=path, name=file_name(path), raw=p["line"])  # raw: se puede saber si es una copia del padre
            old = self.procs.get(pid)
            if old and old["start"] == p["start"]:
                if (old["path"], old["line"], "raw" in old) == (p["path"], p["line"], "raw" in p):  # si ya no se puede confirmar, se revisa de nuevo
                    current[pid] = old
                else:
                    p["new"] = True  # el mismo proceso cargó otro programa
        return current

    @staticmethod
    def parse_ps(full, names, me):
        paths = {int(pid): path for pid, _, path in (l.strip().partition(" ") for l in names.splitlines()) if pid.isdigit()}
        out, rows = {}, [f for f in (line.split(None, 8) for line in full.splitlines()) if len(f) == 9]  # pid ppid uid + 5 de lstart + comando
        mine, more = {int(f[0]) for f in rows if int(f[2]) == me}, True
        while more and me:  # lo que corre como root pero abrió este usuario, por ejemplo con sudo
            more = {int(f[0]) for f in rows if f[2] == "0" and int(f[1]) in mine} - mine
            mine |= more
        for f in rows:
            if int(f[0]) not in mine:
                continue
            pid = int(f[0])
            path = paths.get(pid, "").strip()
            out[pid] = {**NO_PROC, "name": file_name(path).lstrip("-"), "path": path, "cmd": f[8][:1000], "full": f[8], "line": f[8], "ppid": int(f[1]),
                        "start": " ".join(f[3:8]), "owner": "usuario" if int(f[2]) == me else "admin", "elevated": f[2] == "0"}
        return out

    def consumption(self):
        if not hasattr(self, "memory"):
            self.memory = 0
            for name in ("hw.memsize", "hw.physmem"):
                try:
                    self.memory = self.memory or int(run("sysctl", "-n", name))
                except (OSError, RuntimeError, ValueError):
                    continue
        return self.parse_usage(run("ps", "-axo", "pid=,rss=,time=,comm=", "-ww"), self.procs), self.memory, None

    @staticmethod
    def parse_usage(text, procs):
        rows = {}
        for line in text.splitlines():
            f = line.split(None, 3)
            m = re.fullmatch(r"(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+(?:[.,]\d+)?)", f[2]) if len(f) == 4 else None
            if m:
                cpu = int(m[1] or 0) * 86400 + int(m[2] or 0) * 3600 + int(m[3]) * 60 + float(m[4].replace(",", "."))
                rows[int(f[0])] = (procs.get(int(f[0]), {}).get("start", ""), cpu, int(f[1]) * 1024, 0, 0, file_name(f[3].strip()))
        return rows

    def sockets(self):
        text = run("lsof", "-nP", "-iTCP", "-iUDP", "-FpfPnT", ok=(0, 1))
        for pid, (local, remote) in self.wired(text).items():
            p = self.procs.get(pid)
            if p and pid not in self.tracker.own_pids and not p.get("wired") and (CONSOLES.match(p["name"]) or "raw" not in p):  # sin raw, el nombre no es de fiar
                self.console(p, pid, local, remote)
        return self.parse_lsof(text)

    @classmethod
    def wired(cls, text):
        """Procesos con la entrada (0) y la salida (1) en una misma conexión TCP."""
        ends = {}
        for m in re.finditer(r"^p(\d+)\n((?:[^p\n].*\n?)*)", text, re.M):
            for f in re.finditer(r"^f([01])\D?\n((?:[^f\n].*\n?)*)", m[2], re.M):
                conns = cls.parse_lsof(f"p{m[1]}\nf{f[1]}\n{f[2]}")[0]
                if conns and conns[0][0] == "tcp":
                    ends.setdefault(int(m[1]), {})[f[1]] = (conns[0][1:3], conns[0][3:5])
        return {pid: e["0"] for pid, e in ends.items() if len(e) == 2 and e["0"] == e["1"]}

    @staticmethod
    def parse_lsof(text):
        conns, listens, rows, pid = [], [], [], 0
        for line in text.splitlines():
            tag, value = line[:1], line[1:]
            if tag == "p":
                pid = int(value)
            elif tag == "f":
                rows.append({"pid": pid, "P": "", "n": "", "state": ""})
            elif tag in ("P", "n") and rows:
                rows[-1][tag] = value
            elif tag == "T" and value.startswith("ST=") and rows:
                rows[-1]["state"] = value[3:]
        for r in rows:
            local, _, remote = r["n"].partition("->")
            la, _, lp = local.rpartition(":")
            if not lp.isdigit():
                continue
            proto = r["P"].lower()
            if remote:
                ra, _, rp = remote.rpartition(":")
                conns.append((proto, clean_ip(la), int(lp), clean_ip(ra), int(rp), r["state"] or "ESTABLISHED", r["pid"]))
            elif r["state"] == "LISTEN" or proto == "udp":
                listens.append((proto, clean_ip(la), int(lp), r["pid"]))
        return conns, listens
