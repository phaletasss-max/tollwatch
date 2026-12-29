"""Inspección estática de scripts de Python que se están ejecutando. Lee el código y busca comportamientos; nunca lo ejecuta."""
import ast
import base64
import binascii
import hashlib
import ipaddress
import os
import re
import stat
import sys
import time
import zlib
from pathlib import Path

from .tokens import find, redact

PYTHON = re.compile(r"^(?:python|pypy)[\d.]*w?(?:\.exe)?$", re.I)
MAX_BYTES, MAX_HASH, MAX_FILES, MAX_IMPORTS, MAX_LAYERS, MAX_HIDDEN, MAX_NODES = 500_000, 50_000_000, 60, 2000, 4, 40, 400_000
DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "base64.standard_b64decode", "base64.b32decode", "base64.b85decode", "base64.a85decode",
            "zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress", "marshal.loads", "bytes.fromhex", "bytearray.fromhex",
            "binascii.unhexlify", "binascii.a2b_base64", "codecs.decode"}
RUN = {"os.system", "os.popen", "os.execl", "os.execlp", "os.execv", "os.execve", "os.execvp", "os.startfile", "os.posix_spawn", "pty.spawn",
       "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput"}
EVAL = {"exec", "eval", "builtins.exec", "builtins.eval", "compile"}
DOWNLOAD = {"urllib.request.urlopen", "urllib.request.urlretrieve", "requests.get", "requests.request", "httpx.get", "wget.download", "urllib2.urlopen", "urllib.urlopen", "urllib.urlretrieve"}
SEND = {"requests.post", "requests.put", "httpx.post", "httpx.put", "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "ftplib.FTP_TLS"}
SECRETS = re.compile(r"\.ssh[/\\]+id_|^id_(rsa|ed25519|ecdsa)$|\.aws[/\\]+credentials|\.git-credentials|\.netrc|/etc/shadow|Login Data|logins\.json|key4\.db|\.kube[/\\]+config|"
                     r"\.docker[/\\]+config\.json|wallet\.dat|\.gnupg|Local State|_history$|leveldb|\.config[/\\]+gcloud", re.I)
PERSIST = re.compile(r"crontab|/etc/cron|\.bashrc|\.zshrc|\.profile$|\.bash_profile|authorized_keys|CurrentVersion\\+Run|systemd/user|\.config/autostart|LaunchAgents|Start Menu.*Startup|schtasks", re.I)
MEMORY = re.compile(r"VirtualAlloc|WriteProcessMemory|CreateRemoteThread|RtlMoveMemory|NtCreateThreadEx|QueueUserAPC|memfd_create|\bptrace\b|\bmprotect\b")
KEYS = re.compile(r"GetAsyncKeyState|SetWindowsHookEx|/dev/input/event")
VM = re.compile(r"\b(VMware|VirtualBox|VBOX|QEMU|IsDebuggerPresent|TracerPid|wireshark|procmon|x64dbg|ollydbg)\b", re.I)
CHANNEL = re.compile(r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw|\.ngrok(-free)?\.(io|app)|transfer\.sh|webhook\.site|\.onion\b", re.I)
LOCKED = re.compile(r"^\.(locked|enc|encrypted|crypt|crypted|bloqueado|ransom)$", re.I)
HOST = re.compile(r"^(?:https?://[^\s/'\"]+|[\w-]+(?:\.[\w-]+)+(?::\d+)?)", re.I)


CODE_FILES = (".py", ".pyw", ".pyc", ".so", ".pyd")
# Con cualquiera de estos nombres el código puede cargar o fabricar más código: no se sabe todo lo que va a ejecutar.
DYNAMIC = {"exec", "eval", "compile", "execfile", "__import__", "import_module", "globals", "locals", "vars", "__builtins__", "__dict__", "__globals__", "__code__",
           "__getattribute__", "__subclasses__", "__loader__", "__spec__", "__path__", "builtins", "importlib", "runpy", "imp", "pkgutil", "zipimport", "zipapp", "marshal", "pickle",
           "dill", "shelve", "ctypes", "cffi", "code", "codeop", "site", "FunctionType", "CodeType", "attrgetter", "methodcaller"}
SYS_IMPORT = {"path", "meta_path", "path_hooks", "path_importer_cache", "modules"}
MAX_SECONDS = 4  # por script con sus módulos: mientras tanto no se miran otros procesos


def is_python(name):
    return bool(PYTHON.match(name or ""))


def split_windows(cmd):
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', cmd or "")]


def target(argv):
    """Qué ejecuta este Python: ('archivo', ruta) | ('-c', código) | ('-m', módulo) | ('entrada', '')"""
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-":
            return "entrada", ""
        if a in ("-W", "-X", "--check-hash-based-pycs"):
            i += 2
            continue
        m = re.match(r"^-[bBdEhiIOPqsSuvVx]*([cm])(.*)$", a, re.S)
        if m:
            return "-" + m[1], m[2] or (argv[i + 1] if i + 1 < len(argv) else "")
        if not a.startswith("-"):
            return "archivo", a
        i += 1
    return "entrada", ""


def read(path):
    """(contenido hasta el tope, SHA-256 del archivo entero, tamaño), sin colgarse con tuberías ni dispositivos."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("no es un archivo común")
        head = f.read(MAX_BYTES)
        h, size = hashlib.sha256(head), len(head)
        while size < MAX_HASH and (block := f.read(1 << 20)):
            h.update(block)
            size += len(block)
        return head, h.hexdigest(), size


class Code:
    """Un módulo ya analizado: llamadas con su nombre real, textos y asignaciones."""

    def __init__(self, tree, budget):
        self.budget, self.tree = budget, tree
        self.alias, self.assigned, self.calls, self.texts, self.looped = {}, {}, [], [], set()
        docs = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.alias[a.asname or a.name] = f"{n.module}.{a.name}"
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        self.assigned[t.id] = n.value
            elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant):
                docs.add(id(n.value))
            elif isinstance(n, (ast.For, ast.While, ast.ListComp, ast.GeneratorExp, ast.SetComp, ast.DictComp)):
                self.looped.update(id(x) for x in ast.walk(n) if isinstance(x, ast.Call))
        self.imports = {v.split(".")[0] for v in self.alias.values()}
        self.xor = [n for n in ast.walk(tree) if isinstance(n, (ast.BinOp, ast.AugAssign)) and isinstance(n.op, ast.BitXor)]
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                name = self.name(n.func)
                if name in ("__import__", "importlib.import_module") and n.args and isinstance(n.args[0], ast.Constant):
                    self.imports.add(str(n.args[0].value).split(".")[0])
                self.calls.append((name, n))
            elif isinstance(n, ast.Constant) and id(n) not in docs and isinstance(n.value, (str, bytes)):
                self.texts.append((n.value if isinstance(n.value, str) else n.value.decode("latin-1"), n))

    def name(self, n, depth=40):
        if depth < 0:
            return "?"
        if isinstance(n, ast.Name):
            return self.alias.get(n.id, n.id)
        if isinstance(n, ast.Attribute):
            return f"{self.name(n.value, depth - 1)}.{n.attr}"
        if isinstance(n, ast.Call):
            f = self.name(n.func, depth - 1)
            if f in ("__import__", "importlib.import_module") and n.args and isinstance(n.args[0], ast.Constant):
                return str(n.args[0].value)
            if f == "getattr" and len(n.args) > 1:
                attr = self.value(n.args[1])
                return f"{self.name(n.args[0], depth - 1)}.{attr}" if isinstance(attr, str) else "?"
        return "?"

    def compared(self):
        """Textos de conjuntos constantes que solo sirven para descartar. Si la comparación puede servir para elegir, no cuenta."""
        def terms(test, op):
            return [x for v in test.values for x in terms(v, op)] if isinstance(test, ast.BoolOp) and isinstance(test.op, op) else [test]
        tests = set()
        for n in ast.walk(self.tree):  # solo «if x in S: continue» y «[… if x not in S]»: con return o raise, quien llama puede hacer lo contrario
            if isinstance(n, ast.If) and not n.orelse and all(isinstance(b, ast.Continue) for b in n.body):
                found = [(t, ast.In) for t in terms(n.test, ast.Or)]
            elif isinstance(n, ast.comprehension):
                found = [(t, ast.NotIn) for test in n.ifs for t in terms(test, ast.And)]
            else:
                continue
            tests.update(id(t.comparators[0]) for t, op in found if isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], op))
        names = [n for n in ast.walk(self.tree) if isinstance(n, ast.Name)]
        out = set()
        for name, value in self.assigned.items():
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in ("set", "frozenset") and len(value.args) == 1 and not value.keywords:
                value = value.args[0]
            elif not isinstance(value, ast.Set):
                continue
            uses = [n for n in names if n.id == name]
            if isinstance(value, (ast.Set, ast.Tuple, ast.List)) and all(isinstance(x, ast.Constant) for x in value.elts) \
                    and sum(isinstance(n.ctx, ast.Store) for n in uses) == 1 and len(uses) > 1 and all(id(n) in tests for n in uses if isinstance(n.ctx, ast.Load)):
                out.update(id(x) for x in value.elts)
        return out

    def spend(self):
        """False si se agotó el presupuesto: se deja de seguir variables, pero lo ya encontrado y lo barato se conservan."""
        self.budget["nodes"] -= 1
        return self.budget["nodes"] >= 0

    def expand(self, node):
        """Todos los nodos de una expresión, siguiendo cada variable una sola vez hasta su asignación."""
        todo, seen = [node], set()
        while todo:
            for n in ast.walk(todo.pop()):
                if not self.spend():
                    return
                yield n
                if isinstance(n, ast.Name) and n.id in self.assigned and n.id not in seen:
                    seen.add(n.id)
                    todo.append(self.assigned[n.id])

    def uses(self, call, names):
        return any(isinstance(n, ast.Call) and n is not call and self.name(n.func) in names
                   for a in [*call.args, *(k.value for k in call.keywords)] for n in self.expand(a))

    def value(self, n, depth=8):
        """Valor de una expresión hecha solo de constantes y decodificadores conocidos. None si no se puede saber."""
        if depth < 0 or not self.spend():
            return None
        if isinstance(n, ast.Constant):
            return n.value if isinstance(n.value, (str, bytes)) else None
        if isinstance(n, ast.Name):
            return self.value(self.assigned[n.id], depth - 1) if n.id in self.assigned else None
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            a, b = self.value(n.left, depth - 1), self.value(n.right, depth - 1)
            return a + b if a is not None and type(a) is type(b) and len(a) + len(b) < MAX_BYTES else None
        if not isinstance(n, ast.Call):
            return None
        name, method = self.name(n.func), n.func.attr if isinstance(n.func, ast.Attribute) else ""
        if method in ("decode", "encode") and name != "codecs.decode":
            v = self.value(n.func.value, depth - 1)
            return v if v is None else v.decode("utf-8", "replace") if isinstance(v, bytes) else v
        v = self.value(n.args[0], depth - 1) if n.args else None
        if v is None:
            return None
        raw = v.encode("latin-1", "ignore") if isinstance(v, str) else v
        try:
            if name in ("base64.b64decode", "base64.standard_b64decode", "binascii.a2b_base64"):
                return base64.b64decode(raw)
            if name == "base64.urlsafe_b64decode":
                return base64.urlsafe_b64decode(raw)
            if name in ("base64.b32decode", "base64.b85decode", "base64.a85decode"):
                return getattr(base64, name[7:])(raw)
            if name in ("bytes.fromhex", "bytearray.fromhex", "binascii.unhexlify"):
                return bytes.fromhex(raw.decode("ascii"))
            if name == "zlib.decompress":  # con tope: un comprimido chico puede expandirse a gigas
                return zlib.decompressobj().decompress(raw, MAX_BYTES)
            if name == "exec" or name == "compile":
                return v
        except (ValueError, binascii.Error, zlib.error, UnicodeDecodeError):
            pass
        return None


def analyze(source, label="", layer=0, budget=None):
    """{'findings': [{id, line, code}], 'hosts': [...]} para un texto de Python. 'error' si no se pudo revisar entero."""
    budget = budget or {"nodes": MAX_NODES, "hidden": MAX_HIDDEN}
    unfinished = "el código es demasiado complejo para revisarlo entero"
    try:
        out = _analyze(source, label, layer, budget)
    except (RecursionError, MemoryError):
        return {"findings": [], "hosts": [], "error": unfinished}
    if min(budget.values()) < 0:
        out["error"] = out.get("error") or unfinished
    return out


def _analyze(source, label, layer, budget):
    text = source.decode("utf-8", "replace") if isinstance(source, bytes) else source
    try:
        code = Code(ast.parse(text.replace("\0", "")), budget)
    except (SyntaxError, ValueError):
        return {"findings": [], "hosts": [], "error": "no se pudo interpretar el código (¿Python 2 o dañado?)"}
    lines, found, extra = text.splitlines(), {}, []

    def add(kind, node):
        row = getattr(node, "lineno", 0)
        found.setdefault(kind, {"id": kind, "line": row, "file": label, "code": redact(lines[row - 1].strip()[:300])[:160] if 0 < row <= len(lines) else ""})

    calls = code.calls

    def named(names):
        return next((n for name, n in calls if name in names), None)

    def method(*names):
        return next((n for name, n in calls if name.rsplit(".", 1)[-1] in names and "." in name), None)

    def texts(rx):
        return next((n for t, n in code.texts if rx.search(t)), None)

    net = "socket" in code.imports
    dial, serve = net and method("connect", "connect_ex", "create_connection"), net and method("bind", "create_server")
    send = named(SEND) or (dial and method("sendall", "send", "sendto")) or \
        next((n for name, n in calls if name == "urllib.request.urlopen" and (len(n.args) > 1 or any(k.arg == "data" for k in n.keywords))), None)
    run = named(RUN)
    get = named(DOWNLOAD)

    # Consola controlada por la red: la entrada y la salida pasan a ser el socket
    pipe = next((n for name, n in calls if name in RUN and any(k.arg == "stdin" and not self_pipe(code, k.value) for k in n.keywords)), None)
    tie = named({"os.dup2", "pty.spawn"}) or pipe
    if (dial or serve) and tie:
        add("consola_inversa", tie)
    elif net and method("recv", "recvfrom", "makefile"):
        order = next((n for name, n in calls if name in RUN | {"exec", "eval"} and n.args and not isinstance(n.args[0], (ast.Constant, ast.List, ast.Tuple))), None)
        if order:
            add("ordenes_remotas", order)

    for name, n in calls:
        if budget["nodes"] < 0:
            break
        if name in EVAL and n.args:
            if code.uses(n, DECODERS):
                add("codigo_oculto", n)
            if code.uses(n, DOWNLOAD):
                add("descarga_y_ejecuta", n)
            hidden = code.value(n.args[0])
            if hidden and layer < MAX_LAYERS and name != "compile":
                budget["hidden"] -= 1
                if budget["hidden"] >= 0:
                    extra.append(_analyze(hidden, f"{label} (capa {layer + 1} oculta)".strip(), layer + 1, budget))
        elif name in RUN and code.uses(n, DOWNLOAD):
            add("descarga_y_ejecuta", n)
    if get and run and method("chmod"):
        add("descarga_y_ejecuta", get)

    secret = texts(SECRETS)
    if secret:
        # Nombres sueltos que solo se comparan suelen ser una lista para excluirlos. Avisa igual, pero más bajo
        listed = set() if send or layer else code.compared()
        used = next((n for t, n in code.texts if SECRETS.search(t) and id(n) not in listed), None)
        add("robo_y_envio" if send else "lee_credenciales" if used else "nombra_claves", used or secret)

    walk = named({"os.walk", "os.scandir", "os.listdir", "glob.glob", "glob.iglob"}) or method("rglob", "iterdir")
    cipher = method("encrypt", "encryptor", "encrypt_and_digest") or (code.xor[0] if code.xor else None)
    write = method("write_bytes") or next((n for name, n in calls if name in ("open", "io.open") and any(
        isinstance(a, ast.Constant) and str(a.value) in ("wb", "r+b", "rb+", "wb+") for a in [*n.args[1:], *(k.value for k in n.keywords)])), None)
    if walk and cipher and write and (named({"os.remove", "os.unlink", "os.rename", "os.replace"}) or method("rename", "unlink", "with_suffix") or texts(LOCKED)):
        add("cifrado_masivo", cipher)

    keys = named({"pynput.keyboard.Listener", "keyboard.hook", "keyboard.on_press", "keyboard.read_event", "keyboard.record", "evdev.InputDevice"}) or texts(KEYS) or \
        method("Listener", "GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW")
    if keys and ({"pynput", "keyboard", "evdev", "ctypes"} & code.imports or texts(KEYS)):
        add("registra_teclas", keys)
    screen = named({"PIL.ImageGrab.grab", "pyautogui.screenshot", "mss.mss", "cv2.VideoCapture", "sounddevice.rec"})
    if screen and send:
        add("espia_pantalla", screen)

    startup = texts(PERSIST)
    if startup and (run or method("write", "write_text", "SetValueEx") or named({"winreg.SetValueEx", "shutil.copy", "shutil.copyfile"})):
        add("persistencia", startup)
    memory = texts(MEMORY) or method("VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "RtlMoveMemory", "memfd_create", "mprotect", "ptrace")
    if memory and ("ctypes" in code.imports or method("memfd_create")):
        add("inyecta_memoria", memory)

    scan = next((n for name, n in calls if net and name.rsplit(".", 1)[-1] in ("connect_ex", "connect", "create_connection")
                 and (id(n) in code.looped or name.endswith("connect_ex")) and named({"range"})), None) or named({"scapy.all.sr1", "scapy.all.sr", "scapy.all.sniff"})
    if scan:
        add("escanea_red", scan)
    brute = next((n for name, n in calls if id(n) in code.looped and (name.endswith(".connect") and "paramiko" in code.imports or name.endswith(".login") and "ftplib" in code.imports)), None)
    if brute:
        add("fuerza_bruta", brute)
    for name, n in calls:
        if name == "shutil.rmtree" and n.args:
            a = n.args[0]
            whole = code.value(a) in ("/", "~", "C:\\", "/home") or (isinstance(a, ast.Call) and (
                code.name(a.func) == "pathlib.Path.home" or code.name(a.func) == "os.path.expanduser" and a.args and code.value(a.args[0]) == "~"))
            if whole:
                add("borrado_masivo", n)
    if texts(VM) or named({"sys.gettrace"}):
        add("evita_analisis", texts(VM) or named({"sys.gettrace"}))
    if texts(CHANNEL):
        add("canal_encubierto", texts(CHANNEL))

    hosts = {}
    for t, _ in code.texts:
        t = t.strip()
        try:
            hosts[str(ipaddress.ip_address(t))] = 1
        except ValueError:
            m = re.match(r"https?://", t, re.I) and HOST.match(t)
            if m:
                hosts[redact(m[0].split("@")[-1])[:120]] = 1
    for e in extra:
        for f in e["findings"]:
            found.setdefault(f["id"], f)
        hosts.update(dict.fromkeys(e["hosts"], 1))
    return {"findings": list(found.values()), "hosts": list(hosts)[:20]}


def self_pipe(code, node):
    """stdin=PIPE, DEVNULL, None o un archivo común: no es una consola de red."""
    names = {code.name(n) for n in code.expand(node) if isinstance(n, (ast.Name, ast.Attribute, ast.Call))} | {
        code.name(n.func) for n in code.expand(node) if isinstance(n, ast.Call)}
    return not any(x.startswith("socket.") or x.endswith(".fileno") for x in names)


def self_contained(tree):
    """¿Se sabe, leyendo el código, todo lo que puede ejecutar? Ante la duda, no."""
    systems, inner = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            systems |= {a.asname or a.name for a in n.names if a.name == "sys"}
        elif isinstance(n, ast.Attribute):
            inner.add(id(n.value))
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            if any(DYNAMIC & set(a.name.split(".")) for a in n.names):
                return False
        elif isinstance(n, ast.ImportFrom):
            got = {a.name for a in n.names}
            if "*" in got or DYNAMIC & (got | set((n.module or "").split("."))) or (n.module == "sys" and SYS_IMPORT & got):
                return False
        elif isinstance(n, ast.Attribute):
            if n.attr in DYNAMIC or (n.attr in SYS_IMPORT and isinstance(n.value, ast.Name) and n.value.id in systems) or n.attr == "sys":
                return False
        elif isinstance(n, ast.Name):
            if n.id in DYNAMIC or (n.id in systems and id(n) not in inner):  # «s = sys» esconde un cambio posterior
                return False
            if n.id in ("getattr", "setattr"):
                return False
    return True


def local_modules(source, path, root, listing):
    """(archivos propios que importa, ¿se conoce todo lo que ejecuta?). Sigue «import a.b», «from . import c» e import_module("d").
    Si no se conoce todo, no se lo puede permitir por huella. Lanza ValueError si no se puede interpretar."""
    try:
        tree = ast.parse(source.decode("utf-8", "replace").replace("\0", ""))
    except (SyntaxError, RecursionError, MemoryError) as e:
        raise ValueError("no se puede interpretar") from e
    wanted = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            wanted += [(root, a.name) for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            base = path.parents[min(n.level, len(path.parents)) - 1] if n.level else root
            wanted += [(base, f"{n.module or ''}.{a.name}".strip(".")) for a in n.names]
        elif isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) and \
                (n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")) in ("__import__", "import_module", "run_module"):
            wanted.append((root, n.args[0].value))

    def names(folder):
        if folder not in listing:
            try:
                listing[folder] = set(os.listdir(folder))
            except OSError:
                listing[folder] = set()
        return listing[folder]

    out = {}
    for base, dotted in wanted[:MAX_IMPORTS]:
        folder = base
        for part in dotted.split("."):
            here = names(folder)
            out.update(dict.fromkeys((folder / f for f in here if part and f.split(".")[0] == part and f.endswith(CODE_FILES)), 1))
            if part == "*":
                out.update(dict.fromkeys((folder / f for f in sorted(here) if f.endswith(CODE_FILES)), 1))
            if part not in here:
                break
            folder = folder / part
            out.update(dict.fromkeys((folder / f for f in names(folder) if f.split(".")[0] == "__init__" and f.endswith(CODE_FILES)), 1))
    return list(out), len(wanted) <= MAX_IMPORTS and self_contained(tree)


def failed(argv, error):
    kind, what = target(argv)
    return {"kind": kind, "path": what if kind == "archivo" else "", "sha256": "", "identity": "", "size": 0, "hosts": [], "tokens": [],
            "error": f"el análisis falló: {type(error).__name__}", "findings": [{"id": "sin_revisar", "line": 0, "file": "", "code": ""}]}


def own_code():
    """Huellas del código de TollWatch tal como estaba al abrirlo."""
    return {hashlib.sha256(p.read_bytes()).hexdigest() for p in Path(__file__).resolve().parent.rglob("*.py")}


OWN = own_code()


def inspect(argv, cwd="", stdin="", local=Path):
    """Informe del script que corre un proceso de Python. local() traduce rutas de Windows vistas desde WSL."""
    kind, what = target(argv)
    end = time.monotonic() + MAX_SECONDS
    out = {"kind": kind, "path": "", "sha256": "", "identity": "", "size": 0, "findings": [], "hosts": [], "tokens": [], "error": ""}
    try:
        if kind == "-c":
            source = what.encode("utf-8", "replace")
            sha, size = hashlib.sha256(source).hexdigest(), len(source)
        else:
            if kind == "-m":
                out["path"] = f"módulo {what}"
                base = local(cwd) / what.replace(".", "/") if cwd else None
                path = next((p for p in (Path(f"{base}.py"), Path(base, "__main__.py")) if p.is_file()), None) if base else None
                if not path:
                    return out  # módulo instalado: no es código suelto
                module_root, module_path = local(cwd), path
            elif kind == "entrada":
                if not stdin.startswith("/") or stdin.startswith("/dev/"):
                    out["kind"] = "tubería" if stdin.startswith("pipe:") else "interactivo"
                    return out
                path = Path(stdin)
            else:
                full = what if re.match(r"^(/|[A-Za-z]:[\\/]|\\\\)", what) else os.path.join(cwd, what) if cwd else ""
                if not full:
                    return {**out, "path": what, "error": "ruta relativa: no se sabe desde qué carpeta se ejecutó"}
                path = local(full)
                if path.is_dir():
                    path = path / "__main__.py"
            out["path"] = str(path)
            source, sha, size = read(path)
    except (OSError, ValueError) as e:
        out["error"] = f"no se pudo leer: {getattr(e, 'strerror', None) or e}"
        if isinstance(e, FileNotFoundError):  # se borró apenas arrancó, o la ruta estaba mal escrita
            out.update(path=out["path"] or what, findings=[{"id": "ya_no_existe", "line": 0, "file": "", "code": ""}])
        return out
    out.update(sha256=sha, size=size, tokens=find(source.decode("utf-8", "replace"), "código del script", code=True))
    result = analyze(source)
    out.update(findings=[] if sha in OWN else result["findings"], hosts=result["hosts"], error=result.get("error", ""))
    if size > len(source):
        out["error"] = "el archivo es muy grande: solo se revisó el comienzo"
    out["identity"] = sha
    # Módulos propios al lado del script: es fácil esconder ahí la parte peligrosa
    if kind == "-c" and not cwd:
        out["identity"] = ""  # no se sabe desde dónde importa
    else:
        main, parts, listing = Path(out["path"]) if out["path"] else local(cwd) / "(código)", [sha], {}
        root, queue, seen = local(cwd) if kind == "entrada" and cwd else main.parent, [], {main}
        if kind == "-m":  # se importa desde la carpeta de trabajo, y antes corren los paquetes que lo contienen
            root, main = module_root, module_path
            seen = {main}
            queue = [d / "__init__.py" for d in main.parents if d != root and root in d.parents and (d / "__init__.py").is_file()]
            queue += [f for d in main.parents if d != root and root in d.parents for f in d.glob("__init__.*") if f.suffix in CODE_FILES]

        def follow(source, size, path):
            """Agrega lo que importa. False si no se pudo recorrer todo."""
            try:
                more, complete = local_modules(source, path, root, listing)
            except (ValueError, OSError):
                return False
            queue.extend(more)
            return complete and size <= len(source)

        whole = follow(source, size, main)
        while queue:
            module = queue.pop(0)
            if module in seen:
                continue
            seen.add(module)
            if len(seen) > MAX_FILES or time.monotonic() > end:
                whole, out["error"] = False, out["error"] or "tiene demasiados módulos propios para revisarlos todos"
                break
            label = os.path.relpath(module, root)
            try:
                source, sha, size = read(module)
            except (OSError, ValueError):
                whole, out["error"] = False, out["error"] or f"no se pudo leer el módulo {label}"
                continue
            parts.append(f"{label}\0{sha}")
            out.setdefault("modules", []).append(label)
            if module.suffix not in (".py", ".pyw"):
                whole = False  # puede cargar cualquier otra cosa
                out["error"] = out["error"] or f"usa el módulo compilado {label}, que no se puede leer"
                continue
            whole &= follow(source, size, module)
            more = analyze(source, label)
            if more.get("error") or size > len(source):
                out["error"] = out["error"] or f"no se pudo revisar entero el módulo {label}"
            if sha in OWN:  # lo que contiene son los patrones que busca; sus módulos se siguen revisando
                more["findings"] = []
            known = {f["id"] for f in out["findings"]}
            out["findings"] += [f for f in more["findings"] if f["id"] not in known]
            out["hosts"] = list(dict.fromkeys(out["hosts"] + more["hosts"]))[:20]
        # Lo que se permite es el script junto con sus módulos: cambiar cualquiera anula el permiso.
        # Si no se pudieron recorrer todos queda vacía y no se puede permitir por huella.
        out["identity"] = "" if not whole else parts[0] if len(parts) == 1 else hashlib.sha256("\n".join(parts).encode("utf-8", "replace")).hexdigest()
    if out["error"]:
        out["findings"].append({"id": "sin_revisar", "line": 0, "file": "", "code": ""})
    return out
