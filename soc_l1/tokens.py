"""Reconoce tokens y contraseñas en textos. Los patrones tienen tope: un texto preparado no puede frenar al SOC. Nunca devuelve el valor: solo tipo, muestra recortada y huella para compararlos."""
import hashlib
import re

WORD = r"(?i:(?:password|passwd|contraseña|secret|api[_-]?key|token))"
# (tipo, patrón, ¿es aleatorio?). Una contraseña corta se podría adivinar a partir de su huella: de esas no se calcula.
PATTERNS = [
    ("Clave privada", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:(?:(?!-----BEGIN)[\s\S]){0,8000}?-----END [A-Z ]*PRIVATE KEY-----)?"), False),
    ("GitHub", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), True),
    ("GitLab", re.compile(r"\bglpat-[\w-]{16,}"), True),
    ("Anthropic", re.compile(r"\bsk-ant-[\w-]{16,}"), True),
    ("OpenAI u otro servicio (sk-)", re.compile(r"\bsk-[\w-]{20,}"), True),
    ("AWS", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), True),
    ("Google", re.compile(r"\b(?:AIza[\w-]{30,}|AQ\.[\w-]{30,})"), True),
    ("Slack", re.compile(r"\bxox[abeprs]-[\w-]{10,}"), True),
    ("Hugging Face", re.compile(r"\bhf_[A-Za-z0-9]{20,}"), True),
    ("npm", re.compile(r"\bnpm_[A-Za-z0-9]{30,}"), True),
    ("Bot de Telegram", re.compile(r"\b\d{8,10}:[\w-]{35}(?![\w-])"), True),
    ("Webhook de Discord", re.compile(r"(?<=/api/webhooks/)\d{8,}/[\w-]{20,}"), True),
    ("JWT", re.compile(r"(?<![\w-])eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*"), True),
    ("Bearer", re.compile(r"(?<=[Bb]earer )[\w.~+/-]{12,}=*"), True),
    ("Usuario y contraseña en una URL", re.compile(r"(?<=://)[^\s/:@'\"]{1,80}:[^\s/@'\"]{1,200}(?=@)"), False),
    ("Contraseña", re.compile(WORD + r"['\"]?\s*[=:]\s*['\"](?P<v>[^\s'\"]{6,200})['\"]"), False),
    ("Contraseña", re.compile(r"(?<!\S)--?[\w-]{0,40}?" + WORD + r"[ =](?P<v>[^\s'\"-][^\s'\"]{5,200})"), False),
    ("Contraseña", re.compile(WORD + r"=(?P<v>[^\s'\",;)\]}&(]{6,200})(?![(\w])"), False),
]
ENV_NAME = re.compile(r"TOKEN|SECRET|PASSW|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL", re.I)
ENV_SKIP = re.compile(r"_(FILE|PATH|DIR|SOCK|URL)$|^(SSH_AUTH_SOCK|GPG_)", re.I)
CODE = re.compile(r"^(?:[\w.]+\(|os\.|self\.|args\.|None|True|False|input|getpass|\$|%|<|\{)")  # una expresión, no un valor escrito


def safe(v):
    """Un nombre de archivo de Linux puede tener bytes que no son UTF-8. Sin esto fallan la base y el panel, y el proceso quedaría sin registrar."""
    if isinstance(v, str):
        return v if v.isascii() else v.encode("utf-8", "replace").decode("utf-8")
    if isinstance(v, dict):
        return {k: safe(x) for k, x in v.items()}
    return [safe(x) for x in v] if isinstance(v, (list, tuple)) else v


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


def _spans(text, code=False):
    taken, used = [], bytearray(len(text))
    for kind, rx, random in PATTERNS[:-2] if code else PATTERNS:  # en código, «token=x» sin comillas es una variable
        for m in rx.finditer(text):
            start, end = m.span("v") if "v" in rx.groupindex else m.span()
            value = text[start:end]
            if "v" in rx.groupindex and (CODE.match(value) or "[oculto" in value):
                continue
            if 1 not in used[start:end]:
                used[start:end] = bytes([1]) * (end - start)
                taken.append((start, end, kind, random))
    return sorted(taken)


def find(text, where, code=False):
    out = {}
    for start, end, kind, random in _spans(text or "", code):
        value = text[start:end]
        item = {"kind": kind, "where": where, "sample": f"{value[:4]}…{value[-2:]}" if random else "", "print": fingerprint(value) if random else ""}
        out[(kind, item["print"] or start)] = item
    return list(out.values())[:20]


def redact(text):
    if not text or len(text) < 8:
        return text
    out, last = [], 0
    for start, end, kind, _ in _spans(text):
        out += [text[last:start], f"[oculto: {kind}]"]
        last = end
    return "".join(out) + text[last:]


def in_env(env):
    """Variables con nombre de secreto: se informa el nombre y, si se reconoce, el tipo."""
    out = []
    for name, value in env.items():
        if value and ENV_NAME.search(name) and not ENV_SKIP.search(name):
            known = find(value, "")
            item = known[0] if known else {"kind": "Variable secreta", "sample": "", "print": fingerprint(value) if len(value) >= 24 else ""}
            out.append({**item, "where": f"variable de entorno {name}"})
    return out[:20]
