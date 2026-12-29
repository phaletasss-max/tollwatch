"""Convierte texto en MP3 con ElevenLabs. Solo usa la biblioteca estándar.

  python3 tools/narrar.py --probar narracion/guion.md   cuenta caracteres, sin conectarse ni gastar
  python3 tools/narrar.py narracion/guion.md            un MP3 por cada título «## »
  python3 tools/narrar.py "Hola" -o hola.mp3            un texto suelto
  python3 tools/narrar.py --cuenta | --voces            lo que queda, y las voces disponibles

La clave va en .env (ver .env.example). El texto se envía a ElevenLabs: no pongas datos privados."""
import argparse
import json
import os
import re
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from soc_l1 import tokens  # noqa: E402

API = "https://api.elevenlabs.io"
ADAM = "pNInz6obpgDQGcFmaJgB"  # por si la clave no tiene permiso para leer las voces
LIMIT = 9000  # el modelo acepta 10 000 por pedido
HINTS = {401: "Revisá ELEVENLABS_API_KEY en .env y sus permisos.", 402: "No alcanza el saldo, o tu plan no incluye esta voz.", 403: "A la clave le falta un permiso, o tu plan no lo incluye.",
         404: "Esa voz ya no existe. Elegí otra con --voces y ponela en ELEVENLABS_VOICE.", 429: "Demasiados pedidos: esperá un momento."}


class Failed(Exception):
    """Error con un mensaje para mostrar."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # la clave no se reenvía a otro servidor


# Sin proxy: el de inspección del SOC vería la clave y daría error de certificado
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def settings(path=ROOT / ".env"):
    """Lo de .env; una variable de entorno pesa más."""
    found = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            m = re.match(r"\s*(ELEVENLABS_\w+)\s*=\s*(.*?)\s*$", line)
            if m:
                found[m[1]] = m[2].strip("\"'")
    return {**found, **{k: v for k, v in os.environ.items() if k.startswith("ELEVENLABS_")}}


def check(*texts):
    """Nada que parezca un secreto sale hacia ElevenLabs."""
    if any(tokens.redact(text) != text for text in texts):
        raise Failed("El texto parece contener una contraseña o un token. No se envió nada.")


def call(key, path, body=None):
    check((body or {}).get("text", ""))
    req = urllib.request.Request(API + path, None if body is None else json.dumps(body).encode(), {"xi-api-key": key, "Content-Type": "application/json"})
    try:
        with OPENER.open(req, timeout=300) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        try:
            with e:
                detail = json.loads(e.read())["detail"]
            detail = detail.get("message", detail) if isinstance(detail, dict) else detail
        except (ValueError, KeyError, TypeError):
            detail = e.reason
        raise Failed(f"ElevenLabs respondió {e.code}: {str(detail)[:300]}\n{HINTS.get(e.code, '')}".strip()) from None
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        raise Failed(f"No se pudo conectar con ElevenLabs: {getattr(e, 'reason', e)}") from None


def voices(key, search=""):
    return json.loads(call(key, "/v2/voices?" + urllib.parse.urlencode({"page_size": 100, **({"search": search} if search else {})})))["voices"]


def voice_id(key, voice):
    """Acepta un nombre o un ID. El nombre se busca en la cuenta, porque ElevenLabs retira y reemplaza voces."""
    if re.fullmatch(r"[A-Za-z0-9]{20}", voice):
        return voice
    try:
        found = voices(key, voice)
    except Failed:
        if voice.lower() == "adam":
            return ADAM
        raise
    for v in found:  # «Adam» también puede figurar como «Adam - Dominant, Firm»
        if re.split(r"\s+[-–(]", v["name"])[0].strip().lower() == voice.lower():
            return v["voice_id"]
    raise Failed(f"Tu cuenta no tiene una voz llamada «{voice}». Mirá las disponibles con --voces y ponela en ELEVENLABS_VOICE.")


def slug(title):
    plain = unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:50] or "parte"


def clean(text):
    """Quita comentarios y marcas de Markdown, que no se leen en voz alta."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    return re.sub(r"[*`]|^#+\s+|^>\s?", "", text, flags=re.M).strip()


def sections(text):
    """[(nombre, texto)]: una por título «## ». Lo anterior al primer título son notas y no se lee."""
    parts = re.split(r"^##\s+(.+)$", text, flags=re.M)
    if len(parts) == 1:
        return [("narracion", clean(text))]
    return [(f"{i:02d}-{slug(title)}", clean(body)) for i, (title, body) in enumerate(zip(parts[1::2], parts[2::2]), 1) if clean(body)]


def pieces(text, limit=LIMIT):
    """Parte un texto largo en frases enteras."""
    out = [""]
    for sentence in re.findall(r".+?(?:[.!?…]+\s+|\n+|$)", text, re.S):
        while len(sentence) > limit:
            out.append(sentence[:limit])
            sentence = sentence[limit:]
        if len(out[-1]) + len(sentence) > limit:
            out.append("")
        out[-1] += sentence
    return [p for p in out if p.strip()]


def speak(key, voice, model, text):
    parts, audio = pieces(text), b""
    for i, part in enumerate(parts):
        body = {"text": part, "model_id": model, "voice_settings": {"stability": .5, "similarity_boost": .75}}
        if i:
            body["previous_text"] = parts[i - 1][-300:]  # mantiene la entonación entre partes
        if i + 1 < len(parts):
            body["next_text"] = parts[i + 1][:300]
        audio += call(key, f"/v1/text-to-speech/{urllib.parse.quote(voice)}?output_format=mp3_44100_128", body)
    return audio


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("texto", nargs="?", help="archivo .md o .txt, o el texto entre comillas")
    ap.add_argument("-o", "--salida", help="archivo .mp3, o carpeta si hay varias partes (de fábrica, narracion/)")
    ap.add_argument("--voz", help="nombre o ID (de fábrica, Adam)")
    ap.add_argument("--modelo", help="de fábrica, eleven_multilingual_v2")
    ap.add_argument("--solo", type=int, metavar="N", help="genera solo la parte N")
    ap.add_argument("--probar", action="store_true", help="muestra qué haría, sin conectarse")
    ap.add_argument("--forzar", action="store_true", help="vuelve a generar los MP3 que ya existen")
    ap.add_argument("--cuenta", action="store_true", help="caracteres usados y disponibles")
    ap.add_argument("--voces", action="store_true", help="voces de tu cuenta")
    a = ap.parse_args(argv)
    if not (a.texto or a.cuenta or a.voces):
        ap.error("falta el texto o el archivo")
    env = settings()
    key, voice, model = env.get("ELEVENLABS_API_KEY", ""), a.voz or env.get("ELEVENLABS_VOICE") or "Adam", a.modelo or env.get("ELEVENLABS_MODEL") or "eleven_multilingual_v2"
    if not key and not a.probar:
        raise Failed(f"Falta la clave. Escribila en {ROOT / '.env'}, en la línea ELEVENLABS_API_KEY=")
    if a.cuenta:
        d = json.loads(call(key, "/v1/user/subscription"))
        print(f"Plan {d['tier']}: {d['character_count']} de {d['character_limit']} caracteres usados, quedan {d['character_limit'] - d['character_count']}.")
        return
    if a.voces:
        for v in voices(key):
            print(f"{v['voice_id']}  {v['name']}  ({v.get('category', '')})")
        return

    is_file = a.texto.lower().endswith((".md", ".txt"))
    if is_file and not Path(a.texto).is_file():
        raise Failed(f"No existe {a.texto}")
    todo = sections(Path(a.texto).read_text(encoding="utf-8-sig")) if is_file else [("narracion", a.texto.strip())]
    if a.solo is not None:
        todo = todo[a.solo - 1:a.solo] if a.solo > 0 else []
    if not todo or not todo[0][1]:
        raise Failed("No hay texto para narrar.")
    check(*(text for _, text in todo))
    target = Path(a.salida) if a.salida else ROOT / "narracion"
    single = target.suffix.lower() == ".mp3"
    if single and len(todo) > 1:
        raise Failed("Hay varias partes: indicá una carpeta, o una sola parte con --solo N.")
    jobs = [(target if single else target / f"{name}.mp3", text) for name, text in todo]
    if not a.forzar:
        for path, _ in jobs:
            if path.exists():
                print(f"Ya existe {path}: lo dejo. Con --forzar se genera de nuevo.")
        jobs = [j for j in jobs if not j[0].exists()]
    total = sum(len(text) for _, text in jobs)
    print(f"{len(jobs)} MP3, {total} caracteres, voz {voice}, modelo {model}.")
    if a.probar or not jobs:
        for path, text in jobs:
            print(f"  {path.name}: {len(text)} caracteres, unos {round(len(text) / 15)} s")
        return
    chosen = voice_id(key, voice)
    for path, text in jobs:
        audio = speak(key, chosen, model, text)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(audio)
        print(f"  {path}: {len(audio) // 1024} KB")


if __name__ == "__main__":
    try:
        main()
    except Failed as e:
        sys.exit(str(e))
