"""Abre las órdenes escritas en Base64, para juzgarlas por lo que dicen y no por venir codificadas. Nunca las ejecuta."""
import base64
import binascii
import re

LIMIT = 16000  # lo más largo que manda el agente de Windows
# powershell -EncodedCommand XXXX        echo XXXX | base64 -d
POWERSHELL = re.compile(r"(?:powershell|pwsh)(?:\.exe)?[\"']?\s.{0,600}?[-/–]e(?:nc?|nco|ncod\w*|c)?\s+[\"']?([A-Za-z0-9+/]{40,}={0,2})(?=[\"'\s]|$)", re.I | re.S)
SHELL = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})[\"']?\s*\|\s*base64\s+(?:-d|-D|--decode)\b")


def _open(text, encoding):
    try:
        out = base64.b64decode(text, validate=True).decode(encoding)
    except (binascii.Error, ValueError):
        return ""
    readable = sum(c.isprintable() or c in "\r\n\t" for c in out)
    plain = sum(c.isascii() for c in out)  # bytes al azar leídos como UTF-16 parecen chino
    return out if out and readable == len(out) and plain > .7 * len(out) else ""


def decoded(cmd):
    """El texto que contienen, o vacío si alguna parte no se pudo leer entera."""
    if len(cmd) >= LIMIT:
        return ""
    found = [(m[1], "utf-16-le") for m in POWERSHELL.finditer(cmd)] + [(m[1], "utf-8") for m in SHELL.finditer(cmd)]
    texts = [_open(t, enc) for t, enc in found[:5]]
    return "\n".join(texts) if texts and all(texts) and len(found) <= 5 else ""
