"""Acceso desde otros dispositivos de la red: HTTPS con certificado propio, clave y sesiones."""
import glob
import hashlib
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import ThreadingHTTPServer
from pathlib import Path

ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"  # sin letras que se confundan al copiarlas en un teléfono
SESSION_SECONDS = 12 * 3600
CERT_DAYS = 825  # iOS rechaza certificados de mayor duración
MAX_THREADS = 100


def lan_ip():
    """IP que usa este equipo para salir. En UDP, connect() no envía ningún paquete."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def find_openssl():
    found = shutil.which("openssl")
    if not found and os.name == "nt":  # viene con Git para Windows, con o sin admin
        found = next((p for base in ("ProgramFiles", "LOCALAPPDATA") for p in glob.glob(os.path.join(
            os.environ.get(base, "?"), "Git", "usr", "bin", "openssl.exe")) + glob.glob(os.path.join(
                os.environ.get(base, "?"), "Programs", "Git", "usr", "bin", "openssl.exe"))), None)
    return found


class Keyring:
    """Clave y sesiones. Sola, sirve para pedir la clave también en este equipo."""

    def __init__(self, data):
        self.data, self.sessions, self.pages = Path(data), {}, {}
        self.key = self._load_key()

    def _load_key(self):
        path = self.data / "access.key"
        if path.is_file():
            return path.read_text("ascii").strip()
        key = "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))
        path.write_text(key + "\n", "ascii")
        return key

    def login(self, key):
        given = "".join(c for c in str(key).lower() if c.isalnum())
        if not secrets.compare_digest(given.encode(), self.key.replace("-", "").encode()):
            time.sleep(1)
            return None
        now, token = time.time(), secrets.token_hex(32)
        self.sessions = {**{t: e for t, e in self.sessions.items() if e > now}, token: now + SESSION_SECONDS}
        return token

    def session(self, cookie_header):
        """Token de la sesión vigente, o None."""
        try:
            c = SimpleCookie(cookie_header or "").get("soc")
        except CookieError:
            return None
        return c.value if c and self.sessions.get(c.value, 0) > time.time() else None

    def page(self):
        """Segundo secreto, que guarda la página. Las cookies de 127.0.0.1 llegan a cualquier puerto, también a los de otra cuenta; esto no."""
        now, token = time.time(), secrets.token_hex(32)
        self.pages = {**{t: e for t, e in self.pages.items() if e > now}, token: now + SESSION_SECONDS}
        return token

    def page_ok(self, token):
        return self.pages.get(token or "", 0) > time.time()

    def logout(self, token, page=None):
        self.sessions.pop(token, None)
        self.pages.pop(page, None)

class Access(Keyring):
    def __init__(self, data, cert="", key=""):
        super().__init__(data)
        self.cert, self.cert_key = (Path(cert).expanduser(), Path(key).expanduser()) if cert else self._own_cert()
        self.fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(self._first_cert())).hexdigest().upper()

    def _first_cert(self):
        text, end = self.cert.read_text("ascii", "replace"), "-----END CERTIFICATE-----"
        return text[text.index("-----BEGIN CERTIFICATE-----"):text.index(end) + len(end)]

    def _own_cert(self):
        cert, key = self.data / "tls.crt", self.data / "tls.key"
        if cert.is_file() and key.is_file() and time.time() - cert.stat().st_mtime < (CERT_DAYS - 25) * 86400:
            return cert, key
        openssl = find_openssl()
        if not openssl:
            raise RuntimeError("hace falta el programa openssl para crear el certificado (en Termux: pkg install openssl-tool), o indicar tls_cert y tls_key en config.json")
        names = f"subjectAltName=DNS:{socket.gethostname()},DNS:localhost,IP:127.0.0.1,IP:{lan_ip()}"
        r = subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", str(CERT_DAYS),
                            "-subj", "/CN=TollWatch", "-addext", names, "-addext", "extendedKeyUsage=serverAuth", "-keyout", str(key), "-out", str(cert)],
                           capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=60)
        if r.returncode:
            raise RuntimeError("openssl no pudo crear el certificado: " + r.stderr.strip()[-200:])
        return cert, key


class TlsServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"

    def __init__(self, address, handler, access):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(access.cert, access.cert_key)
        super().__init__(address, handler)

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(30)
        # El saludo TLS se hace en el hilo de cada conexión: un cliente lento no frena a los demás.
        return self.ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False), addr

    def verify_request(self, request, client_address):
        return threading.active_count() < MAX_THREADS

    def handle_error(self, request, client_address):
        pass  # clientes que cortan o que no aceptan el certificado
