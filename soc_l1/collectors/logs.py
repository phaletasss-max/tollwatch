"""Registros de autenticación de Linux (journald o auth.log) y alertas de Suricata (eve.json)."""
import json
import os
import re
import shutil
import subprocess
import time
from datetime import datetime

from .base import Collector

IDENTIFIERS = {"sshd": "sshd", "sshd-session": "sshd", "sudo": "sudo", "su": "su", "useradd": "useradd", "usermod": "useradd",
               "groupadd": "useradd", "passwd": "useradd", "CRON": "cron", "cron": "cron", "crontab": "cron", "pkexec": "pkexec"}
LOG_FILES = ("/var/log/auth.log", "/var/log/secure", "/var/log/messages")
# El usuario lo escribe quien intenta entrar y puede contener «from 1.2.3.4 port 1» o un mensaje entero. Por eso se reconoce cada
# mensaje de principio a fin y vale el último origen, el que agrega sshd. Lo que no se reconoce queda sin origen.
_IP, _END = r"(?P<ip>[0-9a-fA-F:.]{3,45})", r"(?: \[preauth\])?$"
SSH = [re.compile(x, re.S) for x in (
    rf"^(?:Failed|Accepted|Postponed) \S+ for (?:invalid user )?(?P<user>.*) from {_IP}(?: port (?P<port>\d+))?(?: ssh2)?(?P<rest>: .*)?{_END}",
    rf"^(?:Invalid|Illegal) user (?P<user>.*) from {_IP}(?: port (?P<port>\d+))?{_END}",
    rf"^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*) from {_IP} port (?P<port>\d+) ssh2{_END}",
    rf"^(?:error: )?PAM: Authentication failure for (?:illegal user |invalid user )?(?P<user>.*) from {_IP}{_END}",
    rf"^PAM \d+ more authentication failures?; logname=\S* uid=\d+ euid=\d+ tty=\S* ruser=\S* rhost={_IP}(?:\s+user=(?P<user>.*))?$",
    rf"^User (?P<user>.*) from {_IP} not allowed because [^\n]*$",
    rf"^(?:Connection (?:closed|reset) by|Disconnected from) (?:(?:authenticating |invalid )?user (?P<user>.*) )?{_IP} port (?P<port>\d+){_END}",
    rf"^Received disconnect from {_IP} port (?P<port>\d+):.*$",
    rf"^(?:Did not receive identification string from|Unable to negotiate with|Connection from|banner exchange: Connection from) {_IP} port (?P<port>\d+)\b.*$",
    rf"^pam_unix\(sshd:auth\): authentication failure; logname=\S* uid=\d+ euid=\d+ tty=\S* ruser=\S* rhost={_IP}(?:\s+user=(?P<user>.*))?$")]
REPEATED = re.compile(r"^message repeated \d+ times: \[ (.*)\]$", re.S)
KEY = re.compile(r"^: ([\w@.-]+) (SHA256:[\w+/=]+)")
AUTH_LINE = re.compile(r"^(?:\S+\s+\d+\s[\d:]+|\S+)\s+\S+\s+([\w./-]+?)(?:\[\d+\])?:\s(.*)$")


def log_event(identifier, message):
    service = IDENTIFIERS.get(identifier)
    if not service:
        return None
    return {"_services": (service, "auth"), "Provider": identifier, "Message": message[:1500], **ssh_fields(message)}


def ssh_fields(message):
    message = REPEATED.sub(r"\1", message[:2000]).strip()
    m = next((m for m in (rx.match(message) for rx in SSH) if m), None)
    f = m.groupdict() if m else {}
    key = KEY.match(f.get("rest") or "")
    return {"SourceIp": f.get("ip") or "", "User": f.get("user") or "", "SourcePort": f.get("port") or "",
            "KeyFingerprint": key[2] if key else "", "KeyType": key[1] if key else ""}


class Tail:
    """Sigue un archivo que crece, tolerando rotación. Empieza por el final."""

    def __init__(self, path):
        self.path, self.inode, self.pos = path, None, 0

    def lines(self):
        st = os.stat(self.path)
        if self.inode is None:
            self.inode, self.pos = st.st_ino, st.st_size
        elif st.st_ino != self.inode or st.st_size < self.pos:
            self.inode, self.pos = st.st_ino, 0
        with open(self.path, "rb") as f:
            f.seek(self.pos)
            data = f.read(8_000_000)
        end = data.rfind(b"\n") + 1  # una línea a medio escribir se lee en la próxima vuelta
        self.pos += end
        return data[:end].decode("utf-8", "replace").splitlines()


class AuthLogCollector(Collector):
    def __init__(self, tracker, store):
        super().__init__("Registros Linux", 5)
        self.tracker, self.store = tracker, store
        self.file = next((Tail(p) for p in LOG_FILES if os.access(p, os.R_OK)), None)
        self.journal = shutil.which("journalctl")

    @classmethod
    def available(cls):
        return bool(shutil.which("journalctl") or any(os.access(p, os.R_OK) for p in LOG_FILES))

    def tick(self):
        if self.journal:
            self._journal()
        else:
            for line in self.file.lines():
                m = AUTH_LINE.match(line)
                if m:
                    self._emit(m[1], m[2], time.time())

    def _journal(self):
        cursor = self.store.setting("journal")
        cmd = [self.journal, "-o", "json", "--no-pager", "-q", *(x for i in IDENTIFIERS for x in ("-t", i))]
        r = subprocess.run(cmd + (["--after-cursor", cursor] if cursor else ["--since", "-24h"]), capture_output=True, text=True,
                           errors="replace", timeout=60)
        if r.returncode and cursor:  # el diario rotó y el cursor ya no existe
            self.store.set_setting("journal", "")
        for line in r.stdout.splitlines():
            e = json.loads(line)
            cursor = e["__CURSOR"]
            if isinstance(e.get("MESSAGE"), str):
                self._emit(e.get("SYSLOG_IDENTIFIER", ""), e["MESSAGE"], int(e["__REALTIME_TIMESTAMP"]) / 1e6)
        if cursor and r.returncode == 0:
            self.store.set_setting("journal", cursor)

    def _emit(self, identifier, message, ts):
        ev = log_event(identifier, message)
        if ev:
            self.tracker.detector.event({**self.tracker.base("log"), **ev}, ts)


class SuricataCollector(Collector):
    def __init__(self, tracker, path):
        super().__init__("Suricata", 3)
        self.tracker, self.tail = tracker, Tail(path)

    def tick(self):
        for line in self.tail.lines():
            ev = self.parse(line)
            if ev:
                self.tracker.detector.event({**self.tracker.base("suricata"), **ev[0]}, ev[1])

    @staticmethod
    def parse(line):
        try:
            e = json.loads(line)
        except ValueError:
            return None
        if not isinstance(e, dict) or e.get("event_type") != "alert":
            return None
        a = e.get("alert") or {}
        try:
            ts = datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        except (KeyError, ValueError):
            ts = time.time()
        return {"Signature": a.get("signature", ""), "SignatureId": a.get("signature_id", ""), "AlertCategory": a.get("category", ""),
                "AlertSeverity": a.get("severity", ""), "Action": a.get("action", ""), "SourceIp": e.get("src_ip", ""),
                "SourcePort": e.get("src_port", ""), "DestinationIp": e.get("dest_ip", ""), "DestinationPort": e.get("dest_port", ""),
                "Protocol": e.get("proto", ""), "Hostname": (e.get("http") or {}).get("hostname") or (e.get("tls") or {}).get("sni") or ""}, ts
