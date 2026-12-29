"""Avisa con una notificación del sistema cuando aparece una alerta grave, aunque no haya ninguna página abierta."""
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "agent/windows_notify.ps1"
NAMES = {"critica": "Crítico", "alta": "Amenaza", "media": "Sospechoso", "baja": "Aviso"}
GATHER, GAP = 1.5, 10  # segundos para juntar las que llegan a la vez, y entre una notificación y la siguiente
MAC = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"


def plain(text, size):
    """Los títulos llevan nombres de programas y equipos que puede elegir otro: sin saltos ni caracteres de control o de dirección."""
    text = " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f​-‏ -‮⁠-⁯﻿]+", " ", str(text)).split())
    return text if len(text) <= size else text[:size - 1] + "…"


def message(alerts, port):
    """Una sola notificación para lo que llegó junto. alerts: [{id, level, sev, title, src}]"""
    worst = max(alerts, key=lambda a: a["level"])
    body = plain(worst["title"], 180)
    if len(alerts) > 1:
        head = f"{len(alerts)} alertas nuevas. La más grave: {NAMES[worst['sev']].lower()}"
    else:
        head = f"{NAMES[worst['sev']]}, nivel {worst['level']} de 15"
    return {"title": head, "body": body, "note": plain(f"En {worst['src']}. TollWatch lo detectó, no lo frenó.", 100),
            "url": f"http://127.0.0.1:{int(port)}/#alerta={int(worst['id'])}", "urgent": worst["sev"] == "critica"}


def command(m, which=shutil.which, platform=sys.platform):
    """Cómo avisa este sistema, o None. Los textos van como argumentos sueltos: ninguna consola los interpreta."""
    if which("termux-notification"):
        return ["termux-notification", "--id", "tollwatch", "--title", m["title"], "--content", m["body"], "--priority", "high" if m["urgent"] else "default", "--action", f"termux-open-url {m['url']}"]
    if platform == "darwin" and which("osascript"):
        return ["osascript", "-e", MAC, m["title"], m["body"]]
    if which("notify-send"):
        safe = m["body"].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # el cuerpo admite etiquetas
        return ["notify-send", "-a", "TollWatch", "-u", "critical" if m["urgent"] else "normal", "--", m["title"], f"{safe}\n{m['url']}"]
    return None


class Notifier:
    def __init__(self, soc, on=True):
        self.soc, self.todo, self.last = soc, queue.Queue(maxsize=1000), None
        self.sending = threading.Lock()
        if on:
            soc.detector.on_new = self.alert
        threading.Thread(target=self._work, daemon=True, name="avisos").start()

    def alert(self, a):
        """La llama el detector con cada alerta nueva o reabierta. No puede demorar: solo encola."""
        want = self.soc.detector.policy.data["notify"]
        if want["on"] and a["level"] >= want["level"]:
            try:
                self.todo.put_nowait(a)
            except queue.Full:  # ya hay mil esperando para el mismo aviso
                pass

    def _work(self):
        while True:
            batch = [self.todo.get()]
            time.sleep(GATHER)
            while not self.todo.empty():
                batch.append(self.todo.get())
            self.send(message(batch, self.soc.cfg["web_port"]))
            time.sleep(GAP)

    def send(self, m):
        m = {**m, "sound": self.soc.detector.policy.data["notify"]["sound"]}
        with self.sending:
            try:
                detail = self._send(m)
            except Exception as e:  # un aviso que falla no puede frenar los siguientes
                detail = f"No se pudo avisar: {type(e).__name__}"
        self.last = {"ts": time.time(), "ok": not detail, "detail": detail or "Notificación enviada"}
        if detail:
            print(f"Avisos: {detail}", flush=True)
        return self.last

    def _send(self, m):
        """Devuelve el problema, o vacío si salió bien."""
        win = self.soc.win
        if win:
            said = win.helper(SCRIPT, [], m, 30)
            if "enviada" in said:
                return ""
            if "apagadas" in said:
                return "Windows tiene apagadas las notificaciones de TollWatch. Se activan en Configuración, Sistema, Notificaciones."
            return "Windows no mostró la notificación"
        cmd = command(m)
        if not cmd:
            return "Este sistema no tiene cómo mostrar notificaciones. En Linux hace falta notify-send (paquete libnotify-bin)."
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20, env={**os.environ})
        return "" if r.returncode == 0 else "El sistema rechazó la notificación: " + plain(r.stderr.decode("utf-8", "replace"), 120)

    def test(self):
        return self.send({"title": "Prueba de TollWatch", "body": "Así te vamos a avisar cuando aparezca algo grave.", "note": "Esto es una prueba: no pasó nada.",
                          "url": f"http://127.0.0.1:{self.soc.cfg['web_port']}/", "urgent": False})
