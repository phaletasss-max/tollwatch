"""Integridad de puntos de arranque automático y archivos sensibles (idea equivalente al FIM de un SIEM)."""
import glob
import hashlib
import os
import sys
from pathlib import Path

from .base import Collector

HOME_UNIX = [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".ssh/authorized_keys", ".ssh/config", ".gitconfig",
             ".config/autostart/*", ".config/systemd/user/*.service", ".config/systemd/user/*.timer", ".config/fish/config.fish",
             ".pam_environment", "Library/LaunchAgents/*.plist"]
SYSTEM_UNIX = ["/etc/passwd", "/etc/group", "/etc/hosts", "/etc/crontab", "/etc/cron.d/*", "/etc/ld.so.preload", "/etc/profile.d/*",
               "/etc/systemd/system/*.service", "/etc/ssh/sshd_config", "/Library/LaunchAgents/*.plist", "/Library/LaunchDaemons/*.plist"]


def digest(path):
    """Hash del contenido; None si no se puede leer. Los archivos grandes se identifican por tamaño y fecha."""
    try:
        st = os.stat(path)
        if not os.path.isfile(path):
            return None
        if st.st_size > 5_000_000:
            return f"{st.st_size}:{st.st_mtime_ns}"
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


class FileCollector(Collector):
    def __init__(self, tracker, store, patterns, group):
        super().__init__(f"Archivos {tracker.src}", 15)
        self.tracker, self.store, self.patterns, self.group = tracker, store, patterns, group

    def tick(self):
        found = {}
        for pattern in self.patterns:
            for path in glob.glob(str(pattern)):
                value = digest(path)
                if value:
                    found[path] = value
        for action, path, value in self.store.diff_baseline(self.group, found):
            if action != "existente":
                self.tracker.detector.event({**self.tracker.base("file_event"), "TargetFilename": path, "Action": action,
                                             "Hashes": f"SHA256={value}" if len(value) == 64 else ""})


def unix_patterns(extra):
    home = Path.home()
    return [home / p for p in HOME_UNIX] + SYSTEM_UNIX + [os.path.expanduser(p) for p in extra]


def windows_patterns(profile, appdata, programdata, documents, extra):
    startup = "Microsoft/Windows/Start Menu/Programs/Startup/*"
    drive = profile.anchor if os.name == "nt" else "/".join(profile.parts[:3]).replace("//", "/")
    out = [appdata / startup, programdata / "Microsoft/Windows/Start Menu/Programs/StartUp/*", profile / ".ssh/authorized_keys",
           profile / ".ssh/config", profile / ".gitconfig", documents / "WindowsPowerShell/*profile.ps1", documents / "PowerShell/*profile.ps1",
           Path(drive) / "Windows/System32/drivers/etc/hosts"]
    return out + ([os.path.expanduser(p) for p in extra] if sys.platform == "win32" else [])


def registry_events(store, items):
    for action, key, value in store.diff_baseline("registro", items):
        yield {"TargetObject": key, "Details": value, "Action": action}
