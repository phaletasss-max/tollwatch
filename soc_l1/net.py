"""Utilidades de red: alcance de una IP, indicadores de compromiso y resolución inversa."""
import ipaddress
import re
import socket
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def clean_ip(ip):
    ip = ip.strip("[]").split("%")[0]
    if ip == "*":
        return "0.0.0.0"
    return ip[7:] if ip.lower().startswith("::ffff:") and "." in ip else ip


def scope_of(ip, own=()):
    """loopback | propio | lan | publica"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "lan"
    if addr.is_loopback or addr.is_unspecified:
        return "loopback"
    if ip in own:
        return "propio"
    return "publica" if addr.is_global else "lan"


class Iocs:
    """Listas de IPs, redes CIDR y dominios (.txt, uno por línea)."""

    def __init__(self, *dirs):
        self.ips, self.domains, self.nets = {}, {}, defaultdict(dict)
        for d in dirs:
            for f in sorted(Path(d).glob("*.txt")):
                for line in f.read_text("utf-8", "replace").splitlines():
                    self.add(line, f.stem)

    def add(self, line, source):
        parts = re.split(r"[#;]", line, maxsplit=1)[0].split()
        if not parts:
            return
        value = parts[-1].lower()  # admite formato hosts: "127.0.0.1 dominio"
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            if "." in value:
                self.domains[value.strip(".")] = source
            return
        if net.prefixlen == net.max_prefixlen:
            self.ips[str(net.network_address)] = source
        elif net.prefixlen:
            self.nets[(net.version, net.prefixlen)][int(net.network_address)] = source

    def ip(self, value):
        if value in self.ips:
            return self.ips[value]
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return None
        for (version, plen), table in self.nets.items():
            if version == addr.version:
                shift = addr.max_prefixlen - plen
                hit = table.get(int(addr) >> shift << shift)
                if hit:
                    return hit
        return None

    def domain(self, value):
        labels = (value or "").lower().strip(".").split(".")
        for i in range(len(labels) - 1):
            hit = self.domains.get(".".join(labels[i:]))
            if hit:
                return hit
        return None

    def __len__(self):
        return len(self.ips) + len(self.domains) + sum(map(len, self.nets.values()))


class ReverseDns:
    """Nombre PTR en segundo plano. Lo define el dueño de la IP: sirve de pista, no de prueba."""

    def __init__(self):
        self.cache, self.pool = {}, ThreadPoolExecutor(4, "ptr")

    def get(self, ip):
        if ip not in self.cache:
            if len(self.cache) > 20000:
                self.cache.clear()
            self.cache[ip] = ""
            self.pool.submit(self._resolve, ip)
        return self.cache.get(ip, "")

    def _resolve(self, ip):
        try:
            self.cache[ip] = socket.gethostbyaddr(ip)[0]
        except OSError:
            pass
