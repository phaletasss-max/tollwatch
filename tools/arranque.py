"""Abre TollWatch entero con datos aparte, espera a que todas sus fuentes funcionen y corre el simulacro. Lo usa GitHub en cada cambio.

No toca un TollWatch que ya esté abierto: usa otros puertos y una carpeta temporal.  python3 tools/arranque.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 8915


def state():
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{PORT}/api/state", timeout=10) as r:
        return json.load(r)


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) else tempfile.TemporaryDirectory() as data:
        Path(data, "config.json").write_text(json.dumps({"web_port": PORT, "road_port": 0, "reverse_dns": False}), "utf-8")
        log = Path(data, "salida.txt")
        with log.open("wb") as out:
            soc = subprocess.Popen([sys.executable, "-m", "soc_l1", "--sin-proxy", "--sin-avisos"], cwd=ROOT, env={**os.environ, "SOC_DATA": data}, stdout=out, stderr=out)
            try:
                sources, end = [], time.time() + 120
                while time.time() < end and soc.poll() is None and not (sources and all(s["ok"] for s in sources)):
                    time.sleep(3)
                    try:
                        sources = state()["status"]["sources"]
                    except OSError:
                        continue
                for s in sources:
                    print(f"{'✓' if s['ok'] else '✗'} {s['name']}: {s['msg']}")
                failed = not sources or not all(s["ok"] for s in sources)
                if not failed and os.name != "nt":  # el simulacro es para Linux y macOS
                    time.sleep(5)
                    failed = subprocess.run([sys.executable, str(ROOT / "tools/simulacro.py")], env={**os.environ, "SOC_URL": f"http://127.0.0.1:{PORT}", "PYTHONUNBUFFERED": "1"}).returncode
                    print("Conexiones vistas:", len(state()["flows"]), flush=True)
            finally:
                soc.terminate()
                try:
                    soc.wait(20)
                except subprocess.TimeoutExpired:
                    soc.kill()
                    soc.wait()
        if failed:
            print(log.read_text("utf-8", "replace")[-3000:])
        return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
