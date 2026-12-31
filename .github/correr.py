"""Corre una orden y, si falla, deja a la vista en GitHub qué pasó, sin tener que abrir el registro."""
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
r = subprocess.run([sys.executable, *sys.argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
text = r.stdout.decode("utf-8", "replace").replace("\r", "")
print(text)
if r.returncode:
    text = text[max(0, text.find("=" * 60)):][:12000]
    print("::error title=" + sys.argv[-1] + "::" + text.replace("%", "%25").replace("\n", "%0A"))
sys.exit(r.returncode)
