"""Mide la detección con ataques escritos por otros: las pruebas de Atomic Red Team (Red Canary, licencia MIT).

NO ejecuta nada: lee las órdenes como texto y les pregunta a las reglas si las habrían detectado.
    git clone --depth 1 https://github.com/redcanaryco/atomic-red-team
    python3 tools/medir.py atomic-red-team/atomics            (resumen)
    python3 tools/medir.py atomic-red-team/atomics --faltan   (además, lo que no se detecta)

Las pruebas se reparten en dos mitades fijas. Para escribir reglas se mira solo la de práctica (--faltan no muestra la otra);
el número que vale es el de control: dice cómo le va con ataques que nadie miró al escribir la regla.

Es una estimación. Una orden real también abre conexiones, crea archivos y lanza otros programas, que acá no se ven;
y al revés, un ataque verdadero puede escribirse de otra forma para esquivar la regla.
"""
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from soc_l1.sigma import RuleSet  # noqa: E402

SYS32 = "C:\\Windows\\System32\\"
PS = SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe"
SHELLS = {"command_prompt": "windows", "powershell": "windows", "sh": "linux", "bash": "linux"}
WORD = re.compile(r'^\s*(?:"([^"]+)"|(\S+))')
CMD = re.compile(r'^(?:\S*\\)?cmd(?:\.exe)?\s+/[crk]\s+"?', re.I)


def fill(text, args):
    """Pone los valores de ejemplo de la prueba."""
    for _ in range(3):
        text = re.sub(r"#\{(\w+)\}", lambda m: str((args.get(m[1]) or {}).get("default", "")), text)
    return text.replace("PathToAtomicsFolder", "C:\\AtomicRedTeam\\atomics")


def process(product, image, cmd, parent):
    return {"_cat": "process_creation", "_product": product, "_src": "x", "_services": (), "Image": image, "ProcessName": re.split(r"[\\/]", image)[-1],
            "CommandLine": cmd[:1000],  # lo que guarda el recolector
            "ParentImage": parent, "ParentName": re.split(r"[\\/]", parent)[-1], "Owner": "usuario"}


def events(shell, text, unix="linux"):
    """Lo que TollWatch vería: el intérprete con su orden, y cada programa que se llama directamente."""
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    if shell == "powershell":
        yield process("windows", PS, f"powershell.exe & {{{text}}}", SYS32 + "cmd.exe")
        host = PS
    elif shell == "command_prompt":
        yield process("windows", SYS32 + "cmd.exe", f'"cmd.exe" /c {" & ".join(lines)}', PS)
        host = SYS32 + "cmd.exe"
    else:
        yield process(unix, f"/bin/{shell}", f"{shell} -c {text}", "/usr/bin/python3")
        host = f"/bin/{shell}"
    for line in lines:
        for part in re.split(r"\s*(?:&&|\|\||;|(?<!\d)&(?!\d)|\|)\s*", line):
            part = CMD.sub("", part)  # lo que de verdad se ejecuta es lo de adentro
            m = WORD.match(part)
            name = m and (m[1] or m[2])
            if not name or not re.fullmatch(r"[\w.:\\/%$~ ()-]+", name):
                continue
            if SHELLS[shell] == "linux":
                yield process(unix, name if name[0] == "/" else "/usr/bin/" + name, part, host)
            elif shell == "command_prompt" or name.lower().endswith(".exe"):
                base = name if "\\" in name else SYS32 + (name if "." in name else name + ".exe")
                yield process("windows", base, part, host)


def main():
    if len(sys.argv) < 2 or not Path(sys.argv[1]).is_dir():
        print(__doc__)
        return 2
    rules = RuleSet(ROOT / "soc_l1/rules")
    total, hits, by, missed = defaultdict(int), defaultdict(int), defaultdict(set), []
    blocked = []
    for path in sorted(Path(sys.argv[1]).glob("T*/T*.yaml")):
        try:
            doc = yaml.safe_load(path.read_text("utf-8"))
        except OSError:  # el antivirus bloquea algunos: contienen ataques conocidos. No hace falta desactivarlo
            blocked.append(path.stem)
            continue
        for t in doc["atomic_tests"]:
            ex = t["executor"]
            shell = ex.get("name")
            if shell not in SHELLS or not ex.get("command"):
                continue  # pasos manuales, nube y contenedores
            if SHELLS[shell] == "linux" and not {"linux", "macos"} & set(t["supported_platforms"]):
                continue
            half = "práctica" if int(t["auto_generated_guid"][:8], 16) % 2 else "control"
            group = SHELLS[shell], "con admin" if ex.get("elevation_required") else "sin admin", half
            total[group] += 1
            seen = {r.key: r.level for ev in events(shell, fill(ex["command"], t.get("input_arguments") or {}), "linux" if "linux" in t["supported_platforms"] else "macos") for r in rules.match(ev) if not r.silent}
            if seen:
                hits[group] += 1
                for k in seen:
                    by[k].add(t["auto_generated_guid"])
            elif group[1:] == ("sin admin", "práctica"):
                missed.append((doc["attack_technique"], group[0], t["name"], fill(ex["command"], t.get("input_arguments") or {})))
    for g in sorted(total):
        print(f"{g[0]:<9}{g[1]:<11}{g[2]:<10}{hits[g]:>4} de {total[g]:<4} {100 * hits[g] / total[g]:.0f} %")
    print("\nReglas que más detectan: " + ", ".join(f"{k} ({len(v)})" for k, v in sorted(by.items(), key=lambda x: -len(x[1]))[:12]))
    if "--faltan" in sys.argv:
        for tech, system, name, cmd in missed:
            print(f"\n{tech} [{system}] {name}\n    " + cmd.strip().replace("\n", "\n    ")[:400])
    return 0


if __name__ == "__main__":
    sys.exit(main())
