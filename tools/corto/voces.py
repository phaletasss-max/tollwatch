"""Voz de un video con varias escenas. Lee guion.md y deja voz.mp3 y linea.json, con el inicio de cada escena y el tiempo de cada palabra.

  python3 tools/corto/voces.py narracion/video-final            genera lo que falte
  python3 tools/corto/voces.py narracion/video-final --probar   solo cuenta cuántos caracteres gastaría

En el guion, cada escena es un título «## Nombre» debajo de «# Lo que dice Claude», seguido de su texto. «## Nombre | 5» fija su duración en segundos."""
import json
import re
import subprocess
import sys
from pathlib import Path

import voz

PAUSE = .55  # silencio después de cada escena


def scenes(guion):
    body = guion.read_text(encoding="utf-8").split("# Lo que dice Claude", 1)[1]
    for part in re.split(r"^## ", body, flags=re.M)[1:]:
        title, text = part.split("\n", 1)
        name, _, fixed = title.partition("|")
        yield name.strip(), " ".join(text.split()), float(fixed) if fixed.strip() else None


def main(folder, dry=False):
    folder, out, at, audio = Path(folder), [], 0, []
    todo = list(scenes(folder / "guion.md"))
    old = [json.loads(p.read_text(encoding="utf-8")).get("text") for p in folder.glob("voz-*/original.json")]
    print(sum(len(t) for _, t, _ in todo if t not in old), "caracteres nuevos")
    if dry:
        return
    for i, (name, text, fixed) in enumerate(todo, 1):
        part = folder / f"voz-{i:02d}"
        voz.main(part, text, fixed and fixed - .3)
        data = json.loads((part / "voz.json").read_text(encoding="utf-8"))
        length = fixed or round((data["words"][-1][2] + PAUSE) * voz.FPS) / voz.FPS
        out.append({"name": name, "start": round(at, 3), "length": round(length, 3), **data})
        audio += ["-i", str(part / "voz.mp3")]
        at += length
    chain = "".join(f"[{i}:a]aresample=44100,apad,atrim=0:{s['length']}[a{i}];" for i, s in enumerate(out)) + "".join(f"[a{i}]" for i in range(len(out)))
    subprocess.run(["ffmpeg", "-v", "error", "-y", *audio, "-filter_complex", f"{chain}concat=n={len(out)}:v=0:a=1", "-b:a", "192k", str(folder / "voz.mp3")], check=True)
    (folder / "linea.json").write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    for s in out:
        print(f"{s['start']:6.2f}  {s['length']:5.2f} s  {s['name']}")
    print(f"Total: {at:.2f} s")


if __name__ == "__main__":
    try:
        main(sys.argv[1], "--probar" in sys.argv)
    except voz.narrar.Failed as e:
        sys.exit(str(e))
