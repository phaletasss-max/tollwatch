"""Voz del corto con el tiempo de cada palabra: deja voz.mp3 y voz.json en la carpeta indicada.

  python3 tools/corto/voz.py CARPETA "Texto" [segundos]

Si ya existe con el mismo texto no vuelve a gastar. Con segundos, la acelera lo justo para que entre (hasta 25 %)."""
import array
import base64
import json
import math
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import narrar  # noqa: E402

FPS = 30


def words(alignment, tempo):
    """[[palabra, inicio, fin]] a partir de los tiempos de cada letra."""
    out, current = [], None
    for ch, start, end in zip(alignment["characters"], alignment["character_start_times_seconds"], alignment["character_end_times_seconds"]):
        if ch.isspace():
            current = None
        elif current is None:
            current = [ch, start / tempo, end / tempo]
            out.append(current)
        else:
            current[0] += ch
            current[2] = end / tempo
    return out


def main(folder, text, limit=None):
    narrar.check(text)
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    raw = folder / "original.json"
    data = json.loads(raw.read_text(encoding="utf-8")) if raw.exists() else {}
    if data.get("text") != text:
        env = narrar.settings()
        voice = narrar.voice_id(env.get("ELEVENLABS_API_KEY", ""), env.get("ELEVENLABS_VOICE") or "Adam")
        body = {"text": text, "model_id": env.get("ELEVENLABS_MODEL") or "eleven_multilingual_v2", "voice_settings": {"stability": .35, "similarity_boost": .75, "style": .3, "speed": 1.1}}
        data = {"text": text, **json.loads(narrar.call(env["ELEVENLABS_API_KEY"], f"/v1/text-to-speech/{voice}/with-timestamps?output_format=mp3_44100_128", body))}
        raw.write_text(json.dumps(data), encoding="utf-8")
    (folder / "original.mp3").write_bytes(base64.b64decode(data["audio_base64"]))
    length = data["alignment"]["character_end_times_seconds"][-1]
    tempo = max(1, min(1.25, length / float(limit))) if limit else 1
    ff = ["ffmpeg", "-v", "error", "-y", "-i", str(folder / "original.mp3"), "-filter:a", f"atempo={tempo:.4f}"]
    subprocess.run([*ff, "-b:a", "160k", str(folder / "voz.mp3")], check=True)
    pcm = array.array("h", subprocess.run([*ff, "-ac", "1", "-ar", "24000", "-f", "s16le", "-"], check=True, capture_output=True).stdout)
    step = 24000 // FPS
    level = [math.sqrt(sum(x * x for x in pcm[i:i + step]) / step) for i in range(0, len(pcm), step)]
    top = max(level) or 1
    (folder / "voz.json").write_text(json.dumps({"words": words(data["alignment"], tempo), "mouth": [round(min(1, x / top * 1.6), 2) for x in level]}, ensure_ascii=False), encoding="utf-8")
    print(f"{length:.2f} s, acelerada ×{tempo:.2f}: {length / tempo:.2f} s")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except narrar.Failed as e:
        sys.exit(str(e))
