"""Qué asistente de IA abrió un programa. Solo sirve para mostrarlo: cualquiera puede ponerle ese nombre a un archivo, así que no calla ninguna alerta."""
import re

# clave -> nombre del programa, o parte de la ruta o del comando cuando corre sobre Node o Python
ASSISTANTS = [(key, re.compile(name, re.I), re.compile(where, re.I)) for key, name, where in (
    ("claude", r"^claude(-code)?$", r"[/\\]claude[/\\]versions[/\\]|@anthropic-ai[/\\]claude"),
    ("openai", r"^(codex|chatgpt)$", r"@openai[/\\]codex"),
    ("gemini", r"^gemini(-cli)?$", r"@google[/\\]gemini-cli|[/\\]bin[/\\]gemini\b"),
    ("copilot", r"^copilot$", r"@github[/\\]copilot"),
    ("cursor", r"^cursor(-agent)?$", r"[/\\]cursor-agent[/\\]"),
    ("opencode", r"^opencode(-cli|-pty)?$", r"[/\\]opencode-ai[/\\]"),
    ("ollama", r"^ollama( app)?$", r"(?!)"),
    ("ia", r"^(aider|windsurf|lm ?studio|goosed?|qwen|kiro|perplexity|jan)$", r"[/\\]bin[/\\](aider|qwen)\b|@qwen-code[/\\]"),
)]
RUNTIME = re.compile(r"^(node|bun|deno|python[\d.]*|pythonw)$", re.I)


def ai_of(p, parent=None):
    """'claude', 'openai'… si es un asistente o lo abrió uno, a cualquier distancia. Vacío si no."""
    name = re.sub(r"\.exe$", "", p["name"], flags=re.I)
    start = p["cmd"][:400] if RUNTIME.match(name) else ""
    return next((key for key, own, where in ASSISTANTS if own.match(name) or where.search(p["path"]) or where.search(start)), "") or (parent or {}).get("ai", "")
