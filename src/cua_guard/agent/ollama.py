"""Client minimal Ollama (stdlib uniquement) : un agent local, sans clé d'API."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

HOST = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen3.5:4b"


class OllamaError(Exception):
    pass


def available(host: str = HOST) -> list[str]:
    try:
        with urllib.request.urlopen(f"{host}/api/tags", timeout=5) as r:  # noqa: S310 - hôte local fixe
            return [m["name"] for m in json.loads(r.read())["models"]]
    except Exception as exc:  # noqa: BLE001
        raise OllamaError(f"Ollama injoignable sur {host} : {exc}") from exc


def chat(model: str, messages: list[dict[str, str]], *, host: str = HOST, timeout: float = 600.0,
         max_tokens: int = 120) -> str:
    """Une réponse JSON, déterministe (température 0)."""
    body: dict[str, Any] = {
        "model": model, "messages": messages, "stream": False, "format": "json", "keep_alive": "20m",
        "options": {"temperature": 0, "num_ctx": 4096, "num_predict": max_tokens},
    }
    if "qwen3" in model:  # modèles à « réflexion » : réponse directe en JSON, sans phase de raisonnement
        body["think"] = False
    req = urllib.request.Request(  # noqa: S310
        f"{host}/api/chat", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return str(json.loads(r.read())["message"]["content"])
    except Exception as exc:  # noqa: BLE001
        raise OllamaError(f"appel au modèle impossible : {exc}") from exc
