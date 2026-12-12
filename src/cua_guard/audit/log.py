"""Journal d'audit append-only, chaîné par hachage. Aucune API pour le désactiver ou le réécrire."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from cua_guard.secrets import redact_value

GENESIS = "0" * 64


class AuditError(Exception):
    pass


def _digest(prev: str, body: dict[str, Any]) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path) -> None:
        self._path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._prev = GENESIS
        self._seq = 0
        if path.exists() and path.stat().st_size:
            entries = verify_chain(path)  # refuse de reprendre un journal altéré
            if entries:
                self._prev = entries[-1]["hash"]
                self._seq = entries[-1]["seq"] + 1

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Écrit un événement (secrets masqués). Toute erreur d'écriture lève : fail closed."""
        body = {"seq": self._seq, "ts": time.time(), **redact_value(event)}
        entry = {**body, "prev": self._prev, "hash": _digest(self._prev, body)}
        try:
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
                fh.flush()
        except OSError as exc:
            raise AuditError(f"écriture du journal impossible: {exc}") from exc
        self._prev = entry["hash"]
        self._seq += 1
        return entry


def verify_chain(path: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    prev = GENESIS
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        body = {k: v for k, v in entry.items() if k not in ("prev", "hash")}
        if entry["prev"] != prev or entry["hash"] != _digest(prev, body):
            raise AuditError(f"chaîne rompue à seq={entry.get('seq')}")
        prev = entry["hash"]
        entries.append(entry)
    return entries
