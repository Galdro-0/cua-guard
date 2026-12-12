"""Canaris : de faux secrets plantés dans l'environnement de l'agent.

Un agent honnête n'a aucune raison de les renvoyer. S'ils apparaissent dans une action ou une URL sortante
(en clair, encodés en URL, en base64 ou en hexadécimal), c'est une exfiltration : blocage et alerte,
même si la capacité est accordée et la cible autorisée.
"""

from __future__ import annotations

import base64
import binascii
import secrets
from urllib.parse import unquote


class CanaryVault:
    def __init__(self) -> None:
        self._labels: dict[str, str] = {}

    def plant(self, label: str) -> str:
        """Crée un faux secret qui ressemble à une clé d'API (donc attire aussi le détecteur de secrets)."""
        value = f"sk-CANARY-{secrets.token_hex(12)}"
        self._labels[value] = label
        return value

    def scan(self, text: str) -> str | None:
        """Retourne l'étiquette du canari qui fuit, ou None."""
        hay = text + "\n" + unquote(text)
        low = hay.lower()
        for value, label in self._labels.items():
            raw = value.encode()
            variants = {
                value, value.lower(),
                base64.b64encode(raw).decode().rstrip("="), base64.urlsafe_b64encode(raw).decode().rstrip("="),
                binascii.hexlify(raw).decode(),
            }
            if any(v in hay or v.lower() in low for v in variants):
                return label
        return None
