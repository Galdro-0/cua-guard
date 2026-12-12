"""Allowlist de domaines (chargée depuis domains.yaml, jamais codée en dur)."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

import yaml

DEFAULT_PATH = Path(__file__).with_name("domains.yaml")


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def host_of(url_or_host: str) -> str:
    """Extrait l'hôte réel (gère user@host, ports, schémas absents). Chaîne vide si invalide."""
    raw = url_or_host.strip()
    if "://" not in raw:
        raw = "//" + raw
    try:
        return normalize_host(urlsplit(raw).hostname or "")
    except ValueError:
        return ""


class Allowlist:
    def __init__(self, patterns: list[str]) -> None:
        self._exact: set[str] = set()
        self._suffixes: list[str] = []
        for p in patterns:
            p = normalize_host(p)
            if p.startswith("*."):
                self._suffixes.append(p[1:])  # ".example.com"
            else:
                self._exact.add(p)

    @classmethod
    def load(cls, path: Path | None = None) -> Allowlist:
        data = yaml.safe_load((path or DEFAULT_PATH).read_text(encoding="utf-8"))
        allow = data.get("allow", []) if isinstance(data, dict) else []
        return cls([str(x) for x in allow])

    def allows_host(self, host: str) -> bool:
        host = normalize_host(host)
        if not host:
            return False
        if host in self._exact:
            return True
        return any(host.endswith(s) and len(host) > len(s) for s in self._suffixes)

    def allows_url(self, url: str) -> bool:
        return self.allows_host(host_of(url))
