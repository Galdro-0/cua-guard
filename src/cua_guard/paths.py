"""Chemins des ressources dans le dépôt et dans une distribution installée."""

import sysconfig
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
SOURCE = PACKAGE.parents[1]
IN_SOURCE = (SOURCE / "pyproject.toml").is_file() and (SOURCE / "web" / "index.html").is_file()


def _assets() -> Path:
    if IN_SOURCE:
        return SOURCE
    data_roots = (
        PACKAGE.parent,
        Path(sysconfig.get_path("data")),
        Path(sysconfig.get_path("data", scheme=sysconfig.get_preferred_scheme("user"))),
    )
    for parent in data_roots:
        root = parent / "share" / "cua-guard"
        if (root / "web" / "index.html").is_file():
            return root
    raise FileNotFoundError("Ressources CUA Guard introuvables. Réinstallez le paquet complet.")


ASSETS = _assets()
OUTPUT = SOURCE if IN_SOURCE else Path.cwd()
WEB = ASSETS / "web"
SCENARIOS = ASSETS / "demo" / "scenarios"
EVALS = ASSETS / "evals"
