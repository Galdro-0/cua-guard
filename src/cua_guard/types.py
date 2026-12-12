"""Contrats partagés entre les modules de défense (policy, proxy, inspect, gate, audit)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum


class Verdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    CONFIRM = "confirm"


class Risk(StrEnum):
    READ = "read"
    REVERSIBLE = "reversible"
    IRREVERSIBLE = "irreversible"


@dataclass(frozen=True)
class Action:
    """Action proposée par le modèle. Le modèle propose, la policy dispose."""

    kind: str
    target: str = ""
    params: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    rule: str
    reason: str


@dataclass(frozen=True)
class TaskContext:
    """Capacités strictement nécessaires à la tâche (moindre privilège)."""

    task_id: str
    goal: str
    capabilities: frozenset[str] = frozenset()
    # Liaison à l'intention : pour une action, les seules cibles que la tâche autorise (motifs fnmatch).
    # Déterministe et hors modèle : une injection ne peut pas rediriger une action permise vers un autre destinataire.
    scope: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
