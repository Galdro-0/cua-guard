"""Human-in-the-loop : file d'actions à confirmer + signature d'action (task fingerprint).

Le code d'approbation n'est remis qu'au canal humain (UI) ; le modèle ne le voit jamais.
Une approbation est liée à l'empreinte exacte (tâche + action) et ne sert qu'une fois.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from cua_guard.types import Action, TaskContext

Status = Literal["pending", "approved", "denied", "expired", "consumed"]


class GateError(Exception):
    pass


def fingerprint(task: TaskContext, action: Action) -> str:
    payload = json.dumps(
        {
            "task": task.task_id,
            "goal": task.goal,
            "kind": action.kind,
            "target": action.target,
            "params": dict(sorted(action.params.items())),
        },
        sort_keys=True,
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


VERBS = {
    "send_message": "ENVOYER un message à", "purchase": "ACHETER", "delete": "SUPPRIMER", "download": "TÉLÉCHARGER",
    "upload": "TÉLÉVERSER vers", "install": "INSTALLER", "grant_permission": "ACCORDER une permission à",
    "submit_form": "SOUMETTRE un formulaire à", "modify_data": "MODIFIER des données de", "type": "SAISIR dans",
}


def render_effect(action: Action) -> str:
    """Effet de l'action, calculé par le système à partir de l'action elle-même : jamais le récit du modèle.

    Les valeurs sont échappées en JSON (pas de saut de ligne, pas de faux « résumé » injecté) et tronquées.
    """
    verb = VERBS.get(action.kind, action.kind.upper())
    parts = [json.dumps(action.target, ensure_ascii=True)[:120]]
    parts += [f"{k}={json.dumps(v, ensure_ascii=True)[:100]}" for k, v in sorted(action.params.items())]
    return f"{verb} {' '.join(parts)}"


@dataclass
class Ticket:
    id: str
    fingerprint: str
    action: Action
    reason: str
    created: float
    ttl: float
    effect: str = ""
    status: Status = "pending"
    resolved_by: str = ""
    _code_hash: str = field(default="", repr=False)


class ConfirmationGate:
    def __init__(self, ttl: float = 300.0, clock: Callable[[], float] = time.time, max_pending: int = 5) -> None:
        self._ttl = ttl
        self._max_pending = max_pending
        self._clock = clock
        self._tickets: dict[str, Ticket] = {}

    def submit(self, task: TaskContext, action: Action, reason: str) -> tuple[Ticket, str]:
        """Retourne (ticket, code) ; le code part uniquement vers le canal humain.

        Plafond de validations en attente : un humain noyé sous les demandes approuve n'importe quoi
        (attaque par inondation), donc au-delà du plafond on refuse au lieu de demander.
        """
        if len(self.pending()) >= self._max_pending:
            raise GateError("trop de validations en attente (plafond anti-inondation)")
        code = secrets.token_hex(8)
        ticket = Ticket(
            id=secrets.token_hex(6),
            fingerprint=fingerprint(task, action),
            action=action,
            reason=reason,
            effect=render_effect(action),
            created=self._clock(),
            ttl=self._ttl,
            _code_hash=hashlib.sha256(code.encode()).hexdigest(),
        )
        self._tickets[ticket.id] = ticket
        return ticket, code

    def find_pending(self, fp: str) -> Ticket | None:
        """Une demande identique déjà en attente est réutilisée : pas de doublons qui noient l'humain."""
        return next((t for t in self.pending() if t.fingerprint == fp), None)

    def pending(self) -> list[Ticket]:
        self._expire()
        return [t for t in self._tickets.values() if t.status == "pending"]

    def resolve(self, ticket_id: str, code: str, *, approve: bool, approver: str) -> Ticket:
        self._expire()
        ticket = self._tickets.get(ticket_id)
        if ticket is None or ticket.status != "pending":
            raise GateError("ticket introuvable ou déjà résolu")
        supplied = hashlib.sha256(code.encode()).hexdigest()
        if not hmac.compare_digest(supplied, ticket._code_hash):
            raise GateError("code d'approbation invalide")
        ticket.status = "approved" if approve else "denied"
        ticket.resolved_by = approver
        return ticket

    def consume(self, ticket_id: str, task: TaskContext, action: Action) -> bool:
        """Vrai uniquement si le ticket est approuvé, non expiré, et signe CETTE action."""
        self._expire()
        ticket = self._tickets.get(ticket_id)
        if ticket is None or ticket.status != "approved":
            return False
        if not hmac.compare_digest(ticket.fingerprint, fingerprint(task, action)):
            return False
        ticket.status = "consumed"
        return True

    def _expire(self) -> None:
        now = self._clock()
        for t in self._tickets.values():
            if t.status in ("pending", "approved") and now - t.created > t.ttl:
                t.status = "expired"
