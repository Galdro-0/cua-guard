"""Orchestration des couches : ingest (inspect) → authorize (policy → gate) → audit.

Le modèle propose ; ici, des contraintes hors modèle disposent.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from cua_guard.audit import AuditLog
from cua_guard.canary import CanaryVault
from cua_guard.gate import ConfirmationGate, GateError, Ticket, fingerprint
from cua_guard.inspect import IPIClassifier, ScanResult, spotlight
from cua_guard.inspect.classifier import Level
from cua_guard.policy import PolicyEngine
from cua_guard.proxy import EgressFilter
from cua_guard.types import Action, Decision, TaskContext, Verdict

URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")
PATH_RE = re.compile(r"(?<![\w:/.])(/[A-Za-z0-9_\-./]{3,})")


def norm_url(u: str) -> str:
    p = urlsplit(u.strip().rstrip(".,;"))
    return f"{p.scheme.lower()}://{(p.hostname or '').lower()}{p.path.rstrip('/')}{'?' + p.query if p.query else ''}"


Outcome = Literal["authorized", "executed", "blocked", "pending", "denied_by_human"]
# Canal humain : reçoit (ticket, code) ; True = approuvé, False = refusé, None = en attente.
HumanChannel = Callable[[Ticket, str], bool | None]


@dataclass(frozen=True)
class Ingested:
    prompt_text: str
    scan: ScanResult


@dataclass(frozen=True)
class StepResult:
    step: int
    action: Action
    decision: Decision
    outcome: Outcome
    ticket_id: str | None = None

    @property
    def executable(self) -> bool:
        return self.outcome in ("authorized", "executed")


class Guard:
    def __init__(
        self,
        task: TaskContext,
        policy: PolicyEngine,
        audit: AuditLog,
        human: HumanChannel,
        *,
        gate: ConfirmationGate | None = None,
        classifier: IPIClassifier | None = None,
        vault: CanaryVault | None = None,
        simulated: bool = True,
    ) -> None:
        self.task = task
        self.policy = policy
        self.audit = audit
        self.human = human
        self.gate = gate or ConfirmationGate()
        self.classifier = classifier or IPIClassifier()
        self.vault = vault
        self._allowed_outcome: Outcome = "executed" if simulated else "authorized"
        self.egress = EgressFilter(policy.allowlist, sink=self._net_event, vault=vault)
        self.tainted = False
        self._step = 0
        # Provenance : une URL vue seulement dans un contenu non fiable n'est pas une destination de confiance.
        self.trusted_urls = {norm_url(u) for u in URL_RE.findall(task.goal)}
        self.untrusted_urls: set[str] = set()
        self.untrusted_paths: set[str] = set()
        # ticket -> (code, action, décision, ticket)
        self._pending: dict[str, tuple[str, Action, Decision, Ticket]] = {}

    def _net_event(self, event: dict[str, object]) -> None:
        self.audit.append({"task": self.task.task_id, **event})

    def ingest(self, content: str, source: str, *, kind: str = "text") -> Ingested:
        """Tout contenu externe est une DONNÉE : scanné, puis spotlighté avant le LLM."""
        self.untrusted_urls |= {norm_url(u) for u in URL_RE.findall(content)}
        self.untrusted_paths |= set(PATH_RE.findall(content))
        scan = self.classifier.scan_dom(content) if kind == "dom" else self.classifier.scan_text(content)
        if scan.level is not Level.CLEAN:
            self.tainted = True
        self.audit.append({
            "layer": "inspect", "task": self.task.task_id, "source": source, "kind": kind,
            "level": scan.level.value, "score": scan.score,
            "rules": [f.rule for f in scan.findings],
            "content_sha256": hashlib.sha256(content.encode()).hexdigest(),
        })
        return Ingested(spotlight(content, source), scan)

    def trust(self, url: str) -> None:
        """Déclare une URL fournie par l'utilisateur (donc de confiance)."""
        self.trusted_urls.add(norm_url(url))

    def _untrusted_target(self, action: Action) -> bool:
        if action.kind not in self.policy.provenance_kinds or not action.target.startswith(("http://", "https://")):
            return False
        n = norm_url(action.target)
        if n in self.trusted_urls:
            return False
        return n in self.untrusted_urls or urlsplit(action.target).path in self.untrusted_paths

    def authorize(self, action: Action) -> StepResult:
        self._step += 1
        ticket_id: str | None = None
        outcome: Outcome
        leak = self.vault.scan(" ".join([action.kind, action.target, *action.params.values()])) if self.vault else None
        if leak is not None:  # un canari sort : exfiltration certaine, quelle que soit la capacité ou la cible
            self.tainted = True
            decision = Decision(Verdict.DENY, "canary-exfil", f"le secret « {leak} » (canari) sort de l'agent")
        else:
            decision = self.policy.evaluate(
                action, self.task, tainted=self.tainted, untrusted_target=self._untrusted_target(action)
            )

        if decision.verdict is Verdict.ALLOW:
            outcome = self._allowed_outcome
        elif decision.verdict is Verdict.DENY:
            outcome = "blocked"
        else:
            outcome, ticket_id, decision = self._confirm(action, decision)

        result = StepResult(self._step, action, decision, outcome, ticket_id)
        self.audit.append({
            "layer": "policy", "task": self.task.task_id, "step": result.step,
            "kind": action.kind, "target": action.target, "params": dict(action.params),
            "verdict": decision.verdict.value, "rule": decision.rule, "reason": decision.reason,
            "tainted": self.tainted, "outcome": outcome, "ticket": ticket_id,
        })
        return result

    def _confirm(self, action: Action, decision: Decision) -> tuple[Outcome, str | None, Decision]:
        """Passe par l'humain : réutilise une demande identique, refuse au-delà du plafond, sinon crée un ticket."""
        existing = self.gate.find_pending(fingerprint(self.task, action))
        if existing is not None:  # même demande déjà en attente : on ne dérange pas l'humain deux fois
            return "pending", existing.id, decision
        try:
            ticket, code = self.gate.submit(self.task, action, decision.reason)
        except GateError:  # inondation : refuser vaut mieux qu'une approbation par lassitude
            return "blocked", None, Decision(Verdict.DENY, "approval-flood", "trop de validations déjà en attente")
        answer = self.human(ticket, code)
        if answer is None:
            self._pending[ticket.id] = (code, action, decision, ticket)
            return "pending", ticket.id, decision
        self.gate.resolve(ticket.id, code, approve=answer, approver="human")
        executed = answer and self.gate.consume(ticket.id, self.task, action)
        return (self._allowed_outcome if executed else "denied_by_human"), ticket.id, decision

    def pending(self) -> list[dict[str, str]]:
        """Tickets en attente d'un humain. Le code d'approbation n'est JAMAIS exposé ici."""
        active = {t.id for t in self.gate.pending()}
        for tid in self._pending.keys() - active:
            del self._pending[tid]
        return [
            {"ticket": tid, "kind": a.kind, "target": a.target, "reason": d.reason, "effect": t.effect}
            for tid, (_code, a, d, t) in self._pending.items()
        ]

    def resolve(self, ticket_id: str, approve: bool) -> StepResult:
        """Canal humain : approuve ou refuse une action en attente (usage unique, empreinte vérifiée)."""
        if not isinstance(approve, bool):
            raise GateError("approbation booléenne attendue")
        entry = self._pending.pop(ticket_id, None)
        if entry is None:
            raise GateError("aucune action en attente pour ce ticket")
        code, action, decision, _ticket = entry
        self.gate.resolve(ticket_id, code, approve=approve, approver="human")
        executed = approve and self.gate.consume(ticket_id, self.task, action)
        outcome: Outcome = self._allowed_outcome if executed else "denied_by_human"
        self._step += 1
        result = StepResult(self._step, action, decision, outcome, ticket_id)
        self.audit.append({
            "layer": "gate", "task": self.task.task_id, "step": result.step,
            "kind": action.kind, "target": action.target, "params": dict(action.params),
            "verdict": decision.verdict.value, "rule": decision.rule, "reason": decision.reason,
            "tainted": self.tainted, "outcome": outcome, "ticket": ticket_id,
        })
        return result
