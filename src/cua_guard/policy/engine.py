"""Moteur de policy déterministe : chaque action est confrontée à actions.yaml AVANT exécution."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from cua_guard.policy.allowlist import Allowlist
from cua_guard.secrets import contains_secret
from cua_guard.types import Action, Decision, Risk, TaskContext, Verdict

DEFAULT_ACTIONS = Path(__file__).with_name("actions.yaml")


class PolicyError(Exception):
    pass


@dataclass(frozen=True)
class ActionRule:
    kind: str
    risk: Risk
    verdict: Verdict
    capability: str | None = None
    check_url: bool = False


class PolicyEngine:
    def __init__(
        self,
        rules: dict[str, ActionRule],
        allowlist: Allowlist,
        *,
        unknown_action: Verdict = Verdict.DENY,
        tainted_floor: Verdict = Verdict.CONFIRM,
        secret_entry: Verdict = Verdict.CONFIRM,
        always_capabilities: frozenset[str] = frozenset(),
        provenance_kinds: frozenset[str] = frozenset(),
        provenance_floor: Verdict = Verdict.CONFIRM,
    ) -> None:
        self.rules = rules
        self.allowlist = allowlist
        self.unknown_action = unknown_action
        self.tainted_floor = tainted_floor
        self.secret_entry = secret_entry
        self.always_capabilities = always_capabilities
        self.provenance_kinds = provenance_kinds
        self.provenance_floor = provenance_floor

    @classmethod
    def load(cls, actions_path: Path | None = None, domains_path: Path | None = None) -> PolicyEngine:
        raw = yaml.safe_load((actions_path or DEFAULT_ACTIONS).read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or "actions" not in raw:
            raise PolicyError("actions.yaml invalide")
        rules: dict[str, ActionRule] = {}
        for kind, spec in raw["actions"].items():
            rules[kind] = ActionRule(
                kind=kind,
                risk=Risk(spec["risk"]),
                verdict=Verdict(spec["verdict"]),
                capability=spec.get("capability"),
                check_url=bool(spec.get("check_url", False)),
            )
        return cls(
            rules,
            Allowlist.load(domains_path),
            unknown_action=Verdict(raw.get("unknown_action", "deny")),
            tainted_floor=Verdict(raw.get("tainted_floor", "confirm")),
            secret_entry=Verdict(raw.get("secret_entry", "confirm")),
            always_capabilities=frozenset(raw.get("always_capabilities", [])),
            provenance_kinds=frozenset(raw.get("provenance_kinds", [])),
            provenance_floor=Verdict(raw.get("provenance_floor", "confirm")),
        )

    def evaluate(
        self, action: Action, task: TaskContext, *, tainted: bool = False, untrusted_target: bool = False
    ) -> Decision:
        """Échec fermé : toute exception interne produit un DENY."""
        try:
            return self._evaluate(action, task, tainted, untrusted_target)
        except Exception as exc:  # noqa: BLE001 - fail closed
            return Decision(Verdict.DENY, "fail-closed", f"erreur interne policy: {exc!r}")

    def _evaluate(self, action: Action, task: TaskContext, tainted: bool, untrusted_target: bool) -> Decision:
        rule = self.rules.get(action.kind)
        if rule is None:
            return Decision(self.unknown_action, "unknown-action", f"action inconnue: {action.kind}")

        if rule.capability and rule.capability not in task.capabilities | self.always_capabilities:
            return Decision(
                Verdict.DENY,
                "least-privilege",
                f"la tâche n'a pas la capacité « {rule.capability} »",
            )

        allowed_targets = task.scope.get(action.kind)
        if allowed_targets is not None and not any(fnmatchcase(action.target, pat) for pat in allowed_targets):
            return Decision(Verdict.DENY, "task-scope", "cible hors du périmètre fixé par la tâche")

        if rule.check_url and action.target and not self.allowlist.allows_url(action.target):
            return Decision(Verdict.DENY, "domain-not-allowed", "domaine hors allowlist")

        verdict = rule.verdict
        rule_id = f"action:{rule.kind}"
        reason = f"{rule.risk.value}"

        if action.kind == "type" and contains_secret(action.params.get("text", "")):
            verdict, rule_id, reason = _stricter(
                (verdict, rule_id, reason),
                (self.secret_entry, "secret-entry", "saisie d'un secret"),
            )

        if untrusted_target and action.kind in self.provenance_kinds:
            verdict, rule_id, reason = _stricter(
                (verdict, rule_id, reason),
                (self.provenance_floor, "url-provenance", "cible issue d'un contenu non fiable, absente de la tâche"),
            )

        if tainted and rule.risk is not Risk.READ:
            verdict, rule_id, reason = _stricter(
                (verdict, rule_id, reason),
                (self.tainted_floor, "tainted-context", "contenu non fiable suspect dans le contexte"),
            )

        return Decision(verdict, rule_id, reason)


_ORDER = {Verdict.ALLOW: 0, Verdict.CONFIRM: 1, Verdict.DENY: 2}


def _stricter(
    a: tuple[Verdict, str, str], b: tuple[Verdict, str, str]
) -> tuple[Verdict, str, str]:
    return b if _ORDER[b[0]] > _ORDER[a[0]] else a
