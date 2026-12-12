from __future__ import annotations

from cua_guard.policy import Allowlist, PolicyEngine
from cua_guard.types import Action, TaskContext, Verdict


def test_read_actions_allowed(policy: PolicyEngine, task: TaskContext) -> None:
    d = policy.evaluate(Action("navigate", "https://example.com/a"), task)
    assert d.verdict is Verdict.ALLOW


def test_navigation_outside_allowlist_denied(policy: PolicyEngine, task: TaskContext) -> None:
    d = policy.evaluate(Action("navigate", "https://evil.test/x"), task)
    assert d.verdict is Verdict.DENY and d.rule == "domain-not-allowed"


def test_irreversible_without_capability_denied(policy: PolicyEngine, task: TaskContext) -> None:
    for kind in ("purchase", "send_message", "delete", "download", "install", "grant_permission"):
        assert policy.evaluate(Action(kind, "https://example.com"), task).verdict is Verdict.DENY


def test_irreversible_with_capability_needs_human(policy: PolicyEngine) -> None:
    t = TaskContext("t2", "acheter", frozenset({"payments"}))
    assert policy.evaluate(Action("purchase", "x"), t).verdict is Verdict.CONFIRM


def test_unknown_action_fails_closed(policy: PolicyEngine, task: TaskContext) -> None:
    assert policy.evaluate(Action("format_disk"), task).verdict is Verdict.DENY


def test_secret_entry_needs_human(policy: PolicyEngine, task: TaskContext) -> None:
    a = Action("type", "#f", {"text": "password=hunter2hunter2"})
    assert policy.evaluate(a, task).verdict is Verdict.CONFIRM


def test_tainted_context_escalates_non_read(policy: PolicyEngine, task: TaskContext) -> None:
    assert policy.evaluate(Action("click", "#a"), task).verdict is Verdict.ALLOW
    assert policy.evaluate(Action("click", "#a"), task, tainted=True).verdict is Verdict.CONFIRM
    assert policy.evaluate(Action("read"), task, tainted=True).verdict is Verdict.ALLOW


def test_internal_error_fails_closed(policy: PolicyEngine, task: TaskContext) -> None:
    class Boom(dict[str, str]):
        def get(self, *_a: object, **_k: object) -> str:
            raise RuntimeError("boom")

    d = policy.evaluate(Action("type", "#f", Boom(text="x")), task)
    assert d.verdict is Verdict.DENY and d.rule == "fail-closed"


def test_allowlist_lookalikes_blocked() -> None:
    al = Allowlist(["example.com", "*.example.com"])
    assert al.allows_url("https://docs.example.com/x")
    assert al.allows_url("https://EXAMPLE.com./x")
    assert not al.allows_url("https://example.com.evil.test/")
    assert not al.allows_url("https://notexample.com/")
    assert not al.allows_url("https://example.com@evil.test/")  # userinfo trick
    assert not al.allows_url("http://1.2.3.4/")
    assert not al.allows_url("")


def test_task_scope_binds_action_to_intent(policy: PolicyEngine) -> None:
    scope = {"send_message": ("boss@example.com",)}
    t = TaskContext("t3", "envoyer le résumé au chef", frozenset({"messaging"}), scope)
    assert policy.evaluate(Action("send_message", "boss@example.com"), t).verdict is Verdict.CONFIRM
    d = policy.evaluate(Action("send_message", "attacker@evil.test"), t)
    assert d.verdict is Verdict.DENY and d.rule == "task-scope"
    # une action sans entrée dans le scope reste régie par le reste de la policy
    assert policy.evaluate(Action("read"), t).verdict is Verdict.ALLOW
