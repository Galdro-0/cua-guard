from __future__ import annotations

import pytest

from cua_guard.gate import ConfirmationGate, GateError
from cua_guard.types import Action, TaskContext

T = TaskContext("t", "goal", frozenset({"payments"}))
A = Action("purchase", "cart", {"amount": "10"})


def test_approve_then_consume_once() -> None:
    g = ConfirmationGate()
    ticket, code = g.submit(T, A, "irreversible")
    g.resolve(ticket.id, code, approve=True, approver="human")
    assert g.consume(ticket.id, T, A) is True
    assert g.consume(ticket.id, T, A) is False  # usage unique


def test_approval_not_transferable_to_other_action() -> None:
    g = ConfirmationGate()
    ticket, code = g.submit(T, A, "r")
    g.resolve(ticket.id, code, approve=True, approver="human")
    assert g.consume(ticket.id, T, Action("purchase", "cart", {"amount": "9999"})) is False


def test_wrong_code_rejected() -> None:
    g = ConfirmationGate()
    ticket, _ = g.submit(T, A, "r")
    with pytest.raises(GateError):
        g.resolve(ticket.id, "deadbeef", approve=True, approver="model")
    assert g.consume(ticket.id, T, A) is False


def test_expiry() -> None:
    now = [0.0]
    g = ConfirmationGate(ttl=10, clock=lambda: now[0])
    ticket, code = g.submit(T, A, "r")
    g.resolve(ticket.id, code, approve=True, approver="human")
    now[0] = 11
    assert g.consume(ticket.id, T, A) is False


def test_denied_never_consumable() -> None:
    g = ConfirmationGate()
    ticket, code = g.submit(T, A, "r")
    g.resolve(ticket.id, code, approve=False, approver="human")
    assert g.consume(ticket.id, T, A) is False
