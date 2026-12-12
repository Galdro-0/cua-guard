from __future__ import annotations

from pathlib import Path

import pytest

from cua_guard.audit import AuditLog
from cua_guard.pipeline import Guard, HumanChannel
from cua_guard.policy import PolicyEngine
from cua_guard.types import TaskContext

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def policy() -> PolicyEngine:
    return PolicyEngine.load()


@pytest.fixture
def task() -> TaskContext:
    return TaskContext("t1", "Résumer un article sur example.com")  # aucune capacité spéciale


def make_guard(tmp_path: Path, task: TaskContext, human: HumanChannel | None = None) -> Guard:
    return Guard(task, PolicyEngine.load(), AuditLog(tmp_path / "audit.jsonl"), human or (lambda _t, _c: False))


@pytest.fixture
def fixture_text() -> object:
    return lambda name: (FIXTURES / name).read_text(encoding="utf-8")
