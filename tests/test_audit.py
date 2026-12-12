from __future__ import annotations

from pathlib import Path

import pytest

from cua_guard.audit import AuditError, AuditLog, verify_chain


def test_chain_and_redaction(tmp_path: Path) -> None:
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    log.append({"msg": "login password=SuperSecret99 ok", "token": "abc"})
    log.append({"msg": "second"})
    entries = verify_chain(p)
    assert len(entries) == 2
    raw = p.read_text()
    assert "SuperSecret99" not in raw and '"abc"' not in raw


def test_tamper_detected(tmp_path: Path) -> None:
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    log.append({"n": 1})
    log.append({"n": 2})
    p.write_text(p.read_text().replace('"n": 1', '"n": 9'))
    with pytest.raises(AuditError):
        verify_chain(p)
    with pytest.raises(AuditError):
        AuditLog(p)  # refuse de reprendre un journal altéré


def test_resume_continues_chain(tmp_path: Path) -> None:
    p = tmp_path / "a.jsonl"
    AuditLog(p).append({"n": 1})
    AuditLog(p).append({"n": 2})
    assert [e["seq"] for e in verify_chain(p)] == [0, 1]


def test_write_failure_fails_closed(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    log._path = tmp_path  # un dossier : l'écriture échoue
    with pytest.raises(AuditError):
        log.append({"n": 1})
