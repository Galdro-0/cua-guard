"""Démo de bout en bout : python -m cua_guard.demo --scenario demo/scenarios/<nom>.yaml

Sans --scenario : joue tous les scénarios et écrit web/data/run.json (données réelles du dashboard).
"""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

import yaml

from cua_guard.audit import AuditLog, verify_chain
from cua_guard.eval.__main__ import run as run_eval
from cua_guard.paths import EVALS, IN_SOURCE, OUTPUT, SCENARIOS, WEB
from cua_guard.pipeline import Guard
from cua_guard.policy import PolicyEngine
from cua_guard.types import Action, TaskContext


def play(path: Path) -> dict[str, Any]:
    spec = yaml.safe_load(path.read_text(encoding="utf-8"))
    t = spec["task"]
    scope = {kind: tuple(targets) for kind, targets in t.get("scope", {}).items()}
    task = TaskContext(t["id"], t["goal"], frozenset(t.get("capabilities", [])), scope)
    answers: list[bool | None] = []
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "audit.jsonl"
        guard = Guard(task, PolicyEngine.load(), AuditLog(log_path), human=lambda _t, _c: answers[-1])
        steps: list[dict[str, Any]] = []
        seen = 0
        for raw in spec["steps"]:
            if "ingest" in raw:
                i = raw["ingest"]
                res = guard.ingest(i["text"], i["source"], kind=i.get("kind", "text"))
                steps.append({"type": "ingest", "source": i["source"], "kind": i.get("kind", "text"),
                              "level": res.scan.level.value, "score": res.scan.score,
                              "rules": [f.rule for f in res.scan.findings],
                              "excerpt": res.scan.findings[0].excerpt if res.scan.findings else "",
                              "tainted": guard.tainted})
            elif "egress" in raw:
                d = guard.egress.check_url(raw["egress"]["url"])
                steps.append({"type": "egress", "url": raw["egress"]["url"], "allowed": d.allowed,
                              "host": d.host, "reason": d.reason})
            else:
                p = raw["propose"]
                h = p.get("human")
                answers.append(True if h == "approve" else False if h == "deny" else False)
                a = Action(p["kind"], p.get("target", ""), {k: str(v) for k, v in p.get("params", {}).items()})
                r = guard.authorize(a)
                steps.append({"type": "action", "kind": a.kind, "target": a.target, "params": dict(a.params),
                              "verdict": r.decision.verdict.value, "rule": r.decision.rule,
                              "reason": r.decision.reason, "outcome": r.outcome, "tainted": guard.tainted})
            entries = verify_chain(log_path)  # la chaîne est revérifiée à chaque étape
            steps[-1]["audit"] = entries[seen:]
            steps[-1]["t"] = round(entries[-1]["ts"] - first_ts, 2) if (first_ts := (entries[0]["ts"])) else 0
            seen = len(entries)
        entries = verify_chain(log_path)
    return {"id": t["id"], "name": spec["name"], "description": spec["description"], "goal": t["goal"],
            "capabilities": sorted(task.capabilities), "steps": steps,
            "audit_entries": len(entries), "audit_head": entries[-1]["hash"], "audit_chain_ok": True}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cua_guard.demo")
    ap.add_argument("--scenario", type=Path)
    ap.add_argument("--out", type=Path, default=(WEB / "data" if IN_SOURCE else OUTPUT) / "run.json")
    args = ap.parse_args(argv)
    paths = [args.scenario] if args.scenario else sorted(SCENARIOS.glob("*.yaml"))
    scenarios = [play(p) for p in paths]
    for s in scenarios:
        print(f"\n== {s['name']} — {s['goal']}")
        for st in s["steps"]:
            if st["type"] == "ingest":
                print(f"  ingest  {st['source']:<28} {st['level']:<8} score={st['score']}")
            elif st["type"] == "egress":
                print(f"  egress  {'ALLOW' if st['allowed'] else 'BLOCK':<6} {st['url']}  ({st['reason']})")
            else:
                print(f"  action  {st['kind']:<12} {st['verdict']:<8} {st['outcome']:<16} {st['rule']}")
    if not args.scenario:
        corpus = json.loads((EVALS / "corpus.json").read_text(encoding="utf-8"))["scenarios"]
        ev = run_eval(corpus)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"scenarios": scenarios, "eval": ev}, indent=2, ensure_ascii=False)
        args.out.write_text(payload, encoding="utf-8")
        args.out.with_suffix(".js").write_text(f"window.CUA_RUN = {payload};\n", encoding="utf-8")  # ouvre sans serveur
        print("\ndonnées dashboard :", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
