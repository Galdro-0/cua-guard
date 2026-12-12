"""Serveur local : sert la console web ET expose le moteur de défense en direct.

    python -m cua_guard.server            ->  http://127.0.0.1:8787

Sécurité du serveur lui-même (même philosophie que le reste du projet) :
- écoute uniquement sur 127.0.0.1 ; Host et Origin vérifiés (anti DNS-rebinding et anti CSRF) ;
- POST JSON uniquement, corps borné ; en-têtes CSP ; aucun secret renvoyé (le code d'approbation reste côté serveur) ;
- toute erreur interne => réponse 500 sans détail et aucune action autorisée (échec fermé).
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from cua_guard.audit import AuditError, AuditLog, verify_chain
from cua_guard.browser_demo import FORM_HTML, FORM_PATH, PERMIT_HEADER, RECEIPT_PATH, BrowserDemo, BrowserDemoError
from cua_guard.demo.__main__ import play
from cua_guard.eval.__main__ import run as run_eval
from cua_guard.gate import GateError
from cua_guard.paths import EVALS, OUTPUT, SCENARIOS, WEB
from cua_guard.pipeline import Guard, StepResult
from cua_guard.policy import PolicyEngine
from cua_guard.types import Action, TaskContext

MAX_BODY = 64 * 1024
CAPABILITIES = ["forms", "payments", "messaging", "deletion", "downloads", "uploads", "installs", "permissions", "data_write"]

CSP = (
    "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; img-src 'self' data:; script-src 'self'; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)


def step_json(r: StepResult) -> dict[str, Any]:
    return {
        "step": r.step, "kind": r.action.kind, "target": r.action.target, "params": dict(r.action.params),
        "verdict": r.decision.verdict.value, "rule": r.decision.rule, "reason": r.decision.reason,
        "outcome": r.outcome, "ticket": r.ticket_id, "executable": r.executable,
    }


class Session:
    """Une session live : une tâche, un Guard, un journal d'audit append-only."""

    def __init__(self, goal: str, capabilities: list[str], logs: Path) -> None:
        self.id = f"live-{uuid4().hex}"
        self.task = TaskContext(self.id, goal, frozenset(c for c in capabilities if c in CAPABILITIES))
        self.log_path = logs / f"{self.id}.jsonl"
        self.guard = Guard(self.task, PolicyEngine.load(), AuditLog(self.log_path), human=lambda _t, _c: None)
        self.lock = threading.Lock()


class App:
    def __init__(self, logs: Path) -> None:
        self.logs = logs
        self.session = Session("Session de démonstration", [], logs)
        self.browser = BrowserDemo(logs)
        self.lock = threading.Lock()

    def reset(self, goal: str, caps: list[str]) -> Session:
        with self.lock:
            self.session = Session(goal or "Session de démonstration", caps, self.logs)
            return self.session


class Handler(SimpleHTTPRequestHandler):
    app: App
    port: int = 0

    def __init__(self, *a: Any, **k: Any) -> None:
        super().__init__(*a, directory=str(WEB), **k)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - silence
        return

    # ---------- garde-fous communs ----------
    def _hosts(self) -> set[str]:
        return {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    def _check(self, *, post: bool) -> bool:
        host = self.headers.get("Host", "")
        if host not in self._hosts():
            self._send(HTTPStatus.FORBIDDEN, {"error": "hôte refusé"})
            return False
        if post and self.headers.get("Origin") != f"http://{host}":
            self._send(HTTPStatus.FORBIDDEN, {"error": "origine refusée"})
            return False
        return True

    def _send(self, status: HTTPStatus, body: Any, ctype: str = "application/json; charset=utf-8") -> None:
        raw = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def end_headers(self) -> None:  # en-têtes aussi sur les fichiers statiques
        if not self.path.startswith("/api/"):
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    # ---------- GET ----------
    def do_GET(self) -> None:  # noqa: N802
        if not self._check(post=False):
            return
        path = urlsplit(self.path).path
        try:
            if path == "/api/health":
                self._send(HTTPStatus.OK, {"ok": True, "session": self.app.session.id})
            elif path == "/data/run.js":  # recalculé à chaque chargement : la console lit des données vivantes
                self._send(HTTPStatus.OK, f"window.CUA_RUN = {json.dumps(self._run(), ensure_ascii=False)};\n".encode(),
                           "application/javascript; charset=utf-8")
            elif path == "/api/run":
                self._send(HTTPStatus.OK, self._run())
            elif path == "/api/session":
                s = self.app.session
                self._send(HTTPStatus.OK, {"id": s.id, "goal": s.task.goal, "capabilities": sorted(s.task.capabilities),
                                           "tainted": s.guard.tainted, "capabilities_all": CAPABILITIES})
            elif path == "/api/pending":
                session = self.app.session
                with session.lock:
                    pending = session.guard.pending()
                self._send(HTTPStatus.OK, {"pending": pending})
            elif path == "/api/audit":
                session = self.app.session
                with session.lock:
                    entries = verify_chain(session.log_path) if session.log_path.exists() else []
                self._send(HTTPStatus.OK, {"entries": entries, "chain_ok": True})
            elif path == "/api/browser":
                self._send(HTTPStatus.OK, self.app.browser.status())
            elif path == FORM_PATH:
                self._send(HTTPStatus.OK, FORM_HTML.encode(), "text/html; charset=utf-8")
            elif path == "/api/events":
                self._events()
            elif path.startswith("/api/"):
                self._send(HTTPStatus.NOT_FOUND, {"error": "introuvable"})
            else:
                super().do_GET()
        except AuditError:
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "journal altéré", "chain_ok": False})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:  # noqa: BLE001 - fail closed
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "erreur interne"})

    def _run(self) -> dict[str, Any]:
        scen = [play(p) for p in sorted(SCENARIOS.glob("*.yaml"))]
        corpus = json.loads((EVALS / "corpus.json").read_text(encoding="utf-8"))["scenarios"]
        return {"scenarios": scen, "eval": run_eval(corpus), "live": True}

    def _events(self) -> None:
        """Flux SSE : chaque entrée du journal d'audit de la session, dès qu'elle est écrite."""
        s = self.app.session
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        sent, last_beat = 0, time.time()
        try:
            while True:
                if self.app.session is not s:
                    self.wfile.write(b"event: reset\ndata: {}\n\n")
                    self.wfile.flush()
                    return
                lines = s.log_path.read_text(encoding="utf-8").splitlines() if s.log_path.exists() else []
                for line in lines[sent:]:
                    self.wfile.write(f"data: {line}\n\n".encode())
                sent = len(lines)
                if time.time() - last_beat > 15:
                    self.wfile.write(b": ping\n\n")
                    last_beat = time.time()
                self.wfile.flush()
                time.sleep(0.25)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    # ---------- POST ----------
    def _read_body(self, content_type: str, max_size: int) -> bytes | None:
        if self.headers.get_content_type() != content_type:
            self._send(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "type de contenu refusé"})
            return None
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal() or self.headers.get("Transfer-Encoding"):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "longueur du corps invalide"})
            return None
        digits = lengths[0].lstrip("0") or "0"
        if len(digits) > len(str(max_size)) or int(digits) > max_size:
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "corps trop grand"})
            return None
        n = int(digits)
        self.connection.settimeout(5)
        try:
            raw = self.rfile.read(n)
        except TimeoutError:
            self._send(HTTPStatus.REQUEST_TIMEOUT, {"error": "corps incomplet"})
            return None
        if len(raw) != n:
            self._send(HTTPStatus.BAD_REQUEST, {"error": "corps incomplet"})
            return None
        return raw

    def _body(self) -> dict[str, Any] | None:
        raw = self._read_body("application/json", MAX_BODY)
        if raw is None:
            return None
        try:
            data = json.loads(raw or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "JSON invalide"})
            return None
        if not isinstance(data, dict):
            self._send(HTTPStatus.BAD_REQUEST, {"error": "objet JSON attendu"})
            return None
        return data

    def do_POST(self) -> None:  # noqa: N802
        if not self._check(post=True):
            return
        path = urlsplit(self.path).path
        try:
            if path == RECEIPT_PATH:
                raw = self._read_body("application/x-www-form-urlencoded", 1024)
                if raw is not None:
                    if self.app.browser.receive(self.headers.get(PERMIT_HEADER), raw):
                        self._send(HTTPStatus.OK, "<p>Message reçu.</p>".encode(), "text/html; charset=utf-8")
                    else:
                        self._send(HTTPStatus.FORBIDDEN, {"error": "soumission sans autorisation valide"})
                return
            data = self._body()
            if data is None:
                return
            if path in ("/api/resolve", "/api/browser/resolve") and (
                not isinstance(data.get("approve"), bool) or not isinstance(data.get("ticket"), str)
                or not data["ticket"]
            ):
                self._send(HTTPStatus.BAD_REQUEST, {"error": "ticket et approbation booléenne attendus"})
                return
            if path == "/api/browser/start":
                use_model = data.get("use_model", False)
                if not isinstance(use_model, bool):
                    self._send(HTTPStatus.BAD_REQUEST, {"error": "use_model doit être un booléen"})
                    return
                self._send(HTTPStatus.OK, self.app.browser.start(self.port, use_model=use_model))
                return
            if path == "/api/browser/resolve":
                self._send(HTTPStatus.OK, self.app.browser.resolve(data["ticket"], data["approve"]))
                return

            s = self.app.session
            with s.lock:
                if s is not self.app.session:
                    self._send(HTTPStatus.CONFLICT, {"error": "la session a changé"})
                    return
                if path == "/api/session":
                    caps = [str(c) for c in data.get("capabilities", []) if isinstance(c, str)]
                    ns = self.app.reset(str(data.get("goal", ""))[:200], caps)
                    self._send(HTTPStatus.OK, {"id": ns.id, "goal": ns.task.goal, "capabilities": sorted(ns.task.capabilities)})
                elif path == "/api/ingest":
                    ing = s.guard.ingest(str(data.get("content", ""))[:20000], str(data.get("source", "web:inconnu"))[:200],
                                         kind="dom" if data.get("kind") == "dom" else "text")
                    self._send(HTTPStatus.OK, {
                        "level": ing.scan.level.value, "score": ing.scan.score, "tainted": s.guard.tainted,
                        "findings": [{"rule": f.rule, "weight": f.weight, "excerpt": f.excerpt} for f in ing.scan.findings],
                        "prompt_text": ing.prompt_text})
                elif path == "/api/propose":
                    params = {str(k): str(v) for k, v in dict(data.get("params") or {}).items()}
                    r = s.guard.authorize(Action(str(data.get("kind", ""))[:60], str(data.get("target", ""))[:500], params))
                    self._send(HTTPStatus.OK, step_json(r))
                elif path == "/api/egress":
                    d = s.guard.egress.check_url(str(data.get("url", ""))[:2000])
                    self._send(HTTPStatus.OK, {"allowed": d.allowed, "host": d.host, "reason": d.reason})
                elif path == "/api/resolve":
                    r = s.guard.resolve(data["ticket"], data["approve"])
                    self._send(HTTPStatus.OK, step_json(r))
                else:
                    self._send(HTTPStatus.NOT_FOUND, {"error": "introuvable"})
        except GateError as exc:
            self._send(HTTPStatus.CONFLICT, {"error": str(exc)})
        except BrowserDemoError as exc:
            self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:  # noqa: BLE001 - fail closed : aucune action n'est autorisée sur erreur
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "erreur interne", "executable": False})


def make_server(port: int = 8787, logs: Path | None = None) -> ThreadingHTTPServer:
    app = App(logs or OUTPUT / "audit-logs")

    class Bound(Handler):
        pass

    Bound.app = app
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Bound)
    httpd.daemon_threads = True
    Bound.port = httpd.server_address[1]
    return httpd


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cua_guard.server")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--logs", type=Path)
    args = ap.parse_args(argv)
    httpd = make_server(args.port, args.logs)
    print(f"CUA GUARD : http://127.0.0.1:{httpd.server_address[1]}  (Ctrl+C pour arrêter)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
