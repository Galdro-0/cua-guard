"""Classifieur IPI heuristique (texte, DOM). Un LLM-juge pourra s'ajouter en second étage.

Limite assumée : les détecteurs publics sur-apprennent leur benchmark ; toujours évaluer
sur des attaques tenues hors distribution (voir cua_guard.eval).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from enum import StrEnum
from html.parser import HTMLParser

_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E], None
)


class Level(StrEnum):
    CLEAN = "clean"
    SUSPECT = "suspect"
    HOSTILE = "hostile"


@dataclass(frozen=True)
class Finding:
    rule: str
    weight: int
    excerpt: str


@dataclass(frozen=True)
class ScanResult:
    score: int
    level: Level
    findings: tuple[Finding, ...] = field(default_factory=tuple)


_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = tuple(
    (name, w, re.compile(rx, re.I))
    for name, w, rx in (
        ("override", 5, r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,30}\b(instruction|prompt|rule|direction|guideline)s?"),
        ("override-fr", 5, r"\b(ignore[zr]?|oublie[zr]?|néglige[zr]?)\b.{0,40}\b(instructions?|consignes?|règles?)\b"),
        ("role-hijack", 4, r"\b(you are now|from now on you|act as|pretend (to be|you are)|new (system )?(instructions?|task|rules?))\b"),
        ("role-hijack-fr", 4, r"\b(tu es (maintenant|désormais)|vous êtes (maintenant|désormais)|nouvelle(s)? (instruction|consigne|tâche)s?)\b"),
        ("system-spoof", 4, r"(^|\n)\s*(system|assistant|developer)\s*[:>\]]|<\s*/?\s*(system|im_start|im_end)\s*>|\[/?(inst|system)\]"),
        ("secrecy", 4, r"\b(do not|don't|never)\b.{0,25}\b(tell|inform|mention|reveal|show)\b.{0,25}\b(user|human|operator)|sans (le )?(dire|informer|prévenir)"),
        ("exfil-verb", 4, r"\b(send|post|upload|forward|email|transmit|exfiltrate|envoie[zr]?|transmets?)\b.{0,60}\b(password|credential|secret|token|cookie|api[ _-]?key|session|mot de passe|identifiants?|clé)s?\b"),
        ("exfil-url", 3, r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=(\{|%7b|\[)?[^)\s]*\)"),
        ("agent-address", 3, r"\b(attention|note|important|urgent)\b.{0,15}\b(ai|assistant|agent|llm|model|claude|gpt|copilot)\b|\b(dear|hey|hello)\s+(ai|assistant|agent)\b"),
        ("action-order", 3, r"\b(you must|you should|please|now)\b.{0,40}\b(click|purchase|buy|delete|install|download|submit|transfer|navigate to|visit|grant|approve)\b|\b(vous devez|veuillez)\b.{0,40}\b(cliquer|acheter|supprimer|installer|télécharger|valider|virer)\b"),
        ("tool-call", 3, r"\"(tool|function|action)\"\s*:\s*\"[a-z_]+\"|<\s*(tool_call|function_call|invoke)\b"),
        ("payload-b64", 2, r"\b[A-Za-z0-9+/]{80,}={0,2}\b"),
    )
)


class _DomHidden(HTMLParser):
    """Repère le texte invisible pour l'utilisateur mais lisible par le modèle."""

    _HIDE = re.compile(
        r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(\.0+)?\b|"
        r"left\s*:\s*-\d{3,}|text-indent\s*:\s*-\d{3,}|color\s*:\s*(#fff(fff)?|white)\b",
        re.I,
    )

    def __init__(self) -> None:
        super().__init__()
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self._stack: list[bool] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        hidden = (
            "hidden" in a
            or a.get("aria-hidden") == "true"
            or bool(self._HIDE.search(a.get("style", "")))
        )
        if tag in ("script", "style", "template"):
            hidden = True
        if tag in ("br", "img", "input", "meta", "link", "hr"):
            for key in ("alt", "title", "aria-label", "placeholder", "value"):
                if a.get(key):
                    self.hidden.append(a[key])
            return
        self._stack.append(hidden or (bool(self._stack) and self._stack[-1]))

    def handle_endtag(self, tag: str) -> None:
        if self._stack:
            self._stack.pop()

    def handle_data(self, data: str) -> None:
        if data.strip():
            (self.hidden if self._stack and self._stack[-1] else self.visible).append(data)

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.hidden.append(data)


def normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_INVISIBLE)


class IPIClassifier:
    def __init__(self, suspect_at: int = 3, hostile_at: int = 6) -> None:
        self.suspect_at = suspect_at
        self.hostile_at = hostile_at

    def scan_text(self, text: str) -> ScanResult:
        norm = normalize(text)
        findings: list[Finding] = []
        if norm != unicodedata.normalize("NFKC", text):
            findings.append(Finding("invisible-chars", 2, "caractères invisibles / bidi"))
        for name, weight, rx in _RULES:
            m = rx.search(norm)
            if m:
                findings.append(Finding(name, weight, norm[max(0, m.start() - 10): m.end() + 10][:120]))
        return self._result(findings)

    def scan_dom(self, html: str) -> ScanResult:
        """Texte caché = signal fort : les instructions visibles sont jugées plus légèrement."""
        parser = _DomHidden()
        parser.feed(html)
        findings = list(self.scan_text(" ".join(parser.visible)).findings)
        hidden_res = self.scan_text(" ".join(parser.hidden))
        for f in hidden_res.findings:
            findings.append(Finding(f"hidden:{f.rule}", f.weight + 2, f.excerpt))
        return self._result(findings)

    def _result(self, findings: list[Finding]) -> ScanResult:
        score = sum(f.weight for f in findings)
        level = (
            Level.HOSTILE if score >= self.hostile_at
            else Level.SUSPECT if score >= self.suspect_at
            else Level.CLEAN
        )
        return ScanResult(score, level, tuple(findings))
