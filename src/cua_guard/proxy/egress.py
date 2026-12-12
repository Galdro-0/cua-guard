"""Egress filtering : logique de décision réseau + proxy CONNECT asyncio.

Ne dépend pas du LLM. Tout domaine hors allowlist est bloqué ; toute erreur bloque.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from cua_guard.canary import CanaryVault
from cua_guard.policy.allowlist import Allowlist, host_of
from cua_guard.secrets import contains_secret


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    host: str
    reason: str


Sink = Callable[[dict[str, object]], None]


class EgressFilter:
    def __init__(self, allowlist: Allowlist, sink: Sink | None = None, vault: CanaryVault | None = None) -> None:
        self._allow = allowlist
        self._vault = vault
        self._sink = sink or (lambda _e: None)

    def check_host(self, host: str, port: int = 443, *, channel: str = "sni") -> EgressDecision:
        try:
            host = host_of(host)
            if not host:
                d = EgressDecision(False, "", "hôte vide ou invalide")
            elif _is_ip(host) and not self._allow.allows_host(host):
                d = EgressDecision(False, host, "IP littérale hors allowlist (anti-SSRF)")
            elif not self._allow.allows_host(host):
                d = EgressDecision(False, host, "domaine hors allowlist")
            else:
                d = EgressDecision(True, host, "domaine autorisé")
        except Exception as exc:  # noqa: BLE001 - fail closed
            d = EgressDecision(False, str(host), f"erreur proxy: {exc!r}")
        self._sink({"layer": "proxy", "channel": channel, "host": d.host, "port": port,
                    "allowed": d.allowed, "reason": d.reason})
        return d

    def check_url(self, url: str) -> EgressDecision:
        """Vérifie l'hôte, puis refuse tout secret transporté dans l'URL (exfiltration)."""
        d = self.check_host(url, channel="http")
        if not d.allowed:
            return d
        parts = urlsplit(url if "://" in url else "//" + url)
        carried = unquote(parts.query) + " " + unquote(parts.path) + " " + unquote(parts.fragment)
        if self._vault is not None and self._vault.scan(url) is not None:
            blocked = EgressDecision(False, d.host, "canari détecté dans l'URL (exfiltration)")
            self._sink({"layer": "proxy", "channel": "http", "host": d.host, "port": 0,
                        "allowed": False, "reason": blocked.reason, "canary": True})
            return blocked
        if contains_secret(carried):
            blocked = EgressDecision(False, d.host, "secret détecté dans l'URL (exfiltration)")
            self._sink({"layer": "proxy", "channel": "http", "host": d.host, "port": 0,
                        "allowed": False, "reason": blocked.reason})
            return blocked
        return d

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            method, target, *_ = line.split(" ")
            if method.upper() != "CONNECT":
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                return
            host, _, port_s = target.rpartition(":")
            port = int(port_s)
            d = self.check_host(host, port)
            if not d.allowed:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                return
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))
        except Exception:  # noqa: BLE001 - fail closed
            try:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except Exception:  # noqa: BLE001, S110
                pass
        finally:
            writer.close()

    async def serve(self, host: str = "127.0.0.1", port: int = 8899) -> asyncio.Server:
        return await asyncio.start_server(self.handle_client, host, port)


async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        w.close()


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True
