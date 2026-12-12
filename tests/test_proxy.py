from __future__ import annotations

import asyncio

from cua_guard.policy import Allowlist
from cua_guard.proxy import EgressFilter


def make(events: list[dict[str, object]] | None = None) -> EgressFilter:
    sink = events.append if events is not None else None
    return EgressFilter(Allowlist(["example.com", "*.example.com", "127.0.0.1"]), sink)


def test_blocks_unknown_domain_and_logs() -> None:
    ev: list[dict[str, object]] = []
    d = make(ev).check_host("evil.test")
    assert not d.allowed and ev[0]["allowed"] is False


def test_blocks_ip_literal_unless_listed() -> None:
    f = make()
    assert not f.check_host("169.254.169.254").allowed  # métadonnées cloud
    assert not f.check_host("10.0.0.5").allowed
    assert f.check_host("127.0.0.1").allowed


def test_secret_in_url_blocked_even_on_allowed_host() -> None:
    f = make()
    assert f.check_url("https://example.com/p?q=hello").allowed
    assert not f.check_url("https://example.com/p?token=abcd1234efgh5678").allowed
    assert not f.check_url("https://example.com/c?d=sk-ABCDEFGHIJKLMNOP1234").allowed


async def _connect(port: int, target: str) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    await w.drain()
    data = await asyncio.wait_for(r.readline(), 5)
    w.close()
    return data


def test_connect_proxy_blocks_and_tunnels() -> None:
    async def scenario() -> tuple[bytes, bytes]:
        async def echo(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            w.close()

        upstream = await asyncio.start_server(echo, "127.0.0.1", 0)
        up_port = upstream.sockets[0].getsockname()[1]
        proxy = await make().serve("127.0.0.1", 0)
        p_port = proxy.sockets[0].getsockname()[1]
        blocked = await _connect(p_port, "evil.test:443")
        ok = await _connect(p_port, f"127.0.0.1:{up_port}")
        proxy.close()
        upstream.close()
        return blocked, ok

    blocked, ok = asyncio.run(scenario())
    assert b"403" in blocked
    assert b"200" in ok
