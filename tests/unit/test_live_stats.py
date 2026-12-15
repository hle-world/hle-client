"""Tests for the opt-in live-stats socket and its in-memory counters."""

from __future__ import annotations

import asyncio
import base64
import json
import stat
from unittest.mock import AsyncMock

import pytest

from hle_client import live_stats
from hle_client.live_stats import LiveStats
from hle_client.tunnel import Tunnel, TunnelConfig
from hle_common.models import ProxiedHttpRequest
from hle_common.protocol import MessageType, ProtocolMessage


@pytest.fixture
def sock_dir():
    """A short directory for Unix sockets.

    AF_UNIX paths are capped (~104 bytes on macOS), and pytest's ``tmp_path``
    under the per-user temp folder can exceed that.
    """
    import shutil
    import tempfile
    from pathlib import Path

    path = Path(tempfile.mkdtemp(prefix="hls-", dir="/tmp"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture(autouse=True)
def _fresh_stats(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give every test its own process-wide counters."""
    monkeypatch.setattr(live_stats, "stats", LiveStats())


def _request(*, request_id: str = "req-1", body: bytes | None = None) -> ProtocolMessage:
    return ProtocolMessage(
        type=MessageType.HTTP_REQUEST,
        tunnel_id="t",
        request_id=request_id,
        payload=ProxiedHttpRequest(
            request_id=request_id,
            method="POST" if body is not None else "GET",
            path="/api/thing",
            headers={},
            body=base64.b64encode(body).decode("ascii") if body is not None else None,
        ).model_dump(),
    )


def _tunnel(*, status_code: int, response_body: bytes | None) -> Tunnel:
    tunnel = Tunnel(TunnelConfig(service_url="http://localhost:8123"))
    tunnel._tunnel_id = "t"

    async def fake_stream(**_kwargs: object):
        yield (status_code, {"content-type": "text/plain"}, None)
        if response_body is not None:
            yield (None, None, response_body)

    tunnel._proxy.stream_http = fake_stream
    return tunnel


class TestCounters:
    async def test_counters_increment_on_a_proxied_request(self):
        body = b"hello world"
        tunnel = _tunnel(status_code=200, response_body=body)
        mock_ws = AsyncMock()
        mock_ws.send = AsyncMock()

        await tunnel._handle_http_request(mock_ws, _request())

        assert live_stats.stats.http_requests == 1
        assert live_stats.stats.http_5xx == 0
        assert live_stats.stats.bytes_out == len(body)

    async def test_request_bytes_are_counted(self):
        request_body = b'{"key":"value"}'
        tunnel = _tunnel(status_code=201, response_body=None)
        mock_ws = AsyncMock()
        mock_ws.send = AsyncMock()

        await tunnel._handle_http_request(mock_ws, _request(body=request_body))

        assert live_stats.stats.bytes_in == len(request_body)
        assert live_stats.stats.http_requests == 1

    async def test_upstream_5xx_is_counted(self):
        tunnel = _tunnel(status_code=503, response_body=None)
        mock_ws = AsyncMock()
        mock_ws.send = AsyncMock()

        await tunnel._handle_http_request(mock_ws, _request())

        assert live_stats.stats.http_requests == 1
        assert live_stats.stats.http_5xx == 1

    async def test_snapshot_shape(self):
        live_stats.stats.public_id = "036a831d"
        live_stats.stats.endpoints = 3
        doc = live_stats.stats.snapshot({"ws_streams_active": 2, "fp_streams_active": 1})
        assert doc["public_id"] == "036a831d"
        assert doc["endpoints"] == 3
        assert set(doc["counters"]) == {
            "http_requests",
            "http_5xx",
            "bytes_in",
            "bytes_out",
            "ws_streams_opened",
            "fp_streams_opened",
        }
        assert doc["gauges"] == {"ws_streams_active": 2, "fp_streams_active": 1}
        assert isinstance(doc["sampled_at_monotonic"], float)
        assert isinstance(doc["uptime_s"], int)


class TestStatsServer:
    async def test_answers_stats_and_404(self, sock_dir):
        path = str(sock_dir / "stats.sock")
        server = live_stats.StatsServer(path, stats_obj=LiveStats(public_id="abc", endpoints=3))
        await server.start()
        try:
            head, body = await self._get(path, "/stats")
            assert b"200 OK" in head
            doc = json.loads(body)
            assert doc["version"] == live_stats.stats.version
            assert doc["public_id"] == "abc"
            assert doc["endpoints"] == 3
            assert "counters" in doc and "gauges" in doc

            head, body = await self._get(path, "/nope")
            assert b"404" in head
            assert json.loads(body) == {"error": "Not found"}
        finally:
            await server.close()

    async def test_socket_is_private_and_removed_on_close(self, sock_dir):
        path = sock_dir / "stats.sock"
        server = live_stats.StatsServer(str(path))
        await server.start()
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
            assert stat.S_ISSOCK(path.stat().st_mode)
            assert mode == 0o600
        finally:
            await server.close()
        assert not path.exists()

    async def test_stale_socket_file_is_replaced(self, sock_dir):
        path = sock_dir / "stats.sock"
        path.write_bytes(b"stale socket placeholder")
        assert not stat.S_ISSOCK(path.stat().st_mode)

        server = live_stats.StatsServer(str(path))
        await server.start()
        try:
            assert stat.S_ISSOCK(path.stat().st_mode)
            head, _ = await self._get(str(path), "/stats")
            assert b"200 OK" in head
        finally:
            await server.close()

    @staticmethod
    async def _get(path: str, target: str) -> tuple[bytes, bytes]:
        reader, writer = await asyncio.open_unix_connection(path)
        writer.write(f"GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        await writer.drain()
        raw = await reader.read()
        writer.close()
        await writer.wait_closed()
        head, _, body = raw.partition(b"\r\n\r\n")
        return head, body


class TestOptIn:
    async def test_no_socket_when_env_is_unset(self, monkeypatch, tmp_path):
        monkeypatch.delenv(live_stats.STATS_SOCKET_ENV, raising=False)
        assert live_stats.socket_path_from_env() is None

        ran = False

        async def main() -> None:
            nonlocal ran
            ran = True

        await live_stats.run_with_optional_socket(
            live_stats.socket_path_from_env(), main(), gauges=None
        )
        assert ran
        assert list(tmp_path.iterdir()) == []

    async def test_path_comes_from_env(self):
        env = {live_stats.STATS_SOCKET_ENV: "/run/hle/stats.sock"}
        assert live_stats.socket_path_from_env(env) == "/run/hle/stats.sock"
        assert live_stats.socket_path_from_env({live_stats.STATS_SOCKET_ENV: "  "}) is None
