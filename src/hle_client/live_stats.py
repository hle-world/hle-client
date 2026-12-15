"""Opt-in, in-memory live stats for a local supervisor.

A local supervisor (the HA add-on panel) points the agent at a Unix socket via
``HLE_AGENT_STATS_SOCKET`` and polls ``GET /stats`` for real-time agent
activity. Everything lives in memory and resets with the process: nothing is
written to disk, no per-request logging, and nothing is exposed on TCP. The
socket is ``chmod 0600``, so only the user running the agent can read it.

The request path only ever pays a few integer adds: counters are plain ints on
a process-wide singleton, incremented from the event loop with no locks beyond
what asyncio needs. A consumer computes rates by diffing two samples using
``sampled_at_monotonic``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from hle_client import __version__

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

    Gauges = Mapping[str, int]
    GaugesProvider = Callable[[], Gauges]

logger = logging.getLogger(__name__)

# The opt-in switch. Unset (the default) means nothing changes and no socket
# opens. Unix socket only, so nothing on the network can read it.
STATS_SOCKET_ENV = "HLE_AGENT_STATS_SOCKET"

# The panel polls every 2s; a read slower than this means a bad local client.
_READ_TIMEOUT = 5.0
# The request line is all this server needs; headers are drained only so the
# client's write completes before the reply and the close.
_MAX_HEADER_LINES = 100


def socket_path_from_env(env: Mapping[str, str] | None = None) -> str | None:
    """``HLE_AGENT_STATS_SOCKET`` when set to a non-empty path, else None."""
    value = (os.environ if env is None else env).get(STATS_SOCKET_ENV, "")
    return value.strip() or None


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class LiveStats:
    """Process-wide counters, in memory only.

    Counters are cumulative since the process started and only go up; a
    consumer diffs two samples. Gauges are read live at sample time. Every
    field is an ``int``/``bool`` mutated from the event loop, so no lock is
    needed for the few integer adds on the request path.
    """

    version: str = __version__
    public_id: str | None = None
    endpoints: int = 0
    connected: bool = False
    connected_since: str | None = None

    http_requests: int = 0
    http_5xx: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    ws_streams_opened: int = 0
    fp_streams_opened: int = 0

    started_monotonic: float = field(default_factory=time.monotonic)

    # -- request path: a few integer adds -----------------------------------

    def add_bytes_in(self, size: int) -> None:
        """Bytes received from the client side of the tunnel."""
        self.bytes_in += size

    def add_bytes_out(self, size: int) -> None:
        """Bytes sent toward the client side of the tunnel."""
        self.bytes_out += size

    # -- control connection --------------------------------------------------

    def mark_connected(self) -> None:
        """The control connection just registered: start the connected clock."""
        self.connected = True
        self.connected_since = _utc_now_iso()

    def mark_disconnected(self) -> None:
        """The control session ended; readiness is down until the next one."""
        self.connected = False
        self.connected_since = None

    # -- sampling ------------------------------------------------------------

    def snapshot(self, gauges: Gauges | None = None) -> dict[str, Any]:
        """The ``/stats`` document: counters cumulative, gauges read live."""
        sampled = time.monotonic()
        values: Mapping[str, int] = gauges if gauges is not None else {}
        return {
            "version": self.version,
            "public_id": self.public_id,
            "connected": self.connected,
            "connected_since": self.connected_since,
            "uptime_s": int(sampled - self.started_monotonic),
            "endpoints": self.endpoints,
            "counters": {
                "http_requests": self.http_requests,
                "http_5xx": self.http_5xx,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "ws_streams_opened": self.ws_streams_opened,
                "fp_streams_opened": self.fp_streams_opened,
            },
            "gauges": {
                "ws_streams_active": int(values.get("ws_streams_active", 0)),
                "fp_streams_active": int(values.get("fp_streams_active", 0)),
            },
            "sampled_at_monotonic": sampled,
        }


# The one process-wide instance. Every module imports it as
# ``live_stats.stats`` and increments in place.
stats = LiveStats()


def snapshot(gauges: Gauges | None = None) -> dict[str, Any]:
    """Snapshot the process-wide singleton (see :meth:`LiveStats.snapshot`)."""
    return stats.snapshot(gauges)


def _parse_request_line(line: bytes) -> str | None:
    """The request path from an HTTP/1.1 request line, or None if not a GET."""
    parts = line.decode("ascii", "replace").split()
    if len(parts) < 2 or parts[0].upper() != "GET":
        return None
    return parts[1].split("?", 1)[0]


class StatsServer:
    """Serves ``GET /stats`` as JSON over a private Unix socket.

    Opt-in: only constructed when ``HLE_AGENT_STATS_SOCKET`` is set. A stale
    socket file from a previous run is removed at startup, the live one is
    ``chmod 0600``, and it is removed again on clean shutdown.
    """

    def __init__(
        self,
        path: str,
        *,
        stats_obj: LiveStats | None = None,
        gauges: GaugesProvider | None = None,
    ) -> None:
        self._path = path
        self._stats = stats_obj if stats_obj is not None else stats
        self._gauges = gauges
        self._server: asyncio.AbstractServer | None = None

    @property
    def path(self) -> str:
        return self._path

    async def start(self) -> None:
        """Replace any stale file, then listen with the socket private (0600)."""
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._path)
        self._server = await asyncio.start_unix_server(self._handle, path=self._path)
        os.chmod(self._path, 0o600)

    async def close(self) -> None:
        """Stop listening and remove the socket file. Safe to call twice."""
        server, self._server = self._server, None
        if server is not None:
            server.close()
            with contextlib.suppress(Exception):
                await server.wait_closed()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._path)

    async def __aenter__(self) -> StatsServer:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    # -- request handling ----------------------------------------------------

    def _document(self) -> bytes:
        gauges = self._gauges() if self._gauges is not None else None
        return json.dumps(self._stats.snapshot(gauges)).encode("utf-8")

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            await asyncio.wait_for(self._serve_one(reader, writer), _READ_TIMEOUT)
        except TimeoutError:
            logger.debug("live-stats client timed out")
        except Exception:  # noqa: BLE001 — one bad client must not stop the server
            logger.debug("live-stats request failed", exc_info=True)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _serve_one(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        request_line = await reader.readline()
        # Drain the headers so the client's write completes before we reply and
        # close; a GET has no body, so the request line is all we act on.
        for _ in range(_MAX_HEADER_LINES):
            header = await reader.readline()
            if header in (b"\r\n", b"\n", b""):
                break

        if _parse_request_line(request_line) == "/stats":
            body = self._document()
            status, content_type = "200 OK", "application/json"
        else:
            body = b'{"error":"Not found"}'
            status, content_type = "404 Not Found", "application/json"

        head = (
            f"HTTP/1.1 {status}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()


async def run_with_optional_socket(
    stats_path: str | None,
    main: Awaitable[None],
    *,
    gauges: GaugesProvider | None = None,
) -> None:
    """Await *main*, serving the stats socket only when a path is configured.

    Nothing is opened when *stats_path* is None, so leaving the env var unset
    changes nothing about how the agent runs.
    """
    if stats_path is None:
        await main
        return
    async with StatsServer(stats_path, gauges=gauges):
        await main
