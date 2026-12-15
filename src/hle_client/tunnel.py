"""Tunnel client — establishes and maintains tunnel connections to the HLE relay server."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import os
import posixpath
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlparse, urlunparse

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine

import httpx
import websockets
import websockets.asyncio.client
import websockets.exceptions

from hle_client import __version__, agent_logs, live_stats
from hle_client import config as hle_config
from hle_client.chunk_budget import (
    CHUNK_BUDGET_ENV,
    LayeredBudget,
    clear_tunnel_budget,
    endpoint_budget,
    get_chunk_budget,
    set_tunnel_budget,
)
from hle_client.fragmenting import FragmentingConnection
from hle_client.identity import hostname, instance_id
from hle_client.notices import emit_event, render_notice
from hle_client.proxy import (
    HTTP_CHUNK_SIZE_ENV,
    HTTP_FLUSH_MS_ENV,
    UPSTREAM_ERROR_HEADER,
    LocalProxy,
    ProxyConfig,
    UpstreamStreamError,
    decode_path_fully,
    has_parent_segment,
    safe_proxied_path,
    sni_hostname_for,
    upstream_chunk_size,
    upstream_verify,
)
from hle_client.server import relay_ws_scheme, server_host, server_port, server_url
from hle_common import close_codes
from hle_common.fragmentation import (
    CAPABILITY_FRAGMENTATION,
    MAX_MESSAGE_SIZE,
    MessageTooLargeError,
)
from hle_common.models import (
    CAPABILITY_CHUNKED_RESPONSE,
    CAPABILITY_REQUEST_STREAMING,
    REQUEST_BODY_INITIAL_WINDOW,
    REQUEST_BODY_MAX_CHUNK,
    DiagnosticEvent,
    HttpRequestBodyChunk,
    HttpRequestBodyEnd,
    HttpResponseChunk,
    HttpResponseEnd,
    HttpResponseStart,
    LogConfig,
    ProxiedHttpRequest,
    ProxiedHttpResponse,
    SpeedTestData,
    SpeedTestResult,
    StreamTuning,
    StreamWindowUpdate,
    TuningUpdate,
    TunnelRegistration,
    TunnelRegistrationResponse,
    WsStreamAccept,
    WsStreamClose,
    WsStreamFrame,
    WsStreamOpen,
    clamp_tuning,
)
from hle_common.protocol import (
    CAPABILITY_TUNING,
    PROTOCOL_VERSION,
    MessageType,
    NoticePayload,
    ProtocolMessage,
)
from hle_common.tunnel_spec import TunnelSpec, parse_basic_auth


class TunnelFatalError(Exception):
    """Raised for non-retryable server rejections (tunnel limit, auth failure)."""


logger = logging.getLogger(__name__)

_ClientConn = websockets.asyncio.client.ClientConnection

# The credential file I/O lives in hle_client.config. These names stay because
# hle-operator and hle-tui import them from here; nothing inside hle_client
# uses them any more.
_remove_api_key = hle_config.remove_api_key
_CONFIG_DIR = hle_config.CONFIG_DIR
_CONFIG_FILE = hle_config.CONFIG_FILE
_API_KEY_LENGTH = 36
AGENT_TOKEN_PREFIX = hle_config.AGENT_TOKEN_PREFIX


@dataclass
class TunnelConfig:
    """Configuration for a tunnel connection."""

    service_url: str
    relay_host: str = field(default_factory=server_host)
    relay_port: int = field(default_factory=server_port)
    auth_mode: str = "sso"
    service_label: str = ""  # required — set by CLI
    api_key: str | None = None
    websocket_enabled: bool = True
    verify_ssl: bool = False
    reconnect_delay: float = 1.0
    max_reconnect_delay: float = 60.0
    reconnect_reset_after: float = 10.0
    """Seconds a session must stay up before the reconnect backoff starts over.

    A session that registers and then drops within this window is a flap, not
    a healthy connection, and deliberately leaves the backoff where it was —
    resetting it on every connect/drop cycle would hammer the relay. A session
    that outlives the window resets the next retry to ``reconnect_delay``.
    """
    upstream_basic_auth: tuple[str, str] | None = None
    """Optional (username, password) injected as Authorization: Basic toward the local service."""
    forward_host: bool = False
    """Forward the browser's Host header instead of using the target hostname."""
    upstream_host: str | None = None
    """Host header to send upstream when the target name was canonicalised.

    In a cluster the guard rewrites ``web`` to ``web.apps.svc.cluster.local.``
    so the transport cannot consult the pod's search domains. That changes the
    ``Host`` the upstream sees, which breaks host-allowlisting upstreams; this
    carries the authority the dashboard originally asked for, so the guard can
    connect to the canonical name while presenting the original ``Host``.
    """
    trust_env: bool = True
    """Whether upstream HTTP clients may read proxy settings from the environment.

    A Kubernetes agent sets this False: an environment ``HTTP(S)_PROXY`` must
    never carry an in-cluster target, which the proxy cannot reach by the
    canonical name and must not publish off the pod's network. WebSocket
    connects to a canonical name likewise pass ``proxy=None``.
    """
    managed_by: str | None = None
    """Identifier for the system managing this tunnel (e.g. 'hle-operator')."""
    webhook_path: str | None = None
    """When set, only forward requests matching this path prefix (webhook mode)."""
    zone: str | None = None
    """Custom-zone domain to publish under (None = base domain)."""
    apex: bool = False
    """Serve at the bare zone root (e.g. zone.example) instead of a subdomain. Requires `zone`."""
    options: dict[str, str] = field(default_factory=dict)
    """Generic server-interpreted feature parameters, passed through verbatim."""
    response_timeout: int | None = None
    """Seconds the relay waits for the local service (None = relay default; relay caps it)."""

    def __post_init__(self) -> None:
        # A scheme-less service URL ("localhost:9998") makes httpx treat
        # "localhost" as the protocol and fail every forwarded request with
        # UnsupportedProtocol ("Bad Gateway: unexpected error" for visitors,
        # while the tunnel itself registers fine) — normalize to http:// here
        # so every entry point (expose, forward, agent endpoints) is covered.
        if self.service_url and "://" not in self.service_url:
            self.service_url = f"http://{self.service_url}"

        # URL-embedded credentials (http://user:pass@host) are supported so
        # upstream Basic auth keeps working, but the userinfo must not leave the
        # host: the relay stores ``service_url`` with the tunnel and shows it in
        # the dashboard and API. Move it into the local-only
        # ``upstream_basic_auth`` and register the URL without it. An explicit
        # ``upstream_basic_auth`` wins, but the URL is stripped either way.
        if self.service_url:
            parsed = urlparse(self.service_url)
            if parsed.username is not None or parsed.password is not None:
                if self.upstream_basic_auth is None:
                    # httpx decoded percent-escapes in URL userinfo; keep doing so.
                    self.upstream_basic_auth = (
                        unquote(parsed.username or ""),
                        unquote(parsed.password or ""),
                    )
                self.service_url = urlunparse(
                    parsed._replace(netloc=parsed.netloc.rpartition("@")[2])
                )


def to_tunnel_config(
    spec: TunnelSpec,
    *,
    api_key: str | None = None,
    relay_host: str | None = None,
    relay_port: int | None = None,
    managed_by: str | None = None,
    upstream_host: str | None = None,
    trust_env: bool = True,
) -> TunnelConfig:
    """The one mapping from a ``TunnelSpec`` to the runtime ``TunnelConfig``.

    Every entry point (``expose``/``tunnel create``, ``tunnel webhook``, agent
    endpoints) goes through here, so a spec field cannot reach one of them and
    not another. The keyword arguments are what is *not* part of the tunnel's
    description: where the relay is, which credential to use, and — for an
    orchestrator such as the agent — who manages it, which overrides whatever
    the spec says.

    Null spec fields take the TunnelConfig default. Raises ``ValueError`` for a
    spec without a service URL or with a malformed ``upstream_basic_auth``.
    """
    if not spec.service_url:
        raise ValueError("a tunnel needs a service_url")
    extra: dict[str, Any] = {}
    if relay_host:
        extra["relay_host"] = relay_host
    if relay_port:
        extra["relay_port"] = relay_port
    return TunnelConfig(
        service_url=spec.service_url,
        service_label=spec.label or "",
        zone=spec.zone,
        auth_mode=spec.auth_mode,
        webhook_path=spec.webhook_path,
        websocket_enabled=spec.websocket_enabled,
        verify_ssl=bool(spec.verify_ssl),
        forward_host=bool(spec.forward_host),
        upstream_host=upstream_host,
        trust_env=trust_env,
        upstream_basic_auth=parse_basic_auth(spec.upstream_basic_auth),
        apex=bool(spec.apex),
        options=dict(spec.options or {}),
        response_timeout=spec.response_timeout,
        managed_by=managed_by or spec.managed_by,
        api_key=api_key,
        **extra,
    )


# Hard limits to protect against a malicious or compromised relay server.
WS_MAX_MESSAGE_SIZE = 4 * 1024 * 1024  # 4 MB — control-plane WebSocket message limit
MAX_WS_STREAMS = 100
# RFC 6455: close reason is encoded in UTF-8 and limited to 123 bytes.
_WS_CLOSE_REASON_MAX = 123

# User-set environment knobs win over a relay tuning snapshot. Each maps a
# StreamTuning field to the variable that overrides it. The per-endpoint share
# has no environment variable yet.
_TUNING_ENV: dict[str, str] = {
    "read_size": HTTP_CHUNK_SIZE_ENV,
    "flush_ms": HTTP_FLUSH_MS_ENV,
    "budget_bytes": CHUNK_BUDGET_ENV,
}


def _sanitize_ws_url(url: str) -> str:
    """Reduce a WS URL to ``scheme://host:port/path`` before logging/reporting it.

    Proxmox vncwebsocket (and similar) carry single-use secrets in the query
    string (``vncticket``, tokens), and a service URL may embed credentials in
    the userinfo (``user:pass@host``). Neither must ever be stored in the
    relay's debug capture. The path is what matters for diagnosis (e.g.
    spotting a doubled slash), so keep it and drop the userinfo, query and
    fragment.
    """
    parsed = urlparse(url)
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def _registered_service_url(config: TunnelConfig) -> str:
    """The URL the upstream actually sees, for the registration message.

    When a tunnel dials a pinned address but presents another authority
    (``upstream_host``), the relay rewrites an upstream redirect back to the
    tunnel only when the redirect's host matches the registered
    ``service_url``. Apps build absolute redirects from the Host they were
    given, so register that presented authority — keeping scheme, path,
    params, query and fragment. Without ``upstream_host`` the configured
    ``service_url`` is registered unchanged.
    """
    if not config.upstream_host:
        return config.service_url
    parsed = urlparse(config.service_url)
    return urlunparse(parsed._replace(netloc=config.upstream_host))


def _upstream_connect_diagnostics(url: str, exc: BaseException) -> dict[str, Any]:
    """Structured diagnostics for a failed upstream WS connect.

    Sent to the relay in the WS_CLOSE ``diagnostics`` field so the failure is
    visible in admin debug capture without reading the client's local log —
    e.g. it would have shown the ``//api2`` doubled slash and the upstream
    ``HTTP 500`` for the Proxmox console bug directly.
    """
    diag: dict[str, Any] = {
        "phase": "upstream_connect",
        "upstream_url": _sanitize_ws_url(url),
        "exc_type": type(exc).__name__,
    }
    # websockets' InvalidStatus carries the upstream HTTP response.
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    if status is not None:
        diag["upstream_status"] = status
    return diag


def _build_local_ws_url(service_url: str, path: str) -> str | None:
    """Join the local service URL and a WS path into a ``ws(s)://`` URL.

    Returns ``None`` when *path* would escape the service URL's base path
    (dot segments, encoded separators) — ``websockets`` does not normalise the
    path the way httpx normalises the HTTP path, so the same guard is applied
    here as in the HTTP proxy.

    ``path`` always starts with ``/``. The base has any trailing slash
    stripped first, otherwise a service URL like ``https://host:8006/`` would
    yield a doubled slash (``wss://host:8006//api2/...``). The HTTP path is
    unaffected (httpx normalizes ``base_url`` + path), but ``websockets``
    does not, and strict upstreams reject the ``//`` — e.g. Proxmox's
    vncwebsocket answers HTTP 500, breaking every VM/CT console over the
    tunnel.
    """
    path_only, sep, query = path.partition("?")
    safe_path = safe_proxied_path(path_only, service_url)
    if safe_path is None:
        return None
    if sep:
        safe_path = f"{safe_path}?{query}"
    base = service_url.replace("http://", "ws://").replace("https://", "wss://")
    return f"{base.rstrip('/')}{safe_path}"


def _build_ws_close_diagnostics(
    stats: dict[str, Any] | None, exc_type: str | None
) -> dict[str, Any] | None:
    """Build the rich diagnostics payload attached to every WS_CLOSE.

    Always-on (does not require server LOG_CONFIG opt-in). Old relays
    ignore the new field; newer relays surface it in admin UIs / logs.
    Returns ``None`` if no stats were recorded (defensive — should not
    happen in practice).
    """
    if stats is None:
        return {"exc_type": exc_type} if exc_type else None
    now = time.monotonic()
    opened = stats.get("opened_monotonic", now)
    last_in = stats.get("last_in_monotonic")
    last_out = stats.get("last_out_monotonic")
    out: dict[str, Any] = {
        "ms_open": int((now - opened) * 1000),
        "frames_in": stats.get("frames_in", 0),
        "frames_out": stats.get("frames_out", 0),
        "bytes_in": stats.get("bytes_in", 0),
        "bytes_out": stats.get("bytes_out", 0),
    }
    if last_in is not None:
        out["ms_since_last_in"] = int((now - last_in) * 1000)
    if last_out is not None:
        out["ms_since_last_out"] = int((now - last_out) * 1000)
    if exc_type is not None:
        out["exc_type"] = exc_type
    return out


# --------------------------------------------------------------------------
# Diagnostics helpers (pure, unit-tested in isolation)
# --------------------------------------------------------------------------


# Secret redaction for the diagnostics channel.
def _redact_secrets(text: str) -> str:
    """Redact secrets from a log message (best-effort, no raise).

    One redactor everywhere data leaves the host: this delegates to
    :func:`hle_client.agent_logs.redact`, so the diagnostics channel and the
    update log tail scrub lines the same way.
    """
    return agent_logs.redact(text)


def _redact_data(data: dict[str, Any]) -> dict[str, Any]:
    """Redact every string value in a diagnostics payload before it is sent."""
    return {k: _redact_secrets(v) if isinstance(v, str) else v for k, v in data.items()}


def _service_check_data(
    service_url: str,
    verify_ssl: bool,
    elapsed_ms: float,
    *,
    response: httpx.Response | None = None,
    error: BaseException | None = None,
) -> dict[str, Any]:
    """Turn a probe result (response or exception) into the diagnostic payload.

    Pure and side-effect free so it can be unit-tested without a network.
    """
    parsed = urlparse(service_url)
    scheme = parsed.scheme or ""
    data: dict[str, Any] = {
        "reachable": response is not None,
        "status": response.status_code if response is not None else None,
        "scheme": scheme,
        "is_tls": scheme == "https",
        "verify_ssl": verify_ssl,
        "redirect_location": None,
        "elapsed_ms": round(elapsed_ms, 1),
        "error": None,
    }
    if response is not None and 300 <= response.status_code < 400:
        location = response.headers.get("location")
        if location:
            # Strip any query string — it can carry tokens/tickets.
            data["redirect_location"] = location.split("?", 1)[0]
    if error is not None:
        # Exception class + short message; never the full repr (no secrets).
        data["error"] = f"{type(error).__name__}: {error}"[:200]
    return data


# --------------------------------------------------------------------------
# Webhook path restriction (pure, unit-tested in isolation)
# --------------------------------------------------------------------------

# ``posixpath.normpath`` does not decode, so a request such as
# ``/hook/stripe/%2e%2e/admin`` (or the double-encoded ``%252e%252e``, or
# ``..;/``) would pass a naive prefix check while the upstream decodes it into
# ``/admin``. The check therefore runs on the fully decoded path.


def _validated_webhook_path(raw_path: str, prefix: str) -> str | None:
    """Return the path to forward for a webhook request, or ``None`` to reject.

    Webhook tunnels are unauthenticated and may only reach the registered path
    prefix. Percent-encoded dots, slashes and backslashes are decoded before
    checking (the upstream may decode them, so a prefix check on the raw path is
    not enough). A path is rejected when its decoded form has a backslash or a
    ``..`` segment, or does not normalise to something under the prefix. An
    encoded slash that stays inside the prefix is fine, and the raw path (with
    any trailing slash) is what gets forwarded, as before.
    """
    if not isinstance(raw_path, str):
        return None
    decoded = decode_path_fully(raw_path)
    if "\\" in decoded or has_parent_segment(decoded):
        return None
    normalized = posixpath.normpath(decoded)
    # Match exact path or path with trailing segments (segment boundary).
    if not (normalized == prefix or normalized.startswith(prefix + "/")):
        return None
    return raw_path


class _DiagnosticLogHandler(logging.Handler):
    """Bounded in-memory ring that forwards WARNING+ records as diagnostics.

    Installed on the ``hle_client`` logger. Keeps the last ``capacity``
    formatted records and, while the owning tunnel has diagnostics enabled,
    emits each WARNING-or-above record as a ``log.line`` DIAGNOSTIC event.

    Best-effort throughout: secrets are redacted, a token-bucket rate limit
    prevents floods (with a dropped count surfaced on the next line), and a
    re-entrancy flag guards against the emit path logging back into us.
    """

    def __init__(self, tunnel: Tunnel, capacity: int = 200, rate: int = 10) -> None:
        super().__init__(level=logging.NOTSET)
        self._tunnel = tunnel
        self._rate = rate
        self.ring: deque[str] = deque(maxlen=capacity)
        self._in_emit = False
        self._window_start = 0.0
        self._sent_in_window = 0
        self._dropped = 0

    def emit(self, record: logging.LogRecord) -> None:
        # Guard against infinite recursion: anything logged while we are
        # inside emit() (including from _emit_diagnostic) must not re-enter.
        if self._in_emit:
            return
        self._in_emit = True
        try:
            message = record.getMessage()
            self.ring.append(message)

            if not self._tunnel._diagnostics_enabled or record.levelno < logging.WARNING:
                return

            now = time.monotonic()
            if now - self._window_start >= 1.0:
                self._window_start = now
                self._sent_in_window = 0
                dropped, self._dropped = self._dropped, 0
            else:
                dropped = 0

            if self._sent_in_window >= self._rate:
                self._dropped += 1
                return
            self._sent_in_window += 1

            data: dict[str, Any] = {
                "level": record.levelname,
                "logger": record.name,
                "message": _redact_secrets(message),
                "ts": record.created,
            }
            if dropped:
                data["dropped"] = dropped
            self._tunnel._emit_diagnostic("log.line", **data)
        except Exception:
            # Never let diagnostics logging break real logging.
            pass
        finally:
            self._in_emit = False


MAX_SPEED_TEST_CHUNKS = 100  # ~6.4 MB at 64 KB/chunk
MAX_SPEED_TEST_CHUNK_SIZE = 1_048_576  # 1 MB — cap server-requested chunk size

# Headers to strip from relayed WebSocket handshakes (hop-by-hop / WS-specific).
_WS_HOP_BY_HOP_HEADERS = frozenset(
    {
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
        # NOTE: sec-websocket-protocol is end-to-end (RFC 6455 §4.1) and must
        # be forwarded so upstreams like ttyd/mqtt that mandate subprotocol
        # negotiation accept the connection. The negotiated value is reported
        # back to the relay via WS_ACCEPT (protocol 1.5+).
        "transfer-encoding",
        "content-length",
        "keep-alive",
    }
)


class _RequestBodyAbortedError(Exception):
    """A streamed request body was aborted — httpx must drop the upstream request."""


@dataclass
class _RequestBodyStream:
    """Client-side receive state for one streamed HTTP request body.

    ``queue`` carries decoded chunks, with ``None`` marking the end. The
    counters implement flow control: ``received`` is decoded bytes the relay
    sent, ``consumed`` is decoded bytes already yielded to httpx (handed to the
    upstream), and ``acked`` is consumed bytes already reported back via
    ``STREAM_WINDOW_UPDATE``.
    """

    request_id: str
    queue: asyncio.Queue[bytes | None] = field(default_factory=asyncio.Queue)
    received: int = 0
    consumed: int = 0
    acked: int = 0
    aborted: bool = False


@dataclass
class Tunnel:
    """Manages a single tunnel connection to the relay server.

    Connects to the relay via WebSocket, registers the tunnel, then
    enters a receive loop that processes incoming ``ProtocolMessage``
    messages — forwarding HTTP requests to the local service via
    :class:`LocalProxy` and proxying WebSocket streams directly.
    """

    config: TunnelConfig
    on_registered: Callable[[str], Awaitable[None]] | None = field(default=None, repr=False)
    _running: bool = field(default=False, init=False, repr=False)
    _post_register_done: bool = field(default=False, init=False, repr=False)
    _tunnel_id: str | None = field(default=None, init=False, repr=False)
    _public_url: str | None = field(default=None, init=False, repr=False)
    _subdomain: str | None = field(default=None, init=False, repr=False)
    _proxy: LocalProxy = field(init=False, repr=False)
    _ws: _ClientConn | None = field(default=None, init=False, repr=False)
    # Values are either a connected _ClientConn (local WS established) or an
    # asyncio.Queue placeholder used to buffer inbound frames while the local
    # WS is still being opened — prevents losing frames sent by the relay
    # between WS_OPEN dispatch and websockets.connect() completion.
    _ws_streams: dict[str, _ClientConn | asyncio.Queue[WsStreamFrame]] = field(
        default_factory=dict, init=False, repr=False
    )
    _ws_streams_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)
    # Recently removed/failed stream ids. A WS_FRAME can arrive from the relay
    # just after a local WS failed to open or was closed (the browser's queued
    # frames race the teardown); demote those to debug instead of WARNING.
    _recent_closed_streams: deque[str] = field(
        default_factory=lambda: deque(maxlen=512), init=False, repr=False
    )
    # Per-stream lifecycle stats — populated for every stream regardless of
    # whether server-side diagnostics are enabled. Attached to every
    # WsStreamClose so the relay sees rich close info even with diagnostics
    # off. Keyed by stream_id, values: {opened_ms, frames_in, frames_out,
    # last_in_ms, last_out_ms}.
    _ws_stream_stats: dict[str, dict[str, Any]] = field(
        default_factory=dict, init=False, repr=False
    )
    # Server-toggled diagnostics state (LOG_CONFIG message). When
    # _diagnostics_enabled is True the client emits structured DIAGNOSTIC
    # events to the relay — gated on the server opting in so older relays
    # never see an unknown message type.
    _diagnostics_enabled: bool = field(default=False, init=False, repr=False)
    _tasks: set[asyncio.Task[None]] = field(default_factory=set, init=False, repr=False)
    _active_chunked: dict[str, asyncio.Task[None]] = field(
        default_factory=dict, init=False, repr=False
    )
    # Streamed request bodies being received, keyed by request_id. Registered in
    # the read loop before the request task starts, so chunks arriving right
    # behind HTTP_REQUEST are never dropped.
    _request_bodies: dict[str, _RequestBodyStream] = field(
        default_factory=dict, init=False, repr=False
    )
    # This endpoint's byte share of the process-wide chunk budget (created on
    # first chunked response, so it binds to the running loop's budget).
    _chunk_budget: LayeredBudget | None = field(default=None, init=False, repr=False)
    # The relay's current tuning snapshot (empty = compiled defaults). Applied
    # only when the relay echoed the "tuning" capability.
    _tuning: StreamTuning = field(default_factory=StreamTuning, init=False, repr=False)
    # This endpoint's tuned share of the process budget, if the relay set one.
    _endpoint_share_bytes: int | None = field(default=None, init=False, repr=False)
    _log_handler: _DiagnosticLogHandler | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self._install_log_handler()
        self._proxy = LocalProxy(
            ProxyConfig(
                target_url=self.config.service_url,
                websocket_enabled=self.config.websocket_enabled,
                verify_ssl=self.config.verify_ssl,
                upstream_basic_auth=self.config.upstream_basic_auth,
                forward_host=self.config.forward_host,
                upstream_host=self.config.upstream_host,
                trust_env=self.config.trust_env,
            )
        )
        self._server_caps: list[str] = []
        # Whether the current session ever reached TUNNEL_ACK — decides which
        # event a supervisor sees (a live tunnel dropping vs. an attempt
        # failing), and, via ``_session_registered_at``, whether the reconnect
        # backoff starts over.
        self._session_registered = False
        # When (monotonic) the current session reached TUNNEL_ACK. The
        # reconnect backoff starts over only once a session has stayed up past
        # ``reconnect_reset_after``, so a connect/drop flap keeps backing off.
        self._session_registered_at: float | None = None

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        """Establish tunnel connection to the relay server with reconnection."""
        self._running = True
        delay = self.config.reconnect_delay

        while self._running:
            self._session_registered = False
            self._session_registered_at = None
            try:
                await self._proxy.start()
                await self._connect_once()
            except (
                OSError,
                websockets.exceptions.WebSocketException,
                ConnectionError,
            ) as exc:
                # Captured before the retry-after branch below clears it:
                # whether this session ever went live decides which event a
                # supervisor sees — a live tunnel dropping, or an attempt failing.
                was_live = self._session_registered
                close_code: int | None = None
                if isinstance(exc, websockets.exceptions.ConnectionClosed) and exc.rcvd is not None:
                    code = exc.rcvd.code
                    close_code = code
                    if close_codes.is_fatal(code):
                        message = _redact_secrets(self._fatal_close_message(code, exc.rcvd.reason))
                        self._emit("fatal", level="error", message=message, code=code)
                        raise TunnelFatalError(message) from exc
                    if not close_codes.should_reconnect(code):
                        # HANDOVER: a successor took this tunnel over as
                        # arranged. Nothing is wrong, so no `fatal` event, but
                        # reconnecting would take the label straight back off
                        # the process that is supposed to have it now. Stop
                        # this tunnel and let whatever closed us carry on.
                        logger.info(
                            "Relay handed this tunnel over to its successor (code %s): %s",
                            code,
                            exc.rcvd.reason or "no reason given",
                        )
                        self._running = False
                        if was_live:
                            self._emit(
                                "disconnected", level="info", message=str(exc), code=close_code
                            )
                        continue
                    wait = close_codes.retry_after_seconds(code)
                    if wait is not None:
                        # The relay asked for a specific pause. Honour it
                        # instead of the local backoff, which after a working
                        # session resets to a second — exactly the wrong answer
                        # to "you are registering too fast".
                        logger.warning(
                            "Relay asked this tunnel to slow down (code %s): %s",
                            code,
                            exc.rcvd.reason or "no reason given",
                        )
                        delay = max(delay, wait)
                        self._session_registered = False
                logger.warning("Connection lost: %s", exc)
                if was_live:
                    self._emit("disconnected", level="warning", message=str(exc), code=close_code)
                else:
                    self._emit("error", level="error", message=str(exc), code=close_code)
            except asyncio.CancelledError:
                # Re-raised after cleanup, not swallowed: the caller that
                # cancelled us (Ctrl+C, SIGTERM) needs to see the cancel to
                # report it. Swallowing it made the task complete normally,
                # so Ctrl+C printed nothing.
                logger.info("Tunnel cancelled")
                self._running = False
                raise
            finally:
                await self._cleanup()

            if not self._running:
                break

            # Start over only after a session that outlived the flap window.
            # Initialised once outside the loop, the backoff only ever grew: a
            # tunnel up for a month across six unrelated blips then waited a
            # full minute to come back from a routine relay deploy. But a
            # connect/drop flap resets nothing — resetting on every registration
            # would keep retrying at a second, which is what backoff is for.
            if (
                self._session_registered
                and self._session_registered_at is not None
                and time.monotonic() - self._session_registered_at
                >= self.config.reconnect_reset_after
            ):
                delay = self.config.reconnect_delay

            logger.info("Reconnecting in %.1fs ...", delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, self.config.max_reconnect_delay)

    def _emit(self, event: str, **fields: Any) -> None:
        """One structured event (``--events``) about this tunnel; no-op when off."""
        emit_event(
            event,
            label=self.config.service_label,
            subdomain=self._subdomain,
            public_url=self._public_url,
            **fields,
        )

    def _fatal_close_message(self, code: int, reason: str | None) -> str:
        """What to tell the operator about a close they must not retry.

        The relay's own ``reason`` is limited to 123 bytes by RFC 6455, so it
        can say what happened but not what to do about it. These add the
        second half.
        """
        label = self.config.service_label or "this tunnel"
        if code == close_codes.TUNNEL_LIMIT:
            return (
                "Tunnel limit reached. Your plan does not allow more active tunnels.\n"
                f"Stop another tunnel or upgrade at {server_url()}/dashboard"
            )
        if code == close_codes.INVALID_CREDENTIAL:
            return (
                "Authentication failed. Your API key is invalid or revoked.\n"
                "Run 'hle auth login' to save a new key."
            )
        if code == close_codes.REPLACED:
            return (
                f"Tunnel '{label}' was taken over by another connection using the same "
                "account.\n"
                f"{reason or 'Another connection claimed this label.'}\n"
                "Another copy of hle (or an hle agent) is running this same label — "
                "stop the duplicate, or give this one a different --label."
            )
        if code == close_codes.DUPLICATE_INSTANCE:
            return (
                f"Tunnel '{label}' is already being served by another copy of hle, which is "
                "still connected and healthy.\n"
                f"{reason or 'Another instance holds this label.'}\n"
                "This one has stopped rather than take the label off it. Stop whichever "
                "copy you did not mean to run — `hle daemon list` on each machine shows "
                "what is installed."
            )
        if code == close_codes.LABEL_IN_USE:
            return (
                f"Label '{label}' is not available on this account.\n"
                f"{reason or 'It belongs to another account, or your tunnel code changed.'}"
            )
        return (
            f"The relay closed this tunnel and asked it not to reconnect (code {code}).\n"
            f"{reason or ''}"
        ).rstrip()

    async def disconnect(self) -> None:
        """Gracefully disconnect the tunnel."""
        self._running = False
        if self._ws:
            await self._ws.close()
        await self._cleanup()
        self._remove_log_handler()
        logger.info("Tunnel disconnected")

    @property
    def is_connected(self) -> bool:
        return self._running and self._ws is not None

    @property
    def public_url(self) -> str | None:
        return self._public_url

    @property
    def active_ws_streams(self) -> int:
        """Browser WebSocket streams currently proxied through this tunnel.

        Open local sockets and streams still being opened both count: a
        restart drops either. The agent reads this before accepting a
        self-update with ``drain_policy == "wait"``.
        """
        return len(self._ws_streams)

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    # Allowed relay hostnames — discovery URLs must match one of these.
    # User tunnels are ``<label>-<user>.hle.world``, which looks just like a
    # regional relay name (``us-east.hle.world``), so a pattern over the whole
    # zone cannot tell them apart. Accept the apex, the host this tunnel was
    # configured with, an explicit set of known relay names, and anything under
    # the dedicated ``relay.hle.world`` domain. Anything else falls back to the
    # configured relay host: discovery tampering must not be able to point the
    # client at a user's tunnel and leak the API key in TunnelRegistration.
    _RELAY_HOSTS = frozenset({"hle.world", "relay.hle.world", "us-east.hle.world"})
    _RELAY_HOST_ALLOWLIST = re.compile(r"^([a-z0-9-]+\.)*relay\.hle\.world$")

    def _is_relay_host(self, host: str | None) -> bool:
        """Whether a discovered relay hostname may be connected to."""
        if not host:
            return False
        host = host.lower()
        return (
            host in self._RELAY_HOSTS
            or host == self.config.relay_host.lower()
            or bool(self._RELAY_HOST_ALLOWLIST.match(host))
        )

    # The relay control path a discovered URL must use.
    _RELAY_TUNNEL_PATH = "/_hle/tunnel"

    async def _discover_relay_uri(self, api_key: str) -> str:
        """Resolve the relay WebSocket URI via the discovery endpoint.

        Falls back to building the URI from ``self.config`` defaults when
        the discovery endpoint is unavailable (e.g. the server hasn't
        implemented it yet).
        """
        from hle_client.api import ApiClient, ApiClientConfig

        try:
            async with ApiClient(ApiClientConfig(api_key=api_key)) as client:
                discovery = await client.discover_relay()
        except Exception:
            discovery = None

        if discovery is not None:
            # Validate the discovered URL: must be wss:// to a known relay
            # host on the relay tunnel path.
            parsed = urlparse(discovery.relay_url)
            if parsed.scheme != "wss":
                logger.warning(
                    "Relay discovery returned non-wss scheme (%s), ignoring",
                    parsed.scheme,
                )
            elif not self._is_relay_host(parsed.hostname):
                logger.warning(
                    "Relay discovery returned untrusted host (%s), ignoring",
                    parsed.hostname,
                )
            elif parsed.path != self._RELAY_TUNNEL_PATH:
                logger.warning(
                    "Relay discovery returned unexpected path (%s), ignoring",
                    parsed.path,
                )
            else:
                logger.info(
                    "Relay discovery: url=%s region=%s ttl=%ds",
                    discovery.relay_url,
                    discovery.relay_region,
                    discovery.ttl,
                )
                return discovery.relay_url

        # Fallback: build URL from config defaults. Always wss, except an
        # http:// loopback server (local development, benchmarks), which uses ws.
        scheme = relay_ws_scheme(self.config.relay_host)
        return f"{scheme}://{self.config.relay_host}:{self.config.relay_port}/_hle/tunnel"

    async def _connect_once(self) -> None:
        """Single connection attempt: discover relay, register, then enter the receive loop."""
        # Resolve API key early — needed for both discovery and registration
        api_key = self.config.api_key or hle_config.load_api_key()
        if not api_key:
            raise ConnectionError(
                "No API key found. Run 'hle auth login', set HLE_API_KEY, or pass --api-key."
            )

        relay_uri = await self._discover_relay_uri(api_key)
        logger.info("Connecting to relay at %s", relay_uri)

        # Relaxed keepalive: a large/slow tunnel body over the single control
        # WS can delay a pong; the default 20s ping timeout would sever the
        # tunnel (1011). App-level PING/PONG still tracks liveness.
        async with websockets.connect(
            relay_uri,
            max_size=WS_MAX_MESSAGE_SIZE,
            ping_interval=30,
            ping_timeout=120,
            create_connection=FragmentingConnection,
        ) as ws:
            self._ws = ws
            # Transport up, not yet a tunnel: `registered` follows on TUNNEL_ACK.
            self._emit("connected", message=f"Connected to relay at {relay_uri}")

            # --- Registration handshake ---
            registration = TunnelRegistration(
                service_url=_registered_service_url(self.config),
                service_label=self.config.service_label,
                api_key=api_key,
                client_version=__version__,
                protocol_version=PROTOCOL_VERSION,
                websocket_enabled=self.config.websocket_enabled,
                auth_mode=self.config.auth_mode,
                capabilities=[
                    CAPABILITY_CHUNKED_RESPONSE,
                    CAPABILITY_FRAGMENTATION,
                    CAPABILITY_REQUEST_STREAMING,
                    CAPABILITY_TUNING,
                ],
                managed_by=self.config.managed_by,
                webhook_path=self.config.webhook_path,
                zone=self.config.zone,
                apex=self.config.apex,
                options=self.config.options,
                instance_id=instance_id(),
                hostname=hostname(),
                response_timeout=self.config.response_timeout,
            )
            register_msg = ProtocolMessage(
                type=MessageType.TUNNEL_REGISTER,
                payload=registration.model_dump(),
            )
            await ws.send(register_msg.model_dump_json())

            # Wait for acknowledgement (30s total to avoid hanging on a buggy
            # relay). The relay's app-level keepalive PING can arrive before
            # TUNNEL_ACK — especially right after a reconnect — so respond with
            # PONG and keep waiting instead of tearing down a healthy tunnel.
            deadline = time.monotonic() + 30.0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ConnectionError("Timed out waiting for TUNNEL_ACK")
                ack_raw = await asyncio.wait_for(ws.recv(), timeout=remaining)
                ack_msg = ProtocolMessage.model_validate_json(ack_raw)
                if ack_msg.type == MessageType.TUNNEL_ACK:
                    break
                if ack_msg.type == MessageType.PING:
                    pong = ProtocolMessage(type=MessageType.PONG, tunnel_id=ack_msg.tunnel_id)
                    await ws.send(pong.model_dump_json())
                    continue
                raise ConnectionError(f"Expected TUNNEL_ACK, received {ack_msg.type}")

            ack_data = TunnelRegistrationResponse.model_validate(ack_msg.payload)
            self._tunnel_id = ack_data.tunnel_id
            self._public_url = ack_data.public_url
            self._subdomain = ack_data.subdomain or None
            self._server_caps = ack_data.server_capabilities or []
            if CAPABILITY_FRAGMENTATION in self._server_caps and isinstance(
                ws, FragmentingConnection
            ):
                ws.enable_fragmentation()
            # Relay-controlled tuning (protocol 1.8): applied only when the
            # relay echoed the capability. A relay that did not changes nothing.
            self._apply_server_tuning(ack_data)
            # This session worked, whatever ends it. The timestamp is what
            # lets connect() tell a healthy session from a flap: the backoff
            # only starts over once this session has outlived the flap window.
            self._session_registered = True
            self._session_registered_at = time.monotonic()
            logger.info(
                "Tunnel registered: id=%s  url=%s",
                self._tunnel_id,
                self._public_url,
            )
            self._emit("registered", level="success", message="Tunnel registered")

            # Fire post-registration callback (once) for --add-auth etc.
            if self.on_registered and not self._post_register_done:
                self._post_register_done = True
                if ack_data.subdomain:
                    await self.on_registered(ack_data.subdomain)

            # --- Receive loop ---
            await self._receive_loop(ws)

    async def _receive_loop(self, ws: _ClientConn) -> None:
        """Process incoming messages from the relay server."""
        async for raw in ws:
            try:
                msg = ProtocolMessage.model_validate_json(raw)
            except Exception:
                logger.exception("Failed to parse incoming message")
                continue

            match msg.type:
                case MessageType.HTTP_REQUEST:
                    self._register_request_body(msg)
                    self._spawn(self._handle_http_request(ws, msg))
                case MessageType.HTTP_REQUEST_BODY_CHUNK:
                    self._handle_request_body_chunk(msg)
                case MessageType.HTTP_REQUEST_BODY_END:
                    self._handle_request_body_end(msg)
                case MessageType.WS_OPEN:
                    self._spawn(self._handle_ws_open(ws, msg))
                case MessageType.WS_FRAME:
                    self._spawn(self._handle_ws_frame(msg))
                case MessageType.WS_CLOSE:
                    self._spawn(self._handle_ws_close(msg))
                case MessageType.PING:
                    pong = ProtocolMessage(
                        type=MessageType.PONG,
                        tunnel_id=self._tunnel_id,
                    )
                    await ws.send(pong.model_dump_json())
                case MessageType.SPEED_TEST_DATA:
                    self._spawn(self._handle_speed_test_data(ws, msg))
                case MessageType.HTTP_REQUEST_CANCEL:
                    request_id = (msg.payload or {}).get("request_id")
                    if request_id in self._request_bodies:
                        # Mid-upload: aborting the body raises inside httpx's
                        # send, which drops the upstream connection. Cancelling
                        # the task there instead leaves the upstream waiting.
                        self._abort_request_body(request_id)
                    elif request_id:
                        task = self._active_chunked.pop(request_id, None)
                        if task and not task.done():
                            task.cancel()
                case MessageType.NOTICE:
                    self._handle_notice(msg)
                case MessageType.LOG_CONFIG:
                    self._handle_log_config(msg)
                case MessageType.TUNING_UPDATE:
                    self._handle_tuning_update(msg)
                case _:
                    logger.debug("Unhandled message type: %s", msg.type)

    def _handle_notice(self, msg: ProtocolMessage) -> None:
        """Render a server-pushed informational message.

        Server controls wording so new notice codes do not require a client
        release. Unknown levels fall back to ``info``.
        """
        try:
            notice = NoticePayload.model_validate(msg.payload or {})
        except Exception:
            logger.exception("Malformed NOTICE payload: %s", msg.payload)
            return
        render_notice(
            notice,
            label=self.config.service_label,
            subdomain=self._subdomain,
            public_url=self._public_url,
        )

    # ------------------------------------------------------------------
    # Diagnostics — server-toggled debug logging and event echo
    # ------------------------------------------------------------------

    def _handle_log_config(self, msg: ProtocolMessage) -> None:
        """Apply a server-requested log level / diagnostics toggle.

        Sent by the relay (typically from an admin panel action) to crank
        verbosity on a single tunnel without redeploying the client.
        """
        try:
            cfg = LogConfig.model_validate(msg.payload or {})
        except Exception:
            logger.exception("Malformed LOG_CONFIG payload: %s", msg.payload)
            return
        # Apply level to the hle_client logger tree only — we do not touch
        # third-party loggers to avoid leaking unrelated noise back to the
        # relay through DIAGNOSTIC events.
        level_value = getattr(logging, cfg.level, logging.INFO)
        logging.getLogger("hle_client").setLevel(level_value)
        was_enabled = self._diagnostics_enabled
        self._diagnostics_enabled = cfg.diagnostics
        logger.info(
            "LOG_CONFIG applied: level=%s diagnostics=%s tunnel=%s",
            cfg.level,
            cfg.diagnostics,
            self._tunnel_id,
        )
        # On a False->True transition, run a one-shot upstream self-check so
        # the operator immediately sees whether the local service is reachable.
        if cfg.diagnostics and not was_enabled:
            self._spawn(self._probe_service_check())

    # ------------------------------------------------------------------
    # Relay-controlled stream tuning (protocol 1.8)
    # ------------------------------------------------------------------

    def _apply_server_tuning(self, ack: TunnelRegistrationResponse) -> None:
        """Apply the registration ack's tuning, only when the capability echoed."""
        if CAPABILITY_TUNING not in self._server_caps:
            # A reconnect to a relay without tuning must not keep the previous
            # session's snapshot: fall back to the compiled defaults.
            self._apply_tuning(None)
            return
        self._apply_tuning(ack.tuning)

    def _handle_tuning_update(self, msg: ProtocolMessage) -> None:
        """Apply a live tuning snapshot from the relay.

        Ignored unless the relay echoed the capability at registration, so a
        relay that never opted in cannot change the client's behaviour.
        """
        if CAPABILITY_TUNING not in self._server_caps:
            logger.debug("Ignoring TUNING_UPDATE: relay never echoed the tuning capability")
            return
        try:
            update = TuningUpdate.model_validate(msg.payload or {})
        except Exception:
            logger.exception("Malformed TUNING_UPDATE payload: %s", msg.payload)
            return
        self._apply_tuning(update.tuning)

    def _apply_tuning(self, tuning: StreamTuning | None) -> None:
        """Apply one relay tuning snapshot.

        A snapshot replaces the previous one; a field left ``None`` means the
        compiled default. A knob the user set in the environment wins over the
        relay, logged once at DEBUG. The process budget request is recomputed
        here and released on disconnect.
        """
        applied = clamp_tuning(tuning) if tuning is not None else StreamTuning()
        overridden: list[str] = []
        for name, env in _TUNING_ENV.items():
            if getattr(applied, name) is None:
                continue
            if os.environ.get(env):
                overridden.append(name)
                setattr(applied, name, None)
        self._tuning = applied
        if overridden:
            logger.debug(
                "Relay tuning ignored for %s (set in the environment): %s",
                self.config.service_label or self._tunnel_id,
                ", ".join(sorted(overridden)),
            )
        set_tunnel_budget(self, applied.budget_bytes)
        self._endpoint_share_bytes = applied.endpoint_share_bytes
        if self._chunk_budget is not None:
            self._resize_endpoint_budget()

    def _resize_endpoint_budget(self) -> None:
        """Apply the current endpoint share to this tunnel's budget view."""
        layered = self._chunk_budget
        if layered is None:
            return
        share = self._endpoint_share_bytes
        if share is None:
            share = max(1, layered.shared.capacity // 2)
        layered.endpoint.resize(share)

    async def _probe_service_check(self) -> None:
        """Probe the local service once and emit a ``service.check`` diagnostic.

        Best-effort: honours ``verify_ssl``, does not follow redirects, uses a
        short timeout, and never raises. Tries HEAD first, falling back to GET.
        """
        url = self.config.service_url
        verify = self.config.verify_ssl
        # URL-embedded credentials were moved to upstream_basic_auth, so the
        # probe must inject them itself to see the same response a forwarded
        # request would.
        probe_headers: dict[str, str] = {}
        if self.config.upstream_basic_auth is not None:
            uname, upass = self.config.upstream_basic_auth
            token = base64.b64encode(f"{uname}:{upass}".encode()).decode()
            probe_headers["authorization"] = f"Basic {token}"
        # A canonicalised in-cluster name may carry a trailing dot; verify the
        # certificate against the original host the dashboard configured.
        url_host = urlparse(url).hostname or ""
        if self.config.upstream_host or url_host.endswith("."):
            sni = sni_hostname_for(url, self.config.upstream_host)
        else:
            sni = None
        extensions = {"sni_hostname": sni} if sni else None
        start = time.monotonic()
        try:
            async with httpx.AsyncClient(
                verify=upstream_verify(verify),
                follow_redirects=False,
                timeout=5.0,
                trust_env=self.config.trust_env,
            ) as client:
                try:
                    response = await client.head(url, extensions=extensions, headers=probe_headers)
                except httpx.HTTPError:
                    response = await client.get(url, extensions=extensions, headers=probe_headers)
            elapsed_ms = (time.monotonic() - start) * 1000
            data = _service_check_data(url, verify, elapsed_ms, response=response)
        except Exception as exc:
            elapsed_ms = (time.monotonic() - start) * 1000
            data = _service_check_data(url, verify, elapsed_ms, error=exc)
        self._emit_diagnostic("service.check", **data)

    def _emit_diagnostic(self, event: str, **data: Any) -> None:
        """Send a structured DIAGNOSTIC event back to the relay.

        Best-effort and fully gated on ``_diagnostics_enabled`` — older
        relays will never see this message type because the server has to
        opt in via LOG_CONFIG first. Failures are swallowed so diagnostics
        cannot break the data plane.
        """
        if not self._diagnostics_enabled or self._ws is None or self._tunnel_id is None:
            return
        try:
            payload = DiagnosticEvent(event=event, data=_redact_data(data), ts=time.time())
            ws_msg = ProtocolMessage(
                type=MessageType.DIAGNOSTIC,
                tunnel_id=self._tunnel_id,
                payload=payload.model_dump(),
            )
            # Fire-and-forget; do not await on the data plane.
            self._spawn(self._send_diagnostic(ws_msg))
        except Exception:
            logger.debug("Failed to enqueue DIAGNOSTIC event %s", event, exc_info=True)

    async def _send_diagnostic(self, ws_msg: ProtocolMessage) -> None:
        """Best-effort send of a DIAGNOSTIC message; never raises."""
        if self._ws is None:
            return
        with contextlib.suppress(Exception):
            await self._ws.send(ws_msg.model_dump_json())

    def _pop_upstream_error(self, headers: dict[str, Any]) -> str | None:
        """Pop the synthetic upstream-error marker header (case-insensitive).

        The proxy tags synthetic 502/504 responses with ``UPSTREAM_ERROR_HEADER``
        carrying the httpx exception class name. We strip it here so it never
        reaches the browser and return its value for the ``http.upstream_error``
        diagnostic.
        """
        for key in list(headers):
            if key.lower() == UPSTREAM_ERROR_HEADER:
                value = headers.pop(key)
                if isinstance(value, list):
                    return value[0] if value else None
                if isinstance(value, str):
                    return value
                return None
        return None

    def _emit_upstream_error(self, req: ProxiedHttpRequest, status_code: int, reason: str) -> None:
        """Emit an ``http.upstream_error`` diagnostic (gated, best-effort)."""
        self._emit_diagnostic(
            "http.upstream_error",
            request_id=req.request_id,
            method=req.method,
            path=req.path,
            status=status_code,
            reason=reason,
        )

    # ------------------------------------------------------------------
    # Streamed request body receive (protocol 1.7)
    # ------------------------------------------------------------------

    def _register_request_body(self, msg: ProtocolMessage) -> None:
        """Create receive state for a streamed body before its task starts.

        Called from the read loop on HTTP_REQUEST, so chunks arriving right
        behind the request find the state already present. Never awaits.
        """
        payload = msg.payload or {}
        if not payload.get("body_streamed"):
            return
        request_id = msg.request_id or payload.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            return
        self._request_bodies[request_id] = _RequestBodyStream(request_id=request_id)

    def _abort_request_body(self, request_id: str) -> None:
        """Mark a streamed request body aborted and wake its iterator."""
        stream = self._request_bodies.get(request_id)
        if stream is None:
            return
        stream.aborted = True
        stream.queue.put_nowait(None)

    def _handle_request_body_chunk(self, msg: ProtocolMessage) -> None:
        """Queue one decoded request-body chunk. Never awaits (read loop)."""
        try:
            chunk = HttpRequestBodyChunk.model_validate(msg.payload or {})
        except Exception:
            logger.exception("Malformed HTTP_REQUEST_BODY_CHUNK payload: %s", msg.payload)
            return
        stream = self._request_bodies.get(chunk.request_id)
        if stream is None:
            # Late chunks after a cancel or an early upstream answer are normal.
            logger.debug("Dropping body chunk for unknown request %s", chunk.request_id)
            return
        if stream.aborted:
            return
        try:
            data = base64.b64decode(chunk.data, validate=True)
        except Exception:
            logger.warning("Dropping undecodable body chunk for %s", chunk.request_id)
            stream.aborted = True
            stream.queue.put_nowait(None)
            return
        queued = stream.received - stream.consumed
        if queued + len(data) > REQUEST_BODY_INITIAL_WINDOW + REQUEST_BODY_MAX_CHUNK:
            # The relay sent past its credit: a protocol violation. Stop
            # accepting and let httpx abort the upstream request.
            stream.aborted = True
            logger.warning(
                "Relay overran request body credit for %s (received=%d consumed=%d); aborting",
                chunk.request_id,
                stream.received,
                stream.consumed,
            )
            stream.queue.put_nowait(None)
            return
        stream.received += len(data)
        live_stats.stats.add_bytes_in(len(data))
        stream.queue.put_nowait(data)

    def _handle_request_body_end(self, msg: ProtocolMessage) -> None:
        """Queue the end-of-body sentinel. Never awaits (read loop)."""
        try:
            end = HttpRequestBodyEnd.model_validate(msg.payload or {})
        except Exception:
            logger.exception("Malformed HTTP_REQUEST_BODY_END payload: %s", msg.payload)
            return
        stream = self._request_bodies.get(end.request_id)
        if stream is None:
            logger.debug("Dropping body end for unknown request %s", end.request_id)
            return
        if end.aborted:
            stream.aborted = True
        stream.queue.put_nowait(None)

    def _streamed_body(self, ws: _ClientConn, request_id: str) -> AsyncIterator[bytes] | None:
        """The async iterator to hand httpx for a streamed request body."""
        stream = self._request_bodies.get(request_id)
        if stream is None:
            logger.warning("Streamed request %s has no registered body state", request_id)
            return None
        return self._iter_body(ws, stream)

    async def _iter_body(self, ws: _ClientConn, stream: _RequestBodyStream) -> AsyncIterator[bytes]:
        """Yield body chunks to httpx and ack them once handed upstream."""
        try:
            while True:
                chunk = await stream.queue.get()
                if chunk is None:
                    if stream.aborted:
                        raise _RequestBodyAbortedError(stream.request_id)
                    return
                if stream.aborted:
                    raise _RequestBodyAbortedError(stream.request_id)
                yield chunk
                # The generator only resumes once httpx has taken the chunk and
                # handed it to the upstream, so count it consumed here.
                if self._request_bodies.get(stream.request_id) is not stream:
                    return  # the request already finished — send nothing more
                stream.consumed += len(chunk)
                unacked = stream.consumed - stream.acked
                if unacked >= REQUEST_BODY_INITIAL_WINDOW // 2:
                    await self._send_window_update(ws, stream.request_id, unacked)
                    stream.acked += unacked
        finally:
            if self._request_bodies.get(stream.request_id) is stream:
                del self._request_bodies[stream.request_id]

    async def _send_window_update(self, ws: _ClientConn, request_id: str, amount: int) -> None:
        """Tell the relay we have handed *amount* more decoded bytes upstream."""
        update = StreamWindowUpdate(request_id=request_id, bytes=amount)
        msg = ProtocolMessage(
            type=MessageType.STREAM_WINDOW_UPDATE,
            tunnel_id=self._tunnel_id,
            request_id=request_id,
            payload=update.model_dump(),
        )
        try:
            await ws.send(msg.model_dump_json())
        except websockets.exceptions.ConnectionClosed:
            logger.debug("Connection closed while sending window update for %s", request_id)

    # ------------------------------------------------------------------
    # HTTP request handling
    # ------------------------------------------------------------------

    async def _handle_http_request(
        self,
        ws: _ClientConn,
        msg: ProtocolMessage,
    ) -> None:
        """Forward an HTTP request to the local service and return the response."""
        # Webhook mode: reject requests that don't match the registered path prefix
        if self.config.webhook_path:
            prefix = self.config.webhook_path.rstrip("/")
            req_path = _validated_webhook_path((msg.payload or {}).get("path", ""), prefix)
            if req_path is None:
                req = ProxiedHttpRequest.model_validate(msg.payload)
                await self._send_buffered_response(
                    ws,
                    req.request_id,
                    404,
                    {"content-type": "application/json"},
                    b'{"error":"Not found","detail":"This webhook endpoint only accepts '
                    b'requests on the registered path."}',
                )
                self._request_bodies.pop(req.request_id, None)
                return
            # Forward exactly the validated, normalised path.
            if msg.payload is not None:
                msg.payload["path"] = req_path

        # The relay always echoes `chunked_response` when advertised, so the
        # chunked path is the only response path. The whole-body HTTP_RESPONSE
        # is kept for the webhook 404 above and for an aborted request body.
        await self._handle_http_request_chunked(ws, msg)

    async def _send_buffered_response(
        self,
        ws: _ClientConn,
        request_id: str,
        status_code: int,
        headers: dict[str, str | list[str]],
        encoded_body: str | bytes | None,
    ) -> None:
        """Send one whole-body HTTP_RESPONSE back over the tunnel."""
        if isinstance(encoded_body, bytes):
            encoded_body = base64.b64encode(encoded_body).decode("ascii")
        response = ProxiedHttpResponse(
            request_id=request_id,
            status_code=status_code,
            headers=headers,
            body=encoded_body,
        )
        response_msg = ProtocolMessage(
            type=MessageType.HTTP_RESPONSE,
            tunnel_id=self._tunnel_id,
            request_id=request_id,
            payload=response.model_dump(),
        )
        try:
            await ws.send(response_msg.model_dump_json())
        except websockets.exceptions.ConnectionClosed:
            logger.debug("Connection closed while sending HTTP response for %s", request_id)

    async def _handle_http_request_chunked(
        self,
        ws: _ClientConn,
        msg: ProtocolMessage,
    ) -> None:
        """Forward HTTP request using chunked streaming response."""
        req = ProxiedHttpRequest.model_validate(msg.payload)
        # One proxied request, counted before the upstream is dialled so an
        # aborted upload still shows up. See hle_client.live_stats.
        live_stats.stats.http_requests += 1

        # Register this task so the server can cancel it via HTTP_REQUEST_CANCEL.
        current = asyncio.current_task()
        if current is not None:
            self._active_chunked[req.request_id] = current

        body: bytes | AsyncIterator[bytes] | None
        if req.body_streamed:
            body = self._streamed_body(ws, req.request_id)
        else:
            body = base64.b64decode(req.body) if req.body is not None else None
            if body is not None:
                live_stats.stats.add_bytes_in(len(body))

        chunk_index = 0
        total_bytes = 0
        # Stats are only carried when the relay echoed the tuning capability;
        # otherwise the END frame is byte-for-byte what it always was.
        tuning_active = CAPABILITY_TUNING in self._server_caps
        budget_stats: dict[str, float] | None = {"budget_wait_ms": 0.0} if tuning_active else None
        # Resolve the coalescer read size once, at stream start: a relay tuning
        # change applies to new streams, and streams already running keep theirs.
        stream_read_size = (
            self._tuning.read_size if self._tuning.read_size is not None else upstream_chunk_size()
        )
        started = time.monotonic()

        def _end_stats() -> dict[str, int] | None:
            if not tuning_active:
                return None
            budget_wait_ms = 0
            if budget_stats is not None:
                budget_wait_ms = int(budget_stats["budget_wait_ms"])
            return {
                "bytes": total_bytes,
                "frames": chunk_index,
                "ms": int((time.monotonic() - started) * 1000),
                "budget_wait_ms": budget_wait_ms,
                "read_size": stream_read_size,
            }

        shared = get_chunk_budget()
        if self._chunk_budget is None or self._chunk_budget.shared is not shared:
            self._chunk_budget = endpoint_budget(shared, self._endpoint_share_bytes)
        budget = self._chunk_budget

        try:
            # No cap on concurrent streams: the byte budget bounds memory, and
            # streams over it wait (backpressure) instead of failing. This
            # endpoint can hold at most half the process budget, so other
            # tunnels served by the same process are never starved.
            stream = self._proxy.stream_http(
                method=req.method,
                path=req.path,
                headers=req.headers,
                body=body,
                query_string=req.query_string,
                budget=budget,
                read_size=stream_read_size,
                flush_ms=self._tuning.flush_ms,
                stats=budget_stats,
            )
            try:
                while True:
                    try:
                        status_code, resp_headers, chunk = await anext(stream)
                    except StopAsyncIteration:
                        break
                    if status_code is not None:
                        # First yield: send START. Strip + report any synthetic
                        # upstream-error marker before it reaches the browser.
                        if status_code >= 500:
                            live_stats.stats.http_5xx += 1
                        headers_out = resp_headers or {}
                        reason = self._pop_upstream_error(headers_out)
                        if reason is not None:
                            self._emit_upstream_error(req, status_code, reason)
                        start = HttpResponseStart(
                            request_id=req.request_id,
                            status_code=status_code,
                            headers=headers_out,
                        )
                        start_msg = ProtocolMessage(
                            type=MessageType.HTTP_RESPONSE_START,
                            tunnel_id=self._tunnel_id,
                            request_id=req.request_id,
                            payload=start.model_dump(),
                        )
                        await ws.send(start_msg.model_dump_json())
                    elif chunk is not None:
                        # Body chunk. Serialise once, then drop every
                        # intermediate copy before awaiting the send so only
                        # the frame string is alive across it.
                        encoded = base64.b64encode(chunk).decode("ascii")
                        ch = HttpResponseChunk(
                            request_id=req.request_id,
                            chunk_index=chunk_index,
                            data=encoded,
                        )
                        chunk_msg = ProtocolMessage(
                            type=MessageType.HTTP_RESPONSE_CHUNK,
                            tunnel_id=self._tunnel_id,
                            request_id=req.request_id,
                            payload=ch.model_dump(),
                        )
                        frame = chunk_msg.model_dump_json()
                        total_bytes += len(chunk)
                        live_stats.stats.add_bytes_out(len(chunk))
                        del encoded, ch, chunk_msg, chunk
                        await ws.send(frame)
                        chunk_index += 1
            finally:
                # Closing the generator releases any budget still held for the
                # in-flight chunk and stops the upstream read, also when this
                # task is cancelled.
                with contextlib.suppress(Exception):
                    await stream.aclose()

            # Send END
            end = HttpResponseEnd(request_id=req.request_id, stats=_end_stats())
            end_msg = ProtocolMessage(
                type=MessageType.HTTP_RESPONSE_END,
                tunnel_id=self._tunnel_id,
                request_id=req.request_id,
                payload=end.model_dump(),
            )
            await ws.send(end_msg.model_dump_json())
        except asyncio.CancelledError:
            logger.debug("Chunked stream cancelled by server for %s", req.request_id)
            with contextlib.suppress(Exception):
                end = HttpResponseEnd(
                    request_id=req.request_id,
                    error="cancelled",
                    stats=_end_stats(),
                )
                end_msg = ProtocolMessage(
                    type=MessageType.HTTP_RESPONSE_END,
                    tunnel_id=self._tunnel_id,
                    request_id=req.request_id,
                    payload=end.model_dump(),
                )
                await ws.send(end_msg.model_dump_json())
        except _RequestBodyAbortedError:
            # The relay cancelled or overran the upload: answer with a small
            # error so it is not left waiting, and drop the receive state.
            logger.debug("Request body aborted for %s", req.request_id)
            self._request_bodies.pop(req.request_id, None)
            await self._send_buffered_response(
                ws,
                req.request_id,
                400,
                {"content-type": "text/plain"},
                b"Bad Request: request body aborted",
            )
        except websockets.exceptions.ConnectionClosed:
            logger.debug(
                "Connection closed while sending chunked response for %s",
                req.request_id,
            )
        except UpstreamStreamError as exc:
            # The status (and possibly some body) is already on the wire, so
            # there is no way back to a 502/504: end the stream with the
            # upstream's failure reason instead.
            logger.info(
                "Upstream stream error for %s: %s",
                req.request_id,
                exc.reason,
            )
            with contextlib.suppress(Exception):
                end = HttpResponseEnd(
                    request_id=req.request_id,
                    error=exc.reason,
                    stats=_end_stats(),
                )
                end_msg = ProtocolMessage(
                    type=MessageType.HTTP_RESPONSE_END,
                    tunnel_id=self._tunnel_id,
                    request_id=req.request_id,
                    payload=end.model_dump(),
                )
                await ws.send(end_msg.model_dump_json())
        except Exception:
            logger.exception("Error in chunked response for %s", req.request_id)
            # Try to send error END so server doesn't hang
            with contextlib.suppress(Exception):
                end = HttpResponseEnd(
                    request_id=req.request_id,
                    error="client_error",
                    stats=_end_stats(),
                )
                end_msg = ProtocolMessage(
                    type=MessageType.HTTP_RESPONSE_END,
                    tunnel_id=self._tunnel_id,
                    request_id=req.request_id,
                    payload=end.model_dump(),
                )
                await ws.send(end_msg.model_dump_json())
        finally:
            self._active_chunked.pop(req.request_id, None)
            if req.body_streamed:
                self._request_bodies.pop(req.request_id, None)

    # ------------------------------------------------------------------
    # WebSocket stream handling
    # ------------------------------------------------------------------

    async def _handle_ws_open(
        self,
        ws: _ClientConn,
        msg: ProtocolMessage,
    ) -> None:
        """Open a WebSocket connection to the local service and bridge frames."""
        open_req = WsStreamOpen.model_validate(msg.payload)
        stream_id = open_req.stream_id

        # Guard against SSRF: reject non-relative paths from the relay.
        if not open_req.path.startswith("/") or open_req.path.startswith("//"):
            logger.error("Rejecting non-relative WS path: %s", open_req.path[:100])
            close_msg = ProtocolMessage(
                type=MessageType.WS_CLOSE,
                tunnel_id=self._tunnel_id,
                payload=WsStreamClose(
                    stream_id=stream_id, code=1008, reason="invalid path"
                ).model_dump(),
            )
            with contextlib.suppress(websockets.exceptions.ConnectionClosed):
                await ws.send(close_msg.model_dump_json())
            return

        # Limit concurrent streams to prevent resource exhaustion.
        # Pre-register a placeholder queue so frames arriving from the relay
        # while we're still opening the local WS get buffered rather than
        # dropped (otherwise the very first frame after WS_OPEN — e.g. an
        # auth message — can race the connect() and be silently lost).
        pending_queue: asyncio.Queue[WsStreamFrame] = asyncio.Queue()
        async with self._ws_streams_lock:
            if len(self._ws_streams) >= MAX_WS_STREAMS:
                logger.warning(
                    "WS stream limit reached (%d), rejecting stream_id=%s",
                    MAX_WS_STREAMS,
                    stream_id,
                )
                close_msg = ProtocolMessage(
                    type=MessageType.WS_CLOSE,
                    tunnel_id=self._tunnel_id,
                    payload=WsStreamClose(
                        stream_id=stream_id, code=1013, reason="stream limit reached"
                    ).model_dump(),
                )
                with contextlib.suppress(websockets.exceptions.ConnectionClosed):
                    await ws.send(close_msg.model_dump_json())
                return
            self._ws_streams[stream_id] = pending_queue

        # Build the local WS URL (see _build_local_ws_url for the trailing-
        # slash handling that keeps strict upstreams like Proxmox happy). When
        # the guard canonicalised the target, the URI keeps the authority the
        # dashboard asked for for the Host header, while the TCP connection is
        # directed at the canonical name via websockets' ``host``/``port``
        # keywords. URL-embedded credentials were moved to
        # ``upstream_basic_auth`` in TunnelConfig and are injected as a header
        # below, so they never appear in the URL.
        parsed = urlparse(self.config.service_url)
        canonical_host = parsed.hostname or ""
        canonical_port = parsed.port
        presented_url = _registered_service_url(self.config)
        # Origin never carries userinfo; strip it from the authority.
        origin_netloc = parsed.netloc.rpartition("@")[2]
        if self.config.upstream_host:
            origin_netloc = self.config.upstream_host
        local_ws_url = _build_local_ws_url(presented_url, open_req.path)
        if local_ws_url is None:
            logger.error(
                "Rejecting WS path that escapes the service base path: %s",
                open_req.path[:100],
            )
            async with self._ws_streams_lock:
                self._ws_streams.pop(stream_id, None)
            close_msg = ProtocolMessage(
                type=MessageType.WS_CLOSE,
                tunnel_id=self._tunnel_id,
                payload=WsStreamClose(
                    stream_id=stream_id, code=1008, reason="invalid path"
                ).model_dump(),
            )
            with contextlib.suppress(websockets.exceptions.ConnectionClosed):
                await ws.send(close_msg.model_dump_json())
            return

        # Strip WebSocket handshake and hop-by-hop headers — these belong to
        # the browser↔relay connection, not the client↔local service connection.
        clean_headers = {
            k: v
            for k, v in (open_req.headers or {}).items()
            if k.lower() not in _WS_HOP_BY_HOP_HEADERS
        }

        # Rewrite Origin to match the local service so the upstream server
        # doesn't reject the WebSocket handshake with a CORS 403.
        local_origin = f"{parsed.scheme}://{origin_netloc}"
        for k in list(clean_headers):
            if k.lower() == "origin":
                clean_headers[k] = local_origin

        # Inject upstream Basic Auth if configured (same as HTTP path).
        if self.config.upstream_basic_auth is not None:
            uname, upass = self.config.upstream_basic_auth
            token = base64.b64encode(f"{uname}:{upass}".encode()).decode()
            clean_headers["authorization"] = f"Basic {token}"

        # Match HTTP proxy TLS behaviour: verify with a default context when
        # asked, otherwise an unverified one. A wss:// URI rejects an explicit
        # ``ssl=None``, so a context must always be supplied.
        import ssl

        ws_ssl: ssl.SSLContext | None = None
        if local_ws_url.startswith("wss://"):
            if self.config.verify_ssl:
                ws_ssl = ssl.create_default_context()
            else:
                ws_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ws_ssl.check_hostname = False
                ws_ssl.verify_mode = ssl.CERT_NONE

        # Connect to the canonical name but keep the original authority in the
        # URI (so it is the Host header). The certificate is verified against
        # the original host the dashboard configured, without the trailing dot
        # canonicalisation added, since that is what the certificate names.
        connect_kwargs: dict[str, Any] = {}
        if self.config.upstream_host and canonical_host:
            connect_kwargs["host"] = canonical_host
            if canonical_port is not None:
                connect_kwargs["port"] = canonical_port
        if local_ws_url.startswith("wss://"):
            tls_host = sni_hostname_for(self.config.service_url, self.config.upstream_host)
            if tls_host:
                connect_kwargs["server_hostname"] = tls_host
        if self.config.upstream_host or not self.config.trust_env:
            # An in-cluster target must not go through an environment proxy: the
            # proxy cannot reach the canonical name, and passing ``host=``
            # alongside a proxy raises inside websockets. ``proxy=None`` forces
            # a direct connection.
            connect_kwargs["proxy"] = None

        # Extract the browser-requested subprotocols so websockets propagates
        # them in the upstream handshake. The header value is a comma-separated
        # list (RFC 6455 §4.1).
        requested_subprotocols: list[str] = []
        for k, v in list(clean_headers.items()):
            if k.lower() == "sec-websocket-protocol":
                requested_subprotocols = [p.strip() for p in v.split(",") if p.strip()]
                # Remove from headers — websockets.connect adds it back from
                # the `subprotocols` arg and rejects the duplicate.
                clean_headers.pop(k)
                break

        try:
            local_ws = await websockets.connect(
                local_ws_url,
                additional_headers=clean_headers,
                subprotocols=requested_subprotocols or None,
                ssl=ws_ssl,
                # Match the control-plane ceiling. The library default is 1 MB,
                # which breaks upstreams that send single frames bigger than
                # that — e.g. Home Assistant's config/entity_registry/list
                # response easily exceeds 1 MB on a populated install. The
                # relay always negotiates fragmentation, so the relay link has
                # no per-message cap below the reassembly ceiling, and neither
                # does this one.
                max_size=MAX_MESSAGE_SIZE,
                **connect_kwargs,
            )
        except Exception as exc:
            logger.exception("Failed to open local WS connection to %s", local_ws_url)
            async with self._ws_streams_lock:
                self._ws_streams.pop(stream_id, None)
                self._recent_closed_streams.append(stream_id)
            reason = _redact_secrets(f"{type(exc).__name__}: {exc}")[:_WS_CLOSE_REASON_MAX]
            close_msg = ProtocolMessage(
                type=MessageType.WS_CLOSE,
                tunnel_id=self._tunnel_id,
                payload=WsStreamClose(
                    stream_id=stream_id,
                    code=1011,
                    reason=reason or "local connect failed",
                    diagnostics=_upstream_connect_diagnostics(local_ws_url, exc),
                ).model_dump(),
            )
            with contextlib.suppress(websockets.exceptions.ConnectionClosed):
                await ws.send(close_msg.model_dump_json())
            return

        # Report the negotiated subprotocol to the relay so it can complete
        # the browser-facing 101 handshake with the matching Sec-WebSocket-
        # Protocol header (protocol 1.5+). Older relays ignore unknown
        # message types, so this is safe to always send.
        accept_msg = ProtocolMessage(
            type=MessageType.WS_ACCEPT,
            tunnel_id=self._tunnel_id,
            payload=WsStreamAccept(
                stream_id=stream_id,
                subprotocol=local_ws.subprotocol,
            ).model_dump(),
        )
        with contextlib.suppress(websockets.exceptions.ConnectionClosed):
            await ws.send(accept_msg.model_dump_json())

        # Drain the buffered frames into the live local WS BEFORE swapping
        # the slot, all while holding the streams lock. This is critical:
        # if we swap first then drain, a new frame arriving via
        # _handle_ws_frame would find `local_ws` in the slot and send
        # directly — ahead of the still-buffered earlier frames. That
        # reorders the wire (e.g. `subscribe_*` before `auth`) and many
        # WS protocols treat any out-of-order frame as a fatal protocol
        # violation, dropping the TCP without a close frame (code 1006).
        # Holding the lock through the drain serializes _handle_ws_frame
        # behind us, so frames keep landing in the queue until we install
        # the live socket atomically.
        #
        # If the relay already sent a WS_CLOSE while we were connecting,
        # the placeholder is gone — abandon the upstream we just opened
        # rather than leak it.
        async with self._ws_streams_lock:
            current = self._ws_streams.get(stream_id)
            if current is not pending_queue:
                with contextlib.suppress(Exception):
                    await local_ws.close(code=1000, reason="closed during connect")
                logger.info(
                    "Discarding local WS opened after WS_CLOSE: stream_id=%s",
                    stream_id,
                )
                return

            drained_ok = True
            while True:
                try:
                    buffered = pending_queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                try:
                    if buffered.is_binary:
                        await local_ws.send(base64.b64decode(buffered.data))
                    else:
                        await local_ws.send(buffered.data)
                except websockets.exceptions.ConnectionClosed:
                    logger.info(
                        "Local WS closed while flushing buffered frames: stream_id=%s",
                        stream_id,
                    )
                    drained_ok = False
                    break
                except Exception:
                    logger.exception(
                        "Error flushing buffered frames to local WS: stream_id=%s",
                        stream_id,
                    )
                    drained_ok = False
                    break

            if drained_ok:
                # Atomically install the live socket — _handle_ws_frame can
                # now send directly since order is guaranteed by the lock.
                self._ws_streams[stream_id] = local_ws
            else:
                # Upstream died mid-drain. Drop the slot so future frames
                # are recognized as unknown-stream rather than enqueued
                # into a placeholder that nothing will ever drain.
                self._ws_streams.pop(stream_id, None)
                self._recent_closed_streams.append(stream_id)
                with contextlib.suppress(Exception):
                    await local_ws.close()
                return

        # Initialize per-stream stats so close-time diagnostics carry counts
        # and durations for every stream — not gated on diagnostics_enabled.
        self._ws_stream_stats[stream_id] = {
            "opened_monotonic": time.monotonic(),
            "frames_in": 0,
            "frames_out": 0,
            "bytes_in": 0,
            "bytes_out": 0,
            "last_in_monotonic": None,
            "last_out_monotonic": None,
        }
        logger.info("WS stream opened: stream_id=%s -> %s", stream_id, local_ws_url)
        live_stats.stats.ws_streams_opened += 1
        self._emit_diagnostic(
            "ws.open",
            stream_id=stream_id,
            local_url=local_ws_url,
            path=open_req.path,
        )

        # Start a background task that reads from the local WS and sends
        # frames back through the relay tunnel.
        self._spawn(self._ws_local_reader(ws, local_ws, stream_id))

    async def _ws_local_reader(
        self,
        relay_ws: _ClientConn,
        local_ws: _ClientConn,
        stream_id: str,
    ) -> None:
        """Read frames from a local WS and forward them to the relay.

        Captures the upstream close code/reason verbatim and forwards them in
        the WS_CLOSE message so the relay (and ultimately the browser) sees
        the real reason the upstream service closed — instead of always
        defaulting to ``1000 ""``. This is generic to any upstream WS service.
        """
        close_code: int = 1000
        close_reason: str = ""
        exc_type: str | None = None
        try:
            async for frame_data in local_ws:
                if isinstance(frame_data, bytes):
                    data_str = base64.b64encode(frame_data).decode("ascii")
                    is_binary = True
                    size = len(frame_data)
                else:
                    data_str = frame_data
                    is_binary = False
                    size = len(frame_data)

                stats = self._ws_stream_stats.get(stream_id)
                if stats is not None:
                    stats["frames_in"] += 1
                    stats["bytes_in"] += size
                    stats["last_in_monotonic"] = time.monotonic()
                live_stats.stats.add_bytes_in(size)

                frame_payload = WsStreamFrame(
                    stream_id=stream_id,
                    data=data_str,
                    is_binary=is_binary,
                )
                frame_msg = ProtocolMessage(
                    type=MessageType.WS_FRAME,
                    tunnel_id=self._tunnel_id,
                    payload=frame_payload.model_dump(),
                )
                await relay_ws.send(frame_msg.model_dump_json())
        except websockets.exceptions.ConnectionClosed as exc:
            # Prefer the close code from the exception (covers abnormal closes
            # where local_ws.close_code may not yet be populated).
            close_code = exc.code or getattr(local_ws, "close_code", None) or 1006
            raw_reason = exc.reason or getattr(local_ws, "close_reason", "") or ""
            close_reason = _redact_secrets(raw_reason)[:_WS_CLOSE_REASON_MAX]
            exc_type = type(exc).__name__
            logger.info(
                "Local WS connection closed: stream_id=%s code=%d reason=%r",
                stream_id,
                close_code,
                close_reason,
            )
        except MessageTooLargeError as exc:
            # Too big even to fragment: close this stream, not the tunnel.
            close_code = exc.close_code
            close_reason = _redact_secrets(str(exc))[:_WS_CLOSE_REASON_MAX]
            exc_type = type(exc).__name__
            logger.warning("Upstream WS message too large: stream_id=%s %s", stream_id, exc)
            with contextlib.suppress(Exception):
                await local_ws.close(code=close_code, reason=close_reason)
        except Exception as exc:
            close_code = 1011
            close_reason = _redact_secrets(f"{type(exc).__name__}: {exc}")[:_WS_CLOSE_REASON_MAX]
            exc_type = type(exc).__name__
            logger.exception("Error reading from local WS: stream_id=%s", stream_id)
        else:
            # async-for ended without an exception (rare path — peer half-closed
            # cleanly). Read the recorded close metadata from the connection.
            close_code = getattr(local_ws, "close_code", None) or 1000
            raw_reason = getattr(local_ws, "close_reason", "") or ""
            close_reason = _redact_secrets(raw_reason)[:_WS_CLOSE_REASON_MAX]
        finally:
            async with self._ws_streams_lock:
                self._ws_streams.pop(stream_id, None)
                self._recent_closed_streams.append(stream_id)
            stats = self._ws_stream_stats.pop(stream_id, None)
            diagnostics = _build_ws_close_diagnostics(stats, exc_type)
            # Notify the relay that this stream is closed, preserving the
            # upstream-reported close code, reason and rich per-stream stats.
            with contextlib.suppress(Exception):
                close_msg = ProtocolMessage(
                    type=MessageType.WS_CLOSE,
                    tunnel_id=self._tunnel_id,
                    payload=WsStreamClose(
                        stream_id=stream_id,
                        code=close_code,
                        reason=close_reason,
                        diagnostics=diagnostics,
                    ).model_dump(),
                )
                await relay_ws.send(close_msg.model_dump_json())
            self._emit_diagnostic(
                "ws.close",
                stream_id=stream_id,
                code=close_code,
                reason=close_reason,
                **(diagnostics or {}),
            )

    async def _handle_ws_frame(self, msg: ProtocolMessage) -> None:
        """Forward a WS frame received from the relay to the local WS connection.

        If the local WS is still being established (placeholder queue), the
        frame is buffered and replayed once connect() finishes — preventing
        the lost-frame race that breaks any protocol whose first message must
        arrive promptly after the upgrade (e.g. WS auth handshakes).
        """
        frame = WsStreamFrame.model_validate(msg.payload)
        async with self._ws_streams_lock:
            target = self._ws_streams.get(frame.stream_id)
        if target is None:
            if frame.stream_id in self._recent_closed_streams:
                # Expected race: frames trailing a failed/closed local WS.
                logger.debug("WS_FRAME for recently closed stream_id=%s", frame.stream_id)
            else:
                logger.warning("WS_FRAME for unknown stream_id=%s", frame.stream_id)
            return

        if isinstance(target, asyncio.Queue):
            # Local WS still connecting — buffer until connect() completes.
            await target.put(frame)
            return

        try:
            if frame.is_binary:
                payload = base64.b64decode(frame.data)
                await target.send(payload)
                size = len(payload)
            else:
                await target.send(frame.data)
                size = len(frame.data)
            stats = self._ws_stream_stats.get(frame.stream_id)
            if stats is not None:
                stats["frames_out"] += 1
                stats["bytes_out"] += size
                stats["last_out_monotonic"] = time.monotonic()
            live_stats.stats.add_bytes_out(size)
        except websockets.exceptions.ConnectionClosed:
            logger.info("Local WS already closed for stream_id=%s", frame.stream_id)
            async with self._ws_streams_lock:
                self._ws_streams.pop(frame.stream_id, None)
                self._recent_closed_streams.append(frame.stream_id)

    async def _handle_ws_close(self, msg: ProtocolMessage) -> None:
        """Close a local WS connection when the relay signals stream closure."""
        close_req = WsStreamClose.model_validate(msg.payload)
        async with self._ws_streams_lock:
            target = self._ws_streams.pop(close_req.stream_id, None)
            self._recent_closed_streams.append(close_req.stream_id)
        if target is None:
            return

        # Placeholder queue: connect() is still in flight — nothing to close
        # at the upstream. The pending _handle_ws_open task will discover the
        # stream is gone after connect() finishes and clean up its own socket.
        if isinstance(target, asyncio.Queue):
            logger.info(
                "WS stream closed during connect: stream_id=%s",
                close_req.stream_id,
            )
            return

        with contextlib.suppress(Exception):
            await target.close(code=close_req.code, reason=close_req.reason)
        logger.info("WS stream closed: stream_id=%s", close_req.stream_id)

    # ------------------------------------------------------------------
    # Speed test handling
    # ------------------------------------------------------------------

    async def _handle_speed_test_data(
        self,
        ws: _ClientConn,
        msg: ProtocolMessage,
    ) -> None:
        """Handle a speed test data message from the server."""
        data = SpeedTestData.model_validate(msg.payload)

        if data.total_chunks > MAX_SPEED_TEST_CHUNKS:
            logger.warning(
                "Speed test rejected: total_chunks=%d exceeds limit of %d",
                data.total_chunks,
                MAX_SPEED_TEST_CHUNKS,
            )
            return

        if data.direction == "download":
            # Receiving download test chunks — track timing
            if not hasattr(self, "_speed_test_state"):
                self._speed_test_state: dict[str, dict[str, Any]] = {}

            if data.test_id not in self._speed_test_state:
                self._speed_test_state[data.test_id] = {
                    "start": time.monotonic(),
                    "bytes": 0,
                    "chunks": 0,
                }

            state = self._speed_test_state[data.test_id]
            # Count decoded bytes, not base64 string length (base64 inflates ~33%)
            state["bytes"] += len(data.data) * 3 // 4
            state["chunks"] += 1

            if state["chunks"] >= data.total_chunks:
                elapsed = time.monotonic() - state["start"]
                total_bytes = state["bytes"]
                throughput_mbps = (total_bytes * 8) / (elapsed * 1_000_000) if elapsed > 0 else 0
                result = SpeedTestResult(
                    test_id=data.test_id,
                    direction="download",
                    total_bytes=total_bytes,
                    duration_seconds=round(elapsed, 3),
                    throughput_mbps=round(throughput_mbps, 2),
                )
                result_msg = ProtocolMessage(
                    type=MessageType.SPEED_TEST_RESULT,
                    tunnel_id=self._tunnel_id,
                    payload=result.model_dump(),
                )
                try:
                    await ws.send(result_msg.model_dump_json())
                except websockets.exceptions.ConnectionClosed:
                    logger.debug("Connection closed while sending speed test result")
                del self._speed_test_state[data.test_id]

        elif data.direction == "upload" and data.chunk_index == -1:
            # Upload start signal — generate and send chunks
            upload_chunk_size = min(data.chunk_size_bytes or 65536, MAX_SPEED_TEST_CHUNK_SIZE)
            chunk_data = base64.b64encode(os.urandom(upload_chunk_size)).decode("ascii")
            for i in range(data.total_chunks):
                chunk = SpeedTestData(
                    test_id=data.test_id,
                    direction="upload",
                    chunk_index=i,
                    total_chunks=data.total_chunks,
                    data=chunk_data,
                )
                chunk_msg = ProtocolMessage(
                    type=MessageType.SPEED_TEST_DATA,
                    tunnel_id=self._tunnel_id,
                    payload=chunk.model_dump(),
                )
                try:
                    await ws.send(chunk_msg.model_dump_json())
                except websockets.exceptions.ConnectionClosed:
                    logger.debug("Connection closed during speed test upload")
                    return

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _spawn(self, coro: Coroutine[Any, Any, None]) -> None:
        """Schedule a coroutine as a fire-and-forget task, tracked for cleanup."""
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _install_log_handler(self) -> None:
        """Attach the bounded ring log handler to the ``hle_client`` logger."""
        if self._log_handler is not None:
            return
        handler = _DiagnosticLogHandler(self)
        logging.getLogger("hle_client").addHandler(handler)
        self._log_handler = handler

    def _remove_log_handler(self) -> None:
        """Detach the ring log handler (best-effort)."""
        if self._log_handler is None:
            return
        with contextlib.suppress(Exception):
            logging.getLogger("hle_client").removeHandler(self._log_handler)
        self._log_handler = None

    async def _cleanup(self) -> None:
        """Close all local WS streams, cancel background tasks, and stop the proxy."""
        # Withdraw this tunnel's process budget request so the shared budget
        # shrinks back to the max of whatever tunnels are still live.
        clear_tunnel_budget(self)
        async with self._ws_streams_lock:
            for _stream_id, target in list(self._ws_streams.items()):
                # Skip placeholder queues — there is no upstream socket yet;
                # the in-flight _handle_ws_open task will be cancelled below.
                if isinstance(target, asyncio.Queue):
                    continue
                with contextlib.suppress(Exception):
                    await target.close()
            self._ws_streams.clear()

        for task in list(self._tasks):
            task.cancel()
        self._tasks.clear()

        # Wake any half-received request bodies so their iterators can exit.
        for stream in self._request_bodies.values():
            stream.aborted = True
            stream.queue.put_nowait(None)
        self._request_bodies.clear()

        self._ws = None
        await self._proxy.stop()
