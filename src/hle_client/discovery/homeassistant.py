"""Home Assistant discovery — report HA and its running add-ons.

Only meaningful inside the HA add-on container, where the Supervisor injects
``SUPERVISOR_TOKEN``. The Supervisor API lives at ``http://supervisor`` and
speaks plain HTTP over a local socket, so no TLS configuration is involved.

Addresses are in-network names: an add-on can reach Home Assistant at
``homeassistant.local.hass.io`` and another add-on at its ``hostname`` on the
container-side port. Those are what the agent, living beside them, can dial —
just like the Docker and Kubernetes providers report addresses the agent can
reach rather than public ones.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from typing import Any

import httpx

from hle_client.discovery import SCAN_TIMEOUT
from hle_common.discovery import DiscoveredService

logger = logging.getLogger(__name__)

SUPERVISOR_URL = "http://supervisor"
# Kept well inside SCAN_TIMEOUT: the supervisor-info and self lookups run
# concurrently, then every add-on's info does too, so the whole scan is at most
# two timeouts.
REQUEST_TIMEOUT = SCAN_TIMEOUT / 3

# Whether a failed scan has already been reported at WARNING. A scan runs
# often, so only the first failure is worth an operator's attention.
_scan_failure_warned = False

CORE_ID = "core"
CORE_NAME = "Home Assistant"
CORE_ADDRESS = "http://homeassistant.local.hass.io:8123"
CORE_PORT = 8123

ADDONS_NAMESPACE = "addons"

# Container-side ports that are known not to speak HTTP. When an add-on's only
# surface is a ``network`` port from this set (no ``webui``, no ingress), it is
# reported as a raw TCP target instead of an ``http://`` one: an SSH or MQTT
# port is a valid firepuncher forward, and calling it HTTP would expose a
# broken tunnel. Unknown ports stay HTTP — most are web UIs.
_NON_HTTP_PORTS = frozenset({22, 53, 139, 445, 1883, 3306, 5432, 6379, 8883})


class HomeAssistantProvider:
    """Lists Home Assistant and the add-ons running under its Supervisor."""

    name = "ha"

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        *,
        base_url: str = SUPERVISOR_URL,
        token: str | None = None,
    ) -> None:
        self._transport = transport
        self._base_url = base_url.rstrip("/")
        self._token_override = token

    def available(self) -> bool:
        # No network call: the token's presence is enough to know we are in the
        # add-on container. A token that turns out to be rejected still leaves
        # Home Assistant core reachable, so scan() reports that rather than a
        # broken environment.
        return bool(self._token())

    def _token(self) -> str:
        return self._token_override or os.environ.get("SUPERVISOR_TOKEN", "")

    def _url(self, path: str) -> str:
        return f"{self._base_url}{path}"

    async def scan(self) -> list[DiscoveredService]:
        token = self._token()
        if not token:
            return []

        headers = {"Authorization": f"Bearer {token}"}
        client_kwargs: dict[str, Any] = {
            "base_url": self._base_url,
            "headers": headers,
            "timeout": REQUEST_TIMEOUT,
        }
        # Only pass transport when a test supplied one: patched AsyncClients in
        # the suite accept their own transport and a duplicate keyword fails.
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                return await self._scan(client)
        except Exception as exc:  # noqa: BLE001 — a broken Supervisor must not break the agent
            _log_scan_failure(exc)
            # A Supervisor call the add-on may not make (a missing
            # `hassio_api` permission, a 403) hides the add-on list, but Home
            # Assistant core is dialled directly and is still reachable.
            return [_core_service()]

    async def _scan(self, client: httpx.AsyncClient) -> list[DiscoveredService]:
        # The two discovery calls are independent; running them together keeps
        # the scan inside one request timeout.
        info_resp, self_resp = await asyncio.gather(
            client.get(self._url("/supervisor/info")),
            client.get(self._url("/addons/self/info")),
        )
        info_resp.raise_for_status()
        self_resp.raise_for_status()

        # Every Supervisor reply is wrapped: {"result": "ok", "data": {...}}.
        # ``/supervisor/info`` lists the installed add-ons. Unlike the bare
        # ``/addons`` collection it is readable with the add-on's own
        # ``hassio_api`` permission: the ``homeassistant`` role may call any
        # ``/<something>/info`` but not the collection. Its entries carry no
        # ``installed`` key, which the default below accounts for.
        addons = (info_resp.json().get("data") or {}).get("addons") or []
        self_slug = _slug(self_resp.json().get("data") or {})

        candidates = [
            addon
            for addon in addons
            if addon.get("installed", True)
            and addon.get("state") == "started"
            and _slug(addon)
            and _slug(addon) != self_slug
        ]
        # One add-on whose info fails (removed mid-scan, a Supervisor hiccup) is
        # skipped on its own; it must not hide every other add-on.
        infos = await asyncio.gather(
            *(client.get(self._url(f"/addons/{_slug(addon)}/info")) for addon in candidates),
            return_exceptions=True,
        )

        services = [_core_service()]
        for addon, resp in zip(candidates, infos, strict=True):
            if isinstance(resp, BaseException) or resp.status_code != 200:
                logger.debug("Discovery: skipping add-on %s: info unavailable", _slug(addon))
                continue
            info = resp.json().get("data") or {}
            service = _addon_service(addon, info)
            if service is not None:
                services.append(service)
        return services


def _log_scan_failure(exc: Exception) -> None:
    """Report the first Supervisor failure loudly; later ones stay at DEBUG.

    A rejected call is usually a missing ``hassio_api`` permission, which the
    operator can only fix if they are told — naming the path and status points
    straight at it. The warning is emitted once per process: a scan runs often
    enough that repeating it would flood the log.
    """
    global _scan_failure_warned
    if _scan_failure_warned:
        logger.debug("Discovery: Home Assistant Supervisor scan failed: %s", exc)
        return
    _scan_failure_warned = True
    if isinstance(exc, httpx.HTTPStatusError):
        logger.warning(
            "Discovery: Home Assistant Supervisor refused %s (%d); "
            "check the add-on's hassio_api permission",
            exc.request.url.path,
            exc.response.status_code,
        )
    else:
        logger.warning("Discovery: Home Assistant Supervisor scan failed: %s", exc)


def _core_service() -> DiscoveredService:
    return DiscoveredService(
        provider=HomeAssistantProvider.name,
        id=CORE_ID,
        name=CORE_NAME,
        address=CORE_ADDRESS,
        ports=[CORE_PORT],
        app_protocol="http",
    )


def _addon_service(addon: dict[str, Any], info: dict[str, Any]) -> DiscoveredService | None:
    slug = _slug(info) or _slug(addon)
    if not slug:
        return None

    located = _web_port(info)
    if located is None:
        return None
    port, source = located

    # In-network name: what another add-on/agent resolves. The fallback mirrors
    # the add-on hostname convention (an underscore slug becomes dash-separated).
    hostname = str(info.get("hostname") or slug.replace("_", "-"))
    version = info.get("version") or addon.get("version") or ""

    # A ``network`` port known not to be HTTP (SSH, MQTT, a database) is a raw
    # TCP target, not a web UI. ``webui`` and ingress ports, and every unknown
    # ``network`` port, keep the HTTP label.
    if source == "network" and port in _NON_HTTP_PORTS:
        address = f"tcp://{hostname}:{port}"
        app_protocol = "tcp"
    else:
        address = f"http://{hostname}:{port}"
        app_protocol = "http"

    return DiscoveredService(
        provider=HomeAssistantProvider.name,
        id=slug,
        name=str(info.get("name") or addon.get("name") or slug),
        address=address,
        ports=[port],
        namespace=ADDONS_NAMESPACE,
        labels={"slug": slug, "version": str(version)},
        app_protocol=app_protocol,
    )


_WEBUI_PORT_RE = re.compile(r"\[PORT:(\d+)\]")
_WEBUI_LITERAL_PORT_RE = re.compile(r"^[a-z]+://[^/:]+:(\d+)", re.IGNORECASE)


def _web_port(info: dict[str, Any]) -> tuple[int, str] | None:
    """The container-side port the add-on serves on, and where it came from.

    Returns ``(port, source)`` where ``source`` is ``"webui"``, ``"network"`` or
    ``"ingress"``. The caller only treats the ``network`` source specially: a
    port found there may be a non-HTTP service.

    Preference order:
    1. ``webui``: the add-on's own declaration of its UI, as a template such as
       ``http://[HOST]:[PORT:8096]/``. ``[PORT:8096]`` names the container-side
       port, which is what the agent dials on the add-on network.
    2. The first TCP key of ``network`` (``"8096/tcp"``); its values are
       host-side mappings and are not used.
    3. ``ingress_port``, last: many add-ons accept that port only from the
       Supervisor's ingress proxy and answer anything else with 401/403.
    """
    webui = info.get("webui")
    if isinstance(webui, str) and webui:
        match = _WEBUI_PORT_RE.search(webui) or _WEBUI_LITERAL_PORT_RE.match(webui)
        if match:
            return int(match.group(1)), "webui"
    port = _first_tcp_port(info.get("network"))
    if port is not None:
        return port, "network"
    if info.get("ingress"):
        ingress_port = info.get("ingress_port")
        if isinstance(ingress_port, int) and not isinstance(ingress_port, bool):
            return ingress_port, "ingress"
    return None


def _first_tcp_port(network: object) -> int | None:
    if not isinstance(network, dict):
        return None
    for key in network:
        port, _, proto = str(key).partition("/")
        if proto and proto.lower() != "tcp":
            continue
        try:
            return int(port)
        except ValueError:
            continue
    return None


def _slug(payload: dict[str, Any]) -> str:
    return str(payload.get("slug") or "")
