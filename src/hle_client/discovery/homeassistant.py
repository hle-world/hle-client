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
from typing import Any

import httpx

from hle_client.discovery import SCAN_TIMEOUT
from hle_common.discovery import DiscoveredService

logger = logging.getLogger(__name__)

SUPERVISOR_URL = "http://supervisor"
# Kept well inside SCAN_TIMEOUT: the /addons and self lookups run concurrently,
# then every add-on's info does too, so the whole scan is at most two timeouts.
REQUEST_TIMEOUT = SCAN_TIMEOUT / 3

CORE_ID = "core"
CORE_NAME = "Home Assistant"
CORE_ADDRESS = "http://homeassistant.local.hass.io:8123"
CORE_PORT = 8123

ADDONS_NAMESPACE = "addons"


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
        # add-on container. A token that turns out to be rejected makes scan()
        # return nothing rather than reporting a broken environment.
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
            # One line: a missing `hassio_api` permission produces a 403 here,
            # and the operator needs to know why nothing was reported.
            logger.debug("Discovery: Home Assistant Supervisor scan failed: %s", exc)
            return []

    async def _scan(self, client: httpx.AsyncClient) -> list[DiscoveredService]:
        # The two discovery calls are independent; running them together keeps
        # the scan inside one request timeout.
        addons_resp, self_resp = await asyncio.gather(
            client.get(self._url("/addons")),
            client.get(self._url("/addons/self/info")),
        )
        addons_resp.raise_for_status()
        self_resp.raise_for_status()

        addons = addons_resp.json().get("addons") or []
        self_slug = _slug((self_resp.json().get("data") or {}))

        candidates = [
            addon
            for addon in addons
            if addon.get("installed", True)
            and addon.get("state") == "started"
            and _slug(addon)
            and _slug(addon) != self_slug
        ]
        if candidates:
            infos = await asyncio.gather(
                *(client.get(self._url(f"/addons/{_slug(addon)}/info")) for addon in candidates)
            )
            for resp in infos:
                resp.raise_for_status()
        else:
            infos = []

        services = [_core_service()]
        for addon, resp in zip(candidates, infos, strict=True):
            info = resp.json().get("data") or {}
            service = _addon_service(addon, info)
            if service is not None:
                services.append(service)
        return services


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

    port = _web_port(info)
    if port is None:
        return None

    # In-network name: what another add-on/agent resolves. The fallback mirrors
    # the add-on hostname convention (an underscore slug becomes dash-separated).
    hostname = str(info.get("hostname") or slug.replace("_", "-"))
    version = info.get("version") or addon.get("version") or ""

    return DiscoveredService(
        provider=HomeAssistantProvider.name,
        id=slug,
        name=str(info.get("name") or addon.get("name") or slug),
        address=f"http://{hostname}:{port}",
        ports=[port],
        namespace=ADDONS_NAMESPACE,
        labels={"slug": slug, "version": str(version)},
        app_protocol="http",
    )


def _web_port(info: dict[str, Any]) -> int | None:
    """The add-on's web port: ingress first, else its first TCP network port.

    ``ingress_port`` is how Supervisor maps the add-on's UI, so it is the right
    port whenever the add-on advertises a web interface. Otherwise the
    ``network`` mapping says which container-side ports exist; its keys are
    ``"8096/tcp"`` and its values are host-side mappings we must not use.
    """
    if info.get("webui") or info.get("ingress"):
        ingress_port = info.get("ingress_port")
        if isinstance(ingress_port, int) and not isinstance(ingress_port, bool):
            return ingress_port
    return _first_tcp_port(info.get("network"))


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