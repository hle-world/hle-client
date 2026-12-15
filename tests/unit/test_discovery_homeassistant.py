"""Home Assistant discovery through the Supervisor API.

The provider runs only inside the HA add-on, so these tests stand in a
``httpx.MockTransport`` for ``http://supervisor`` and never touch a real
Supervisor. They pin the address choices: an ingress add-on's ``ingress_port``,
otherwise the container-side TCP port from ``network`` (never the host mapping).
A ``network`` port known not to be HTTP (SSH, MQTT, …) is labelled ``tcp://``,
everything else ``http://``.
"""

from __future__ import annotations

import logging

import httpx
import pytest

from hle_client.discovery import homeassistant
from hle_client.discovery.homeassistant import (
    CORE_ADDRESS,
    CORE_PORT,
    HomeAssistantProvider,
)

SELF_SLUG = "local_hle"

# ``/supervisor/info`` entries carry no ``installed`` key; the provider's
# default treats a missing one as installed.
JELLYFIN = {
    "slug": "a0d7b954_jellyfin",
    "name": "Jellyfin",
    "version": "10.9.11",
    "state": "started",
}
JELLYFIN_INFO = {
    "slug": "a0d7b954_jellyfin",
    "name": "Jellyfin",
    "version": "10.9.11",
    "hostname": "a0d7b954-jellyfin",
    "ingress": True,
    "ingress_port": 8099,
    "webui": "http://[HOST]:[PORT:8096]/",
    "network": {"8096/tcp": 8096},
}

# An add-on whose only web surface is the Supervisor's ingress panel.
INGRESS_ONLY = {
    "slug": "core_ingress_only",
    "name": "Ingress Only",
    "version": "1.0.0",
    "state": "started",
}
INGRESS_ONLY_INFO = {
    "slug": "core_ingress_only",
    "name": "Ingress Only",
    "version": "1.0.0",
    "hostname": "core-ingress-only",
    "ingress": True,
    "ingress_port": 8099,
    "network": {},
}

MOSQUITTO = {
    "slug": "core_mosquitto",
    "name": "Mosquitto broker",
    "version": "6.4.1",
    "state": "started",
}
MOSQUITTO_INFO = {
    "slug": "core_mosquitto",
    "name": "Mosquitto broker",
    "version": "6.4.1",
    "hostname": "core-mosquitto",
    "network": {"1883/tcp": 1883, "9001/tcp": 9001},
}

NODE_RED = {
    "slug": "local_node_red",
    "name": "Node-RED",
    "version": "19.0.2",
    "state": "started",
}
NODE_RED_INFO = {
    "slug": "local_node_red",
    "name": "Node-RED",
    "version": "19.0.2",
    "network": {"1880/tcp": 1880},
}

# Terminal & SSH publishes only an SSH port: a firepuncher target, not a web UI.
TERMINAL_SSH = {
    "slug": "core_ssh",
    "name": "Terminal & SSH",
    "version": "9.15.0",
    "state": "started",
}
TERMINAL_SSH_INFO = {
    "slug": "core_ssh",
    "name": "Terminal & SSH",
    "version": "9.15.0",
    "hostname": "core-ssh",
    "network": {"22/tcp": 22},
}

# A plain web add-on with no ``webui`` template and no ingress.
WEB_ADDON = {
    "slug": "local_web",
    "name": "Some Web App",
    "version": "1.0.0",
    "state": "started",
}
WEB_ADDON_INFO = {
    "slug": "local_web",
    "name": "Some Web App",
    "version": "1.0.0",
    "hostname": "local-web",
    "network": {"8080/tcp": 8080},
}


class Supervisor:
    """A minimal stand-in for the Supervisor API."""

    def __init__(self, addons=(), infos=None, self_slug=SELF_SLUG, status=200) -> None:
        self.addons = list(addons)
        self.infos = infos or {}
        self.self_slug = self_slug
        self.status = status
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status, json={})

        path = request.url.path
        if path == "/supervisor/info":
            # The real Supervisor wraps every reply: {"result": "ok", "data": {...}}.
            return httpx.Response(200, json={"result": "ok", "data": {"addons": self.addons}})
        if path == "/addons":
            # The add-on's ``hassio_api`` role may not read the bare collection;
            # the provider must list add-ons through /supervisor/info instead.
            return httpx.Response(403, json={})
        if path == "/addons/self/info":
            return httpx.Response(200, json={"data": {"slug": self.self_slug}})

        slug = path.removeprefix("/addons/").removesuffix("/info")
        if slug in self.infos:
            return httpx.Response(200, json={"data": self.infos[slug]})
        return httpx.Response(404, json={})


@pytest.fixture
def token(monkeypatch):
    monkeypatch.setenv("SUPERVISOR_TOKEN", "test-token")
    return "test-token"


def provider(supervisor: Supervisor) -> HomeAssistantProvider:
    return HomeAssistantProvider(httpx.MockTransport(supervisor))


async def scan(supervisor: Supervisor):
    return await provider(supervisor).scan()


def test_unavailable_without_supervisor_token(monkeypatch):
    monkeypatch.delenv("SUPERVISOR_TOKEN", raising=False)
    assert HomeAssistantProvider().available() is False


def test_available_with_supervisor_token(token):
    assert HomeAssistantProvider().available() is True


async def test_core_entry_is_always_present(token):
    supervisor = Supervisor()
    services = await scan(supervisor)

    assert [s.id for s in services] == ["core"]
    core = services[0]
    assert core.provider == "ha"
    assert core.name == "Home Assistant"
    assert core.address == CORE_ADDRESS
    assert core.ports == [CORE_PORT]


async def test_scan_sends_the_supervisor_token(token):
    supervisor = Supervisor()
    await scan(supervisor)

    assert all(r.headers["Authorization"] == f"Bearer {token}" for r in supervisor.requests)


async def test_list_comes_from_supervisor_info_not_the_addons_collection(token):
    supervisor = Supervisor(addons=[JELLYFIN], infos={JELLYFIN["slug"]: JELLYFIN_INFO})
    services = await scan(supervisor)

    paths = [r.url.path for r in supervisor.requests]
    assert "/supervisor/info" in paths
    # The bare collection answers 403 to this add-on's role; it must not be used.
    assert "/addons" not in paths
    assert [s.id for s in services] == ["core", JELLYFIN["slug"]]


async def test_webui_template_port_wins_over_ingress(token):
    supervisor = Supervisor(addons=[JELLYFIN], infos={JELLYFIN["slug"]: JELLYFIN_INFO})
    services = await scan(supervisor)

    assert [s.id for s in services] == ["core", JELLYFIN["slug"]]
    addon = services[1]
    # The webui's [PORT:8096], not ingress_port: an ingress port often accepts
    # only the Supervisor's ingress proxy.
    assert addon.address == "http://a0d7b954-jellyfin:8096"
    assert addon.ports == [8096]
    assert addon.name == "Jellyfin"
    assert addon.namespace == "addons"
    assert addon.labels == {"slug": JELLYFIN["slug"], "version": "10.9.11"}
    # A webui declaration is always HTTP.
    assert addon.app_protocol == "http"


async def test_started_addon_with_only_a_network_port_uses_container_port(token):
    supervisor = Supervisor(addons=[MOSQUITTO], infos={MOSQUITTO["slug"]: MOSQUITTO_INFO})
    services = await scan(supervisor)

    addon = services[1]
    # First TCP key on the container side; the host mapping is not used. MQTT's
    # 1883 is a raw TCP service, so it must not be labelled HTTP.
    assert addon.address == "tcp://core-mosquitto:1883"
    assert addon.ports == [1883]
    assert addon.app_protocol == "tcp"


async def test_network_port_22_is_listed_as_tcp(token):
    # Terminal & SSH exposes only port 22: a valid firepuncher forward, not a
    # broken HTTP tunnel.
    supervisor = Supervisor(addons=[TERMINAL_SSH], infos={TERMINAL_SSH["slug"]: TERMINAL_SSH_INFO})
    addon = (await scan(supervisor))[1]

    assert addon.address == "tcp://core-ssh:22"
    assert addon.ports == [22]
    assert addon.app_protocol == "tcp"


async def test_network_port_8080_is_listed_as_http(token):
    # An unknown network port is most often a web UI, so it stays HTTP.
    supervisor = Supervisor(addons=[WEB_ADDON], infos={WEB_ADDON["slug"]: WEB_ADDON_INFO})
    addon = (await scan(supervisor))[1]

    assert addon.address == "http://local-web:8080"
    assert addon.ports == [8080]
    assert addon.app_protocol == "http"


async def test_ingress_port_is_listed_as_http(token):
    supervisor = Supervisor(addons=[INGRESS_ONLY], infos={INGRESS_ONLY["slug"]: INGRESS_ONLY_INFO})
    addon = (await scan(supervisor))[1]

    assert addon.address == "http://core-ingress-only:8099"
    assert addon.app_protocol == "http"


async def test_missing_hostname_falls_back_to_the_slug(token):
    supervisor = Supervisor(addons=[NODE_RED], infos={NODE_RED["slug"]: NODE_RED_INFO})
    services = await scan(supervisor)

    assert services[1].address == "http://local-node-red:1880"


async def test_stopped_addon_is_skipped(token):
    stopped = {**JELLYFIN, "state": "stopped"}
    supervisor = Supervisor(addons=[stopped], infos={JELLYFIN["slug"]: JELLYFIN_INFO})
    services = await scan(supervisor)

    assert [s.id for s in services] == ["core"]
    assert not any(r.url.path == f"/addons/{JELLYFIN['slug']}/info" for r in supervisor.requests)


async def test_self_is_skipped(token):
    addon = {**JELLYFIN, "slug": SELF_SLUG}
    supervisor = Supervisor(
        addons=[addon],
        infos={SELF_SLUG: {**JELLYFIN_INFO, "slug": SELF_SLUG}},
        self_slug=SELF_SLUG,
    )
    services = await scan(supervisor)

    assert [s.id for s in services] == ["core"]


async def test_addon_without_tcp_port_is_skipped(token):
    addon = {**MOSQUITTO, "slug": "core_udp_only"}
    info = {**MOSQUITTO_INFO, "slug": "core_udp_only", "network": {"9000/udp": 9000}}
    supervisor = Supervisor(addons=[addon], infos={"core_udp_only": info})
    services = await scan(supervisor)

    assert [s.id for s in services] == ["core"]


async def test_ingress_only_addon_falls_back_to_ingress_port(token):
    supervisor = Supervisor(addons=[INGRESS_ONLY], infos={INGRESS_ONLY["slug"]: INGRESS_ONLY_INFO})
    services = await scan(supervisor)

    assert services[1].address == "http://core-ingress-only:8099"


async def test_one_failing_addon_info_does_not_hide_the_others(token):
    # NODE_RED has no info entry, so its lookup returns 404.
    supervisor = Supervisor(addons=[NODE_RED, MOSQUITTO], infos={MOSQUITTO["slug"]: MOSQUITTO_INFO})
    services = await scan(supervisor)

    assert [s.id for s in services] == ["core", MOSQUITTO["slug"]]


async def test_forbidden_listing_returns_core_and_warns_once(token, caplog, monkeypatch):
    # The warning is once per process; start this test from a clean slate.
    monkeypatch.setattr(homeassistant, "_scan_failure_warned", False)
    supervisor = Supervisor(status=403)

    with caplog.at_level(logging.WARNING, logger="hle_client.discovery.homeassistant"):
        assert [s.id for s in await scan(supervisor)] == ["core"]
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1
        assert "refused /supervisor/info (403)" in warnings[0].getMessage()

        # A later failure stays at DEBUG: no new warning.
        caplog.clear()
        assert [s.id for s in await scan(supervisor)] == ["core"]
        assert not [r for r in caplog.records if r.levelno == logging.WARNING]
