"""Tests for firepuncher: allowlist enforcement and the byte path."""

from __future__ import annotations

import asyncio
import contextlib
import json

import pytest
import websockets

from hle_client.errors import HleError
from hle_client.firepuncher import FpAgentSide, FpLocalClient
from hle_common.fp_protocol import (
    LOCAL_NETWORKS,
    ForwardRule,
    FpData,
    FpErrorCode,
    FpMsgType,
    FpOpen,
    default_rules,
    is_allowed,
    is_metadata_target,
)


class Collector:
    """Captures frames an fp side would have sent."""

    def __init__(self) -> None:
        self.frames: list[dict] = []

    async def __call__(self, raw: str) -> None:
        self.frames.append(json.loads(raw))

    def of_type(self, mtype: str) -> list[dict]:
        return [f for f in self.frames if f.get("type") == mtype]

    def first(self, mtype: str) -> dict | None:
        found = self.of_type(mtype)
        return found[0] if found else None


class TestBuildForwards:
    """Pairing repeated --to with repeated --port."""

    @staticmethod
    def _build(targets, ports=()):
        from hle_client.fp_cmd import _build_forwards

        return _build_forwards(tuple(targets), tuple(ports), "127.0.0.1")

    def test_a_single_target_derives_its_port(self):
        forwards = self._build(["22"])
        assert len(forwards) == 1
        assert forwards[0].target_host == "localhost"
        assert forwards[0].bind_port == 9022

    def test_ports_pair_with_targets_in_order(self):
        forwards = self._build(["22", "5432"], [9923])
        assert forwards[0].bind_port == 9923  # given
        assert forwards[1].bind_port == 14432  # derived

    def test_several_targets_in_one_command(self):
        forwards = self._build(["192.168.1.101:22", "nas:445"])
        assert [(f.target_host, f.target_port) for f in forwards] == [
            ("192.168.1.101", 22),
            ("nas", 445),
        ]

    def test_a_port_collision_is_refused_with_the_fix_in_the_message(self):
        """Two targets deriving the same local port would silently fight."""
        import click

        with pytest.raises(click.BadParameter) as excinfo:
            self._build(["nas:22", "rpi:22"])
        assert "--port" in str(excinfo.value)

    def test_more_ports_than_targets_is_a_mistake_worth_naming(self):
        import click

        with pytest.raises(click.BadParameter):
            self._build(["22"], [9922, 9923])


class TestResolveCommand:
    """`hle fp ... -- <command>`: what actually gets run."""

    @staticmethod
    def _forwards(*ports):
        from hle_client.fp_cmd import Forward

        return [
            Forward(target_host="h", target_port=22, bind_host="127.0.0.1", bind_port=p)
            for p in ports
        ]

    def test_no_command_means_run_until_interrupted(self):
        from hle_client.fp_cmd import _resolve_command

        assert _resolve_command((), self._forwards(9922)) is None

    def test_port_placeholder_is_substituted(self):
        """A derived port cannot be hardcoded by the caller who never chose it."""
        from hle_client.fp_cmd import _resolve_command

        argv = _resolve_command(("ssh", "-p", "{port}", "me@127.0.0.1"), self._forwards(9922))
        assert argv == ["ssh", "-p", "9922", "me@127.0.0.1"]

    def test_numbered_placeholders_address_each_forward(self):
        from hle_client.fp_cmd import _resolve_command

        argv = _resolve_command(("x", "{port1}", "{port2}"), self._forwards(9922, 14432))
        assert argv == ["x", "9922", "14432"]

    def test_a_leading_separator_is_not_the_command(self):
        from hle_client.fp_cmd import _resolve_command

        assert _resolve_command(("--", "ls"), self._forwards(9922)) == ["ls"]

    def test_a_separator_with_nothing_after_it_is_an_error(self):
        import click

        from hle_client.fp_cmd import _resolve_command

        with pytest.raises(click.BadParameter):
            _resolve_command(("--",), self._forwards(9922))


class TestUpfrontAllowlistCheck:
    """Refusing before offering the forward, not after ssh fails.

    Reported from a real session: the CLI printed the agent's allowlist, then
    announced `Forwarding ... → 192.168.1.101:22` and `Try: ssh -p 9923 ...`
    for a target that allowlist already excluded. The refusal only arrived when
    ssh connected, as `Connection closed by 127.0.0.1 port 9923`.
    """

    @staticmethod
    def _check(allowed, host, port):
        from hle_client.fp_cmd import _explain_if_not_allowed

        return _explain_if_not_allowed(allowed, host, port)

    def test_a_disallowed_target_is_named_before_anything_is_offered(self):
        message = self._check(["localhost:*"], "192.168.1.101", 22)
        assert message is not None
        assert "192.168.1.101:22" in message
        assert "localhost:*" in message
        assert "dashboard" in message

    def test_an_allowed_target_says_nothing(self):
        assert self._check(["192.168.0.0/16:*"], "192.168.1.101", 22) is None

    def test_a_port_specific_rule_is_honoured(self):
        assert self._check(["192.168.1.101:22"], "192.168.1.101", 22) is None
        assert self._check(["192.168.1.101:22"], "192.168.1.101", 5432) is not None

    def test_an_unreadable_allowlist_does_not_block_the_forward(self):
        """The agent is the authority; guessing "refused" here would be worse.

        A rule the client cannot parse — a newer relay, a form this version
        doesn't know — must not turn into a refusal for a forward that would
        have worked.
        """
        assert self._check(["@local"], "192.168.1.101", 22) is None

    def test_an_empty_allowlist_is_left_to_the_agent(self):
        assert self._check([], "192.168.1.101", 22) is None

    def test_a_name_is_left_to_the_agent_to_resolve(self):
        """Only the agent knows what `nas` resolves to on its own network."""
        assert self._check(["192.168.0.0/16:*"], "nas", 445) is None


class TestLocalNetworkSentinel:
    """`@local` — expanded by the agent, ignored everywhere else."""

    def test_the_agent_expands_it_to_its_own_networks(self, monkeypatch):
        from hle_client import firepuncher

        monkeypatch.setattr(firepuncher, "is_local", lambda host: host == "192.168.1.101")
        agent = FpAgentSide(send=Collector(), rules=[ForwardRule(host=LOCAL_NETWORKS)])

        assert agent._target_allowed("192.168.1.101", 22)
        assert not agent._target_allowed("93.184.216.34", 443)

    def test_a_port_on_the_sentinel_still_narrows_it(self, monkeypatch):
        from hle_client import firepuncher

        monkeypatch.setattr(firepuncher, "is_local", lambda host: True)
        agent = FpAgentSide(send=Collector(), rules=[ForwardRule(host=LOCAL_NETWORKS, port=22)])

        assert agent._target_allowed("192.168.1.101", 22)
        assert not agent._target_allowed("192.168.1.101", 5432)

    def test_it_matches_nothing_without_the_agent_expanding_it(self):
        """The relay and dashboard must never resolve it — wrong machine."""
        assert not ForwardRule(host=LOCAL_NETWORKS).matches("192.168.1.101", 22)

    def test_the_refusal_names_the_networks_not_the_sentinel(self, monkeypatch):
        """ "@local" tells the operator nothing about why their address failed."""
        from hle_client import firepuncher

        monkeypatch.setattr(firepuncher, "is_local", lambda host: False)
        monkeypatch.setattr(
            firepuncher, "describe_local_networks", lambda: ["192.168.100.0/24", "127.0.0.0/8"]
        )
        agent = FpAgentSide(send=Collector(), rules=[ForwardRule(host=LOCAL_NETWORKS)])

        assert agent.describe_rules() == ["192.168.100.0/24", "127.0.0.0/8"]

    def test_the_default_carries_static_ranges_for_older_agents(self):
        """An agent that cannot read the sentinel must not be left with nothing.

        It sees one unreadable rule plus the private ranges — broader than the
        loopback it has today, rather than a total refusal.
        """
        rules = default_rules()
        assert any(r.host == LOCAL_NETWORKS for r in rules)
        without_sentinel = [r for r in rules if r.host != LOCAL_NETWORKS]
        assert is_allowed(without_sentinel, "192.168.1.101", 22)
        assert not is_allowed(without_sentinel, "93.184.216.34", 443)


class TestCloseHandling:
    """Losing the relay must not produce a traceback.

    A relay restart used to crash `hle fp` with a raw
    ConnectionClosedError. Deployments are routine, so the forward has to ride
    through them the way the agent already does.
    """

    def test_relay_restart_is_described_in_plain_words(self):
        from websockets.frames import Close

        from hle_client.fp_cmd import _close_reason

        exc = websockets.exceptions.ConnectionClosedError(Close(1012, "service restart"), None)
        assert _close_reason(exc) == "relay restarting"

    def test_reason_falls_back_to_the_code(self):
        from websockets.frames import Close

        from hle_client.fp_cmd import _close_reason

        exc = websockets.exceptions.ConnectionClosedError(Close(1006, ""), None)
        assert "1006" in _close_reason(exc)

    def test_no_close_frame_is_handled(self):
        from hle_client.fp_cmd import _close_reason

        exc = websockets.exceptions.ConnectionClosedError(None, None)
        assert _close_reason(exc) == "no close frame"

    @pytest.mark.parametrize("code", [4001, 4003])
    def test_credential_failures_are_fatal(self, code):
        """Retrying a rejected key just repeats the rejection."""
        from hle_client.fp_cmd import _FATAL_CLOSE_CODES

        assert code in _FATAL_CLOSE_CODES

    @pytest.mark.parametrize("code", [1012, 1006, 1001, 4404])
    def test_transient_failures_are_retried(self, code):
        """Restarts, network drops, and an offline agent are all recoverable."""
        from hle_client.fp_cmd import _FATAL_CLOSE_CODES

        assert code not in _FATAL_CLOSE_CODES


class _ScriptedWS:
    """One fake relay session: replies to the hello, then ends.

    ``first`` is the JSON the relay sends back after ``fp_hello``. ``then``
    is an exception to raise from the message loop, standing in for the
    connection dropping mid-session.
    """

    def __init__(self, first: dict, then: Exception | None = None) -> None:
        self._first = first
        self._then = then
        self.sent: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> bool:
        return False

    async def send(self, raw: str) -> None:
        self.sent.append(raw)

    async def recv(self) -> str:
        return json.dumps(self._first)

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self._then is not None:
            raise self._then
        raise StopAsyncIteration


class TestReconnectPacing:
    """How `hle fp` behaves while it can't serve the forward.

    Reported from a real relay deploy: the forward printed the same
    "agent is not connected" line repeatedly and took far too long to come
    back, because waiting for an agent shared the backoff counter used for
    unreachable-relay retries.
    """

    async def _run_until_exhausted(self, monkeypatch, sessions, capsys):
        """Drive _run through `sessions`, returning (sleeps, output)."""
        from hle_client import fp_cmd

        remaining = list(sessions)
        sleeps: list[float] = []

        def fake_connect(uri, **kw):
            if not remaining:
                raise KeyboardInterrupt  # ends the loop deterministically
            nxt = remaining.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        monkeypatch.setattr(fp_cmd.websockets, "connect", fake_connect)
        monkeypatch.setattr(fp_cmd.asyncio, "sleep", fake_sleep)

        with contextlib.suppress(KeyboardInterrupt):
            await fp_cmd._run(
                api_key="hle_x",
                agent="rpi",
                forward=fp_cmd.Forward(
                    target_host="localhost",
                    target_port=22,
                    bind_host="127.0.0.1",
                    bind_port=0,
                ),
                relay_host="hle.world",
                relay_port=443,
            )
        return sleeps, capsys.readouterr().out

    def _offline(self):
        return _ScriptedWS(
            {
                "type": "fp_error",
                "code": "agent_offline",
                "message": "Agent 'rpi' is not connected right now.",
            }
        )

    def _welcome(self, then=None):
        return _ScriptedWS(
            {"type": "fp_welcome", "agent_public_id": "abc-123", "allowed": ["localhost:*"]},
            then=then,
        )

    async def test_waiting_for_an_agent_uses_the_short_schedule(self, monkeypatch, capsys):
        """Not the connection backoff: the relay answered, so polling is cheap."""
        sleeps, _ = await self._run_until_exhausted(
            monkeypatch, [self._offline(), self._offline(), self._offline()], capsys
        )
        from hle_client.fp_cmd import AGENT_WAIT_DELAY, MAX_AGENT_WAIT_DELAY

        assert sleeps[0] == AGENT_WAIT_DELAY
        assert max(sleeps) <= MAX_AGENT_WAIT_DELAY

    async def test_agent_wait_never_reaches_the_connection_ceiling(self, monkeypatch, capsys):
        """The bug: an agent that returned after a blip still cost up to 30s."""
        from hle_client.fp_cmd import MAX_RECONNECT_DELAY

        sleeps, _ = await self._run_until_exhausted(
            monkeypatch, [self._offline() for _ in range(8)], capsys
        )
        assert len(sleeps) == 8, sleeps
        assert max(sleeps) < MAX_RECONNECT_DELAY, sleeps

    async def test_the_offline_message_is_not_repeated(self, monkeypatch, capsys):
        """Four identical lines read as a fault; the retry is working."""
        _, out = await self._run_until_exhausted(
            monkeypatch, [self._offline() for _ in range(4)], capsys
        )
        assert out.count("not connected right now") == 1

    async def test_reaching_the_relay_clears_a_stale_connection_backoff(self, monkeypatch, capsys):
        """A network outage then an agent wait must not inherit the old delay.

        Two unreachable-relay failures grow the connection delay to 4s. Once the
        relay answers — even with 'agent offline' — the network is demonstrably
        fine, so the next real reconnect should start from 1s again.
        """
        sessions = [
            OSError("no route to host"),
            OSError("no route to host"),
            self._offline(),
            self._welcome(then=ConnectionResetError("dropped")),
        ]
        sleeps, _ = await self._run_until_exhausted(monkeypatch, sessions, capsys)
        # 1s, 2s (connection backoff), 2s (agent wait), then back to 1s.
        assert sleeps[:2] == [1.0, 2.0]
        assert sleeps[-1] == 1.0

    async def test_first_connection_prints_the_banner(self, monkeypatch, capsys):
        _, out = await self._run_until_exhausted(
            monkeypatch,
            [self._offline(), self._welcome(then=ConnectionResetError("dropped"))],
            capsys,
        )
        assert "Forwarding" in out
        assert "Reconnected" not in out

    async def test_recovery_after_a_drop_is_announced(self, monkeypatch, capsys):
        """Coming back must be as visible as going away, or the user can't tell
        whether the forward is usable again."""
        _, out = await self._run_until_exhausted(
            monkeypatch,
            [
                self._welcome(then=ConnectionResetError("dropped")),
                self._offline(),
                self._welcome(then=ConnectionResetError("dropped again")),
            ],
            capsys,
        )
        assert "Reconnected" in out

    async def test_a_rejected_key_still_exits_rather_than_looping(self, monkeypatch, capsys):
        from hle_client import fp_cmd

        session = _ScriptedWS({"type": "fp_error", "code": "forbidden", "message": "nope"})
        monkeypatch.setattr(fp_cmd.websockets, "connect", lambda uri, **kw: session)
        monkeypatch.setattr(fp_cmd.asyncio, "sleep", lambda s: asyncio.sleep(0))

        with pytest.raises(HleError):
            await fp_cmd._run(
                api_key="hle_x",
                agent="rpi",
                forward=fp_cmd.Forward(
                    target_host="localhost",
                    target_port=22,
                    bind_host="127.0.0.1",
                    bind_port=0,
                ),
                relay_host="hle.world",
                relay_port=443,
            )


class TestRelayKeepalive:
    """Busy forwards must not be dropped and quiet ones must not be closed.

    Reported from a real VNC forward: the library's default 20s ping timeout
    dropped a healthy busy connection ("keepalive ping timeout"), and the relay
    closed a quiet one after an hour ("Idle timeout").
    """

    async def test_connect_uses_the_relaxed_ping_settings(self, monkeypatch):
        from websockets.exceptions import ConnectionClosedError
        from websockets.frames import Close

        from hle_client import fp_cmd

        captured: dict = {}

        def fake_connect(uri, **kw):
            captured.update(kw)
            # A fatal close ends the retry loop without a sleep, so the settings
            # actually handed to the socket are the ones worth asserting.
            return _ScriptedWS(
                {"type": "fp_welcome", "agent_public_id": "abc-123", "allowed": []},
                then=ConnectionClosedError(Close(4001, "rejected"), None),
            )

        monkeypatch.setattr(fp_cmd.websockets, "connect", fake_connect)

        with pytest.raises(HleError):
            await fp_cmd._run(
                api_key="hle_x",
                agent="rpi",
                forward=fp_cmd.Forward(
                    target_host="localhost",
                    target_port=22,
                    bind_host="127.0.0.1",
                    bind_port=0,
                ),
                relay_host="hle.world",
                relay_port=443,
            )

        assert captured["ping_interval"] == fp_cmd.FP_PING_INTERVAL
        assert captured["ping_timeout"] == fp_cmd.FP_PING_TIMEOUT

    async def test_keepalive_sends_and_stops_when_the_connection_closes(self):
        """The frame must not start with ``fp_`` or the relay forwards it."""
        from websockets.exceptions import ConnectionClosedError

        from hle_client import fp_cmd

        sent: list[str] = []

        class FakeWS:
            async def send(self, raw: str) -> None:
                sent.append(raw)
                if len(sent) >= 2:
                    raise ConnectionClosedError(None, None)

        with pytest.raises(ConnectionClosedError):
            await fp_cmd._keepalive(FakeWS(), interval=0.01)  # type: ignore[arg-type]

        assert [json.loads(raw) for raw in sent] == [
            {"type": "keepalive"},
            {"type": "keepalive"},
        ]
        assert not sent[0].startswith('{"type": "fp')


class TestForwardRule:
    def test_exact_host_and_port(self):
        rule = ForwardRule(host="localhost", port=22)
        assert rule.matches("localhost", 22)
        assert not rule.matches("localhost", 23)
        assert not rule.matches("nas", 22)

    def test_wildcard_port(self):
        rule = ForwardRule(host="nas")
        assert rule.matches("nas", 22)
        assert rule.matches("nas", 8096)
        assert not rule.matches("other", 22)

    @pytest.mark.parametrize("alias", ["127.0.0.1", "LOCALHOST", "::1", "[::1]", "localhost."])
    def test_loopback_aliases_are_one_target(self, alias):
        # An allowlist of localhost:22 must not be bypassable (or accidentally
        # missed) by spelling loopback differently.
        assert ForwardRule(host="localhost", port=22).matches(alias, 22)

    def test_loopback_alias_in_rule_matches_plain(self):
        assert ForwardRule(host="127.0.0.1", port=22).matches("localhost", 22)

    def test_str_renders_wildcard(self):
        assert str(ForwardRule(host="nas")) == "nas:*"
        assert str(ForwardRule(host="nas", port=22)) == "nas:22"


class TestIsAllowed:
    def test_default_covers_the_agent_and_its_private_networks(self):
        """The homelab, which is the thing an agent exists to reach.

        Loopback-only answered the wrong question: it allowed just the one box
        the agent happened to run on, while `hle expose --service
        https://192.168.100.200:8006` — same agent, same LAN, same credential —
        has never been restricted at all.
        """
        rules = default_rules()
        assert is_allowed(rules, "localhost", 22)
        assert is_allowed(rules, "127.0.0.1", 5432)
        assert is_allowed(rules, "192.168.1.50", 22)
        assert is_allowed(rules, "10.0.0.5", 5432)
        assert is_allowed(rules, "172.16.4.1", 443)

    def test_the_default_stops_at_the_public_internet(self):
        """The line worth keeping: an agent is not an outbound proxy.

        Reaching a public host is a legitimate thing to want and a rule away;
        it is just not something every agent should do out of the box.
        """
        rules = default_rules()
        assert not is_allowed(rules, "93.184.216.34", 443)
        assert not is_allowed(rules, "8.8.8.8", 53)

    def test_172_16_is_bounded_at_the_right_place(self):
        """RFC 1918 is 172.16/12 — 172.32 is public and must not slip in."""
        rules = default_rules()
        assert is_allowed(rules, "172.31.255.254", 22)
        assert not is_allowed(rules, "172.32.0.1", 22)

    def test_private_ipv6_is_covered_too(self):
        rules = default_rules()
        assert is_allowed(rules, "fd00::1", 22)
        assert not is_allowed(rules, "2001:4860:4860::8888", 53)

    def test_empty_rules_allow_nothing(self):
        # "Not configured" must read as closed, not open.
        assert not is_allowed([], "localhost", 22)


class TestMetadataRefusal:
    """Cloud metadata must not be reachable through a forward by default.

    On a cloud VM the link-local range is the metadata service, so a default
    that included it handed the instance's IAM credentials to anyone who could
    open a forward. It is refused by address on top of the allowlist.
    """

    def test_the_default_excludes_metadata(self):
        rules = default_rules()
        assert not is_allowed(rules, "169.254.169.254", 80)
        assert not is_allowed(rules, "169.254.170.2", 80)
        assert not is_allowed(rules, "fd00:ec2::254", 80)
        assert is_allowed(rules, "192.168.1.5", 80)

    def test_a_rule_covering_link_local_still_refuses_metadata(self):
        rules = [ForwardRule(host="169.254.0.0/16")]
        assert not is_allowed(rules, "169.254.169.254", 80)
        # The rest of the range is still usable.
        assert is_allowed(rules, "169.254.1.1", 80)

    def test_metadata_is_detected_through_an_ipv4_mapped_spelling(self):
        assert is_metadata_target("::ffff:169.254.169.254")

    @pytest.mark.parametrize(
        "host",
        [
            "fd00:ec2::254%eth0",  # scope id
            "[fd00:ec2::254%25eth0]".replace("%25", "%"),
            "FD00:EC2:0:0:0:0:0:254",  # long, upper-case form
            "::ffff:169.254.169.254",  # IPv4-mapped
            "::ffff:a9fe:a9fe",  # IPv4-mapped, hex
            "::169.254.169.254",  # IPv4-compatible
            "2002:a9fe:a9fe::",  # 6to4
            "64:ff9b::a9fe:a9fe",  # NAT64
            "64:ff9b::169.254.170.2",  # NAT64, ECS endpoint
            "fe80::1%eth0",  # scoped link-local
            "169.254.169.254.",  # trailing dot
        ],
    )
    def test_metadata_is_detected_in_every_spelling(self, host):
        assert is_metadata_target(host), host
        assert not is_allowed([ForwardRule(host="::/0")], host, 80)

    def test_teredo_embedding_metadata_is_detected(self):
        # Teredo stores the client IPv4 bit-inverted in the low 32 bits.
        assert not is_metadata_target("2001:0:4136:e378:8000:63bf:3fff:fdd2")  # ordinary
        assert is_metadata_target("2001:0:a9fe:a9fe::1")  # server field

    def test_ordinary_addresses_are_not_metadata(self):
        for host in ("10.0.0.5", "::ffff:10.0.0.5", "fd00::1", "2002:c0a8:101::", "example.com"):
            assert not is_metadata_target(host), host

    def test_the_operator_can_opt_metadata_back_in(self):
        rules = [ForwardRule(host="169.254.169.254", port=80)]
        assert is_allowed(rules, "169.254.169.254", 80, allow_metadata=True)

    async def test_at_local_does_not_open_metadata(self, monkeypatch):
        """`@local` on a VM can cover link-local, so the sentinel path refuses too."""
        from hle_client import firepuncher

        monkeypatch.setattr(firepuncher, "is_local", lambda host: True)
        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host=LOCAL_NETWORKS)])

        await agent.handle(
            FpOpen(stream_id="s1", target_host="169.254.169.254", target_port=80).model_dump()
        )

        assert out.first(FpMsgType.ERROR)["code"] == FpErrorCode.NOT_ALLOWED


class TestCidrRules:
    """A rule may name a network, so a LAN needn't be listed address by address."""

    def test_a_cidr_rule_matches_addresses_inside_it(self):
        rule = ForwardRule(host="192.168.1.0/24")
        assert rule.matches("192.168.1.50", 22)
        assert not rule.matches("192.168.100.50", 22)

    def test_a_port_still_narrows_a_network(self):
        rule = ForwardRule(host="192.168.1.0/24", port=22)
        assert rule.matches("192.168.1.50", 22)
        assert not rule.matches("192.168.1.50", 5432)

    def test_a_name_is_never_matched_against_a_network(self):
        """Resolution happens on the agent at connect time.

        Allowing a name here on the strength of what it resolves to *now* would
        check one answer and then use another.
        """
        assert not ForwardRule(host="10.0.0.0/8").matches("nas.local", 22)

    def test_a_malformed_rule_matches_nothing_rather_than_everything(self):
        """An allowlist entry nobody can parse must fail closed."""
        assert not ForwardRule(host="192.168.1.0/99").matches("192.168.1.5", 22)
        assert not ForwardRule(host="not/a/network").matches("192.168.1.5", 22)

    def test_an_exact_host_rule_is_unaffected(self):
        rule = ForwardRule(host="192.168.1.50")
        assert rule.matches("192.168.1.50", 22)
        assert not rule.matches("192.168.1.51", 22)


class TestAgentSideAuthorization:
    async def test_refuses_target_outside_allowlist(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host="localhost", port=22)])

        await agent.handle(
            FpOpen(stream_id="s1", target_host="192.168.1.50", target_port=5432).model_dump()
        )

        err = out.first(FpMsgType.ERROR)
        assert err is not None
        assert err["code"] == FpErrorCode.NOT_ALLOWED
        assert "192.168.1.50:5432" in err["message"]
        assert not out.of_type(FpMsgType.READY)

    async def test_refuses_allowed_host_on_wrong_port(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host="localhost", port=22)])

        await agent.handle(
            FpOpen(stream_id="s1", target_host="localhost", target_port=5432).model_dump()
        )

        assert out.first(FpMsgType.ERROR)["code"] == FpErrorCode.NOT_ALLOWED

    async def test_empty_allowlist_refuses_everything(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=[])

        await agent.handle(
            FpOpen(stream_id="s1", target_host="localhost", target_port=22).model_dump()
        )

        assert out.first(FpMsgType.ERROR)["code"] == FpErrorCode.NOT_ALLOWED

    async def test_unreachable_target_reports_cleanly(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host="localhost")])

        # Port 1 on loopback: allowed by the rules, but nothing is listening.
        await agent.handle(
            FpOpen(stream_id="s1", target_host="localhost", target_port=1).model_dump()
        )

        err = out.first(FpMsgType.ERROR)
        assert err is not None
        assert err["code"] in (FpErrorCode.UNREACHABLE, FpErrorCode.TIMEOUT)

    async def test_malformed_frame_does_not_raise(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=default_rules())
        # Missing required fields — must be reported, not propagated.
        await agent.handle({"type": FpMsgType.OPEN, "stream_id": "s1"})
        assert out.first(FpMsgType.ERROR)["code"] == FpErrorCode.INTERNAL

    async def test_unknown_frame_is_ignored(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=default_rules())
        await agent.handle({"type": "fp_bogus", "stream_id": "s1"})
        assert out.frames == []


class TestAgentSideDataPath:
    async def test_forwards_bytes_both_ways(self):
        """Agent dials a real echo server and relays bytes in both directions."""
        received: list[bytes] = []

        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            data = await reader.read(100)
            received.append(data)
            writer.write(b"PONG:" + data)
            await writer.drain()
            # Must close: from 3.12, `Server.wait_closed()` waits for open
            # connections, so a handler that returns without closing hangs
            # `async with server` forever. On 3.11 it returned immediately and
            # this leak was invisible.
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host="localhost", port=port)])

        async with server:
            await agent.handle(
                FpOpen(stream_id="s1", target_host="127.0.0.1", target_port=port).model_dump()
            )
            assert out.first(FpMsgType.READY) is not None

            await agent.handle(FpData.of("s1", b"PING").model_dump())
            await asyncio.sleep(0.1)  # let the echo round-trip

            await agent.close_all()

        assert received == [b"PING"]
        data_frames = out.of_type(FpMsgType.DATA)
        assert data_frames, "expected the echo to come back as fp_data"
        assert FpData.model_validate(data_frames[0]).payload() == b"PONG:PING"

    async def test_data_for_unknown_stream_is_dropped(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=default_rules())
        await agent.handle(FpData.of("never-opened", b"x").model_dump())
        assert out.frames == []


class TestLocalClient:
    async def test_accepted_connection_opens_a_stream_and_forwards(self):
        out = Collector()
        client = FpLocalClient(send=out, target_host="localhost", target_port=22, connected=True)
        server = await client.serve("127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async with server:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            await asyncio.sleep(0.05)

            opened = out.first(FpMsgType.OPEN)
            assert opened is not None
            assert opened["target_host"] == "localhost"
            assert opened["target_port"] == 22
            sid = opened["stream_id"]

            # The agent accepts, so local bytes start flowing as fp_data.
            await client.handle({"type": FpMsgType.READY, "stream_id": sid})
            writer.write(b"SSH-2.0-test")
            await writer.drain()
            await asyncio.sleep(0.05)

            sent = out.of_type(FpMsgType.DATA)
            assert sent, "expected local bytes to be forwarded"
            assert FpData.model_validate(sent[0]).payload() == b"SSH-2.0-test"

            # And bytes from the agent reach the local socket.
            await client.handle(FpData.of(sid, b"SSH-2.0-remote").model_dump())
            assert await asyncio.wait_for(reader.read(14), timeout=2) == b"SSH-2.0-remote"

            writer.close()
            await client.close_all()

    async def test_connections_are_refused_while_the_relay_is_down(self):
        """The port stays bound across a reconnect, but doesn't accept blindly.

        Keeping the listener up means `ssh rpi` works again the moment the relay
        returns, without restarting `hle fp`. Accepting connections while
        disconnected would instead leave the caller hanging until the ready
        timeout for a relay we already know isn't there.
        """
        out = Collector()
        client = FpLocalClient(send=out, target_host="localhost", target_port=22, connected=False)
        server = await client.serve("127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async with server:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            # Dropped immediately, and no fp_open was sent to a dead connection.
            assert await asyncio.wait_for(reader.read(), timeout=2) == b""
            assert out.frames == []
            writer.close()

    async def test_stream_that_never_gets_ready_times_out(self):
        """A silent agent must not wedge the local connection forever."""
        out = Collector()
        client = FpLocalClient(send=out, target_host="localhost", target_port=22, ready_timeout=0.1)
        server = await client.serve("127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            # No ready, no error — the handler gives up and drops the socket.
            assert await asyncio.wait_for(reader.read(), timeout=5) == b""
            writer.close()

    async def test_refusal_closes_the_local_connection(self):
        """A refused stream must drop the local socket, not hang the caller."""
        out = Collector()
        seen: list[str] = []
        client = FpLocalClient(
            send=out,
            target_host="nope",
            target_port=5432,
            on_error=seen.append,
            connected=True,
        )
        server = await client.serve("127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async with server:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            await asyncio.sleep(0.05)
            sid = out.first(FpMsgType.OPEN)["stream_id"]

            await client.handle(
                {
                    "type": FpMsgType.ERROR,
                    "stream_id": sid,
                    "code": FpErrorCode.NOT_ALLOWED,
                    "message": "nope:5432 is not allowed",
                }
            )
            # The local side should see EOF rather than blocking forever.
            assert await asyncio.wait_for(reader.read(), timeout=2) == b""
            assert seen == ["nope:5432 is not allowed"]

            writer.close()
            await client.close_all()

    async def test_open_send_failure_leaks_nothing_and_raises_nothing(self):
        """A relay that dies as a local client arrives must not print a traceback.

        The open is sent after the stream is registered. When that send fails
        the exception used to escape into asyncio's client_connected_cb, and the
        registered stream, its ready event and the local socket were all left
        behind. Nothing may escape; the stream and its socket are cleaned up.
        """
        from websockets.exceptions import ConnectionClosedError

        class RecordingWriter:
            def __init__(self) -> None:
                self.closed = False

            def write(self, _data: bytes) -> None:
                pass

            async def drain(self) -> None:
                pass

            def close(self) -> None:
                self.closed = True

            async def wait_closed(self) -> None:
                pass

        async def send(_raw: str) -> None:
            raise ConnectionClosedError(None, None)

        client = FpLocalClient(send=send, target_host="localhost", target_port=22, connected=True)
        writer = RecordingWriter()

        # No exception escapes _on_client.
        await client._on_client(_FakeReader(), writer)  # type: ignore[arg-type]

        assert client._streams == {}
        assert client._ready == {}
        assert writer.closed


class TestServerFirstBytes:
    """A service that greets on accept (SSH, SMTP, MySQL) must not lose it.

    The agent sends FP_READY and then the service's first bytes back to back, so
    the receive loop can process the DATA before ``_on_client`` resumes from
    ``ready.wait()``. The greeting used to be dropped as an unknown stream, and
    SSH then failed with ``kex_exchange_identification`` / "banner exchange".
    """

    async def test_ready_then_data_back_to_back_reaches_the_local_writer(self):
        out = Collector()
        client = FpLocalClient(send=out, target_host="localhost", target_port=22, connected=True)
        server = await client.serve("127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async with server:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            try:
                await asyncio.sleep(0.05)
                sid = out.first(FpMsgType.OPEN)["stream_id"]

                # Back to back with no event-loop turn in between: exactly the
                # ordering the agent produces when the service speaks first.
                await client.handle({"type": FpMsgType.READY, "stream_id": sid})
                await client.handle(FpData.of(sid, b"SSH-2.0-greeting").model_dump())

                got = await asyncio.wait_for(reader.read(len(b"SSH-2.0-greeting")), timeout=2)
                assert got == b"SSH-2.0-greeting"
            finally:
                # Close both ends even on failure, or the server's shutdown
                # waits forever for this connection's handler.
                writer.close()
                await client.close_all()


class _FakeWriter:
    def write(self, _data: bytes) -> None:
        pass

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


class _FakeReader:
    async def read(self, _n: int) -> bytes:
        return b""


class _BlockingReader:
    """Never returns, so a stream stays open for the duration of a test."""

    async def read(self, _n: int) -> bytes:
        await asyncio.Event().wait()
        return b""  # pragma: no cover


class TestKubernetesFirepuncher:
    """In a cluster the relay's rules are not enough: the guard runs too."""

    @staticmethod
    def _guard(**kw):
        from hle_client.k8s_targets import KubernetesTargetGuard

        kw.setdefault("pod_namespace", "default")
        return KubernetesTargetGuard(**kw)

    @pytest.mark.parametrize(
        "host",
        ["169.254.169.254", "10.96.0.1", "127.0.0.1"],
    )
    async def test_open_to_a_refused_target_is_refused(self, host):
        from hle_common.fp_protocol import default_rules

        out = Collector()
        agent = FpAgentSide(
            send=out,
            rules=default_rules(),
            enabled=True,
            target_guard=self._guard(allow_raw_urls=True, kube_service_host="10.96.0.1"),
        )

        await agent.handle(FpOpen(stream_id="s1", target_host=host, target_port=80).model_dump())

        err = out.first(FpMsgType.ERROR)
        assert err is not None
        assert err["code"] == FpErrorCode.NOT_ALLOWED
        assert not out.of_type(FpMsgType.READY)

    async def test_disabled_firepuncher_refuses_every_open(self):
        out = Collector()
        agent = FpAgentSide(send=out, rules=default_rules(), enabled=False)

        await agent.handle(
            FpOpen(stream_id="s1", target_host="localhost", target_port=22).model_dump()
        )

        err = out.first(FpMsgType.ERROR)
        assert err is not None
        assert err["code"] == FpErrorCode.NOT_ALLOWED
        assert "disabled" in err["message"]
        assert not out.of_type(FpMsgType.READY)

    async def test_the_checked_ip_is_dialled_not_the_name(self, monkeypatch):
        """Resolving once and dialling that IP closes the rebinding gap."""
        from hle_client import firepuncher

        dialled: list[tuple[str, int]] = []

        async def fake_open(host, port):
            dialled.append((host, port))
            return _FakeReader(), _FakeWriter()

        monkeypatch.setattr(firepuncher.asyncio, "open_connection", fake_open)

        out = Collector()
        agent = FpAgentSide(
            send=out,
            rules=[ForwardRule(host="ha")],
            enabled=True,
            target_guard=self._guard(
                resolver=lambda host: _resolve_to(host, "10.0.0.5"),
            ),
        )

        await agent.handle(FpOpen(stream_id="s1", target_host="ha", target_port=8080).model_dump())

        assert dialled == [("10.0.0.5", 8080)]
        assert out.first(FpMsgType.READY) is not None
        await agent.close_all()


async def _resolve_to(host: str, address: str) -> list[str]:
    if host.rstrip(".").startswith("kubernetes.default.svc."):
        return ["10.96.0.1"]
    return [address]


class TestStreamCap:
    """The cap covers opens that are still in flight, not just registered ones."""

    async def test_concurrent_opens_cannot_exceed_the_cap(self, monkeypatch):
        from hle_client import firepuncher
        from hle_client.firepuncher import MAX_STREAMS

        release = asyncio.Event()
        dialling = 0

        async def slow_open(_host, _port):
            nonlocal dialling
            dialling += 1
            await release.wait()
            return _FakeReader(), _FakeWriter()

        monkeypatch.setattr(firepuncher.asyncio, "open_connection", slow_open)

        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host="localhost")])
        count = MAX_STREAMS + 25
        tasks = [
            asyncio.create_task(
                agent.handle(
                    FpOpen(stream_id=f"s{i}", target_host="localhost", target_port=1).model_dump()
                )
            )
            for i in range(count)
        ]

        # Let every open reach the synchronous reservation before any dial can
        # finish: without it, all of them would pass the cap check.
        for _ in range(5):
            await asyncio.sleep(0)

        errors = out.of_type(FpMsgType.ERROR)
        assert len(errors) == count - MAX_STREAMS
        assert all(e["code"] == FpErrorCode.INTERNAL for e in errors)
        assert dialling <= MAX_STREAMS

        release.set()
        await asyncio.gather(*tasks)
        assert dialling == MAX_STREAMS
        await agent.close_all()

    async def test_a_repeated_stream_id_is_refused_without_a_second_dial(self, monkeypatch):
        """A repeated id used to open a second socket and orphan the first.

        It also slipped past the cap: ``_reserve_open`` treated the id as
        already counted, so N opens for one id cost one slot but N dials.
        """
        from hle_client import firepuncher
        from hle_client.firepuncher import MAX_STREAMS

        dialled: list[str] = []

        async def one_open(host, _port):
            dialled.append(host)
            return _BlockingReader(), _FakeWriter()

        monkeypatch.setattr(firepuncher.asyncio, "open_connection", one_open)

        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host="localhost")])

        count = MAX_STREAMS * 2  # 256 opens, all for the same id
        tasks = [
            asyncio.create_task(
                agent.handle(
                    FpOpen(stream_id="dup", target_host="localhost", target_port=1).model_dump()
                )
            )
            for _ in range(count)
        ]
        for _ in range(5):
            await asyncio.sleep(0)
        await asyncio.gather(*tasks)

        assert dialled == ["localhost"]  # exactly one dial
        assert "dup" in agent._streams  # the existing stream is untouched
        assert len(out.of_type(FpMsgType.READY)) == 1
        errors = out.of_type(FpMsgType.ERROR)
        assert len(errors) == count - 1
        assert all(e["code"] == FpErrorCode.INTERNAL for e in errors)
        assert not agent._pending_opens
        await agent.close_all()

    async def test_a_failed_open_releases_its_slot(self, monkeypatch):
        from hle_client import firepuncher
        from hle_client.firepuncher import MAX_STREAMS

        async def refused_open(_host, _port):
            raise OSError("connection refused")

        monkeypatch.setattr(firepuncher.asyncio, "open_connection", refused_open)

        out = Collector()
        agent = FpAgentSide(send=out, rules=[ForwardRule(host="localhost")])

        for i in range(MAX_STREAMS + 5):
            await agent.handle(
                FpOpen(stream_id=f"s{i}", target_host="localhost", target_port=1).model_dump()
            )

        # Every dial failed, so every slot was released and all opens were
        # attempted rather than refused by the cap.
        assert len(out.of_type(FpMsgType.ERROR)) == MAX_STREAMS + 5
        assert not agent._pending_opens


class TestIosPythonCommand:
    """A trailing Python command segfaults a-Shell, so refuse it with the fix.

    iOS has no fork/exec: a-Shell runs the command inside its own process, and
    starting a second interpreter on top of the running one aborts the runtime.
    The forward itself is fine; only the command has to move to another window.
    """

    @staticmethod
    def _forwards():
        from hle_client.fp_cmd import Forward

        return [
            Forward(target_host="localhost", target_port=22, bind_host="127.0.0.1", bind_port=9922)
        ]

    @staticmethod
    def _record_launches(monkeypatch):
        """Replace the spawner, returning the argv lists it was handed."""
        from hle_client import fp_cmd

        launched: list[tuple] = []

        class _Proc:
            async def wait(self):
                return 0

        async def fake_exec(*args, **kwargs):
            launched.append(args)
            return _Proc()

        monkeypatch.setattr(fp_cmd.asyncio, "create_subprocess_exec", fake_exec)
        return launched

    async def test_a_python_command_is_refused_on_ios(self, monkeypatch):
        from hle_client import fp_cmd

        launched = self._record_launches(monkeypatch)
        monkeypatch.setattr(fp_cmd, "is_ios", lambda: True)

        with pytest.raises(HleError) as excinfo:
            await fp_cmd._run_command(["python3", "x.py"], self._forwards(), agent="rpi")

        assert excinfo.value.exit_code == 126
        message = str(excinfo.value)
        assert "rpi" in message
        assert "HLE_FP_PORT=9922" in message
        assert "one window" in message and "another" in message
        assert launched == []  # nothing was started

    async def test_the_running_interpreter_is_refused_too(self, monkeypatch):
        import sys

        from hle_client import fp_cmd

        launched = self._record_launches(monkeypatch)
        monkeypatch.setattr(fp_cmd, "is_ios", lambda: True)

        with pytest.raises(HleError) as excinfo:
            await fp_cmd._run_command([sys.executable, "x.py"], self._forwards(), agent="rpi")

        assert excinfo.value.exit_code == 126
        assert launched == []

    async def test_a_non_python_command_still_runs_on_ios(self, monkeypatch):
        from hle_client import fp_cmd

        launched = self._record_launches(monkeypatch)
        monkeypatch.setattr(fp_cmd, "is_ios", lambda: True)

        code = await fp_cmd._run_command(
            ["ssh", "-p", "9922", "me@127.0.0.1"], self._forwards(), agent="rpi"
        )

        assert code == 0
        assert launched == [("ssh", "-p", "9922", "me@127.0.0.1")]

    async def test_python_runs_as_today_off_ios(self, monkeypatch):
        from hle_client import fp_cmd

        launched = self._record_launches(monkeypatch)
        monkeypatch.setattr(fp_cmd, "is_ios", lambda: False)

        code = await fp_cmd._run_command(["python3", "x.py"], self._forwards(), agent="rpi")

        assert code == 0
        assert launched == [("python3", "x.py")]
