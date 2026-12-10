"""Tests for `hle service` systemd unit generation."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from click.testing import CliRunner

from hle_client import service_cmd
from hle_client.cli import main
from hle_client.errors import HleError, UsageError
from hle_client.service_cmd import (
    AGENT_LABEL,
    build_agent_args,
    build_expose_args,
    build_fp_args,
    fp_label,
    launchd_label,
    render_launchd_plist,
    render_unit,
    resolve_user_mode,
    unit_name,
)
from hle_common.tunnel_spec import TunnelSpec

# Rich colours numbers and wraps at the console width, so raw substring
# assertions on its output fail for reasons the user never sees.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


class TestBuildFpArgs:
    def test_minimal(self):
        """The current grammar, not the legacy `fp --agent A --to T`."""
        assert build_fp_args(agent="rpi", target="22") == ["firepuncher", "rpi", "22"]

    def test_full(self):
        assert build_fp_args(
            agent="rpi", target="localhost:22", bind_port=9922, bind_host="127.0.0.1"
        ) == [
            "firepuncher",
            "rpi",
            "localhost:22",
            "--port",
            "9922",
            "--bind",
            "127.0.0.1",
        ]

    def test_never_contains_a_key(self):
        # The API key is read at runtime, never baked into the unit.
        assert not any(a.startswith("hle_") for a in build_fp_args(agent="rpi", target="22"))


class TestFpLabel:
    def test_includes_port_so_forwards_coexist(self):
        assert fp_label("rpi", "22") == "fp-rpi-22"
        assert fp_label("rpi", "localhost:5432") == "fp-rpi-5432"
        # Two forwards through one agent must not collide on the unit name.
        assert fp_label("rpi", "22") != fp_label("rpi", "5432")

    def test_unit_name(self):
        assert unit_name(fp_label("rpi", "22")) == "hle-fp-rpi-22.service"

    def test_sanitizes_unsafe_characters(self):
        # Agent names are user-supplied; they must not escape into the filename.
        assert "/" not in fp_label("a/b", "22")
        assert fp_label("a/b", "22") == "fp-a-b-22"


class TestBuildAgentArgs:
    def test_minimal(self):
        assert build_agent_args() == ["agent", "run"]

    def test_relay_override(self):
        assert build_agent_args(relay_host="staging.hle.world", relay_port=8443) == [
            "agent",
            "run",
            "--relay-host",
            "staging.hle.world",
            "--relay-port",
            "8443",
        ]

    def test_never_contains_a_token(self):
        # The enrollment token is read at runtime, never baked into the unit.
        assert not any(a.startswith("hlea_") for a in build_agent_args())


class TestResolveUserMode:
    def test_explicit_user_wins(self, monkeypatch):
        monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
        assert resolve_user_mode(user_flag=True, system_flag=False) is True

    def test_explicit_system_wins(self, monkeypatch):
        monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
        assert resolve_user_mode(user_flag=False, system_flag=True) is False

    def test_autodetect_root_is_system(self, monkeypatch):
        monkeypatch.setattr("os.geteuid", lambda: 0, raising=False)
        assert resolve_user_mode(user_flag=False, system_flag=False) is False

    def test_autodetect_nonroot_is_user(self, monkeypatch):
        monkeypatch.setattr("os.geteuid", lambda: 1000, raising=False)
        assert resolve_user_mode(user_flag=False, system_flag=False) is True

    def test_both_flags_rejected(self):
        with pytest.raises(UsageError):
            resolve_user_mode(user_flag=True, system_flag=True)


class TestAgentUnit:
    def test_unit_name_and_restart_always(self):
        assert unit_name(AGENT_LABEL) == "hle-agent.service"
        unit = render_unit(
            label=AGENT_LABEL,
            hle_path="/usr/local/bin/hle",
            run_args=build_agent_args(),
            user_mode=False,
            run_as_user="homelab",
            description="HLE agent (dashboard-managed tunnels)",
            restart="always",
        )
        assert "ExecStart=/usr/local/bin/hle agent run" in unit
        assert "Restart=always" in unit
        assert "Description=HLE agent (dashboard-managed tunnels)" in unit
        assert "User=homelab" in unit

    def test_launchd_plist(self):
        plist = render_launchd_plist(
            label=AGENT_LABEL,
            plist_label=launchd_label(AGENT_LABEL),
            hle_path="/usr/local/bin/hle",
            run_args=build_agent_args(),
            run_as_user=None,
            log_dir="/tmp/logs",
        )
        assert "<string>world.hle.agent</string>" in plist
        assert "<string>agent</string>" in plist
        assert "<string>run</string>" in plist


class TestUnitName:
    def test_default(self):
        assert unit_name("tv") == "hle-tv.service"

    def test_explicit_name(self):
        assert unit_name("tv", "my-tunnel") == "my-tunnel.service"

    def test_explicit_name_with_suffix(self):
        assert unit_name("tv", "my-tunnel.service") == "my-tunnel.service"


class TestBuildExposeArgs:
    def test_minimal(self):
        """The current grammar, not the legacy `expose --service U --label L`."""
        spec = TunnelSpec(service_url="http://localhost:9998", label="tv")
        assert build_expose_args(spec) == ["tunnel", "create", "tv", "http://localhost:9998"]

    def test_all_options(self):
        spec = TunnelSpec(
            service_url="https://192.168.100.200:8006",
            label="prox",
            zone="pr.zone.example",
            auth_mode="none",
            websocket_enabled=False,
            verify_ssl=True,
            forward_host=True,
            options={"k": "v"},
            response_timeout=90,
        )
        args = build_expose_args(spec, allow=("a@x.com", "github:b@y.com"))
        assert "--zone" in args and "pr.zone.example" in args
        assert "--auth" in args and "none" in args
        assert "--no-websocket" in args
        assert "--verify-ssl" in args
        assert "--forward-host" in args
        assert args.count("--allow") == 2
        assert "--option" in args and "k=v" in args
        assert args[args.index("--response-timeout") + 1] == "90"

    def test_apex_no_label_flag(self):
        spec = TunnelSpec(service_url="http://x", label=None, zone="zone.example", apex=True)
        args = build_expose_args(spec)
        assert "--apex" in args
        assert "--label" not in args
        # No label: the URL is the only positional.
        assert args[:3] == ["tunnel", "create", "http://x"]

    def test_no_service_secrets(self):
        # API key must never appear in the generated args.
        args = build_expose_args(TunnelSpec(service_url="http://x", label="tv"))
        assert not any("api" in a.lower() or "key" in a.lower() for a in args)

    def test_upstream_basic_auth_goes_to_env_not_argv(self):
        spec = TunnelSpec(service_url="http://x", label="tv", upstream_basic_auth="u:s3cret")
        args = build_expose_args(spec)
        assert not any("s3cret" in a for a in args)
        assert "--upstream-basic-auth" not in args
        assert service_cmd.expose_env(spec) == {"HLE_UPSTREAM_BASIC_AUTH": "u:s3cret"}

    def test_no_env_without_secret(self):
        assert service_cmd.expose_env(TunnelSpec(service_url="http://x", label="tv")) == {}

    def test_webhook_spec_is_refused(self):
        spec = TunnelSpec(service_url="http://x", label="gh", webhook_path="/hook")
        with pytest.raises(ValueError, match="webhook"):
            build_expose_args(spec)


class TestSecretServiceFiles:
    """A unit carrying upstream basic auth keeps it out of Environment=.

    systemd exposes ``Environment=`` over D-Bus to any local user
    (``systemctl show <unit> -p Environment``), so the secret goes in an
    owner-only ``EnvironmentFile=`` the unit points at instead. Other files
    are unchanged.
    """

    def test_unit_references_an_environment_file_not_the_secret(self):
        unit = render_unit(
            label="tv",
            hle_path="/usr/bin/hle",
            run_args=["expose", "--service", "http://x", "--label", "tv"],
            user_mode=True,
            run_as_user=None,
            env={"HLE_UPSTREAM_BASIC_AUTH": 'u:p"a%ss\\'},
            env_file="/etc/hle/tv.env",
        )
        assert 'Environment="HLE_UPSTREAM_BASIC_AUTH=' not in unit
        assert 'u:p"a' not in unit
        assert "EnvironmentFile=/etc/hle/tv.env" in unit

    def test_the_environment_file_quotes_and_escapes(self):
        text = service_cmd._systemd_env_file_text({"HLE_UPSTREAM_BASIC_AUTH": 'u:p"a%ss\\'})
        assert text == 'HLE_UPSTREAM_BASIC_AUTH="u:p\\"a%ss\\\\"\n'

    def test_unit_env_rejects_newlines(self):
        with pytest.raises(UsageError):
            render_unit(
                label="tv",
                hle_path="/usr/bin/hle",
                run_args=["expose"],
                user_mode=True,
                run_as_user=None,
                env={"HLE_UPSTREAM_BASIC_AUTH": "u:p\nExecStart=/bin/sh"},
            )

    def test_plist_env_is_sourced_not_put_in_the_visible_environment(self):
        from hle_client.service_cmd import _LAUNCHD_ENV_WRAPPER

        plist = render_launchd_plist(
            label="tv",
            plist_label="world.hle.tv",
            hle_path="/usr/bin/hle",
            run_args=["expose"],
            run_as_user=None,
            log_dir="/tmp",
            env={"HLE_UPSTREAM_BASIC_AUTH": "u:<p>"},
            env_file="/etc/hle/tv.env",
        )
        assert "<key>HLE_UPSTREAM_BASIC_AUTH</key>" not in plist
        assert "u:&lt;p&gt;" not in plist
        assert f"<string>{_LAUNCHD_ENV_WRAPPER}</string>" in plist
        assert "<string>/etc/hle/tv.env</string>" in plist

    def test_launchd_env_file_is_shell_quoted(self):
        text = service_cmd._launchd_env_file_text({"HLE_UPSTREAM_BASIC_AUTH": "u:it's"})
        # Quote style differs between Python versions; the shell round-trip must not.
        assert shlex.split(text) == ["HLE_UPSTREAM_BASIC_AUTH=u:it's"]

    def test_rc_script_exports_env_outside_command_args(self):
        script = service_cmd.render_rc_script(
            label="tv",
            hle_path="/usr/local/bin/hle",
            run_args=["expose"],
            env={"HLE_UPSTREAM_BASIC_AUTH": "u:it's"},
        )
        assert "export HLE_UPSTREAM_BASIC_AUTH='u:it'\\''s'" in script
        command_args = next(ln for ln in script.splitlines() if ln.startswith("command_args="))
        assert "HLE_UPSTREAM_BASIC_AUTH" not in command_args

    def test_env_file_is_owner_only(self, tmp_path):
        path = tmp_path / "etc" / "hle" / "tv.env"
        service_cmd._write_env_file(path, 'HLE_UPSTREAM_BASIC_AUTH="u:p"\n')
        assert path.read_text() == 'HLE_UPSTREAM_BASIC_AUTH="u:p"\n'
        assert path.stat().st_mode & 0o777 == 0o600

    def test_private_write_is_owner_only(self, tmp_path):
        path = tmp_path / "hle-tv.service"
        path.write_text("old")
        path.chmod(0o644)
        service_cmd._write_service_file(path, "secret", private=True)
        assert path.read_text() == "secret"
        assert path.stat().st_mode & 0o777 == 0o600

    def test_private_rc_script_stays_executable(self, tmp_path):
        path = tmp_path / "hle_tv"
        service_cmd._write_service_file(path, "#!/bin/sh", private=True, mode=0o755)
        assert path.stat().st_mode & 0o777 == 0o700

    def test_public_rc_script_mode(self, tmp_path):
        path = tmp_path / "hle_tv"
        service_cmd._write_service_file(path, "#!/bin/sh", private=False, mode=0o755)
        assert path.stat().st_mode & 0o777 == 0o755


class TestRenderUnit:
    def test_system_unit_has_user_and_multiuser_target(self):
        unit = render_unit(
            label="tv",
            hle_path="/root/.local/bin/hle",
            run_args=["expose", "--service", "http://localhost:9998", "--label", "tv"],
            user_mode=False,
            run_as_user="ian",
        )
        assert "Description=HLE tunnel: tv" in unit
        assert (
            "ExecStart=/root/.local/bin/hle expose --service http://localhost:9998 --label tv"
        ) in unit
        assert "User=ian" in unit
        assert "WantedBy=multi-user.target" in unit
        assert "Restart=on-failure" in unit
        assert "After=network-online.target" in unit

    def test_user_unit_omits_user_and_uses_default_target(self):
        unit = render_unit(
            label="tv",
            hle_path="/home/user/.local/bin/hle",
            run_args=["expose", "--service", "http://localhost:9998", "--label", "tv"],
            user_mode=True,
            run_as_user="ian",
        )
        assert "User=" not in unit
        assert "WantedBy=default.target" in unit

    def test_args_with_spaces_are_quoted(self):
        unit = render_unit(
            label="tv",
            hle_path="/opt/hle bin/hle",
            run_args=["expose", "--option", "note=hello world"],
            user_mode=True,
            run_as_user=None,
        )
        assert '"note=hello world"' in unit
        assert '"/opt/hle bin/hle"' not in unit  # only args are quoted, not the leading path


class TestLaunchdLabel:
    def test_default(self):
        assert launchd_label("tv") == "world.hle.tv"

    def test_explicit_name(self):
        assert launchd_label("tv", "com.acme.tunnel") == "com.acme.tunnel"

    def test_explicit_name_strips_plist_suffix(self):
        assert launchd_label("tv", "com.acme.tunnel.plist") == "com.acme.tunnel"


class TestRenderLaunchdPlist:
    def test_system_daemon_has_username(self):
        plist = render_launchd_plist(
            label="tv",
            plist_label="world.hle.tv",
            hle_path="/usr/local/bin/hle",
            run_args=["expose", "--service", "http://localhost:9998", "--label", "tv"],
            run_as_user="ian",
            log_dir="/var/log",
        )
        assert "<string>world.hle.tv</string>" in plist
        assert "<key>UserName</key>" in plist
        assert "<string>ian</string>" in plist
        assert "<string>/usr/local/bin/hle</string>" in plist
        assert "<string>--label</string>" in plist
        assert "<key>RunAtLoad</key>" in plist
        assert "<key>KeepAlive</key>" in plist
        assert "/var/log/tv.log" in plist

    def test_user_agent_omits_username(self):
        plist = render_launchd_plist(
            label="tv",
            plist_label="world.hle.tv",
            hle_path="/opt/homebrew/bin/hle",
            run_args=["expose", "--service", "http://localhost:9998"],
            run_as_user=None,
            log_dir="/Users/user/Library/Logs/hle",
        )
        assert "<key>UserName</key>" not in plist

    def test_xml_special_chars_escaped(self):
        plist = render_launchd_plist(
            label="tv",
            plist_label="world.hle.tv",
            hle_path="/usr/local/bin/hle",
            run_args=["expose", "--option", "note=a&b<c"],
            run_as_user=None,
            log_dir="/var/log",
        )
        assert "a&amp;b&lt;c" in plist
        assert "a&b<c" not in plist


class TestServiceWiring:
    def test_registered_on_cli(self):
        from hle_client.cli import main

        assert "daemon" in main.commands
        assert "install" in main.commands["daemon"].commands

    def test_the_old_name_still_resolves(self):
        """`hle service ...` is in units, scripts and every answer ever given.

        The name moved to `daemon` because "service" meant three unrelated
        things; that is not a reason to break a machine that already runs it.
        """
        import click

        from hle_client.cli import main

        ctx = click.Context(main)
        assert main.get_command(ctx, "service") is main.commands["daemon"]

    def test_the_old_name_is_not_advertised(self):
        """Hidden, so what gets taught is one grammar."""
        from hle_client.cli import main

        assert "service" not in main.commands


class TestRestartWithoutATarget:
    """The error has to name every way out, or it sends people the long way round.

    Reported from a live box: a bare `hle service restart` answered "--label is
    required (or pass --agent for the agent service)" and never mentioned
    `--all`, which is what somebody restarting after an upgrade actually wants.
    """

    def _run(self, subcommand):
        """Invoke the subcommand with the platform check stubbed out.

        Without this the test only proves what the CI container lacks: the test
        image has no systemctl, so `_require_supported` exits with "needs
        systemd" before argument handling runs. That made the assertion fail on
        Linux and — worse — made the negative test below pass for the wrong
        reason, since the systemd message happens not to contain "--all".
        """
        from unittest.mock import patch

        from click.testing import CliRunner

        from hle_client.cli import main

        with patch("hle_client.service_cmd._require_supported", return_value="linux"):
            return CliRunner().invoke(main, ["service", subcommand])

    def test_mentions_all_and_how_to_look(self):
        result = self._run("restart")
        assert result.exit_code == 2  # UsageError: a required flag is missing
        out = " ".join(_ANSI.sub("", result.output).split())
        assert "NAME is required" in out
        assert "--all" in out
        assert "hle daemon list" in out

    def test_uninstall_does_not_claim_an_all_flag_it_lacks(self):
        result = self._run("uninstall")
        out = " ".join(_ANSI.sub("", result.output).split())
        # Proves the hint is per-command, and that we got past the platform gate.
        assert "NAME is required" in out
        assert "--all" not in out


class TestServiceListShowsBothScopes:
    """`hle service list` is where people are sent to find a duplicate.

    It listed one scope — system by default — so a per-user unit installed
    beside a system one of the same name did not appear at all. On the host
    that prompted this work, `hle service list` showed two system units and
    said nothing about the per-user `hle-agent.service` that was fighting one
    of them for every tunnel.
    """

    @staticmethod
    def _fake_systemctl(monkeypatch, *, system: str, user: str):
        def fake(cmd, **kwargs):
            body = user if "--user" in cmd else system
            return SimpleNamespace(returncode=0, stdout=body, stderr="")

        monkeypatch.setattr(service_cmd.subprocess, "run", fake)

    def test_both_scopes_are_listed(self, monkeypatch, capsys):
        self._fake_systemctl(
            monkeypatch,
            system="hle-ots.service loaded active running HLE tunnel: ots",
            user="hle-agent.service loaded active running HLE agent",
        )
        service_cmd._systemd_list(user_mode=None)
        out = _ANSI.sub("", capsys.readouterr().out)
        assert "system-wide" in out
        assert "per-user" in out
        assert "hle-ots.service" in out
        assert "hle-agent.service" in out

    def test_a_unit_in_both_scopes_is_called_out(self, monkeypatch, capsys):
        """The duplicate is the thing worth saying out loud."""
        line = "hle-agent.service loaded active running HLE agent"
        self._fake_systemctl(monkeypatch, system=line, user=line)
        service_cmd._systemd_list(user_mode=None)
        out = " ".join(_ANSI.sub("", capsys.readouterr().out).split())
        assert "Installed twice: hle-agent.service" in out
        assert "hle daemon delete <label> --user" in out

    def test_distinct_units_are_not_called_a_duplicate(self, monkeypatch, capsys):
        self._fake_systemctl(
            monkeypatch,
            system="hle-ots.service loaded active running HLE tunnel: ots",
            user="hle-agent.service loaded active running HLE agent",
        )
        service_cmd._systemd_list(user_mode=None)
        assert "Installed twice" not in capsys.readouterr().out

    def test_a_single_scope_can_still_be_asked_for(self, monkeypatch, capsys):
        self._fake_systemctl(
            monkeypatch,
            system="hle-ots.service loaded active running HLE tunnel: ots",
            user="hle-agent.service loaded active running HLE agent",
        )
        service_cmd._systemd_list(user_mode=True)
        out = _ANSI.sub("", capsys.readouterr().out)
        assert "hle-agent.service" in out
        assert "hle-ots.service" not in out


class TestRestartStaysInScope:
    """Restarting must target the unit it was asked about, not a namesake.

    From a real upgrade: a host carried `hle-agent.service` as both a system
    unit and a per-user one. The system restart returned "Access denied", the
    code retried in the user scope, that succeeded, and it printed

        Failed to restart hle-agent.service: Access denied
          restarted hle-agent.service

    The duplicate was restarted onto the new version while the unit actually
    serving stayed on the old one, reported as a success.
    """

    @staticmethod
    def _calls(monkeypatch) -> list[tuple[bool, tuple[str, ...]]]:
        seen: list[tuple[bool, tuple[str, ...]]] = []

        def fake(user_mode: bool, *args: str):
            seen.append((user_mode, args))
            # System scope always denied; user scope always works. This is the
            # exact shape that produced the false success.
            return SimpleNamespace(returncode=0 if user_mode else 1)

        monkeypatch.setattr(service_cmd, "_systemctl", fake)
        monkeypatch.setattr(service_cmd, "current_platform", lambda: "linux")
        return seen

    def test_a_denied_system_restart_is_a_failure_not_a_user_restart(self, monkeypatch, capsys):
        seen = self._calls(monkeypatch)
        assert service_cmd.restart_service("hle-agent.service", False) is False
        # It must not have reached into the other scope at all.
        assert [user for user, _ in seen] == [False]

    def test_a_user_unit_is_restarted_in_the_user_scope(self, monkeypatch):
        seen = self._calls(monkeypatch)
        assert service_cmd.restart_service("hle-agent.service", True) is True
        assert [user for user, _ in seen] == [True]

    def test_a_denied_system_restart_says_how_to_do_it(self, monkeypatch, capsys):
        """`sudo hle` does not work — ~/.local/bin is not on root's PATH."""
        self._calls(monkeypatch)
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: 1000)
        service_cmd.restart_service("hle-agent.service", False)
        out = " ".join(_ANSI.sub("", capsys.readouterr().out).split())
        assert "sudo systemctl restart hle-agent.service" in out

    def test_root_is_not_told_to_use_sudo(self, monkeypatch, capsys):
        self._calls(monkeypatch)
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: 0)
        service_cmd.restart_service("hle-agent.service", False)
        assert "sudo" not in capsys.readouterr().out

    def test_an_unknown_scope_still_falls_back(self, monkeypatch):
        """Callers that genuinely cannot know keep the old best-effort behaviour."""
        seen = self._calls(monkeypatch)
        assert service_cmd.restart_service("hle-agent.service", None) is True
        assert [user for user, _ in seen] == [False, True]


class TestDuplicateScopeInstall:
    """Installing a unit that is already live in the other systemd scope.

    The *same* agent installed twice is the fault: both copies read one
    enrollment token, register the same endpoints, and take the tunnel off each
    other about once a second. Observed in the wild — a system unit from August,
    a per-user unit added in September, a tunnel reconnecting every 1.4s for a
    day, and nothing on the host looking wrong.

    Two *different* agents on one machine are not a fault. Someone learning HLE
    ends up with a spare, and one agent per OS user is a reasonable way to keep
    things separate. The unit name cannot tell those cases apart; the token can,
    and where even that is unreadable the benefit of the doubt goes to the user:
    a false refusal blocks a legitimate setup outright, while a duplicate that
    slips through is still caught by the relay.
    """

    @staticmethod
    def _install(
        tmp_path,
        monkeypatch,
        *,
        user_mode: bool,
        existing: str | None,
        existing_token: str | None = "hlea_same",
        new_token: str | None = "hlea_same",
        existing_user: str | None = None,
        run_as: str | None = None,
    ):
        """Attempt an install, having optionally planted a unit in the other scope.

        Tokens are written to separate files so "same token" and "same file"
        can be exercised independently.
        """
        system_dir = tmp_path / "system"
        user_dir = tmp_path / "home" / ".config" / "systemd" / "user"
        system_dir.mkdir(parents=True, exist_ok=True)
        user_dir.mkdir(parents=True, exist_ok=True)

        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", system_dir)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(service_cmd, "_systemctl", lambda *a, **k: None)

        new_config = tmp_path / "new-agent.toml"
        if new_token:
            new_config.write_text(f'token = "{new_token}"\n')

        uname = unit_name(AGENT_LABEL, None)
        if existing is not None:
            existing_config = tmp_path / "existing-agent.toml"
            if existing_token:
                existing_config.write_text(f'token = "{existing_token}"\n')
            lines = [
                "[Unit]",
                "[Service]",
                "ExecStart=/usr/bin/hle agent run",
                f"Environment=HLE_AGENT_CONFIG={existing_config}",
            ]
            if existing_user:
                lines.append(f"User={existing_user}")
            target = system_dir if existing == "system" else user_dir
            (target / uname).write_text("\n".join(lines) + "\n")

        return service_cmd._systemd_install(
            label=AGENT_LABEL,
            run_args=["agent", "run"],
            name=None,
            user_mode=user_mode,
            run_as=run_as,
            start=False,
            agent_config=str(new_config),
        )

    # -- the genuine duplicate ------------------------------------------------

    def test_the_same_token_in_the_other_scope_is_refused(self, tmp_path, monkeypatch, capsys):
        # The backend raises; the root group is what renders and exits. Here
        # the message and hint are read off the error itself.
        with pytest.raises(HleError) as excinfo:
            self._install(tmp_path, monkeypatch, user_mode=True, existing="system")
        assert excinfo.value.exit_code == 1

        out = " ".join(f"{excinfo.value.message} {excinfo.value.hint}".split())
        assert "same agent is already installed system-wide" in out
        assert "same enrollment token" in out
        assert "hle daemon delete agent" in out

    def test_it_works_in_the_other_direction_too(self, tmp_path, monkeypatch):
        with pytest.raises(HleError) as excinfo:
            self._install(tmp_path, monkeypatch, user_mode=False, existing="user")
        out = " ".join(f"{excinfo.value.message} {excinfo.value.hint}".split())
        assert "hle daemon delete agent --user" in out

    def test_the_same_token_file_read_as_the_same_user_counts(self, tmp_path, monkeypatch):
        """Unreadable tokens, but provably one identity: same file, same user."""
        shared = tmp_path / "shared-agent.toml"  # deliberately never written
        system_dir = tmp_path / "system"
        system_dir.mkdir(parents=True)
        user_dir = tmp_path / "home" / ".config" / "systemd" / "user"
        user_dir.mkdir(parents=True)
        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", system_dir)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(service_cmd, "_systemctl", lambda *a, **k: None)

        # The incumbent lives in the *other* scope from the one being installed.
        (user_dir / unit_name(AGENT_LABEL, None)).write_text(
            f"[Service]\nEnvironment=HLE_AGENT_CONFIG={shared}\nUser=workstation\n"
        )

        with pytest.raises(HleError):
            service_cmd._systemd_install(
                label=AGENT_LABEL,
                run_args=["agent", "run"],
                name=None,
                user_mode=False,
                run_as="workstation",
                start=False,
                agent_config=str(shared),
            )

    # -- the legitimate second agent ------------------------------------------

    def test_a_different_token_is_allowed(self, tmp_path, monkeypatch, capsys):
        """Two agents on one machine is a real setup, not a mistake.

        One per OS user, or a beginner with a spare. The credential decides,
        and these are two different enrollments.
        """
        self._install(
            tmp_path,
            monkeypatch,
            user_mode=True,
            existing="system",
            existing_token="hlea_one",
            new_token="hlea_two",
        )
        written = tmp_path / "home" / ".config" / "systemd" / "user" / unit_name(AGENT_LABEL, None)
        assert written.exists()

        out = " ".join(_ANSI.sub("", capsys.readouterr().out).split())
        assert "also exists system-wide" in out
        assert "--name" in out  # how to keep the two distinguishable

    def test_an_unreadable_token_gets_the_benefit_of_the_doubt(self, tmp_path, monkeypatch):
        """A per-user install cannot read root's token file — the normal case.

        Refusing on "cannot tell" would block the legitimate setup outright,
        while a duplicate that slips through is still refused by the relay.
        """
        self._install(
            tmp_path,
            monkeypatch,
            user_mode=True,
            existing="system",
            existing_token=None,  # file never written
            new_token="hlea_two",
        )
        written = tmp_path / "home" / ".config" / "systemd" / "user" / unit_name(AGENT_LABEL, None)
        assert written.exists()

    def test_the_same_file_under_a_different_user_is_not_the_same_agent(
        self, tmp_path, monkeypatch
    ):
        """``~/.config/hle/agent.toml`` resolves per user; same text, different files."""
        assert (
            service_cmd._same_agent(
                "[Service]\nEnvironment=HLE_AGENT_CONFIG=/home/a/.config/hle/agent.toml\nUser=a\n",
                "[Service]\nEnvironment=HLE_AGENT_CONFIG=/home/a/.config/hle/agent.toml\nUser=b\n",
            )
            is None
        )

    def test_non_agent_units_are_not_judged_on_tokens(self, tmp_path):
        """A plain `hle expose` unit carries no token; its label already separates it."""
        assert service_cmd._same_agent("[Service]\nExecStart=/usr/bin/hle expose\n", "") is None

    # -- unchanged behaviour ---------------------------------------------------

    def test_a_clean_host_still_installs(self, tmp_path, monkeypatch):
        self._install(tmp_path, monkeypatch, user_mode=True, existing=None)
        written = tmp_path / "home" / ".config" / "systemd" / "user" / unit_name(AGENT_LABEL, None)
        assert written.exists()

    def test_reinstalling_in_the_same_scope_is_still_allowed(self, tmp_path, monkeypatch):
        """Overwriting your own unit is an upgrade, not a duplicate."""
        self._install(tmp_path, monkeypatch, user_mode=True, existing="user")
        written = tmp_path / "home" / ".config" / "systemd" / "user" / unit_name(AGENT_LABEL, None)
        assert "ExecStart" in written.read_text()

    def test_asking_the_question_does_not_create_the_user_directory(self, tmp_path, monkeypatch):
        """A system install must not leave a stray ~/.config/systemd/user behind."""
        system_dir = tmp_path / "system"
        system_dir.mkdir(parents=True)
        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", system_dir)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(service_cmd, "_systemctl", lambda *a, **k: None)

        service_cmd._systemd_install(
            label=AGENT_LABEL,
            run_args=["agent", "run"],
            name=None,
            user_mode=False,
            run_as=None,
            start=False,
        )

        assert not (tmp_path / "home" / ".config" / "systemd" / "user").exists()


class TestEnsureLinger:
    """A per-user unit dies at logout unless lingering is on.

    `get.hle.world | sh` over SSH installs a per-user service as a normal user.
    With lingering off it stopped the instant the SSH session closed, and every
    request to the tunnel in between returned 502. The installer now turns
    lingering on when that needs no password, and warns plainly when it cannot.
    """

    @staticmethod
    def _fake_run(monkeypatch, *, show, enable_rc=0, sudo_rc=0, platform="linux"):
        calls: list[tuple[list[str], dict[str, object]]] = []

        def fake(cmd, **kwargs):
            calls.append((list(cmd), kwargs))
            # Both properties the issue requires of every call on these paths.
            assert kwargs.get("stdin") is subprocess.DEVNULL
            assert kwargs.get("timeout") == service_cmd._LINGER_TIMEOUT
            if cmd[1:2] == ["show-user"]:
                return SimpleNamespace(returncode=0, stdout=show.pop(0), stderr="")
            if cmd[0] == "sudo":
                return SimpleNamespace(returncode=sudo_rc, stdout="", stderr="")
            return SimpleNamespace(returncode=enable_rc, stdout="", stderr="")

        monkeypatch.setattr(service_cmd, "current_platform", lambda: platform)
        monkeypatch.setattr(service_cmd.shutil, "which", lambda name: f"/usr/bin/{name}")
        monkeypatch.setattr(service_cmd.subprocess, "run", fake)
        return calls

    @staticmethod
    def _install(tmp_path, monkeypatch, capsys, *, user_mode, show, enable_rc=0, sudo_rc=0):
        system_dir = tmp_path / "system"
        system_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", system_dir)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(
            service_cmd, "_systemctl", lambda *a, **k: SimpleNamespace(returncode=0)
        )
        monkeypatch.setattr(service_cmd.getpass, "getuser", lambda: "e2e")
        calls = TestEnsureLinger._fake_run(
            monkeypatch, show=show, enable_rc=enable_rc, sudo_rc=sudo_rc
        )
        service_cmd._systemd_install(
            label=AGENT_LABEL,
            run_args=["agent", "run"],
            name=None,
            user_mode=user_mode,
            run_as=None,
            start=True,
        )
        out = " ".join(_ANSI.sub("", capsys.readouterr().out).split())
        return calls, out

    def test_linger_already_on_enables_nothing(self, monkeypatch):
        calls = self._fake_run(monkeypatch, show=["yes"])
        assert service_cmd._ensure_linger("e2e") == "already"
        assert [cmd[1] for cmd, _ in calls] == ["show-user"]

    def test_self_linger_succeeds_without_sudo(self, monkeypatch):
        calls = self._fake_run(monkeypatch, show=["no", "yes"])
        assert service_cmd._ensure_linger("e2e") == "enabled"
        assert ["sudo", "-n"] not in [cmd[:2] for cmd, _ in calls]

    def test_falls_back_to_passwordless_sudo(self, monkeypatch):
        calls = self._fake_run(monkeypatch, show=["no", "yes"], enable_rc=1, sudo_rc=0)
        assert service_cmd._ensure_linger("e2e") == "enabled"
        assert ["sudo", "-n"] in [cmd[:2] for cmd, _ in calls]

    def test_both_failing_warns_with_the_command(self, tmp_path, monkeypatch, capsys):
        _, out = self._install(
            tmp_path,
            monkeypatch,
            capsys,
            user_mode=True,
            show=["no", "no"],
            enable_rc=1,
            sudo_rc=1,
        )
        assert "Warning:" in out
        assert "sudo loginctl enable-linger e2e" in out

    def test_a_successful_enable_is_reported(self, tmp_path, monkeypatch, capsys):
        _, out = self._install(tmp_path, monkeypatch, capsys, user_mode=True, show=["no", "yes"])
        assert "Enabled lingering for e2e" in out

    def test_already_lingering_adds_nothing(self, tmp_path, monkeypatch, capsys):
        _, out = self._install(tmp_path, monkeypatch, capsys, user_mode=True, show=["yes"])
        assert "enable-linger" not in out
        assert "Enabled lingering" not in out

    def test_system_mode_never_touches_linger(self, tmp_path, monkeypatch, capsys):
        calls, _ = self._install(tmp_path, monkeypatch, capsys, user_mode=False, show=[])
        assert calls == []

    def test_non_linux_makes_no_loginctl_calls(self, monkeypatch):
        calls = self._fake_run(monkeypatch, show=[], platform="darwin")
        assert service_cmd._ensure_linger("e2e") == "failed"
        assert calls == []


class TestStatusWarnsAboutLingering:
    def test_a_user_unit_with_linger_off_says_so(self):
        with (
            patch("hle_client.service_cmd._require_supported", return_value="linux"),
            patch("hle_client.service_cmd.resolve_user_mode", return_value=True),
            patch("hle_client.service_cmd._linger_state", return_value="no"),
            patch("hle_client.service_cmd.getpass.getuser", return_value="e2e"),
            patch("hle_client.ops.daemon.status", new_callable=AsyncMock),
        ):
            result = CliRunner().invoke(main, ["daemon", "status", "ha", "--user"])
        assert result.exit_code == 0, result.output
        out = " ".join(_ANSI.sub("", result.output).split())
        assert "sudo loginctl enable-linger e2e" in out


class TestSystemdInstallRestartsARunningService:
    """A reinstall must restart, not silently no-op on a running unit.

    `systemctl enable --now <unit>` does nothing to a unit that is already
    running, so `hle update` and the installer re-run rewrote the unit and left
    the old process — and its old code — serving traffic until the next reboot.
    """

    def _install(self, tmp_path, monkeypatch, *, user_mode):
        calls: list[tuple[bool, tuple[str, ...]]] = []

        def fake(user_mode_arg, *args):
            calls.append((user_mode_arg, args))
            return SimpleNamespace(returncode=0)

        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", tmp_path)
        monkeypatch.setattr(service_cmd, "_unit_path_in_other_scope", lambda *a: None)
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(service_cmd, "_systemctl", fake)
        monkeypatch.setattr(service_cmd.getpass, "getuser", lambda: "u")
        service_cmd._systemd_install(
            label="ha",
            run_args=["tunnel", "create", "ha", "http://localhost:8123"],
            name=None,
            user_mode=user_mode,
            run_as=None,
            start=True,
        )
        return calls

    def test_it_enables_then_restarts(self, tmp_path, monkeypatch, capsys):
        calls = self._install(tmp_path, monkeypatch, user_mode=False)
        args = [a for _, a in calls]
        assert ("enable", "hle-ha.service") in args
        assert ("restart", "hle-ha.service") in args
        # `enable --now` is the no-op this replaces.
        assert not any("--now" in a for a in args)
        assert args.index(("enable", "hle-ha.service")) < args.index(("restart", "hle-ha.service"))
        assert "Started" in " ".join(_ANSI.sub("", capsys.readouterr().out).split())


class TestLaunchdInstallRestartsARunningService:
    """`launchctl load` on an already-loaded job does not restart it.

    The install unloads first, but a job loaded under a definition launchctl no
    longer matches can survive that; `kickstart -k` restarts whatever is
    running so the freshly written plist is what actually executes.
    """

    def _install(self, tmp_path, monkeypatch, *, user_mode):
        calls: list[tuple[str, ...]] = []

        def fake(*args):
            calls.append(args)
            return SimpleNamespace(returncode=0)

        monkeypatch.setattr(service_cmd, "_launchd_dir", lambda user_mode: tmp_path)
        monkeypatch.setattr(service_cmd, "_launchd_log_dir", lambda user_mode: str(tmp_path))
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(service_cmd, "_launchctl", fake)
        monkeypatch.setattr(service_cmd, "_prepare_launchd_logs", lambda *a: None)
        monkeypatch.setattr(service_cmd.getpass, "getuser", lambda: "u")
        service_cmd._launchd_install(
            label="agent",
            run_args=["agent", "run"],
            name=None,
            user_mode=user_mode,
            run_as=None,
            start=True,
        )
        return calls

    def test_a_user_agent_is_kickstarted_after_load(self, tmp_path, monkeypatch):
        calls = self._install(tmp_path, monkeypatch, user_mode=True)
        assert [c[0] for c in calls] == ["unload", "load", "kickstart"]
        assert calls[1][:2] == ("load", "-w")
        assert calls[2] == ("kickstart", "-k", f"gui/{os.getuid()}/world.hle.agent")

    def test_a_system_daemon_is_kickstarted_in_the_system_domain(self, tmp_path, monkeypatch):
        calls = self._install(tmp_path, monkeypatch, user_mode=False)
        assert calls[-1] == ("kickstart", "-k", "system/world.hle.agent")


class TestLaunchdInstallIsIdempotent:
    """Re-running an unchanged install must not touch launchd again.

    Every rewrite or reload of a launchd agent makes macOS treat it as a new
    item and show "hle can run in the background" once more, so a script that
    re-runs the same install (or `hle update` on an already-current client)
    spams the user although nothing changed.
    """

    def _setup(self, tmp_path, monkeypatch, *, loaded: bool) -> list[tuple[str, ...]]:
        calls: list[tuple[str, ...]] = []

        def fake(*args, **kwargs):
            calls.append(args)
            if args[:1] == ("print",):
                return SimpleNamespace(returncode=0 if loaded else 1)
            return SimpleNamespace(returncode=0)

        monkeypatch.setattr(service_cmd, "_launchd_dir", lambda user_mode: tmp_path)
        monkeypatch.setattr(service_cmd, "_launchd_log_dir", lambda user_mode: str(tmp_path))
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(service_cmd, "_launchctl", fake)
        monkeypatch.setattr(service_cmd, "_prepare_launchd_logs", lambda *a: None)
        monkeypatch.setattr(service_cmd.getpass, "getuser", lambda: "u")
        return calls

    def _install(self, run_args=None, *, force_restart: bool = False) -> None:
        service_cmd._launchd_install(
            label="agent",
            run_args=run_args or ["agent", "run"],
            name=None,
            user_mode=True,
            run_as=None,
            start=True,
            force_restart=force_restart,
        )

    def test_a_second_identical_install_writes_nothing_and_reloads_nothing(
        self, tmp_path, monkeypatch, capsys
    ):
        calls = self._setup(tmp_path, monkeypatch, loaded=True)
        self._install()  # first run: writes and loads
        calls.clear()
        self._install()  # second run: identical arguments
        assert calls == [("print", f"gui/{os.getuid()}/world.hle.agent")]
        out = _ANSI.sub("", capsys.readouterr().out)
        assert "Unchanged:" in out
        assert "already loaded" in out

    def test_identical_but_not_loaded_is_loaded(self, tmp_path, monkeypatch):
        calls = self._setup(tmp_path, monkeypatch, loaded=False)
        self._install()
        calls.clear()
        self._install()
        kinds = [c[0] for c in calls]
        assert kinds == ["print", "load"]
        assert calls[1][:2] == ("load", "-w")

    def test_a_changed_argument_rewrites_and_reloads(self, tmp_path, monkeypatch):
        calls = self._setup(tmp_path, monkeypatch, loaded=True)
        self._install(["agent", "run", "--port", "1234"])
        calls.clear()
        self._install(["agent", "run", "--port", "5678"])
        kinds = [c[0] for c in calls]
        assert kinds == ["unload", "load", "kickstart"]
        assert "5678" in (tmp_path / "world.hle.agent.plist").read_text()

    def test_restart_forces_a_kickstart_of_an_unchanged_job(self, tmp_path, monkeypatch):
        calls = self._setup(tmp_path, monkeypatch, loaded=True)
        self._install()
        calls.clear()
        self._install(force_restart=True)
        assert calls == [
            ("print", f"gui/{os.getuid()}/world.hle.agent"),
            ("kickstart", "-k", f"gui/{os.getuid()}/world.hle.agent"),
        ]

    def test_the_restart_flag_reaches_launchd_through_the_cli(self, tmp_path, monkeypatch):
        calls = self._setup(tmp_path, monkeypatch, loaded=True)
        argv = ["daemon", "install", "tunnel", "ha", "http://localhost:8123", "--user"]
        with (
            patch("hle_client.service_cmd._require_supported", return_value="darwin"),
            patch("hle_client.service_cmd.resolve_user_mode", return_value=True),
        ):
            first = CliRunner().invoke(main, argv)
            calls.clear()
            second = CliRunner().invoke(main, [*argv, "--restart"])
        assert first.exit_code == 0, first.output
        assert second.exit_code == 0, second.output
        target = f"gui/{os.getuid()}/{service_cmd.launchd_label('ha')}"
        assert calls == [("print", target), ("kickstart", "-k", target)]


@pytest.mark.skipif(os.name != "posix", reason="launchd logs need POSIX ownership")
class TestLaunchdLogsBelongToTheServiceUser:
    """launchd opens the log files as UserName, who cannot create them in /var/log.

    A missing or root-owned log made the job exit 78 before hle ever ran.
    """

    def _install(self, tmp_path, monkeypatch, *, user_mode=False, uid=4242):
        owners: list[tuple[int, int]] = []
        pwd = pytest.importorskip("pwd")
        monkeypatch.setattr(pwd, "getpwnam", lambda user: SimpleNamespace(pw_uid=uid))
        monkeypatch.setattr(service_cmd.os, "fchown", lambda fd, u, g: owners.append((u, g)))
        monkeypatch.setattr(service_cmd, "_launchd_dir", lambda user_mode: tmp_path)
        monkeypatch.setattr(service_cmd, "_launchd_log_dir", lambda user_mode: str(tmp_path))
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        service_cmd._launchd_install(
            label="agent",
            run_args=["agent", "run"],
            name=None,
            user_mode=user_mode,
            run_as=None if user_mode else "ian",
            start=False,
        )
        return owners

    def test_both_logs_are_created_for_that_user(self, tmp_path, monkeypatch):
        owners = self._install(tmp_path, monkeypatch)
        assert owners == [(4242, -1), (4242, -1)]
        plist = (tmp_path / "world.hle.agent.plist").read_text()
        for log in (tmp_path / "agent.log", tmp_path / "agent.err.log"):
            assert log.exists()
            assert f"<string>{log}</string>" in plist

    def test_an_existing_log_keeps_its_content(self, tmp_path, monkeypatch):
        (tmp_path / "agent.log").write_text("old line\n")
        self._install(tmp_path, monkeypatch)
        assert (tmp_path / "agent.log").read_text() == "old line\n"

    def test_a_symlinked_log_is_refused(self, tmp_path, monkeypatch):
        (tmp_path / "target").write_text("x")
        (tmp_path / "agent.log").symlink_to(tmp_path / "target")
        with pytest.raises(HleError, match="log file"):
            self._install(tmp_path, monkeypatch)
        assert not (tmp_path / "world.hle.agent.plist").exists()

    def test_a_per_user_agent_is_left_to_launchd(self, tmp_path, monkeypatch):
        assert self._install(tmp_path, monkeypatch, user_mode=True) == []
        assert not (tmp_path / "agent.log").exists()


def _fake_account(monkeypatch, *, uid: int = 1000, gid: int = 1000, name: str = "ian") -> None:
    pwd = pytest.importorskip("pwd")
    monkeypatch.setattr(
        pwd,
        "getpwnam",
        lambda user: SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid, pw_dir=f"/home/{user}"),
    )


def _fake_path_modes(
    monkeypatch,
    *,
    target: Path,
    directory: int,
    executable: int,
    owner: int = 2000,
    group: int = 2000,
) -> Path:
    """Stat every path with an owner/permission the test can reason about."""
    resolved = target.resolve()

    def fake(path, *args, **kwargs):
        mode = executable if Path(path) == resolved else directory
        return SimpleNamespace(st_mode=mode, st_uid=owner, st_gid=group)

    monkeypatch.setattr(service_cmd.os, "stat", fake)
    return resolved


class TestUserCanExecute:
    """A system service may only be handed to a user who can run the binary.

    Under `sudo sh` the installer runs as root, so the layout and token are in
    root's home. `/root` is 0700: the sudo user cannot search to the binary,
    and switching the unit to that user made it crash-loop forever.
    """

    @staticmethod
    def _tree(tmp_path: Path) -> Path:
        exe = tmp_path / "root" / ".local" / "share" / "hle" / "current" / "bin" / "hle"
        exe.parent.mkdir(parents=True)
        exe.write_text("#!/bin/sh\n")
        exe.chmod(0o755)
        return exe

    def test_a_0700_ancestor_blocks_the_sudo_user(self, tmp_path, monkeypatch):
        exe = self._tree(tmp_path)
        _fake_account(monkeypatch)
        _fake_path_modes(monkeypatch, target=exe, directory=0o040700, executable=0o100755)
        assert service_cmd._user_can_execute(exe, "ian") is False

    def test_a_0755_tree_is_executable(self, tmp_path, monkeypatch):
        exe = self._tree(tmp_path)
        _fake_account(monkeypatch)
        _fake_path_modes(monkeypatch, target=exe, directory=0o040755, executable=0o100755)
        assert service_cmd._user_can_execute(exe, "ian") is True

    def test_the_file_itself_must_be_executable(self, tmp_path, monkeypatch):
        exe = self._tree(tmp_path)
        _fake_account(monkeypatch)
        _fake_path_modes(monkeypatch, target=exe, directory=0o040755, executable=0o100644)
        assert service_cmd._user_can_execute(exe, "ian") is False

    def test_root_can_always_execute_it(self, tmp_path, monkeypatch):
        exe = self._tree(tmp_path)
        _fake_account(monkeypatch, uid=0, gid=0, name="root")
        _fake_path_modes(monkeypatch, target=exe, directory=0o040700, executable=0o100700)
        assert service_cmd._user_can_execute(exe, "root") is True

    def test_a_member_of_the_files_group_uses_the_group_bit(self, tmp_path, monkeypatch):
        exe = self._tree(tmp_path)
        grp = pytest.importorskip("grp")
        _fake_account(monkeypatch)
        monkeypatch.setattr(grp, "getgrgid", lambda gid: SimpleNamespace(gr_mem=["ian"]))
        _fake_path_modes(
            monkeypatch,
            target=exe,
            directory=0o040750,
            executable=0o100750,
            group=4000,
        )
        assert service_cmd._user_can_execute(exe, "ian") is True


class TestInvokingUserKeepsRootForAnUnreachableInstall:
    """`sudo sh` keeps SUDO_USER set, but root's tree is not that user's."""

    @staticmethod
    def _tree(tmp_path: Path) -> Path:
        exe = tmp_path / "root" / ".local" / "share" / "hle" / "current" / "bin" / "hle"
        exe.parent.mkdir(parents=True)
        exe.write_text("#!/bin/sh\n")
        exe.chmod(0o755)
        return exe

    def _sudo(self, exe: Path, monkeypatch) -> None:
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: 0)
        monkeypatch.setenv("SUDO_USER", "ian")
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: str(exe))

    def test_a_binary_the_sudo_user_cannot_reach_keeps_root(self, tmp_path, monkeypatch):
        exe = self._tree(tmp_path)
        self._sudo(exe, monkeypatch)
        _fake_account(monkeypatch)
        _fake_path_modes(monkeypatch, target=exe, directory=0o040700, executable=0o100755)
        assert service_cmd._invoking_user() is None

    def test_an_executable_binary_switches_to_the_sudo_user(self, tmp_path, monkeypatch):
        exe = self._tree(tmp_path)
        self._sudo(exe, monkeypatch)
        _fake_account(monkeypatch)
        _fake_path_modes(monkeypatch, target=exe, directory=0o040755, executable=0o100755)
        assert service_cmd._invoking_user() == "ian"


class TestInstallRefusesAnUnreachableRunAs:
    def test_a_system_agent_for_a_user_who_cannot_execute_is_refused(self, tmp_path, monkeypatch):
        system_dir = tmp_path / "system"
        system_dir.mkdir()
        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", system_dir)
        monkeypatch.setattr(service_cmd, "_require_supported", lambda: "linux")
        monkeypatch.setattr(
            service_cmd, "find_hle_path", lambda: "/root/.local/share/hle/current/bin/hle"
        )
        monkeypatch.setattr(service_cmd, "_user_can_execute", lambda path, user: False)

        result = CliRunner().invoke(
            main,
            ["daemon", "install", "agent", "--system", "--run-as", "ian", "--no-start"],
        )

        assert result.exit_code == 2, result.output
        assert "not executable" in result.output
        assert not (system_dir / unit_name(AGENT_LABEL, None)).exists()


class TestSystemServiceOwnership:
    """A root unit must not execute from the invoking user's writable layout.

    ``sudo hle daemon install agent`` used to render ``User=root`` while
    ``ExecStart`` pointed into alice's venv, so anything running as alice could
    replace what root runs on the next restart. The default is now the ``sudo``
    caller, and a unit that still runs as root is refused when its exec path is
    writable by a non-root user.
    """

    def _install(
        self,
        tmp_path,
        monkeypatch,
        *,
        run_as: str | None = None,
        sudo_user: str | None = "alice",
        euid: int = 0,
        hle_path: str | None = None,
        harden: bool = True,
    ) -> Path:
        system_dir = tmp_path / "system"
        system_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", system_dir)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
        monkeypatch.setattr(service_cmd, "_unit_path_in_other_scope", lambda *a: None)
        monkeypatch.setattr(service_cmd, "_systemctl", lambda *a, **k: None)
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: euid)
        if sudo_user is None:
            monkeypatch.delenv("SUDO_USER", raising=False)
        else:
            monkeypatch.setenv("SUDO_USER", sudo_user)
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: hle_path or "/usr/bin/hle")
        service_cmd._systemd_install(
            label=AGENT_LABEL,
            run_args=["agent", "run"],
            name=None,
            user_mode=False,
            run_as=run_as,
            start=False,
            harden=harden,
        )
        return system_dir / unit_name(AGENT_LABEL, None)

    @staticmethod
    def _writable_hle(tmp_path) -> Path:
        exe = tmp_path / "alice" / ".local" / "share" / "hle" / "current" / "bin" / "hle"
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_text("#!/bin/sh\n")
        return exe

    def test_sudo_user_becomes_the_service_user(self, tmp_path, monkeypatch):
        written = self._install(tmp_path, monkeypatch)
        assert "User=alice" in written.read_text()

    def test_an_explicit_run_as_still_wins(self, tmp_path, monkeypatch):
        written = self._install(tmp_path, monkeypatch, run_as="bob")
        text = written.read_text()
        assert "User=bob" in text
        assert "User=alice" not in text

    def test_a_root_unit_from_a_user_writable_tree_is_refused(self, tmp_path, monkeypatch):
        exe = self._writable_hle(tmp_path)
        with pytest.raises(HleError, match="non-root user can write"):
            self._install(tmp_path, monkeypatch, run_as="root", sudo_user=None, hle_path=str(exe))

    def test_the_sudo_user_may_run_from_their_own_tree(self, tmp_path, monkeypatch):
        exe = self._writable_hle(tmp_path)
        written = self._install(tmp_path, monkeypatch, hle_path=str(exe))
        assert "User=alice" in written.read_text()

    def test_a_refresh_does_not_switch_an_existing_service_user(self, tmp_path, monkeypatch):
        # Services installed before the guard keep their user on refresh, even
        # when the refresh itself runs under sudo.
        exe = self._writable_hle(tmp_path)
        written = self._install(
            tmp_path, monkeypatch, sudo_user="alice", hle_path=str(exe), harden=False
        )
        assert "User=alice" not in written.read_text()

    def test_a_refresh_does_not_refuse_an_existing_root_service(self, tmp_path, monkeypatch):
        # Refusing would leave the service on a stale unit and make `hle update`
        # report a failure for a service that works.
        exe = self._writable_hle(tmp_path)
        written = self._install(
            tmp_path, monkeypatch, run_as="root", sudo_user=None, hle_path=str(exe), harden=False
        )
        assert "User=root" in written.read_text()

    def test_refresh_service_does_not_harden(self, monkeypatch):
        seen: dict[str, object] = {}
        stamp = {"label": AGENT_LABEL, "run_args": ["agent", "run"], "run_as": None}
        monkeypatch.setattr(service_cmd, "current_platform", lambda: "linux")
        monkeypatch.setattr(service_cmd, "service_spec", lambda *a, **k: dict(stamp))
        monkeypatch.setattr(service_cmd, "_install_from_spec", lambda spec, **kw: seen.update(kw))
        assert service_cmd.refresh_service("hle-agent.service", False) == "refreshed"
        assert not seen.get("harden")


class TestAgentConfigFor:
    """The token path must name the same account as the unit's ``User=``.

    ``sudo hle daemon install agent --system`` wrote ``User=ian`` from
    ``SUDO_USER`` but ``HLE_AGENT_CONFIG=/root/...`` from root's ``HOME`` (which
    Debian's sudo resets), so the agent could not read its own token and
    restarted forever.
    """

    def _sudo_root(self, monkeypatch, *, user="alice", home="/home/alice"):
        pwd = pytest.importorskip("pwd")
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: 0)
        monkeypatch.setenv("SUDO_USER", user)
        monkeypatch.setattr(pwd, "getpwnam", lambda name: SimpleNamespace(pw_dir=home))

    def test_system_unit_under_sudo_uses_the_callers_home(self, monkeypatch):
        self._sudo_root(monkeypatch)
        assert service_cmd._agent_config_for(None, False) == "/home/alice/.config/hle/agent.toml"

    def test_an_explicit_run_as_uses_that_users_home(self, monkeypatch):
        self._sudo_root(monkeypatch, user="bob", home="/home/bob")
        assert service_cmd._agent_config_for("bob", False) == "/home/bob/.config/hle/agent.toml"

    def test_hle_agent_config_override_wins(self, monkeypatch):
        self._sudo_root(monkeypatch)
        monkeypatch.setenv("HLE_AGENT_CONFIG", "/etc/hle/agent.toml")
        assert service_cmd._agent_config_for("alice", False) == "/etc/hle/agent.toml"

    def test_per_user_unit_keeps_the_installers_path(self, monkeypatch):
        self._sudo_root(monkeypatch)
        assert service_cmd._agent_config_for(None, True) == str(
            service_cmd.config.agent_config_path()
        )

    def test_run_as_the_current_user_keeps_the_installers_path(self, monkeypatch):
        pwd = pytest.importorskip("pwd")
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: 0)
        monkeypatch.setattr(pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="root"))
        assert service_cmd._agent_config_for("root", False) == str(
            service_cmd.config.agent_config_path()
        )

    def test_an_unknown_user_falls_back(self, monkeypatch):
        pwd = pytest.importorskip("pwd")
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: 0)

        def missing(name):
            raise KeyError(name)

        monkeypatch.setattr(pwd, "getpwnam", missing)
        assert service_cmd._agent_config_for("ghost", False) == str(
            service_cmd.config.agent_config_path()
        )


class TestSystemUnitAgentConfig:
    """The generated unit's ``HLE_AGENT_CONFIG`` follows its ``User=``.

    Installing a system agent under simulated sudo must point the unit at the
    invoking user's token file, not root's — the path the service will actually
    read, which is also what the "No agent token at …" warning checks.
    """

    def _install(self, tmp_path, monkeypatch):
        system_dir = tmp_path / "system"
        system_dir.mkdir()
        monkeypatch.setattr(service_cmd, "_SYSTEM_UNIT_DIR", system_dir)
        monkeypatch.setattr(service_cmd, "_unit_path_in_other_scope", lambda *a: None)
        monkeypatch.setattr(service_cmd, "find_hle_path", lambda: "/usr/bin/hle")
        monkeypatch.setattr(
            service_cmd, "_systemctl", lambda *a, **k: SimpleNamespace(returncode=0)
        )
        monkeypatch.setattr(service_cmd, "_require_supported", lambda: "linux")
        monkeypatch.setattr(service_cmd.os, "geteuid", lambda: 0)
        result = CliRunner().invoke(main, ["daemon", "install", "agent", "--system", "--no-start"])
        assert result.exit_code == 0, result.output
        return (system_dir / unit_name(AGENT_LABEL, None)).read_text()

    def test_a_system_unit_under_sudo_uses_the_callers_home(self, tmp_path, monkeypatch):
        pwd = pytest.importorskip("pwd")
        monkeypatch.setenv("SUDO_USER", "alice")
        monkeypatch.setattr(pwd, "getpwnam", lambda name: SimpleNamespace(pw_dir="/home/alice"))
        text = self._install(tmp_path, monkeypatch)
        assert "User=alice" in text
        assert "Environment=HLE_AGENT_CONFIG=/home/alice/.config/hle/agent.toml" in text
        assert "/root/.config/hle/agent.toml" not in text
