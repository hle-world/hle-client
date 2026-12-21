"""HLE CLI — Main entry point for the HomeLab Everywhere client."""

from __future__ import annotations

import asyncio
import copy
import logging
import os
import sys
import webbrowser
from collections.abc import Callable
from datetime import UTC
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlparse

import click

from hle_client import __version__, config, live_stats, notices, plugins, shutdown
from hle_client.agent import AgentClient
from hle_client.aliases import AliasedGroup, RootGroup
from hle_client.config_cmd import config as config_group
from hle_client.context import api, out, prompt, resolve_api_key
from hle_client.credentials import normalize_credential_env
from hle_client.errors import (
    NO_AGENT_TOKEN,
    AuthError,
    HleError,
    UsageError,
)
from hle_client.fp_cmd import fp as fp_command
from hle_client.ops import agents as ops_agents
from hle_client.output import OUTPUT_FORMATS, TABLE, Output
from hle_client.richcompat import Console
from hle_client.server import server_host, server_port, server_url
from hle_client.service_cmd import ensure_agent_boot_hook
from hle_client.service_cmd import service as service_group
from hle_client.tunnel import Tunnel, TunnelFatalError, to_tunnel_config
from hle_client.tunnel_options import (
    spec_from_params,
    tunnel_option,
    tunnel_options,
    validate_label_and_apex,
)
from hle_client.update_cmd import update as update_command
from hle_common.credentials import is_agent_credential
from hle_common.tunnel_spec import TunnelSpec

console = Console()
# Notices about the environment go to stderr: `--json` output must stay
# parseable no matter what the machine's credentials look like.
err_console = Console(stderr=True)
logger = logging.getLogger(__name__)


# Every old spelling, pointing at what replaced it. These resolve and work,
# and warn once naming the replacement; they are not listed in --help, so what
# gets taught is one grammar.
LEGACY_ALIASES = {
    "config": "tunnel",
    "service": "daemon",
}

# `forward` (#151's name) is exec'd by units on every start. It warns like any
# other old spelling; the units set HLE_NO_DEPRECATION_WARNINGS so their logs
# stay clean.
HIDDEN_ALIASES = {
    "forward": "firepuncher",
}

# Short spellings that stay advertised: silent, but listed next to the command
# they name. `fp` is not a legacy name to be retired — it is how the command is
# usually typed, and it needs no apology.
VISIBLE_ALIASES = {
    "fp": "firepuncher",
}

# Whole hidden commands, mapped to what replaced them. `expose` and `webhook`
# take different options than `tunnel create`/`tunnel webhook`, so they cannot
# resolve through the alias table; the warning still names the replacement.
DEPRECATED_COMMANDS = {
    "expose": "tunnel create",
    "webhook": "tunnel webhook",
    "preflight": "tunnel preflight",
}


@click.group(
    cls=RootGroup,
    aliases=LEGACY_ALIASES,
    hidden_aliases=HIDDEN_ALIASES,
    visible_aliases=VISIBLE_ALIASES,
    deprecated_commands=DEPRECATED_COMMANDS,
)
@click.version_option(version=__version__, prog_name="hle")
@click.option("--debug", is_flag=True, default=False, help="Enable debug logging")
@click.option(
    "--api-key",
    "root_api_key",
    default=None,
    envvar="HLE_API_KEY",
    help="API key. Also read from HLE_API_KEY, then ~/.config/hle/config.toml.",
)
@click.option(
    "-o",
    "--output",
    "output_format",
    type=click.Choice(OUTPUT_FORMATS),
    default=TABLE,
    help="Output format. 'json' prints the resource and nothing else.",
)
@click.option("-q", "--quiet", is_flag=True, default=False, help="Only print errors.")
@click.option("--no-color", is_flag=True, default=False, help="Disable colour (also NO_COLOR=1).")
@click.option(
    "--no-input",
    is_flag=True,
    default=False,
    help="Never prompt; fail instead. For scripts and unattended runs.",
)
@click.pass_context
def main(
    ctx: click.Context,
    debug: bool,
    root_api_key: str | None,
    output_format: str,
    quiet: bool,
    no_color: bool,
    no_input: bool,
) -> None:
    """HomeLab Everywhere — expose homelab services to the internet with built-in SSO.

    \b
    Get started:
      hle auth login                              Save any key from the dashboard
      hle tunnel create ha http://localhost:8123  Expose a service
      hle status                                  What is running on this machine

    \b
    Every command that reads a resource accepts -o json.
    """
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        datefmt="%H:%M:%S",
    )
    if not debug:
        # httpx narrates every request at INFO, so `hle status` opened with two
        # lines of HTTP log before saying anything a person asked for. Someone
        # debugging still gets them; nobody else has to read them.
        for noisy in ("httpx", "httpcore", "websockets"):
            logging.getLogger(noisy).setLevel(logging.WARNING)

    # Runs before the subcommand's own options are resolved, so a token moved
    # here is visible to every `envvar=` lookup below it.
    notice = normalize_credential_env()
    if notice:
        err_console.print(f"[dim]{notice}[/dim]")

    # Declared once here rather than on each leaf. A subcommand's own --api-key
    # still wins; this is the fallback every one of them shares.
    ctx.ensure_object(dict)
    ctx.obj["api_key"] = root_api_key
    ctx.obj["no_input"] = no_input
    ctx.obj["output"] = Output(
        fmt=output_format,
        color=False if no_color else None,
        quiet=quiet,
    )


F = TypeVar("F", bound=Callable[..., Any])


def events_option(f: F) -> F:
    """``--events jsonl`` for the long-running commands a supervisor spawns."""
    return click.option(
        "--events",
        type=click.Choice(notices.EVENT_FORMATS),
        default=None,
        help=(
            "Write machine-readable events to stdout, one JSON object per line "
            "(registered, connected, disconnected, notice, error, fatal); human "
            "output moves to stderr. Schema: docs/events.md."
        ),
    )(f)


def _start_events(ctx: click.Context, events: str | None) -> Console:
    """Turn events on for this command if asked; return the console for people.

    Switched off again when the command's context closes, so an embedding
    process (or a test runner) does not keep receiving them afterwards.
    """
    if events is None:
        return notices.human_console() if notices.events_enabled() else console
    notices.enable_events(events)
    ctx.call_on_close(notices.disable_events)
    return err_console


def _parse_auth_spec(spec: str) -> tuple[str, str]:
    """Parse ``[provider:]email`` into ``(provider, email)``."""
    from hle_client.ops.access import parse_spec

    rule = parse_spec(spec)
    return rule.provider, rule.email


# ---------------------------------------------------------------------------
# hle expose — run a tunnel
# ---------------------------------------------------------------------------


@main.command(hidden=True)
@click.option("--service", required=True, help="Local service URL (e.g. http://localhost:8080)")
@click.option(
    "--label",
    "service_label",
    default=None,
    help="Service label (e.g. ha, jellyfin). Required unless --apex is set.",
)
@click.option(
    "--api-key",
    default=None,
    envvar="HLE_API_KEY",
    help="API key (also reads HLE_API_KEY env var, then ~/.config/hle/config.toml)",
)
@tunnel_options
@events_option
@click.pass_context
def expose(
    ctx: click.Context,
    /,
    service: str,
    service_label: str | None,
    api_key: str | None,
    allow: tuple[str, ...],
    events: str | None = None,
    **tunnel_params: Any,
) -> None:
    """Expose a local service to the internet."""
    human = _start_events(ctx, events)
    spec = spec_from_params(service_url=service, label=service_label, **tunnel_params)
    validate_label_and_apex(spec)

    # Resolved here so the root's --api-key reaches the tunnel too. None is
    # still allowed: the tunnel reads the config file itself at connect time.
    resolved_key = resolve_api_key(ctx, api_key)

    tunnel_config = to_tunnel_config(spec, api_key=resolved_key)
    websocket = spec.websocket_enabled

    parsed_service = urlparse(service if "://" in service else f"http://{service}")
    if parsed_service.username is not None or parsed_service.password is not None:
        human.print(
            "[yellow]Warning:[/yellow] The service URL contains credentials. They are "
            "used here as upstream Basic auth and are not sent to the relay.\n"
            "         Use --upstream-basic-auth to set them explicitly instead."
        )

    # What gets shown and registered never carries URL credentials.
    display_url = tunnel_config.service_url
    auth_specs = [_parse_auth_spec(s) for s in allow]
    on_registered_cb = None
    if auth_specs:

        async def _add_auth_callback(subdomain: str) -> None:
            import httpx

            if not resolved_key:
                human.print("[yellow]Warning:[/yellow] No API key — skipping auth rules")
                return
            client = api(ctx, resolved_key)
            for prov, email in auth_specs:
                try:
                    await client.add_access_rule(subdomain, email, prov)
                    human.print(f"     Auth   [green]+[/green] {email} [dim]({prov})[/dim]")
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 409:
                        human.print(f"     Auth   [dim]· {email} ({prov}) already exists[/dim]")
                    else:
                        human.print(
                            f"     Auth   [yellow]! {email} failed: "
                            f"{exc.response.status_code}[/yellow]"
                        )

        on_registered_cb = _add_auth_callback

    tunnel = Tunnel(config=tunnel_config, on_registered=on_registered_cb)

    if api_key and not os.environ.get("HLE_API_KEY"):
        human.print(
            "[yellow]Warning:[/yellow] API key passed via --api-key is visible in process "
            "listings.\n         Use HLE_API_KEY env var or ~/.config/hle/config.toml instead."
        )

    human.print(f"\n[bold]HLE[/bold] v{__version__}  Exposing [cyan]{display_url}[/cyan]")
    human.print(f"     Relay   [dim]{server_host()}[/dim]")
    if service_label:
        human.print(f"     Label   [dim]{service_label}[/dim]")
    human.print(f"     WS      [dim]{'enabled' if websocket else 'disabled'}[/dim]")
    if spec.response_timeout:
        human.print(f"     Timeout [dim]{spec.response_timeout}s[/dim]")
    human.print()

    try:
        shutdown.run(tunnel.connect())
    except KeyboardInterrupt:
        human.print("\n[yellow]Shutting down ...[/yellow]")
    except TunnelFatalError as exc:
        raise HleError(str(exc)) from None


# ---------------------------------------------------------------------------
# hle webhook — run a webhook forwarder
# ---------------------------------------------------------------------------


@main.command(hidden=True)
@click.option("--path", required=True, help="Webhook path (e.g. /webhook/github)")
@click.option("--forward-to", required=True, help="Local URL to forward webhooks to")
@click.option("--label", "service_label", required=True, help="Webhook label (e.g. github-hook)")
@click.option(
    "--api-key",
    envvar="HLE_API_KEY",
    default=None,
    help="API key. Falls back to ~/.config/hle/config.toml if not set.",
)
@tunnel_option("response_timeout")
@events_option
@click.pass_context
def webhook(
    ctx: click.Context,
    path: str,
    forward_to: str,
    service_label: str,
    api_key: str | None,
    response_timeout: int | None,
    events: str | None = None,
) -> None:
    """Forward incoming webhooks to a local service.

    Example:

        hle tunnel webhook --path /hook/github --forward-to http://localhost:3000 --label gh
    """
    import posixpath

    human = _start_events(ctx, events)

    if not path.startswith("/"):
        path = f"/{path}"
    path = posixpath.normpath(path)
    if not path or path == "/":
        raise UsageError("--path must be a non-root path (e.g. /webhook/github)")
    if ".." in path.split("/"):
        raise UsageError("--path must not contain '..' segments")

    spec = TunnelSpec(
        label=service_label,
        service_url=forward_to,
        auth_mode="none",
        websocket_enabled=False,
        verify_ssl=False,
        webhook_path=path,
        response_timeout=response_timeout,
    )
    tunnel_config = to_tunnel_config(spec, api_key=resolve_api_key(ctx, api_key))

    tunnel = Tunnel(config=tunnel_config)

    if api_key and not os.environ.get("HLE_API_KEY"):
        human.print(
            "[yellow]Warning:[/yellow] API key passed via --api-key is visible in process "
            "listings.\n         Use HLE_API_KEY env var or ~/.config/hle/config.toml instead."
        )

    human.print(f"\n[bold]HLE[/bold] v{__version__}  Webhook forwarder")
    human.print(f"     Path    [cyan]{path}[/cyan]")
    human.print(f"     Forward [cyan]{forward_to}[/cyan]")
    human.print(f"     Relay   [dim]{server_host()}[/dim]")
    human.print()

    try:
        shutdown.run(tunnel.connect())
    except KeyboardInterrupt:
        human.print("\n[yellow]Shutting down ...[/yellow]")
    except TunnelFatalError as exc:
        raise HleError(str(exc)) from None


# ---------------------------------------------------------------------------
# hle auth — API key authentication
# ---------------------------------------------------------------------------


@main.group()
def auth() -> None:
    """Manage API key authentication."""


@auth.command()
@click.argument("credential", required=False)
@click.option("--api-key", default=None, help="The credential to save (alias for CREDENTIAL).")
@click.option(
    "--agent-token",
    default=None,
    is_flag=False,
    # Bare `--agent-token` prompts for it, so the token need not be typed
    # into shell history — what `agent enroll` with no argument did.
    flag_value="",
    hidden=True,
    help="Force agent enrolment instead of asking the server. Alone, prompts for it.",
)
@click.option(
    "--force", is_flag=True, default=False, help="Replace an existing agent token on this machine."
)
@click.pass_context
def login(
    ctx: click.Context,
    credential: str | None = None,
    api_key: str | None = None,
    agent_token: str | None = None,
    force: bool = False,
) -> None:
    """Paste any key from the dashboard; HLE works out which kind it is.

    One place to put a credential, whichever kind you were given. Both are
    hle_ keys now, so the server is asked which one it is: an account key
    is saved for your account, an agent token enrols this machine. A legacy
    hlea_ token still enrols as an agent.

    \b
    Examples:
      hle auth login                       Paste any key from the dashboard
    """
    if agent_token is not None:
        _save_agent_token(ctx, agent_token or None, force=force)
        return

    if api_key and credential and api_key.strip() != credential.strip():
        raise click.UsageError("Give the credential once: either CREDENTIAL or --api-key.")
    token = (api_key or credential or "").strip()
    if not token:
        console.print(f"Opening [cyan]{server_url()}/dashboard[/cyan] ...")
        webbrowser.open(f"{server_url()}/dashboard")
        console.print("Copy any key from the dashboard and paste it here.\n")
        token = str(prompt(ctx, "Credential", hide_input=True)).strip()

    if not _looks_like_a_credential(token):
        raise HleError(
            "Invalid API key format. Expected 'hle_' followed by 32 hex "
            "characters (or a legacy 'hlea_' token)."
        )

    _login_with_credential(ctx, token, force=force)


_ALREADY_ENROLLED = (
    "This machine is already enrolled as an agent. "
    "Pass --force to replace the saved token, or run 'hle agent logout' first."
)
_NOT_LOGGED_IN = (
    "Not logged in — run `hle auth login` first, or enroll with a token "
    "from Connections → Agents → New"
)


def _looks_like_a_credential(token: str) -> bool:
    """Whether the string has the shape of a credential the relay issues.

    Both kinds are ``hle_`` + 32 hex now, so the shape cannot tell them apart;
    this only answers whether it could be one at all. Legacy agent tokens keep
    their ``hlea_`` prefix.
    """
    return is_agent_credential(token)


def _save_api_key(token: str) -> None:
    """Save an account key to ``config.toml``."""
    config.save_api_key(token)
    console.print("[green]Saved[/green] API key for your account")


def _login_with_credential(ctx: click.Context, token: str, *, force: bool = False) -> None:
    """Save ``token`` where the relay says it belongs.

    Both kinds look identical, so the relay is asked what this one is. When it
    cannot say — unreachable, or a 5xx — the credential's prefix decides, with
    a note saying the kind was not checked.
    """
    credential = asyncio.run(ops_agents.classify_credential(api(ctx, token)))
    if credential is None:
        _login_without_the_check(ctx, token, force=force)
        return

    if credential.kind == "api_key":
        _save_api_key(token)
        return

    if not credential.active:
        raise HleError(
            "This agent was deleted or deactivated — create a new one in the dashboard.",
        )
    _save_agent_token(ctx, token, force=force, name=credential.name)


def _login_without_the_check(ctx: click.Context, token: str, *, force: bool = False) -> None:
    """Fall back to the credential's prefix when the relay cannot classify it."""
    if token.startswith(config.AGENT_TOKEN_PREFIX):
        _save_agent_token(ctx, token, force=force)
        console.print("[dim]Could not check this token's kind with the server.[/dim]")
        return
    _save_api_key(token)
    console.print(
        "[dim]Could not check this key's kind with the server; saved it as an API key. "
        "Run `hle auth login --agent-token` to enrol this machine as an agent.[/dim]"
    )


def _refuse_if_enrolled(force: bool) -> None:
    """Refuse to replace an existing agent token unless ``--force`` was given."""
    if not force and config.load_agent_token():
        raise HleError(_ALREADY_ENROLLED)


def _save_agent_token(
    ctx: click.Context,
    token: str | None,
    *,
    force: bool = False,
    name: str | None = None,
) -> None:
    """Validate and save an agent enrollment token, prompting when none was given."""
    _refuse_if_enrolled(force)
    if token is None:
        console.print(
            f"Create an agent at [cyan]{server_url()}/dashboard[/cyan] and copy its token.\n"
        )
        token = str(prompt(ctx, "Agent token", hide_input=True))

    # Report where it actually went: HLE_AGENT_CONFIG can move it.
    saved = ops_agents.enroll(token).replace(str(Path.home()), "~", 1)
    if name:
        console.print(f'[green]Enrolled as agent[/green] "{name}" — token saved to {saved}')
    else:
        console.print(f"[green]Enrolled[/green] — token saved to {saved}")
    console.print(
        "Start the agent with: [cyan]hle agent run[/cyan]  (or: hle daemon install agent)"
    )


def _enroll_with_name(ctx: click.Context, name: str, *, force: bool = False) -> None:
    """Enroll this machine from the account key — no dashboard token needed."""
    _refuse_if_enrolled(force)
    if not resolve_api_key(ctx):
        raise AuthError(_NOT_LOGGED_IN)

    enrolled = asyncio.run(ops_agents.enroll_named(api(ctx), name))
    console.print(
        f"[green]Enrolled agent[/green] '{enrolled.name}' (id {enrolled.agent_id}). "
        "Start it with: [cyan]hle agent run[/cyan]   "
        "(or as a service: hle daemon install agent)"
    )


def _mask(value: str) -> str:
    return f"{value[:8]}...{value[-4:]}" if len(value) > 12 else value


@auth.command("status")
@click.pass_context
def auth_status(ctx: click.Context) -> None:
    """Show which credentials this machine has, and where they came from.

    Both are reported, not just the first one found. A host can hold an API
    key and an agent token at once, and knowing only about one of them is how
    "this machine plainly is set up" turns into "no API key".

    Exits 0 whether or not anything is set: the answer is the state, and a
    script wanting to branch on it reads `-o json`.
    """
    creds = config.load_credentials()
    o = out(ctx)
    o.data(
        {
            "api_key": bool(creds.api_key),
            "api_key_source": creds.api_key_source,
            "agent_token": bool(creds.agent_token),
            "agent_token_source": creds.agent_token_source,
        }
    )
    if o.json_mode:
        return

    if creds.api_key_source == config.SOURCE_API_KEY_ENV:
        console.print("API key: [cyan]HLE_API_KEY environment variable[/cyan]")
        console.print(f"         [dim]{_mask(creds.api_key or '')}[/dim]")
    elif creds.api_key:
        console.print(f"API key: [cyan]{config.display_path(config.CONFIG_FILE)}[/cyan]")
        console.print(f"         [dim]{_mask(creds.api_key)}[/dim]")
    else:
        console.print("API key: [dim]none[/dim] — run [cyan]hle auth login[/cyan]")

    if creds.agent_token_source == config.SOURCE_AGENT_TOKEN_ENV:
        console.print("Agent:   [cyan]HLE_AGENT_TOKEN environment variable[/cyan]")
        console.print(f"         [dim]{_mask(creds.agent_token or '')}[/dim]")
    elif creds.agent_token:
        console.print(f"Agent:   [cyan]{config.display_path(config.agent_config_path())}[/cyan]")
        console.print(f"         [dim]{_mask(creds.agent_token)}[/dim]")


@auth.command()
def logout() -> None:
    """Remove the saved API key from ~/.config/hle/config.toml."""
    if config.remove_api_key():
        console.print(
            f"[green]API key removed[/green] from {config.display_path(config.CONFIG_FILE)}"
        )
    else:
        console.print("[dim]No API key saved in config file.[/dim]")


@click.command("create")
# Declared as two plain arguments and sorted out below. Click fills an
# optional argument before a required one, so `[LABEL] URL` made
# `hle tunnel create http://localhost:8080` fail with "Missing argument URL" —
# the label-less form the docs have always shown, and the one --apex needs.
@click.argument("first", metavar="[LABEL] URL")
@click.argument("second", required=False, metavar="")
@click.option("--api-key", default=None, help="API key. Defaults to the root --api-key.")
@tunnel_options
@events_option
@click.pass_context
def tunnel_create(ctx: click.Context, /, first: str, second: str | None, **kwargs: Any) -> None:
    """Expose a local service to the internet.

    LABEL is the name the tunnel is published under; URL is the local service.
    Both are arguments rather than required flags — a flag you must always pass
    is an argument wearing a costume, and `--service X --label ha` was the
    longest way to say two words.

    \b
    Examples:
      hle tunnel create ha http://localhost:8123
      hle tunnel create jellyfin http://192.168.1.10:8096 --allow you@example.com
      hle tunnel create --apex --zone zone.example http://localhost:3000
    """
    label, url = (first, second) if second is not None else (None, first)
    kwargs["api_key"] = resolve_api_key(ctx, kwargs.get("api_key"))
    ctx.invoke(expose, service=url, service_label=label, **kwargs)


config_group.add_command(tunnel_create)

# One grammar: hle <noun> <verb>. The tunnel is the product's central object
# and now has a name; `config` did not describe it and collided with the
# client's own configuration, which `hle auth` writes.
main.add_command(config_group, name="tunnel")
# `service` meant three unrelated things — the OS unit, the upstream URL, and
# a discovered LAN service. The OS unit is the daemon.
main.add_command(service_group, name="daemon")
# clig.dev, in as many words: don't use abbreviation aliases. But `fp` is how
# this command has always been typed, and it is advertised beside the full name
# (`hle fp` in --help), not hidden behind it. `forward` is the hidden alias, so
# units written against #151's name keep running; they set
# HLE_NO_DEPRECATION_WARNINGS, so the note stays out of their logs.
main.add_command(fp_command, name="firepuncher")
main.add_command(update_command, name="update")


@main.command("version")
@click.pass_context
def version_command(ctx: click.Context) -> None:
    """Print the installed version.

    `--version` already did this, but every other question this CLI answers is
    a noun and a verb, so `hle version` is what people type first. It printing
    a usage error was the grammar failing on its own terms.
    """
    o = out(ctx)
    o.data({"version": __version__})
    o.print(f"hle, version {__version__}")


plugins.register(main)


@main.command("preflight", hidden=True)
@click.argument("service_url")
@click.option("--host", "tunnel_host", default=None, help="Hostname the tunnel will be reached by")
@click.option("--verify-ssl", is_flag=True, default=False, help="Verify the upstream certificate")
@click.option("--no-websocket", is_flag=True, default=False, help="Check as WebSockets-disabled")
@click.option("--forward-host", is_flag=True, default=False, help="Check as host-forwarding")
@click.option("--json", "as_json", is_flag=True, default=False, help="Machine-readable output")
def preflight_cmd(
    service_url: str,
    tunnel_host: str | None,
    verify_ssl: bool,
    no_websocket: bool,
    forward_host: bool,
    as_json: bool,
) -> None:
    """Check whether SERVICE_URL will work as a tunnel, before creating one.

    Probes the service the way a tunnel would and reports what would break —
    redirects to private addresses, wrong scheme, hostname validation, cookies
    scoped elsewhere. Changes nothing.
    """
    import asyncio as _asyncio

    from hle_client.preflight import run_preflight

    report = _asyncio.run(
        run_preflight(
            service_url,
            tunnel_host=tunnel_host,
            verify_ssl=verify_ssl,
            websocket_enabled=not no_websocket,
            forward_host=forward_host,
        )
    )

    if as_json:
        click.echo(report.model_dump_json())
        raise SystemExit(1 if any(f.severity == "error" for f in report.findings) else 0)

    if report.error:
        console.print(f"[red]Could not finish the checks:[/red] {report.error}")

    if not report.findings:
        console.print(f"[green]No problems found[/green] with {service_url}.")
        if report.working_host_mode:
            console.print(
                f"[dim]Answered normally in '{report.working_host_mode}' host mode.[/dim]"
            )
        return

    marks = {"error": "[red]✗[/red]", "warning": "[yellow]![/yellow]", "info": "[blue]i[/blue]"}
    for finding in report.findings:
        console.print(f"{marks.get(finding.severity, '?')} [bold]{finding.title}[/bold]")
        if finding.detail:
            console.print(f"   {finding.detail}")
        if finding.evidence:
            console.print(f"   [dim]{finding.evidence}[/dim]")
        if finding.fix is not None:
            console.print(f"   [cyan]Fix:[/cyan] {finding.fix.label or finding.fix.value}")
        console.print()

    errors = sum(1 for f in report.findings if f.severity == "error")
    if errors:
        console.print(f"[red]{errors} problem(s) would stop this tunnel working.[/red]")
        raise SystemExit(1)
    console.print("[yellow]Nothing fatal, but check the warnings above.[/yellow]")


# `agent enroll` is not deprecated with the other old spellings: `--name`
# (enrol from the logged-in account key) has no new-grammar home yet, and the
# installer still calls it on every client version down to its floor.
@main.group(cls=AliasedGroup)
def agent() -> None:
    """Run a multi-tunnel agent controlled from the dashboard."""


# The old spelling of `hle auth login --agent-token`. Hidden, not aliased
# through the group's table: it takes the token as an argument where login
# takes it as an option, so it cannot simply resolve to the same command.
@agent.command(hidden=True)
@click.argument("token", required=False)
@click.option(
    "--name",
    default=None,
    help="Enroll using the account key you're logged in with, naming the agent. "
    "Needs --force to replace an existing token.",
)
@click.option(
    "--stdin",
    "from_stdin",
    is_flag=True,
    default=False,
    help="Read the token from stdin instead of an argument, so it stays out of "
    "the process list and shell history.",
)
@click.option("--force", is_flag=True, default=False, help="Replace an existing agent token.")
@click.pass_context
def enroll(
    ctx: click.Context, token: str | None, name: str | None, from_stdin: bool, force: bool
) -> None:
    """Save an agent enrollment token. Now: hle auth login --agent-token."""
    if from_stdin:
        # A token on stdin never reaches argv, so other local users cannot read
        # it out of `ps` and it is not kept in shell history.
        if token is not None:
            raise UsageError("Pass either a TOKEN or --stdin, not both.")
        if name is not None:
            raise UsageError("Pass either --stdin or --name, not both.")
        token = sys.stdin.read().strip()
    if token is not None and name is not None:
        raise UsageError("Pass either a TOKEN or --name, not both.")
    if name is not None:
        _enroll_with_name(ctx, name, force=force)
        return
    _save_agent_token(ctx, token, force=force)


@agent.command()
@click.option(
    "--token", default=None, envvar="HLE_AGENT_TOKEN", help="Agent token (overrides saved)"
)
@click.option("--relay-host", default=server_host, help="Relay host")
@click.option("--relay-port", default=server_port, type=int, help="Relay port")
# Stage B internals. The incumbent passes these to the canary it spawns; a
# human never types them, so they stay out of --help.
@click.option("--successor-of", "successor_of", default=None, hidden=True)
@click.option("--successor-nonce", "successor_nonce", default=None, hidden=True)
@events_option
@click.pass_context
def run(
    ctx: click.Context,
    token: str | None,
    relay_host: str,
    relay_port: int,
    successor_of: str | None,
    successor_nonce: str | None,
    events: str | None = None,
) -> None:
    """Run the agent: connect, fetch endpoints from the dashboard, and reconcile."""
    # A dashboard remote update restarts the agent in place without touching
    # service files; on a pre-2610.6 pfSense install that leaves it up now and
    # down after the next reboot. Repair the boot hook before connecting.
    ensure_agent_boot_hook()
    human = _start_events(ctx, events)
    token = token or config.load_agent_token()
    if not token:
        raise AuthError(NO_AGENT_TOKEN)

    client = AgentClient(
        token,
        relay_host=relay_host,
        relay_port=relay_port,
        successor_of=successor_of,
        successor_nonce=successor_nonce,
    )
    if successor_of is not None:
        human.print(
            "[green]Agent canary[/green] — proving the new version before handover. Ctrl+C to stop."
        )
    else:
        human.print(f"[green]Agent running[/green] — control: {client.control_uri}")
        human.print(f"[dim]Manage endpoints from {server_url()}/dashboard. Ctrl+C to stop.[/dim]")
    try:
        shutdown.run(
            live_stats.run_with_optional_socket(
                live_stats.socket_path_from_env(),
                client.run(),
                # Optional: a substitute client (tests, embedders) may not offer gauges.
                gauges=getattr(client, "live_gauges", None),
            )
        )
    except KeyboardInterrupt:
        human.print("\n[yellow]Agent stopped.[/yellow]")
        return

    # The relay can end the agent deliberately — a duplicate on another
    # machine, a revoked token. Exiting 0 there would let a service manager
    # report "stopped successfully" and, with Restart=always, start the whole
    # argument over. Say what happened and exit non-zero.
    if client.fatal_error:
        raise HleError("Agent stopped by the relay.", hint=client.fatal_error)
    # A self-update (or its rollback) ends the process on purpose so the
    # service manager relaunches whatever `current` now points at. Non-zero,
    # because Restart=on-failure would not bring it back from a clean exit.
    if client.exit_code:
        human.print("[yellow]Agent restarting to change version.[/yellow]")
        sys.exit(client.exit_code)


@agent.command("status")
@click.option(
    "--ready",
    is_flag=True,
    default=False,
    help="Exit 0 only if the running agent is connected (for readiness probes).",
)
@click.pass_context
def agent_status(ctx: click.Context, ready: bool) -> None:
    """Show whether an agent token is configured.

    Exits 0 either way, like `auth status`: "no token" is an answer, not a
    failure, and a script that needs to branch on it reads `-o json`. (It
    briefly exited 1 for the installer's benefit; the installer checks the
    service instead, and the two status commands disagreeing was worse.)

    With `--ready` the meaning inverts: it exits 0 only while the agent
    process recorded a live control connection, and exits 1 with a one-line
    reason otherwise. A chart readinessProbe runs this from a separate
    process, so liveness is proven by the recorded pid, not by this one.
    """
    if ready:
        from hle_client import agent_state
        from hle_client.agent_update import hle_home

        ok, reason = agent_state.is_ready(hle_home())
        if not ok:
            click.echo(f"not ready: {reason}", err=True)
            raise SystemExit(1)
        return
    creds = config.load_credentials()
    o = out(ctx)
    o.data({"agent_token": bool(creds.agent_token), "source": creds.agent_token_source})
    if o.json_mode:
        return
    if creds.agent_token_source == config.SOURCE_AGENT_TOKEN_ENV:
        console.print("Agent token source: [cyan]HLE_AGENT_TOKEN environment variable[/cyan]")
    else:
        token = creds.agent_token
        if token:
            masked = f"{token[:9]}...{token[-4:]}" if len(token) > 13 else token
            where = config.display_path(config.agent_config_path())
            console.print(f"Agent token source: [cyan]{where}[/cyan]")
            console.print(f"Token: [dim]{masked}[/dim]")
        else:
            console.print(
                "[dim]No agent token configured. Run 'hle auth login --agent-token'.[/dim]"
            )
    _print_agent_policy()


def _print_agent_policy() -> None:
    """Show the local policy the running agent will enforce on this host.

    The relay proposes endpoints, preflight probes and forward rules; this is
    the ceiling it cannot broaden, read from the environment and agent.toml.
    """
    from hle_client import k8s_targets

    policy = config.load_agent_policy()

    def on_off(value: bool) -> str:
        return "[green]on[/green]" if value else "[yellow]off[/yellow]"

    effective_firepuncher = k8s_targets.firepuncher_policy_enabled(policy.firepuncher)
    console.print("")
    console.print("[bold]Local policy[/bold]")
    targets = ", ".join(str(rule) for rule in policy.allowed_targets) or "none"
    console.print(f"  Allowed targets  [cyan]{targets}[/cyan]")
    console.print(f"  Firepuncher      {on_off(effective_firepuncher)}")
    console.print(f"  Preflight        {on_off(policy.preflight)}")
    console.print(f"  Remote update    {on_off(policy.remote_update)}")


@agent.command("list")
@click.option(
    "--api-key",
    "api_key",
    default=None,
    envvar="HLE_API_KEY",
    help="API key (also reads HLE_API_KEY env var, then ~/.config/hle/config.toml)",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Machine-readable output")
@click.pass_context
def agent_list(ctx: click.Context, api_key: str | None, as_json: bool) -> None:
    """List the agents on your account, and whether they're online.

    Unlike 'hle agent status', which only inspects this machine, this asks the
    relay. The Name column is what 'hle firepuncher' expects.
    """
    import json as _json

    from hle_client.richcompat import Table

    if not resolve_api_key(ctx, api_key):
        # "No API key" on a machine that plainly *is* set up reads as a broken
        # install. It has a credential — just not one that may read account
        # data. An agent token authenticates carrying traffic; letting it list
        # an account's agents would make a data-plane secret an account secret.
        hint = None
        if config.load_agent_token():
            hint = (
                "This machine is enrolled as an agent, but an agent token cannot "
                "read your account — it only authorises the tunnels it carries.\n"
                "Log in here, or run this from a machine where you already have.\n"
                "To check the agent on this machine instead: "
                "[cyan]hle agent status[/cyan]"
            )
        raise AuthError("No API key. Run 'hle auth login' first.", hint=hint)

    agents = asyncio.run(ops_agents.list_agents(api(ctx, api_key)))

    if as_json:
        console.print(_json.dumps([a.raw for a in agents], indent=2))
        return

    if not agents:
        console.print("[dim]No agents yet.[/dim]")
        console.print(
            f"[dim]Create one at {server_url()}/dashboard → Agents, "
            "then run 'hle auth login --agent-token <token>'.[/dim]"
        )
        return

    table = Table(title="Agents")
    table.add_column("Name", style="cyan")
    table.add_column("Status")
    table.add_column("Endpoints", justify="right")
    table.add_column("Version", style="dim")
    table.add_column("Last seen", style="dim")
    styles = {"online": "green", "offline": "dim", "disabled": "yellow"}
    for a in sorted(agents, key=lambda a: a.name):
        style = styles[a.state]
        table.add_row(
            a.name,
            f"[{style}]{a.state}[/{style}]",
            str(a.endpoints),
            a.version or "-",
            _humanize_last_seen(a.last_seen),
        )
    console.print(table)


def _humanize_last_seen(value: str | None) -> str:
    """Render an ISO timestamp as a rough age. Falls back to the raw string.

    Exact timestamps aren't the useful thing here — "3m ago" answers "did this
    agent just drop?" at a glance, which is what you want when a forward fails.
    """
    if not value:
        return "never"
    from datetime import datetime

    try:
        seen = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=UTC)
    seconds = (datetime.now(UTC) - seen).total_seconds()
    if seconds < 0:
        return "just now"
    if seconds < 90:
        return f"{int(seconds)}s ago"
    if seconds < 5400:
        return f"{int(seconds // 60)}m ago"
    if seconds < 172800:
        return f"{int(seconds // 3600)}h ago"
    return f"{int(seconds // 86400)}d ago"


@agent.command("services")
@click.option("--provider", default=None, help="Only show one provider (k8s, docker)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Machine-readable output")
def agent_services(provider: str | None, as_json: bool) -> None:
    """List services this machine can see and could expose.

    Runs the same discovery the agent reports to the dashboard, locally — useful
    for checking what an agent would find before enrolling it, or for debugging
    why something isn't showing up.
    """
    import json as _json

    from hle_client.discovery import active_providers, scan_all
    from hle_client.richcompat import Table

    providers = active_providers()
    if provider:
        providers = [p for p in providers if p.name == provider]

    if not providers:
        console.print("[yellow]No discovery providers are active here.[/yellow]")
        console.print(
            "[dim]Kubernetes needs an in-cluster ServiceAccount; Docker needs "
            "/var/run/docker.sock mounted.[/dim]"
        )
        return

    services, names, error = asyncio.run(scan_all(providers))

    if as_json:
        console.print(_json.dumps([s.model_dump() for s in services], indent=2))
        return

    if error:
        console.print(f"[yellow]Some providers had trouble:[/yellow] {error}")
    if not services:
        console.print(f"[dim]No services found (scanned: {', '.join(names)}).[/dim]")
        return

    table = Table(title=f"Discovered services ({', '.join(names)})")
    table.add_column("Name", style="cyan")
    table.add_column("Where", style="dim")
    table.add_column("Address")
    table.add_column("Suggested label", style="green")
    for s in sorted(services, key=lambda s: (s.provider, s.namespace or "", s.name)):
        table.add_row(s.name, s.namespace or s.provider, s.address, s.suggested_label())
    console.print(table)
    console.print(
        f"\n[dim]Expose any of these from {server_url()}/dashboard → Agents → Endpoints.[/dim]"
    )


@agent.command("logout")
def agent_logout() -> None:
    """Remove the saved agent token."""
    if config.remove_agent_token():
        where = config.display_path(config.agent_config_path())
        console.print(f"[green]Agent token removed[/green] from {where}")
    else:
        console.print("[dim]No agent token saved.[/dim]")


# The verbs that act on a tunnel live under the tunnel, including the two that
# used to be top-level verbs of their own. A webhook forwarder is a kind of
# tunnel, and preflight asks a question about one.
#
# The root registrations above are hidden, and `hidden` is a property of the
# command object, so wiring the same objects here left `hle tunnel --help`
# without them. Under the noun they are the advertised spelling, so a visible
# copy goes here and the hidden original stays at the root as the old alias.


def _visible(cmd: click.Command, name: str) -> click.Command:
    shown = copy.copy(cmd)
    shown.hidden = False
    shown.name = name
    return shown


config_group.add_command(_visible(webhook, "webhook"))
config_group.add_command(_visible(preflight_cmd, "preflight"))


@main.command("status")
@click.pass_context
def status_cmd(ctx: click.Context) -> None:
    """What this machine is set up to do, on one screen.

    Nothing answered "what is running here?" before: credentials were in `auth
    status`, the agent in `agent status`, units in `service list`, and published
    tunnels only on the relay. This is the command to run first when something
    looks wrong.

    \b
    Example:
      hle status
      hle status -o json
    """
    from hle_client.status_cmd import render_status

    render_status(ctx)


@main.command("completion")
@click.argument("shell", type=click.Choice(["bash", "zsh", "fish"]))
def completion_cmd(shell: str) -> None:
    """Print the shell completion script for SHELL.

    Click has always been able to do this; it was simply never exposed, so
    nobody knew tab completion existed.

    \b
    To install it:
      hle completion zsh  > ~/.zfunc/_hle
      hle completion bash > /etc/bash_completion.d/hle
      hle completion fish > ~/.config/fish/completions/hle.fish
    """
    import subprocess

    var = f"_HLE_COMPLETE={shell}_source"
    result = subprocess.run(  # noqa: S603 — fixed argv, no shell
        [sys.executable, "-c", "from hle_client.cli import main; main()"],
        env={**os.environ, var.split("=")[0]: var.split("=")[1]},
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0 or not result.stdout.strip():
        raise HleError(
            f"Could not generate {shell} completion.",
            hint=f'Try: eval "$(_HLE_COMPLETE={shell}_source hle)"',
        )
    click.echo(result.stdout, nl=False)


if __name__ == "__main__":
    main()
