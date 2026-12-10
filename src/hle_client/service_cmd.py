"""``hle service`` — install and manage a background service.

Generates a service definition that runs either ``hle tunnel create ...`` (a single
tunnel) or ``hle agent run`` (the dashboard-driven multi-tunnel agent), so a
homelab stays reachable across reboots and restarts on failure without the user
hand-writing service files.

Backends:
  * Linux   → systemd unit (``systemctl`` / ``/etc/systemd/system`` or ``--user``)
  * macOS   → launchd plist (``launchctl`` / LaunchDaemons or LaunchAgents)
  * FreeBSD → rc.d script (``service`` / ``/usr/local/etc/rc.d``), which is also
    how this runs on pfSense and OPNsense

Windows is not supported (use Task Scheduler / NSSM manually).
"""

from __future__ import annotations

import asyncio
import getpass
import json
import logging
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

# escape() only quotes characters on the way OUT, when building the launchd
# plist below. Nothing here parses XML, so there is no entity-expansion or
# external-entity surface for defusedxml to protect against.
from xml.sax.saxutils import escape as _xml_escape  # nosemgrep

import click

from hle_client import __version__, config
from hle_client.aliases import AliasedGroup, LegacyModeCommand, ModeGroup, deprecated_option
from hle_client.errors import HleError, UsageError
from hle_client.richcompat import Console, Table
from hle_client.server import server_url
from hle_client.tunnel_options import spec_from_params, tunnel_options, validate_label_and_apex
from hle_common.tunnel_spec import TunnelSpec, cli_fields

F = TypeVar("F", bound=Callable[..., Any])

# Where the service environment carries --upstream-basic-auth. Taken from the
# option's own envvar so the two cannot disagree.
_UPSTREAM_AUTH_ENV: str = next(
    meta["envvar"] for name, meta in cli_fields() if name == "upstream_basic_auth"
)

console = Console()
logger = logging.getLogger(__name__)

_SYSTEM_UNIT_DIR = Path("/etc/systemd/system")
# Secrets never go in a service manager's *visible* environment: systemd
# exposes ``Environment=`` over D-Bus to any local user (``systemctl show
# <unit> -p Environment``) and launchd shows ``EnvironmentVariables`` in
# ``launchctl print``. They are written to an owner-only file the manager
# reads at start instead, and the unit references it by path.
_SYSTEM_ENV_DIR = Path("/etc/hle")
_LAUNCHD_LABEL_PREFIX = "world.hle"
# FreeBSD keeps ports/packages rc scripts here, separate from base system rc.d.
_RCD_DIR = Path("/usr/local/etc/rc.d")
# pfSense marks itself here; its content starts with "pfSense". OPNsense and
# plain FreeBSD either lack the file or name a different platform.
_PLATFORM_FILE = Path("/etc/platform")
# pfSense keeps local service settings here, not in the global rc.conf.
_RC_CONF_LOCAL = Path("/etc/rc.conf.local")
# Per-service rc.conf fragment. `load_rc_config <name>` always sources
# /etc/rc.conf.d/<name> for that service — on every FreeBSD, before the rc
# script runs — and pfSense does not regenerate it. Unlike rc.conf.local,
# which load_rc_config may not read, this is what `service <svc> start` sees.
_RC_CONF_D = Path("/etc/rc.conf.d")
# The global file. pfSense rewrites it from config.xml, so a flag an older
# install wrote here does not survive; ensure_pfsense_boot_hook moves it out.
_RC_CONF = Path("/etc/rc.conf")

# Label used for the agent's unit/plist when the user doesn't override it.
AGENT_LABEL = "agent"

# Every generated unit, plist and rc script carries the arguments it was built
# from, as a comment. Without it an upgrade can restart a service but cannot
# rebuild one, because the only record of "what was installed here" was the
# command the user typed months ago. Re-deriving it by parsing the exec line
# back into flags is guesswork that fails silently; reading it back is not.
_SPEC_MARKER = "hle-spec:"

# The head of the argv a tunnel unit execs.
TUNNEL_CREATE = ["tunnel", "create"]

# Set in every generated unit, plist and rc script. A service runs whatever
# argv it was installed with until it is refreshed, and one written by an
# older client may still use a renamed spelling; the "`hle fp` is now `hle
# firepuncher`" note then landed in the service log on every start, where
# nobody who could act on it would read it.
_QUIET_ENV = ("HLE_NO_DEPRECATION_WARNINGS", "1")


def _tunnel_spec_from_legacy_argv(run_args: list[str]) -> tuple[TunnelSpec, list[str]] | None:
    """``(spec, allow)`` from an ``expose``/``tunnel create`` argv, parsed by the real command.

    None when it cannot be read faithfully: it does not parse, or it carries
    something a TunnelSpec cannot (an ``--api-key`` on the command line). The
    caller then replays the argv unchanged rather than guess.

    Nothing is taken from this process's environment: a value that came from
    an envvar here is the refreshing user's, not the service's.
    """
    from click.core import ParameterSource

    # Imported here: cli imports this module.
    from hle_client.cli import expose, tunnel_create

    command: click.Command
    if run_args[:1] == ["expose"]:
        command, rest = expose, run_args[1:]
    elif run_args[:2] == ["tunnel", "create"]:
        command, rest = tunnel_create, run_args[2:]
    else:
        return None
    try:
        ctx = command.make_context(str(command.name), list(rest))
    except click.exceptions.ClickException:
        return None
    except click.exceptions.Exit:
        return None
    params = dict(ctx.params)
    for pname in list(params):
        if ctx.get_parameter_source(pname) == ParameterSource.ENVIRONMENT:
            params[pname] = None
    if params.pop("api_key", None):
        return None
    allow = [str(a) for a in params.pop("allow", None) or ()]
    params.pop("events", None)  # how the process reports, not part of the tunnel
    if command is tunnel_create:
        first, second = params.pop("first"), params.pop("second")
        url, label = (second, first) if second is not None else (first, None)
    else:
        url, label = params.pop("service"), params.pop("service_label")
    try:
        spec = spec_from_params(service_url=url, label=label, **params)
    except (UsageError, ValueError):
        return None
    return spec, allow


def spec_comment(spec: dict[str, Any] | None, *, xml: bool = False) -> str | None:
    """One-line, machine-readable record of how a service was generated."""
    if spec is None:
        return None
    blob = json.dumps(spec, sort_keys=True, separators=(",", ":"))
    if xml:
        # "--" cannot appear inside an XML comment; JSON never emits it except
        # inside a string, where - is the same character to any reader.
        return f"<!-- {_SPEC_MARKER} {blob.replace('--', r'--')} -->"
    return f"# {_SPEC_MARKER} {blob}"


def parse_service_spec(text: str) -> dict[str, Any] | None:
    """Read back what ``spec_comment`` wrote, or None for a file without one.

    None means the file predates this — it is not an error, just the case
    where a refresh has to say so rather than guess.
    """
    for line in text.splitlines():
        index = line.find(_SPEC_MARKER)
        if index == -1:
            continue
        blob = line[index + len(_SPEC_MARKER) :].strip()
        blob = blob.removesuffix("-->").strip()
        try:
            parsed = json.loads(blob)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def stamped_tunnel_spec(stamp: dict[str, Any]) -> TunnelSpec | None:
    """The ``TunnelSpec`` a tunnel service was installed from, if its stamp has one.

    Tunnel stamps carry the spec under ``"tunnel"`` (as the WireModel dumps
    it) since TunnelSpec existed. Older stamps, and every agent or forward
    stamp, have only ``run_args`` — that is None here, not an error.
    """
    raw = stamp.get("tunnel")
    if not isinstance(raw, dict):
        return None
    try:
        spec = TunnelSpec.model_validate(raw)
    except (ValueError, TypeError):
        return None
    # Only what build_expose_args can turn back into argv; anything else is
    # replayed from run_args rather than failing the refresh.
    if not spec.service_url or spec.webhook_path:
        return None
    return spec


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #
def find_hle_path() -> str:
    """Resolve an absolute path to the ``hle`` executable for the service.

    With the installer's versioned layout that is ``current/bin/hle``, not the
    venv the command happens to run from: a self-update or ``hle update``
    repoints ``current``, and the unit must follow it on the next start.
    """
    from hle_client.agent_update import versioned_exec_path

    versioned = versioned_exec_path()
    if versioned is not None:
        return str(versioned)
    found = shutil.which("hle")
    if found:
        return found
    # Fall back to a sibling of the running interpreter (venv/bin/hle).
    candidate = Path(sys.executable).with_name("hle")
    if candidate.exists():
        return str(candidate)
    return "hle"


def _user_can_execute(path: Path, user: str) -> bool:
    """Whether *user* can search to and execute *path*.

    A system unit handed to ``SUDO_USER`` only works when that account can
    actually reach the binary: every ancestor directory must be searchable and
    the file itself executable. ``/root`` is ``drwx------``, so under
    ``sudo sh`` — where the installer's layout and token land in root's home —
    the sudo user fails on the first directory.

    ``True`` when the answer cannot be determined: ``pwd``/``grp`` are absent
    (Windows), the account is unknown here, or a path cannot be stat'ed.
    Callers use this only to decide whether switching to the user is safe, so
    "cannot tell" keeps their previous behaviour.
    """
    try:
        import grp
        import pwd
    except ImportError:  # pragma: no cover - Windows
        return True
    try:
        account = pwd.getpwnam(user)
    except (KeyError, OSError):
        return True
    uid = getattr(account, "pw_uid", None)
    gid = getattr(account, "pw_gid", None)
    if uid is None or gid is None:
        return True
    # root ignores the permission bits entirely.
    if uid == 0:
        return True
    try:
        target = path.resolve()
    except OSError:
        return True

    def permitted(info: Any, owner_bit: int, group_bit: int, other_bit: int) -> bool:
        if info.st_uid == uid:
            return bool(info.st_mode & owner_bit)
        if info.st_gid == gid:
            return bool(info.st_mode & group_bit)
        try:
            in_group = user in grp.getgrgid(info.st_gid).gr_mem
        except (KeyError, OSError):
            in_group = False
        return bool(info.st_mode & (group_bit if in_group else other_bit))

    # Every ancestor must be searchable; the file itself must be executable.
    for entry in (*target.parents, target):
        try:
            info = os.stat(entry)
        except OSError:
            return True
        if not permitted(info, stat.S_IXUSR, stat.S_IXGRP, stat.S_IXOTH):
            return False
    return True


def _invoking_user() -> str | None:
    """The real user behind ``sudo``, or ``None`` when there is not one.

    Under ``sudo hle daemon install`` ``getpass.getuser()`` returns ``root``
    (sudo sets ``LOGNAME``/``USER``), so a system unit would run as root while
    its ``ExecStart`` points into the invoking user's writable layout — anything
    running as that user could replace what root runs on the next restart.
    ``SUDO_USER`` names the caller; using it keeps the service running as the
    user who owns the tree it executes.

    That hardening exists so root does not execute from the user's writable
    tree. When the binary is in a tree only root can reach — the installer run
    under ``sudo sh`` puts it in ``/root/.local/share/hle`` — root running it
    is safe, and the sudo user could not run it anyway. Keep root then.
    """
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    name = os.environ.get("SUDO_USER") or ""
    if not name or name == "root":
        return None
    try:
        hle_path = find_hle_path()
    except Exception:  # noqa: BLE001 — keep the old behaviour
        return name
    return name if _user_can_execute(Path(hle_path), name) else None


def _system_run_as(run_as: str | None, user_mode: bool, *, harden: bool) -> str | None:
    """The OS user a system unit runs as.

    Per-user units already run as the invoking user. With ``harden`` (a new
    ``hle daemon install``) a system unit defaults to the user who ran sudo
    rather than root, so its ``ExecStart`` stays inside that user's layout
    without root executing from it. Without it (a refresh, or a remote
    install) the historical default applies: an existing root service keeps
    running as the user it was installed for.
    """
    if user_mode:
        return None
    if run_as:
        return run_as
    return (_invoking_user() if harden else None) or getpass.getuser()


def _effective_user() -> str | None:
    """The account this process runs as, or ``None`` when it cannot be told.

    ``getpass.getuser()`` reads ``LOGNAME``/``USER``, which ``sudo`` rewrites to
    ``root``; the effective uid is the account that actually runs here. POSIX
    only — Windows has no ``pwd`` to ask.
    """
    if not hasattr(os, "geteuid"):
        return None
    try:
        import pwd
    except ImportError:  # pragma: no cover - Windows
        return None
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except (KeyError, OSError):
        return None


def _user_home(user: str) -> str | None:
    """*user*'s home directory from the account database, or ``None``.

    ``pwd`` is POSIX-only and the account need not exist here (an explicit
    ``--run-as`` can name someone the account database does not know); both
    cases fall back rather than fail.
    """
    try:
        import pwd
    except ImportError:  # pragma: no cover - Windows
        return None
    try:
        return pwd.getpwnam(user).pw_dir or None
    except (KeyError, OSError):
        return None


def _agent_config_for(run_as: str | None, user_mode: bool) -> str:
    """The token file the installed service will read at start.

    ``User=`` and this path must name the same account. A system unit installed
    under ``sudo`` runs as the invoking user (``User=ian``), but the installer's
    own ``Path.home()`` is root's (Debian's sudo resets ``HOME``), so deriving
    the path here would hand the unit root's ``agent.toml`` — a file ``ian``
    cannot read, and the agent restarts forever next to it.
    """
    if os.environ.get(config.AGENT_CONFIG_ENV):
        # An explicit override is the operator's answer; keep it verbatim.
        return str(config.agent_config_path())
    resolved = run_as or _invoking_user()
    if not user_mode and resolved and resolved != _effective_user():
        home = _user_home(resolved)
        if home:
            return str(Path(home) / ".config" / "hle" / "agent.toml")
    return str(config.agent_config_path())


def _path_owned_by_nonroot(path: Path) -> bool:
    """Whether *path*, or any parent directory, is owned or writable by a non-root user.

    A root service must not execute from a tree a non-root account can change:
    whoever controls the directory can replace the binary that root runs on the
    next start. Every ancestor is checked because a writable parent is enough.
    A relative path is skipped — it resolves through the manager's ``PATH``, so
    there is nothing here to reason about.
    """
    if not path.is_absolute():
        return False
    try:
        target = path.resolve()
    except OSError:
        return False
    for entry in (target, *target.parents):
        try:
            info = entry.stat()
        except OSError:
            # A path that is not there cannot be tampered with from here.
            return False
        if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return True
    return False


def _refuse_root_service_from_writable_tree(
    hle_path: str, run_as_user: str | None, user_mode: bool, *, harden: bool = True
) -> None:
    """Refuse a root unit whose ``ExecStart`` lives in a user-writable tree.

    Only a new install is refused (``harden``). A refresh or remote install
    rebuilds a service that already exists and works; refusing there would
    leave it on a stale unit file, so it warns instead.

    A per-user unit, and a system unit pinned to a non-root user with
    ``--run-as``, execute as that user and so may live anywhere that user can
    write. Only a unit that will run as root has to execute from a root-owned
    tree, and it is refused outright when it does not.
    """
    if user_mode or run_as_user not in (None, "root"):
        return
    if not _path_owned_by_nonroot(Path(hle_path)):
        return
    if not harden:
        logger.warning(
            "Service runs as root from %s, which a non-root user can write; "
            "reinstall it with --run-as <user> or from a root-owned copy.",
            hle_path,
        )
        return
    raise HleError(
        f"Refusing to install a root service that runs {hle_path}, which is inside "
        "a directory a non-root user can write.",
        hint=(
            "A system service must not execute from a user-writable tree: anything "
            "running as that user could replace the binary and have root run it.\n"
            "Install a root-owned copy (for example under /opt/hle), or pass "
            "--run-as <user> to run the service as that unprivileged user."
        ),
    )


def unit_name(label: str, name: str | None = None) -> str:
    """Systemd unit filename for a tunnel label (or an explicit name)."""
    base = name or f"hle-{label}"
    return base if base.endswith(".service") else f"{base}.service"


def launchd_label(label: str, name: str | None = None) -> str:
    """launchd Label (reverse-DNS) for a tunnel label (or an explicit name)."""
    if name:
        return name[: -len(".plist")] if name.endswith(".plist") else name
    return f"{_LAUNCHD_LABEL_PREFIX}.{label}"


def build_expose_args(spec: TunnelSpec, *, allow: tuple[str, ...] | list[str] = ()) -> list[str]:
    """Build the ``tunnel create`` argv for a service definition, from a ``TunnelSpec``.

    Emits the current grammar, ``tunnel create [LABEL] URL ...``. Units used
    to exec ``expose --service URL --label L``, which kept the legacy name
    load-bearing: every generated unit depended on it. ``expose`` still parses
    (it is what ``tunnel create`` runs), and ``daemon refresh`` rewrites old
    units to this form.

    Secrets are never part of argv — anyone on the machine can read a process
    list, and the unit file's ExecStart line with it. ``upstream_basic_auth``
    travels in an owner-only environment file the service reads at start
    (:func:`expose_env`), where ``--upstream-basic-auth`` picks it up through
    its envvar — not in the service manager's visible environment. The API key
    is read at runtime from the running user's config or ``HLE_API_KEY``.

    Raises ``ValueError`` for a webhook spec: webhooks run through
    ``tunnel webhook``, which ``tunnel create`` is not.
    """
    if spec.webhook_path:
        raise ValueError("a webhook spec cannot be run as `hle tunnel create`")
    if not spec.service_url:
        raise ValueError("a tunnel needs a service_url")
    args = ["tunnel", "create"]
    if spec.label:
        args.append(spec.label)
    args.append(spec.service_url)
    if spec.zone:
        args += ["--zone", spec.zone]
    if spec.apex:
        args.append("--apex")
    if spec.auth_mode and spec.auth_mode != "sso":
        args += ["--auth", spec.auth_mode]
    if not spec.websocket_enabled:
        args.append("--no-websocket")
    if spec.verify_ssl:
        args.append("--verify-ssl")
    if spec.forward_host:
        args.append("--forward-host")
    if spec.response_timeout is not None:
        args += ["--response-timeout", str(spec.response_timeout)]
    for email in allow:
        args += ["--allow", email]
    for key, value in (spec.options or {}).items():
        args += ["--option", f"{key}={value}"]
    return args


def expose_env(spec: TunnelSpec) -> dict[str, str]:
    """Environment the service needs for the parts of *spec* argv must not carry."""
    env: dict[str, str] = {}
    if spec.upstream_basic_auth:
        env[_UPSTREAM_AUTH_ENV] = spec.upstream_basic_auth
    return env


def build_agent_args(
    *,
    relay_host: str | None = None,
    relay_port: int | None = None,
) -> list[str]:
    """Build the ``agent run`` argv (no secrets) for the service definition.

    The enrollment token is *not* baked in — the agent reads it at runtime from
    the running user's ``~/.config/hle/agent.toml`` or ``HLE_AGENT_TOKEN``.
    """
    args = ["agent", "run"]
    if relay_host:
        args += ["--relay-host", relay_host]
    if relay_port:
        args += ["--relay-port", str(relay_port)]
    return args


def build_fp_args(
    *,
    agent: str,
    target: str,
    bind_port: int | None = None,
    bind_host: str | None = None,
    relay_host: str | None = None,
    relay_port: int | None = None,
) -> list[str]:
    """Build the ``firepuncher AGENT TARGET`` argv (no secrets) for the service definition.

    ``fp --agent A --to T`` before, then ``forward``; ``daemon refresh``
    rewrites those units. The API key is read at runtime from the running
    user's config or ``HLE_API_KEY``, never written into the unit.
    """
    args = ["firepuncher", agent, target]
    if bind_port:
        args += ["--port", str(bind_port)]
    if bind_host:
        args += ["--bind", bind_host]
    if relay_host:
        args += ["--relay-host", relay_host]
    if relay_port:
        args += ["--relay-port", str(relay_port)]
    return args


def fp_label(agent: str, target: str) -> str:
    """Unit label for a forward, e.g. ``fp-rpi-22`` -> ``hle-fp-rpi-22.service``.

    Includes the port so several forwards through one agent can coexist.
    """
    port = target.rsplit(":", 1)[-1] if ":" in target else target
    safe_agent = "".join(c if c.isalnum() or c in "-_" else "-" for c in agent)
    safe_port = "".join(c for c in port if c.isalnum())
    return f"fp-{safe_agent}-{safe_port}" if safe_port else f"fp-{safe_agent}"


def resolve_user_mode(*, user_flag: bool, system_flag: bool) -> bool:
    """Decide between a per-user and a system service.

    Explicit ``--user`` / ``--system`` always win. Otherwise auto-detect: root
    installs a system service (starts at boot), non-root installs a per-user one
    (no sudo needed).
    """
    if user_flag and system_flag:
        raise UsageError("Pass either --user or --system, not both.")
    if user_flag:
        return True
    if system_flag:
        return False
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    return not is_root


def current_platform() -> str:
    """Return ``"linux"``, ``"darwin"``, ``"freebsd"``, or the raw platform value."""
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("freebsd"):
        return "freebsd"
    return sys.platform


def _env_dir(user_mode: bool) -> Path:
    """Directory holding owner-only service environment files."""
    if user_mode:
        return Path.home() / ".config" / "hle" / "services"
    return _SYSTEM_ENV_DIR


def _env_file_path(*, label: str, name: str | None, user_mode: bool) -> Path:
    """The owner-only file a service manager reads a secret environment from."""
    base = name or label
    for suffix in (".service", ".plist"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return _env_dir(user_mode) / f"{base}.env"


def _require_supported() -> str:
    """Ensure the running platform has a supported service backend.

    Returns the platform key (``"linux"`` / ``"darwin"`` / ``"freebsd"``) or
    raises with a clear message on Windows / anything else.
    """
    plat = current_platform()
    if plat == "linux":
        if shutil.which("systemctl") is None:
            raise HleError("`hle daemon` needs systemd (systemctl not found).")
        return plat
    if plat == "darwin":
        if shutil.which("launchctl") is None:
            raise HleError("`hle daemon` needs launchd (launchctl not found).")
        return plat
    if plat == "freebsd":
        if shutil.which("service") is None:
            raise HleError("`hle daemon` needs rc.d (service(8) not found).")
        return plat
    raise HleError(
        f"`hle daemon` is not supported on this platform ({plat}).",
        hint=(
            "Supported: Linux (systemd), macOS (launchd), FreeBSD/pfSense (rc.d). "
            "On Windows, use Task Scheduler or NSSM to run `hle tunnel create ...`."
        ),
    )


# --------------------------------------------------------------------------- #
# systemd backend (Linux)
# --------------------------------------------------------------------------- #
def _quote_exec_args(args: list[str]) -> str:
    """Quote ExecStart args that contain whitespace (systemd-safe)."""
    out = []
    for a in args:
        out.append(f'"{a}"' if (" " in a or "\t" in a) else a)
    return " ".join(out)


def _systemd_env_escape(value: str) -> str:
    """Escape a value for a double-quoted line in an ``EnvironmentFile``."""
    if "\n" in value or "\r" in value:
        raise UsageError("Service environment values cannot contain newlines.")
    # No ``%`` specifier expansion and no variable expansion in an
    # EnvironmentFile, so only backslash and the quote need escaping.
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _systemd_env_file_text(env: dict[str, str]) -> str:
    """Body of the owner-only ``EnvironmentFile`` a systemd unit reads at start."""
    return "".join(f'{key}="{_systemd_env_escape(value)}"\n' for key, value in sorted(env.items()))


def _write_service_file(path: Path, text: str, *, private: bool, mode: int = 0o644) -> None:
    """Write a unit/plist/rc script; owner-only when it carries a secret.

    A service file is normally world-readable, and ``systemctl cat`` shows it
    to anyone. One whose hle-spec stamp records a secret is created 0600 — or
    0700 for an rc.d script, which must stay executable — before a byte of the
    secret is written. The secret's environment file is separate and always
    owner-only (:func:`_write_env_file`).
    """
    if not private:
        path.write_text(text)
        if mode != 0o644:
            path.chmod(mode)
        return
    private_mode = 0o700 if mode & 0o111 else 0o600
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, private_mode)
    try:
        # An existing file keeps its mode through O_TRUNC; tighten it first.
        os.fchmod(fd, private_mode)
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def _write_env_file(path: Path, text: str) -> None:
    """Write an owner-only (0600) environment file, creating its directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_service_file(path, text, private=True)


def _remove_env_file(path: Path) -> None:
    """Delete a service's environment file, tolerating one that is already gone."""
    try:
        path.unlink(missing_ok=True)
    except PermissionError:
        raise HleError(f"Permission denied removing {path}.", hint="Try sudo.") from None


def render_unit(
    *,
    label: str,
    hle_path: str,
    run_args: list[str],
    user_mode: bool,
    run_as_user: str | None,
    agent_config: str | None = None,
    description: str | None = None,
    restart: str = "on-failure",
    spec: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    env_file: str | None = None,
) -> str:
    """Render the systemd unit file text. Pure function (unit-testable)."""
    exec_start = f"{hle_path} {_quote_exec_args(run_args)}"
    stamp = spec_comment(spec)
    lines = [
        *([stamp] if stamp else []),
        "[Unit]",
        f"Description={description or f'HLE tunnel: {label}'}",
        "After=network-online.target",
        "Wants=network-online.target",
        # Always-restart units (the agent, forwards) must never be given up
        # on: a self-update is swap + exit, and a failed one adds rollback +
        # exit. With the default start limit a few of those close together
        # leave the unit dead until someone runs systemctl reset-failed.
        *(["StartLimitIntervalSec=0"] if restart == "always" else []),
        "",
        "[Service]",
        "Type=simple",
        f"ExecStart={exec_start}",
        f"Restart={restart}",
        "RestartSec=5",
    ]
    # The token file by absolute path, resolved while running as whoever
    # enrolled. A system unit runs as root with its own HOME, so deriving the
    # path at runtime finds the wrong one whenever those differ.
    if agent_config:
        lines.append(f"Environment=HLE_AGENT_CONFIG={agent_config}")
    lines.append(f"Environment={_QUIET_ENV[0]}={_QUIET_ENV[1]}")
    # Values argv must not carry (secrets). They go in an owner-only
    # EnvironmentFile the manager reads at start — never in an Environment=
    # line, which systemd exposes to every local user over D-Bus. The unit
    # file is written 0600 whenever there are any, see _write_service_file.
    if env:
        _systemd_env_file_text(env)  # validates (rejects newlines)
        path = env_file or str(_env_file_path(label=label, name=None, user_mode=user_mode))
        lines.append(f"EnvironmentFile={path}")
    # System units run as root by default; pin an explicit user when asked so
    # the tunnel reads that user's ~/.config/hle/config.toml (API key).
    if not user_mode and run_as_user:
        lines.append(f"User={run_as_user}")
    lines += [
        "",
        "[Install]",
        f"WantedBy={'default.target' if user_mode else 'multi-user.target'}",
        "",
    ]
    return "\n".join(lines)


def _systemctl(user_mode: bool, *args: str) -> subprocess.CompletedProcess[bytes]:
    cmd = ["systemctl"]
    if user_mode:
        cmd.append("--user")
    cmd += list(args)
    return subprocess.run(cmd, check=False)  # noqa: S603 — argv built internally


def _unit_dir(user_mode: bool) -> Path:
    if user_mode:
        d = Path.home() / ".config" / "systemd" / "user"
        d.mkdir(parents=True, exist_ok=True)
        return d
    return _SYSTEM_UNIT_DIR


def _unit_path_in_other_scope(uname: str, user_mode: bool) -> Path | None:
    """The same unit already installed in the *other* systemd scope, if any.

    Read-only on purpose: unlike :func:`_unit_dir` this never creates the
    per-user directory, because asking the question must not leave a trace.
    """
    if user_mode:
        other = _SYSTEM_UNIT_DIR / uname
    else:
        other = Path.home() / ".config" / "systemd" / "user" / uname
    return other if other.exists() else None


def _unit_field(unit_text: str, key: str) -> str | None:
    """Read a single ``Key=value`` out of a rendered unit, or an Environment= one."""
    for raw in unit_text.splitlines():
        line = raw.strip()
        if line.startswith(f"{key}="):
            return line[len(key) + 1 :].strip() or None
        if line.startswith("Environment=") and line[len("Environment=") :].startswith(f"{key}="):
            return line[len("Environment=") + len(key) + 1 :].strip() or None
    return None


def _read_token(config_path: str | None) -> str | None:
    """The enrollment token a unit would use, if it can be read from here.

    Often it cannot — a per-user install has no business reading root's token
    file, and that is the normal case rather than an error. Callers must treat
    ``None`` as "don't know", never as "different".
    """
    if not config_path:
        return None
    try:
        import tomllib

        with open(Path(config_path).expanduser(), "rb") as f:
            token = tomllib.load(f).get("token")
    except (OSError, ValueError):
        return None
    return token if isinstance(token, str) and token else None


def _same_agent(existing_unit: str, new_unit: str) -> bool | None:
    """Whether two units run the *same* agent identity.

    ``True`` means certainly the same — the same enrollment token, or the same
    token file read by the same OS user. ``False`` means certainly different.
    ``None`` means it cannot be told from here, which is common and not an
    error: a per-user install cannot read root's token file.

    Only the first justifies refusing an install. Two agents on one machine is
    a legitimate setup — a beginner finding their feet, or one agent per OS
    user for logical separation — and the credential, not the unit name, is
    what decides. Where this cannot tell, the relay still can: it sees both
    connections and refuses the duplicate itself.
    """
    existing_config = _unit_field(existing_unit, "HLE_AGENT_CONFIG")
    new_config = _unit_field(new_unit, "HLE_AGENT_CONFIG")
    if existing_config is None and new_config is None:
        # Not agent units at all (a plain `hle expose` tunnel, say). Those are
        # told apart by their label, which is already in the unit name.
        return None

    existing_token = _read_token(existing_config)
    new_token = _read_token(new_config)
    if existing_token and new_token:
        return existing_token == new_token

    # The same token file, read as the same user, is the same agent even when
    # neither token can be read from here. The user has to match too:
    # ~/.config/hle/agent.toml is a different file for every account.
    if (
        existing_config
        and existing_config == new_config
        and _unit_field(existing_unit, "User") == _unit_field(new_unit, "User")
    ):
        return True

    return None


# `loginctl` may ask polkit for authorization, so every call gets no terminal
# and a hard deadline: an install that blocks on a password prompt nobody can
# answer is worse than one that gives up and warns.
_LINGER_TIMEOUT = 10


def _linger_state(user: str) -> str:
    """``loginctl``'s ``Linger`` value for *user*, or ``""`` when it cannot be read.

    Empty on anything but Linux, or without ``loginctl``, so callers can tell
    "not lingering" from "cannot ask" only where it matters.
    """
    if current_platform() != "linux" or shutil.which("loginctl") is None:
        return ""
    try:
        result = subprocess.run(  # noqa: S603 — argv built internally
            ["loginctl", "show-user", user, "-p", "Linger", "--value"],
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=_LINGER_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip()


def _ensure_linger(user: str) -> str:
    """Turn on systemd lingering so a per-user service survives logout.

    Returns ``"already"``, ``"enabled"`` or ``"failed"``. polkit often allows a
    user to enable lingering for themselves without a password; that is tried
    first, then passwordless ``sudo -n``. Neither can prompt: stdin is closed
    and each call has a deadline, so this never hangs an install waiting for a
    password it cannot receive.
    """
    if _linger_state(user) == "yes":
        return "already"
    if current_platform() != "linux" or shutil.which("loginctl") is None:
        return "failed"
    for argv in (
        ["loginctl", "enable-linger", user],
        ["sudo", "-n", "loginctl", "enable-linger", user],
    ):
        try:
            # Output captured: a refusal ("Interactive authentication required",
            # "a password is required") is expected here, and the caller prints
            # one clear warning instead.
            result = subprocess.run(  # noqa: S603 — argv built internally
                argv,
                check=False,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=_LINGER_TIMEOUT,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0:
            break
    return "enabled" if _linger_state(user) == "yes" else "failed"


def _systemd_install(
    *,
    label: str,
    run_args: list[str],
    name: str | None,
    user_mode: bool,
    run_as: str | None,
    start: bool,
    description: str | None = None,
    restart: str = "on-failure",
    agent_config: str | None = None,
    spec: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    harden: bool = False,
) -> None:
    run_as_user = _system_run_as(run_as, user_mode, harden=harden)
    hle_path = find_hle_path()
    _refuse_root_service_from_writable_tree(hle_path, run_as_user, user_mode, harden=harden)
    env_path = _env_file_path(label=label, name=name, user_mode=user_mode)
    unit = render_unit(
        label=label,
        hle_path=hle_path,
        run_args=run_args,
        agent_config=agent_config,
        env=env,
        env_file=str(env_path),
        user_mode=user_mode,
        run_as_user=run_as_user,
        description=description,
        restart=restart,
        spec=spec,
    )
    uname = unit_name(label, name)

    # A unit of this name in the other systemd scope may be the same agent
    # installed twice — which fights itself for every label — or two genuinely
    # different agents, one per OS user, which is a perfectly reasonable way to
    # separate things. The unit *name* cannot tell those apart; the enrollment
    # token can. Refuse only on certainty, and let anything else through: a
    # false refusal blocks a legitimate setup outright, while a duplicate that
    # slips past is still caught by the relay, which sees both connections.
    clash = _unit_path_in_other_scope(uname, user_mode)
    if clash is not None:
        scope_here = "per-user" if user_mode else "system-wide"
        scope_there = "system-wide" if user_mode else "per-user"
        try:
            existing_text = clash.read_text()
        except OSError:
            existing_text = ""
        verdict = _same_agent(existing_text, unit) if existing_text else None

        if verdict is True:
            raise HleError(
                f"This same agent is already installed {scope_there} at {clash}.",
                hint=(
                    f"Both units use the same enrollment token, so installing it {scope_here} "
                    "as well would run two copies on one credential — they take every tunnel "
                    "off each other about once a second.\n"
                    "Remove the existing one first:\n"
                    f"  hle daemon delete {label}{'' if user_mode else ' --user'}\n"
                    "or keep it and skip this install."
                ),
            )

        console.print(
            f"[yellow]Note:[/yellow] {uname} also exists {scope_there} at {clash}.\n"
            "        Continuing — the two use different credentials, or this cannot be "
            "checked from here.\n"
            "        If they are meant to be one agent, stop one of them; two copies on "
            "one enrollment token\n"
            "        fight over every tunnel. Pass --name to give this unit a distinct "
            "name if you want both."
        )

    path = _unit_dir(user_mode) / uname
    try:
        if env:
            # Before the unit, so systemd never starts it with a missing file.
            _write_env_file(env_path, _systemd_env_file_text(env))
        _write_service_file(path, unit, private=bool(env))
    except PermissionError:
        raise HleError(
            f"Permission denied writing {path}.",
            hint="Re-run with sudo, or use --user for a per-user service.",
        ) from None

    console.print(f"[green]Wrote[/green] {path}")
    _systemctl(user_mode, "daemon-reload")
    if user_mode:
        # A per-user unit stops the moment the user logs out unless lingering is
        # on. Turn it on when we can do so without a password; say so loudly
        # when we cannot, because the alternative is a tunnel that 502s the
        # first time the install SSH session closes.
        user = getpass.getuser()
        linger = _ensure_linger(user)
        if linger == "enabled":
            console.print(
                f"[green]Enabled lingering[/green] for {user}: the agent keeps running "
                "after logout and starts at boot."
            )
        elif linger == "failed":
            console.print(
                f"[yellow]Warning:[/yellow] this per-user service stops when {user} "
                f"logs out. Run: sudo loginctl enable-linger {user}  "
                "(or reinstall with --system)"
            )
    if start:
        # `enable --now` is a no-op on a unit that is already running, so a
        # refresh left the old process (and the old code) serving traffic until
        # the next reboot. `restart` also starts a stopped unit, so a fresh
        # install behaves the same while a reinstall picks up the new file.
        _systemctl(user_mode, "enable", uname)
        result = _systemctl(user_mode, "restart", uname)
        if result.returncode == 0:
            console.print(f"[green]Started[/green] {uname}")
        else:
            console.print(f"[yellow]Installed but failed to start {uname}.[/yellow]")
    else:
        console.print(f"Run: systemctl {'--user ' if user_mode else ''}enable --now {uname}")


def _systemd_uninstall(*, label: str, name: str | None, user_mode: bool) -> None:
    uname = unit_name(label, name)
    _systemctl(user_mode, "disable", "--now", uname)
    path = _unit_dir(user_mode) / uname
    if path.exists():
        try:
            path.unlink()
            console.print(f"[green]Removed[/green] {path}")
        except PermissionError:
            raise HleError(f"Permission denied removing {path}", hint="Try sudo.") from None
    env_path = _env_file_path(label=label, name=name, user_mode=user_mode)
    if env_path.exists():
        _remove_env_file(env_path)
        console.print(f"[green]Removed[/green] {env_path}")
    _systemctl(user_mode, "daemon-reload")


def _systemd_status(*, label: str, name: str | None, user_mode: bool) -> None:
    _systemctl(user_mode, "status", "--no-pager", unit_name(label, name))


def _systemd_list(*, user_mode: bool | None) -> None:
    """List hle units. ``user_mode`` of ``None`` means both scopes.

    Both by default, because listing one and stopping there hid the exact
    thing this command is reached for. A per-user unit installed alongside a
    system one of the same name is the duplicate that makes two agents fight
    over every tunnel, and `hle daemon install` now points people here to
    find it — while this showed only the system scope and left the copy
    invisible.
    """
    scopes: list[bool] = [False, True] if user_mode is None else [user_mode]
    seen: dict[str, list[str]] = {}
    for is_user in scopes:
        cmd = ["systemctl"]
        if is_user:
            cmd.append("--user")
        cmd += ["list-units", "--type=service", "--all", "--no-pager", "hle-*"]
        result = subprocess.run(  # noqa: S603 — argv built internally
            cmd, check=False, capture_output=True, text=True
        )
        label = "per-user" if is_user else "system-wide"
        body = result.stdout.strip()
        if not body or result.returncode != 0:
            if user_mode is not None:
                console.print(f"[dim]No {label} hle services.[/dim]")
            continue
        console.print(f"[bold]{label}[/bold]")
        print(body)
        print()
        for line in body.splitlines():
            first = line.split()[0] if line.split() else ""
            if first.endswith(".service"):
                seen.setdefault(first, []).append(label)

    both = [unit for unit, scopes_found in seen.items() if len(scopes_found) > 1]
    if both:
        # The whole point of showing both: naming a unit that exists twice,
        # because nothing else on the machine will.
        console.print(
            f"[yellow]Installed twice:[/yellow] {', '.join(sorted(both))} exists both "
            "system-wide and per-user."
        )
        console.print(
            "[dim]Two copies of one service run on the same credentials and fight over "
            "every tunnel. Remove whichever you did not mean to keep:\n"
            "  hle daemon delete <label> --user   (or without --user)[/dim]"
        )


# --------------------------------------------------------------------------- #
# launchd backend (macOS)
# --------------------------------------------------------------------------- #
# launchd has no EnvironmentFile=, so when a secret env is needed the program
# is wrapped in a shell that sources the owner-only file first. The secret is
# then in neither ProgramArguments nor EnvironmentVariables (which launchd
# shows in `launchctl print`), only in the 0600 file.
_LAUNCHD_ENV_WRAPPER = 'set -a; . "$1"; set +a; shift; exec "$@"'


def _launchd_env_file_text(env: dict[str, str]) -> str:
    """Body of the owner-only shell file the launchd wrapper sources at start."""
    lines = []
    for key, value in sorted(env.items()):
        if "\n" in value or "\r" in value:
            raise UsageError("Service environment values cannot contain newlines.")
        lines.append(f"{key}={shlex.quote(value)}")
    return "\n".join(lines) + "\n"


def render_launchd_plist(
    *,
    label: str,
    plist_label: str,
    hle_path: str,
    run_args: list[str],
    run_as_user: str | None,
    log_dir: str,
    agent_config: str | None = None,
    spec: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    env_file: str | None = None,
) -> str:
    """Render a launchd plist. Pure function (unit-testable).

    ``run_as_user`` adds a ``UserName`` key (system daemons only); pass ``None``
    for per-user agents that already run as the invoking user.
    """
    if env:
        _launchd_env_file_text(env)  # validates (rejects newlines)
        path = env_file or str(_env_file_path(label=label, name=None, user_mode=False))
        # $0 is "sh"; $1 is the secret file, consumed before exec.
        prog = ["/bin/sh", "-c", _LAUNCHD_ENV_WRAPPER, "sh", path, hle_path, *run_args]
    else:
        prog = [hle_path, *run_args]
    prog_xml = "\n".join(f"        <string>{_xml_escape(a)}</string>" for a in prog)
    out_log, err_log = _launchd_log_paths(log_dir, label)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        *([line] if (line := spec_comment(spec, xml=True)) else []),
        "<dict>",
        "    <key>Label</key>",
        f"    <string>{_xml_escape(plist_label)}</string>",
        "    <key>ProgramArguments</key>",
        "    <array>",
        prog_xml,
        "    </array>",
        "    <key>RunAtLoad</key>",
        "    <true/>",
        "    <key>KeepAlive</key>",
        "    <true/>",
    ]
    if run_as_user:
        lines += ["    <key>UserName</key>", f"    <string>{_xml_escape(run_as_user)}</string>"]
    # The token file by absolute path. launchd hands a daemon its own
    # environment, so deriving the path from HOME at runtime can resolve
    # somewhere the enrolling user never wrote to. Secrets are not here: they
    # are sourced from the owner-only file by the wrapper above.
    plist_env = {_QUIET_ENV[0]: _QUIET_ENV[1]}
    if agent_config:
        plist_env = {"HLE_AGENT_CONFIG": agent_config, **plist_env}
    if plist_env:
        lines += ["    <key>EnvironmentVariables</key>", "    <dict>"]
        for key, value in plist_env.items():
            lines += [
                f"        <key>{_xml_escape(key)}</key>",
                f"        <string>{_xml_escape(value)}</string>",
            ]
        lines.append("    </dict>")
    lines += [
        "    <key>StandardOutPath</key>",
        f"    <string>{_xml_escape(out_log)}</string>",
        "    <key>StandardErrorPath</key>",
        f"    <string>{_xml_escape(err_log)}</string>",
        "</dict>",
        "</plist>",
        "",
    ]
    return "\n".join(lines)


def _launchctl(*args: str, capture: bool = False) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 — argv built internally
        ["launchctl", *args], check=False, capture_output=capture
    )


def _launchd_domain(user_mode: bool) -> str:
    """The launchd domain a job is loaded in: ``gui/<uid>`` or ``system``."""
    return f"gui/{os.getuid()}" if user_mode else "system"


def _launchd_is_loaded(plabel: str, user_mode: bool) -> bool:
    """Whether launchd already knows this job, without printing its innards."""
    target = f"{_launchd_domain(user_mode)}/{plabel}"
    return _launchctl("print", target, capture=True).returncode == 0


def _file_matches(path: Path, text: str) -> bool:
    """Whether ``path`` already contains exactly ``text``.

    Install is made idempotent by comparing rendered text before writing:
    re-writing an identical plist makes macOS treat it as a new item and show
    the "can run in the background" notice again.
    """
    try:
        return path.is_file() and path.read_text() == text
    except (OSError, UnicodeDecodeError):
        return False


def _launchd_dir(user_mode: bool) -> Path:
    if user_mode:
        d = Path.home() / "Library" / "LaunchAgents"
        d.mkdir(parents=True, exist_ok=True)
        return d
    return Path("/Library/LaunchDaemons")


def _launchd_log_dir(user_mode: bool) -> str:
    if user_mode:
        d = Path.home() / "Library" / "Logs" / "hle"
        d.mkdir(parents=True, exist_ok=True)
        return str(d)
    return "/var/log"


def _launchd_log_paths(log_dir: str, label: str) -> tuple[str, str]:
    """Where a job's stdout and stderr go."""
    base = f"{log_dir.rstrip('/')}/{label}"
    return f"{base}.log", f"{base}.err.log"


def _prepare_launchd_logs(log_dir: str, label: str, run_as_user: str) -> None:
    """Create a system daemon's log files, owned by the user it runs as.

    launchd opens StandardOutPath/StandardErrorPath *as* ``UserName``, and only
    root can create files in /var/log. Without this the job never starts: it
    exits 78 (EX_CONFIG) before hle runs, so there is no log to explain it.
    Existing logs keep their content and get the right owner.
    """
    import pwd  # POSIX only; this module is also imported on Windows

    try:
        uid = pwd.getpwnam(run_as_user).pw_uid
    except KeyError:
        raise HleError(
            f"Cannot run the service as {run_as_user}: no such user.",
            hint="Pass --run-as with an existing local user.",
        ) from None
    for log in _launchd_log_paths(log_dir, label):
        # Usually runs as root: never follow a link to someone else's file.
        try:
            fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644)
            try:
                os.fchown(fd, uid, -1)
            finally:
                os.close(fd)
        except PermissionError:
            raise HleError(
                f"Permission denied preparing {log}.",
                hint="Re-run with sudo, or use --user for a per-user agent.",
            ) from None
        except OSError as exc:
            raise HleError(f"Could not prepare the log file {log}: {exc}") from None


def _launchd_install(
    *,
    label: str,
    run_args: list[str],
    name: str | None,
    user_mode: bool,
    run_as: str | None,
    start: bool,
    force_restart: bool = False,
    agent_config: str | None = None,
    spec: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    harden: bool = False,
) -> None:
    # Per-user agents run as the invoking user already; only system daemons
    # need an explicit UserName so the tunnel reads that user's config.
    run_as_user = _system_run_as(run_as, user_mode, harden=harden)
    hle_path = find_hle_path()
    _refuse_root_service_from_writable_tree(hle_path, run_as_user, user_mode, harden=harden)
    plabel = launchd_label(label, name)
    env_path = _env_file_path(label=label, name=name, user_mode=user_mode)
    log_dir = _launchd_log_dir(user_mode)
    plist = render_launchd_plist(
        label=label,
        plist_label=plabel,
        hle_path=hle_path,
        run_args=run_args,
        run_as_user=run_as_user,
        log_dir=log_dir,
        agent_config=agent_config,
        env=env,
        env_file=str(env_path),
        spec=spec,
    )
    env_text = _launchd_env_file_text(env) if env else None
    path = _launchd_dir(user_mode) / f"{plabel}.plist"

    # Rendering is a pure function, so the bytes about to be written can be
    # compared first. Rewriting or reloading an unchanged agent makes macOS
    # treat it as a new item and show "can run in the background" again, so a
    # repeated install (a script, an agent, `hle update`) must leave it alone.
    same_plist = _file_matches(path, plist)
    same_env = env_text is None or _file_matches(env_path, env_text)
    changed = not (same_plist and same_env)

    if not changed and _launchd_is_loaded(plabel, user_mode):
        if force_restart and start:
            # An explicit restart of an unchanged, loaded job: kickstart it
            # without rewriting the plist that would re-trigger the notice.
            _launchctl("kickstart", "-k", f"{_launchd_domain(user_mode)}/{plabel}")
            console.print(f"[green]Restarted[/green] {plabel}")
        else:
            console.print(f"Unchanged: {path} (already loaded)")
        return

    if changed:
        if run_as_user:
            _prepare_launchd_logs(log_dir, label, run_as_user)
        try:
            if env and not same_env:
                # Before the plist, so launchd never loads a job whose file is missing.
                _write_env_file(env_path, env_text or "")
                if run_as_user:
                    # launchd runs the wrapper *as the service user*, so that user —
                    # not root, who wrote the file — has to be able to read it.
                    # systemd instead reads its EnvironmentFile as root, before it
                    # drops privileges, so its file stays root-owned.
                    try:
                        shutil.chown(env_path, user=run_as_user)
                    except (LookupError, OSError) as exc:
                        raise HleError(
                            f"Could not give {run_as_user} read access to {env_path}: {exc}",
                            hint="Pass --run-as with an existing local user.",
                        ) from None
            if not same_plist:
                _write_service_file(path, plist, private=bool(env))
        except PermissionError:
            raise HleError(
                f"Permission denied writing {path}.",
                hint="Re-run with sudo, or use --user for a per-user agent.",
            ) from None

        console.print(f"[green]Wrote[/green] {path}")

    if not start:
        console.print(f"Run: launchctl load -w {path}")
        return

    if changed:
        # Reload cleanly: unload first (ignore errors) so re-install re-reads.
        _launchctl("unload", str(path))
    result = _launchctl("load", "-w", str(path))
    if result.returncode == 0:
        if changed or force_restart:
            # `load` on an already-loaded job is a no-op, so a refresh could
            # leave the old process (and its old code) running. `kickstart -k`
            # restarts it, so the newly written plist is what actually runs.
            _launchctl("kickstart", "-k", f"{_launchd_domain(user_mode)}/{plabel}")
        console.print(f"[green]Loaded[/green] {plabel}")
    else:
        console.print(f"[yellow]Wrote plist but failed to load {plabel}.[/yellow]")


def _launchd_uninstall(*, label: str, name: str | None, user_mode: bool) -> None:
    plabel = launchd_label(label, name)
    path = _launchd_dir(user_mode) / f"{plabel}.plist"
    if path.exists():
        _launchctl("unload", "-w", str(path))
        try:
            path.unlink()
            console.print(f"[green]Removed[/green] {path}")
        except PermissionError:
            raise HleError(f"Permission denied removing {path}", hint="Try sudo.") from None
    else:
        _launchctl("remove", plabel)
        console.print(f"[yellow]No plist at {path}[/yellow] (attempted launchctl remove).")
    env_path = _env_file_path(label=label, name=name, user_mode=user_mode)
    if env_path.exists():
        _remove_env_file(env_path)
        console.print(f"[green]Removed[/green] {env_path}")


def _launchd_status(*, label: str, name: str | None, user_mode: bool) -> None:
    plabel = launchd_label(label, name)
    result = _launchctl("list", plabel)
    if result.returncode != 0:
        console.print(f"[yellow]{plabel} is not loaded.[/yellow]")


def _launchd_plist_dirs() -> list[tuple[Path, bool]]:
    """The two places a plist can live, as ``(dir, user_mode)``. No mkdir."""
    return [
        (Path.home() / "Library" / "LaunchAgents", True),
        (Path("/Library/LaunchDaemons"), False),
    ]


def _launchd_installed(scope: bool | None = None) -> list[tuple[str, bool]]:
    """Every hle plist on disk, as ``(label, user_mode)``.

    ``launchctl list`` only answers for the domain it is asked from: a per-user
    session sees LaunchAgents, root sees LaunchDaemons, and neither sees the
    other. Listing from it showed one scope and called it the whole picture,
    which hid exactly the duplicate `hle daemon install` refuses to create.
    The plists on disk are the installed set; loaded state is a detail on top.
    """
    found: list[tuple[str, bool]] = []
    for directory, is_user in _launchd_plist_dirs():
        if scope is not None and is_user != scope:
            continue
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob(f"{_LAUNCHD_LABEL_PREFIX}*.plist")):
            found.append((path.name.removesuffix(".plist"), is_user))
    return found


def _launchctl_loaded_labels() -> set[str]:
    """Labels loaded in the domain launchctl answers for from here."""
    result = subprocess.run(  # noqa: S603 — argv built internally
        ["launchctl", "list"], check=False, capture_output=True, text=True
    )
    return {
        ln.split()[-1]
        for ln in result.stdout.splitlines()
        if _LAUNCHD_LABEL_PREFIX in ln and ln.split()
    }


def _launchd_list(*, user_mode: bool | None) -> None:
    """List hle launchd services. ``user_mode`` of ``None`` means both scopes."""
    installed = _launchd_installed(user_mode)
    if not installed:
        which = "" if user_mode is None else ("per-user " if user_mode else "system ")
        console.print(f"No {which}hle launchd services installed.")
        return
    loaded = _launchctl_loaded_labels()
    table = Table(title="hle launchd services")
    table.add_column("Label", style="cyan")
    table.add_column("Scope")
    table.add_column("Loaded")
    for label, is_user in installed:
        table.add_row(
            label,
            "per-user" if is_user else "system",
            "[green]yes[/green]" if label in loaded else "[dim]not in this session[/dim]",
        )
    console.print(table)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# rc.d backend (FreeBSD, pfSense, OPNsense)
# --------------------------------------------------------------------------- #
def is_pfsense() -> bool:
    """Whether this is pfSense rather than plain FreeBSD or OPNsense.

    pfSense ships ``/etc/platform`` with content starting ``pfSense``. It
    matters here because pfSense does not run rcorder over package rc.d
    scripts at boot — it runs only ``rc.d/*.sh`` — so the rc.d service needs a
    shell wrapper to ever start. OPNsense and FreeBSD run the rc.d script
    itself and are left alone.
    """
    try:
        return _PLATFORM_FILE.read_text(errors="replace").startswith("pfSense")
    except OSError:
        return False


def rc_service_name(label: str, name: str | None = None) -> str:
    """rc.d script name for a label.

    rc.d derives a shell variable (``<name>_enable``) from the script name, so
    the name has to be a valid sh identifier — hyphens become underscores.
    """
    base = name or f"hle_{label}"
    return re.sub(r"[^A-Za-z0-9_]", "_", base)


def _rc_quote(value: str) -> str:
    """Single-quote a value for safe interpolation into the rc script."""
    return "'" + value.replace("'", "'\\''") + "'"


def render_rc_script(
    *,
    label: str,
    hle_path: str,
    run_args: list[str],
    run_as_user: str | None = None,
    home: str | None = None,
    agent_config: str | None = None,
    name: str | None = None,
    description: str | None = None,
    restart: bool = True,
    spec: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Render the rc.d script text. Pure function (unit-testable).

    ``hle`` runs in the foreground, so daemon(8) does the backgrounding. With
    ``restart`` it also re-launches the process if it exits, which is the rc.d
    equivalent of systemd's ``Restart=on-failure``.

    ``HOME`` is set explicitly. rc.d starts services with a near-empty
    environment and daemon(8) adds nothing, so without it the agent looks for
    its token somewhere other than the home directory it was enrolled in and
    fails with "No agent token" on every restart.
    """
    svc = rc_service_name(label, name)
    args = " ".join(_rc_quote(a) for a in run_args)
    daemon_flags = "-f" + (" -r" if restart else "")
    user = run_as_user or "root"
    home_dir = home or str(Path.home())
    lines = [
        "#!/bin/sh",
        "#",
        f"# {description or f'HLE tunnel: {label}'}",
        "# Generated by `hle daemon install` — edits are lost on reinstall.",
        "#",
        *([line] if (line := spec_comment(spec)) else []),
        f"# PROVIDE: {svc}",
        "# REQUIRE: NETWORKING DAEMON",
        "# KEYWORD: shutdown",
        "",
        ". /etc/rc.subr",
        "",
        f'name="{svc}"',
        f'rcvar="{svc}_enable"',
        "",
        "load_rc_config $name",
        "",
        f': ${{{svc}_enable:="NO"}}',
        f': ${{{svc}_user:="{user}"}}',
        # Overridable via sysrc, e.g. after moving the config to another user.
        f": ${{{svc}_home:={_rc_quote(home_dir)}}}",
        # The token file as found at install time, by absolute path. HOME alone
        # was not enough: enrolment and the service can run with different
        # environments, and then the agent restarts forever looking for a file
        # that exists somewhere else.
        f": ${{{svc}_config:={_rc_quote(agent_config or '')}}}",
        "",
        'pidfile="/var/run/${name}.pid"',
        'logfile="/var/log/${name}.log"',
        "",
        f"hle_command={_rc_quote(hle_path)}",
        'command="/usr/sbin/daemon"',
        # -P tracks the daemon(8) supervisor, -p the hle process itself, so
        # `service ... status` reports on the thing that actually matters.
        # env(1) supplies HOME because rc.d does not.
        f'command_args="{daemon_flags} -P ${{pidfile}} -p /var/run/${{name}}.child.pid '
        f"-o ${{logfile}} /usr/bin/env HOME=${{{svc}_home}} "
        f"HLE_AGENT_CONFIG=${{{svc}_config}} "
        f"{_QUIET_ENV[0]}={_QUIET_ENV[1]} "
        f'${{hle_command}} {args}"',
        'procname="/usr/sbin/daemon"',
        "",
        # Values argv must not carry (secrets). Exported rather than passed to
        # env(1) above, which would put them in daemon(8)'s process arguments;
        # rc.subr's `su -m` keeps the environment. The script is 0700 then.
        *(f"export {key}={_rc_quote(value)}" for key, value in sorted((env or {}).items())),
        "",
        # A venv that was moved or rebuilt leaves the launcher behind with a
        # shebang pointing at an interpreter that is gone. `-x` still passes,
        # so daemon(8) -r respawns it every second and nothing says why. Run
        # the command once, log the one line that names the fix, refuse to
        # start, instead of a restart loop that reads as success.
        f'start_precmd="{svc}_check_interpreter"',
        f"{svc}_check_interpreter()",
        "{",
        '    if ! "${hle_command}" --version >/dev/null 2>&1; then',
        '        echo "venv interpreter missing — re-run the installer" >> "${logfile}"',
        "        return 1",
        "    fi",
        "    return 0",
        "}",
        "",
        'run_rc_command "$1"',
        "",
    ]
    return "\n".join(lines)


def _rcd_reject_user_mode(user_mode: bool) -> None:
    """rc.d has no per-user services — say so instead of failing on a write."""
    if user_mode:
        raise UsageError(
            "rc.d has no per-user services.",
            hint="Run as root (or pass --system) to manage an hle service on FreeBSD.",
        )


def _rcd_path(svc: str) -> Path:
    return _RCD_DIR / svc


def render_pfsense_boot_hook(svc: str) -> str:
    """The ``/usr/local/etc/rc.d/<svc>.sh`` wrapper pfSense runs at boot.

    pfSense does not run rcorder for package rc.d scripts: it runs only
    ``rc.d/*.sh``, each with ``start``. The rc.d script stays the real service;
    this wrapper exists only to hand the boot call to it.
    """
    return (
        "#!/bin/sh\n"
        "# pfSense runs only rc.d/*.sh at boot; hand off to the rc.d service.\n"
        'case "$1" in\n'
        f'  start|stop|restart) exec {_rcd_path(svc)} "$1" ;;\n'
        "  *) exit 0 ;;\n"
        "esac\n"
    )


def _rc_conf_sets(path: Path, var: str, value: str = "YES") -> bool:
    """Whether ``path`` already assigns ``var`` the given value.

    ``sysrc`` writes ``var="YES"``; a hand-edited file may use single quotes or
    none. Reading the file is what makes :func:`ensure_pfsense_boot_hook`
    idempotent: when the flag is already where it belongs, no ``sysrc`` runs
    and nothing is printed.
    """
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return False
    pattern = re.compile(
        rf"""^\s*{re.escape(var)}\s*=\s*['"]?{re.escape(value)}['"]?\s*(?:#.*)?$""",
        re.MULTILINE,
    )
    return pattern.search(text) is not None


def _rc_conf_d_path(svc: str) -> Path:
    return _RC_CONF_D / svc


def _write_rc_conf_d(svc: str) -> bool:
    """Write the enable flag where ``load_rc_config`` is sure to read it.

    Returns whether it wrote. ``load_rc_config <name>`` sources
    ``/etc/rc.conf.d/<name>`` for that service on every FreeBSD, and pfSense
    does not regenerate it, so this is what makes ``service <svc> start``
    accept a service that ``rc.conf.local`` did not enable.
    """
    var = f"{svc}_enable"
    path = _rc_conf_d_path(svc)
    if _rc_conf_sets(path, var):
        return False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_service_file(path, f'{var}="YES"\n', private=False)
    except PermissionError:
        raise HleError(
            f"Permission denied writing {path}.",
            hint="Re-run as root (rc.d has no per-user services).",
        ) from None
    return True


def _remove_rc_conf_d(svc: str) -> None:
    """Delete a service's ``rc.conf.d`` fragment, tolerating one already gone."""
    path = _rc_conf_d_path(svc)
    try:
        path.unlink(missing_ok=True)
    except PermissionError:
        raise HleError(f"Permission denied removing {path}.", hint="Re-run as root.") from None


def ensure_pfsense_boot_hook(svc: str) -> bool:
    """Make pfSense start ``svc`` at boot, healing an install older than 2610.6.

    Installs before the boot hook wrote only the rc.d script and an enable flag,
    and pfSense runs just ``rc.d/*.sh`` at boot — so those agents were enabled,
    healthy-looking and never started after a reboot. This is the one place that
    repairs it: it (re)writes the ``<svc>.sh`` wrapper, moves the enable flag to
    ``rc.conf.local`` (pfSense rewrites the global ``rc.conf``), and clears a
    stale flag left in ``rc.conf``.

    Idempotent and silent when there is nothing to do: it also runs from
    ``hle agent run`` on every start, not only from an install or a refresh.
    Returns whether anything changed.
    """
    changed = False
    hook = _rcd_path(f"{svc}.sh")
    body = render_pfsense_boot_hook(svc)
    current: str | None
    try:
        current = hook.read_text(errors="replace")
    except OSError:
        current = None
    if current != body:
        try:
            hook.parent.mkdir(parents=True, exist_ok=True)
            _write_service_file(hook, body, private=False, mode=0o755)
        except PermissionError:
            raise HleError(
                f"Permission denied writing {hook}.",
                hint="Re-run as root (rc.d has no per-user services).",
            ) from None
        changed = True
    var = f"{svc}_enable"
    if not _rc_conf_sets(_RC_CONF_LOCAL, var):
        _sysrc(f"{var}=YES", "-f", str(_RC_CONF_LOCAL))
        changed = True
    # Also write it where load_rc_config is certain to read it, so `service
    # <svc> start` does not refuse with "not enabled" on a box whose rc.conf.local
    # is not sourced.
    if _write_rc_conf_d(svc):
        changed = True
    if _rc_conf_sets(_RC_CONF, var):
        _sysrc(var, "-x")
        changed = True
    if changed:
        console.print(f"[green]Wrote[/green] {hook} (pfSense boot hook)")
    return changed


def ensure_agent_boot_hook() -> None:
    """Heal the pfSense boot hook from the agent's own startup.

    A dashboard remote update replaces the code and restarts the agent in
    place; it never touches the service files. On a pfSense install from before
    the hook, that leaves the agent running now and absent after the next
    reboot. Running as root with the agent installed as a service, repair the
    hook here, where the agent can do it for itself.
    """
    if current_platform() != "freebsd" or not is_pfsense():
        return
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    svc = rc_service_name(AGENT_LABEL)
    if not _rcd_path(svc).exists():
        return
    try:
        ensure_pfsense_boot_hook(svc)
    except (HleError, OSError):
        logger.warning("Could not heal the pfSense boot hook for %s", svc)


def _pfsense_boot_hook_warning(svc: str) -> None:
    """One line when pfSense would not start ``svc`` at boot.

    The rc.d script exists and is enabled, so every manager reports it healthy;
    the missing companion ``.sh`` is the only sign it will be absent after a
    reboot.
    """
    if not is_pfsense() or _rcd_path(f"{svc}.sh").exists():
        return
    label = svc.removeprefix("hle_")
    console.print(
        f"[yellow]{svc} will not start after a reboot — run `hle daemon refresh {label}`[/yellow]"
    )


def _rc_default(text: str, svc: str, key: str) -> str | None:
    """The value a generated rc script gives ``<svc>_<key>`` by default.

    The installer writes ``: ${<svc>_<key>:='value'}``; reading it back is what
    lets a spec be reconstructed for a service that never carried one.
    """
    match = re.search(rf"^: \${{{re.escape(svc)}_{re.escape(key)}:=(.*)}}$", text, re.MULTILINE)
    if match is None:
        return None
    raw = match.group(1)
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        quote = raw[0]
        value = raw[1:-1]
        if quote == "'":
            # _rc_quote escapes an embedded quote as '\''.
            value = value.replace("'\\''", "'")
        return value
    return raw


def _rc_run_args(text: str) -> list[str] | None:
    """The argv after ``${hle_command}`` in a generated rc script, if readable.

    The installer single-quotes each argument, which is ordinary shell quoting,
    so the same reader that splits a shell word list reads it back — and a
    hand-edited script that no longer parses reads as None rather than wrong.
    """
    marker = "${hle_command} "
    for line in text.splitlines():
        index = line.find(marker)
        if index == -1:
            continue
        tail = line[index + len(marker) :].rstrip()
        if tail.endswith('"'):
            tail = tail[:-1]
        try:
            return shlex.split(tail) or None
        except ValueError:
            return None
    return None


def _legacy_agent_spec(name: str, user_mode: bool) -> dict[str, Any] | None:
    """A spec read back from the agent's rc.d script when it predates stamping.

    Only the well-known agent is reconstructed. ``hle daemon refresh`` then
    rebuilds the script from this instead of merely restarting the old one,
    which is what carries the pfSense boot-hook heal — and any other service
    fix — onto a box installed before the client recorded how.
    """
    if user_mode or current_platform() != "freebsd":
        return None
    if name != rc_service_name(AGENT_LABEL):
        return None
    path = _rcd_path(name)
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    if parse_service_spec(text) is not None:
        return None
    run_args = _rc_run_args(text)
    if not run_args or run_args[:2] != ["agent", "run"]:
        return None
    return {
        "version": __version__,
        "label": AGENT_LABEL,
        "run_args": run_args,
        "name": None,
        "run_as": _rc_default(text, name, "user") or None,
        "description": "HLE agent (dashboard-managed tunnels)",
        "restart": "always",
        "agent_config": _rc_default(text, name, "config") or None,
        "home": _rc_default(text, name, "home") or None,
        "user_mode": False,
    }


def _write_stream(stream: Any, data: bytes) -> None:
    """Write captured *data* to *stream*, binary if it has a buffer."""
    buffer = getattr(stream, "buffer", None)
    if buffer is not None:
        buffer.write(data)
        buffer.flush()
    else:
        stream.write(data.decode(errors="replace"))
        stream.flush()


def _replay_output(result: subprocess.CompletedProcess[bytes]) -> None:
    """Write a captured command's output back to this process's streams.

    Used by :func:`_service_cmd`, which captures so a caller can read rc.subr's
    message — the "not enabled" refusal, in particular — without hiding it from
    the user.
    """
    stdout = getattr(result, "stdout", None)
    if stdout:
        _write_stream(sys.stdout, stdout)
    stderr = getattr(result, "stderr", None)
    if stderr:
        _write_stream(sys.stderr, stderr)


def _service_cmd(*args: str) -> subprocess.CompletedProcess[bytes]:
    """Run ``service <args>``, echoing its output as if it were not captured."""
    result = subprocess.run(  # noqa: S603 — argv built internally
        ["service", *args], check=False, capture_output=True
    )
    _replay_output(result)
    return result


def _rcd_start(svc: str) -> subprocess.CompletedProcess[bytes]:
    """Start *svc*, falling back to ``onestart`` when rc.d says it is not enabled.

    On pfSense ``load_rc_config`` may not read the file the enable flag was
    written to, so ``service <svc> start`` refuses even though the boot hook
    starts the service fine. ``onestart`` skips the enable check; retry only
    when rc.subr names it, so a genuine start failure is not papered over.
    """
    result = _service_cmd(svc, "start")
    stderr = getattr(result, "stderr", b"")
    if result.returncode != 0 and is_pfsense() and b"onestart" in stderr:
        console.print(f"[yellow]{svc} is not enabled for `start`; using onestart.[/yellow]")
        result = _service_cmd(svc, "onestart")
    return result


def _rcd_restart_outside_session(
    svc: str, *, onestart: bool = False
) -> subprocess.CompletedProcess[bytes]:
    """``service <svc> restart`` in its own session, with no terminal attached.

    On a firewall the agent usually carries the tunnel the operator reached the
    box through. Stopping it drops their session, and a restart that belongs to
    that session is hung up between the stop and the start — leaving the agent
    down and the box unreachable (see ``restart_service``). A new session and no
    inherited stdio means the hangup, and a closed pipe, cannot reach it; it
    still runs to completion so the exit code is real.

    ``onestart`` uses ``onerestart``, which skips the enable check on pfSense
    where ``restart`` would refuse with "not enabled".
    """
    return subprocess.run(  # noqa: S603 — argv built internally
        ["service", svc, "onerestart" if onestart else "restart"],
        check=False,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _sysrc(assignment: str, *flags: str) -> subprocess.CompletedProcess[bytes]:
    """Run sysrc, with any extra ``flags`` placed before the assignment.

    pfSense passes ``-f /etc/rc.conf.local`` here: it keeps local service
    settings in that file and rewrites the global rc.conf.
    """
    return subprocess.run(  # noqa: S603 — argv built internally
        ["sysrc", *flags, assignment], check=False
    )


def _rcd_running(svc: str) -> bool:
    """Whether rc.d reports the service as running, quietly."""
    return (
        subprocess.run(  # noqa: S603 — argv built internally
            ["service", svc, "status"], check=False, capture_output=True
        ).returncode
        == 0
    )


def _rcd_settles(svc: str, *, timeout: float = 8.0) -> bool:
    """Whether the service is still running a moment after being told to start.

    ``service ... start`` exits 0 as soon as ``daemon(8)`` has forked, which it
    does whether or not the thing it supervises can run at all. That is how an
    agent with a broken venv or an unreadable token reported a successful
    install and a healthy pid while never connecting — the install was reading
    the supervisor's fork, not the agent's fate. Wait, then look again.
    """
    deadline = time.monotonic() + timeout
    settled = False
    while time.monotonic() < deadline:
        time.sleep(1.0)
        if not _rcd_running(svc):
            return False
        settled = True
    return settled


def service_log_tail(svc: str, lines: int = 15) -> str:
    """Last few lines of a service's log file, or "" if there is nothing to read.

    Printed on a failed start. The alternative — telling the user which file to
    go and read — is the step that turned a one-command install into an
    afternoon, because the interesting line is always already in the file.
    """
    path = Path("/var/log") / f"{svc}.log"
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def _report_failed_start(svc: str) -> None:
    """Say a service did not come up, and show the evidence."""
    console.print(f"[red]{svc} is not running.[/red]")
    tail = service_log_tail(svc)
    if tail:
        console.print(f"[dim]Last lines of /var/log/{svc}.log:[/dim]")
        console.print(f"[dim]{tail}[/dim]")
    else:
        console.print(
            f"[dim]/var/log/{svc}.log is empty or missing, so it failed before it could "
            f"log. Run it in the foreground to see why:[/dim]"
        )
        console.print("[dim]  hle agent run[/dim]")


def _rcd_install(
    *,
    label: str,
    run_args: list[str],
    name: str | None,
    run_as: str | None,
    start: bool,
    description: str | None = None,
    restart: bool = True,
    agent_config: str | None = None,
    spec: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    home: str | None = None,
    harden: bool = False,
) -> None:
    svc = rc_service_name(label, name)
    # rc.d has no per-user services, so the unit runs as an OS user; a new
    # install defaults to the sudo caller so root does not execute from their tree.
    run_as_user = run_as or (_invoking_user() if harden else None)
    hle_path = find_hle_path()
    _refuse_root_service_from_writable_tree(hle_path, run_as_user, False, harden=harden)
    script = render_rc_script(
        label=label,
        hle_path=hle_path,
        run_args=run_args,
        run_as_user=run_as_user,
        agent_config=agent_config,
        env=env,
        name=name,
        description=description,
        restart=restart,
        spec=spec,
        home=home,
    )
    path = _rcd_path(svc)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_service_file(path, script, private=bool(env), mode=0o755)
    except PermissionError:
        raise HleError(
            f"Permission denied writing {path}.",
            hint="Re-run as root (rc.d has no per-user services).",
        ) from None

    console.print(f"[green]Wrote[/green] {path}")
    if is_pfsense():
        # pfSense never runs the rc.d script itself at boot — only rc.d/*.sh.
        # Without the hook the agent is installed, enabled and never started.
        ensure_pfsense_boot_hook(svc)
    else:
        _sysrc(f"{svc}_enable=YES")
    if start:
        # `service <svc> start` is a no-op when it is already running, so a
        # refresh left the previous release serving. Restart a running service
        # so it picks up the rebuilt script; start a stopped one (a fresh
        # install) as before.
        if _rcd_running(svc):
            result = _rcd_restart_outside_session(svc)
            if result.returncode != 0 and is_pfsense():
                result = _rcd_restart_outside_session(svc, onestart=True)
        else:
            result = _rcd_start(svc)
        if result.returncode == 0 and _rcd_settles(svc):
            console.print(f"[green]Started[/green] {svc}")
        else:
            _report_failed_start(svc)
            raise HleError(f"Installed, but {svc} did not stay up.")
    else:
        console.print(f"Run: service {svc} start")


def _rcd_uninstall(*, label: str, name: str | None) -> None:
    svc = rc_service_name(label, name)
    _service_cmd(svc, "stop")
    # Installs before the pfSense boot hook set the flag in rc.conf, so clear
    # both places on pfSense.
    _sysrc(f"{svc}_enable", "-x")
    if is_pfsense():
        _sysrc(f"{svc}_enable", "-x", "-f", str(_RC_CONF_LOCAL))
        _remove_rc_conf_d(svc)
        hook = _rcd_path(f"{svc}.sh")
        try:
            hook.unlink(missing_ok=True)
        except PermissionError:
            raise HleError(f"Permission denied removing {hook}.", hint="Re-run as root.") from None
        console.print(f"[green]Removed[/green] {hook}")
    path = _rcd_path(svc)
    try:
        path.unlink(missing_ok=True)
    except PermissionError:
        raise HleError(f"Permission denied removing {path}.", hint="Re-run as root.") from None
    console.print(f"[green]Removed[/green] {path}")


def _rcd_status(*, label: str, name: str | None) -> None:
    svc = rc_service_name(label, name)
    _service_cmd(svc, "status")
    _pfsense_boot_hook_warning(svc)


def _rcd_scripts() -> list[Path]:
    """Installed rc.d service scripts, excluding pfSense's ``.sh`` boot hooks.

    The hook is a companion to a service, not a service: counting it as one
    would make ``hle daemon list`` and ``hle update`` try to refresh and
    restart a shell wrapper that carries no spec.
    """
    return [p for p in _RCD_DIR.glob("hle_*") if p.suffix != ".sh"]


def _rcd_list() -> None:
    if not _RCD_DIR.exists():
        console.print("No hle services installed.")
        return
    found = sorted(p.name for p in _rcd_scripts())
    if not found:
        console.print("No hle services installed.")
        return
    for svc in found:
        console.print(svc)
        _pfsense_boot_hook_warning(svc)


# --------------------------------------------------------------------------- #
# Enumerate and restart, for `hle update`
# --------------------------------------------------------------------------- #
def installed_services() -> list[tuple[str, bool]]:
    """Every hle service installed here, as ``(name, user_mode)``.

    Used by ``hle update``: a client upgraded underneath a running service is
    still the old code in memory, and the only sign is a version that never
    changes. Knowing what is installed lets the upgrade offer to restart it
    instead of printing advice the user has to act on later.

    The scope travels with the name because restarting needs it and because a
    machine can carry the same unit in both. On non-systemd platforms there is
    only one scope, so the flag is always ``False`` there.
    """
    plat = current_platform()
    if plat == "freebsd":
        if not _RCD_DIR.exists():
            return []
        return sorted((p.name, False) for p in _rcd_scripts())
    if plat == "darwin":
        # From the plists, not `launchctl list`: that only answers for the
        # calling session's domain, and reported everything as system scope,
        # so a per-user agent's spec was then looked for in /Library and a
        # refresh fell back to "restarted only".
        return sorted(_launchd_installed())
    result = subprocess.run(  # noqa: S603 — argv built internally
        ["systemctl", "list-units", "--type=service", "--all", "--plain", "--no-legend", "hle-*"],
        check=False,
        capture_output=True,
        text=True,
    )
    units = [(ln.split()[0], False) for ln in result.stdout.splitlines() if ln.strip()]

    # Both scopes, not one or the other. Listing system units and stopping
    # there hid a per-user unit of the same name — exactly the duplicate that
    # `hle daemon install` now refuses to create, and the one an upgrade most
    # needs to see, because leaving it on the old code is what makes a restart
    # look like it worked.
    result = subprocess.run(  # noqa: S603 — argv built internally
        [
            "systemctl",
            "--user",
            "list-units",
            "--type=service",
            "--all",
            "--plain",
            "--no-legend",
            "hle-*",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    units += [(ln.split()[0], True) for ln in result.stdout.splitlines() if ln.strip()]
    return sorted(units)


def restart_service(name: str, user_mode: bool | None = None) -> bool:
    """Restart one service, in the scope it was found in.

    ``user_mode`` of ``None`` means "work it out", which is only right when the
    caller genuinely does not know. Passing it is what stops the failure this
    replaced: restarting a system unit without privileges returns "Access
    denied", and the old code answered that by retrying in the *user* scope and
    reporting whatever happened there. On a host carrying both, that restarted
    the per-user duplicate and printed success while the system unit — the one
    actually serving — stayed on the previous version.
    """
    plat = current_platform()
    if plat == "freebsd":
        # Detached on purpose. On a firewall the agent usually carries the
        # tunnel the operator is reaching the box through, so stopping it
        # drops their session — and a restart running in that session dies
        # with it, between the stop and the start. The agent stays down and
        # the machine is now unreachable, which is the one failure this
        # command must not be able to cause. daemon(8) outlives the session.
        launched = subprocess.run(  # noqa: S603 — argv built internally
            ["/usr/sbin/daemon", "-f", "service", name, "restart"], check=False
        )
        if launched.returncode != 0:
            return _service_cmd(name, "restart").returncode == 0
        return _rcd_settles(name)
    if plat == "darwin":
        if user_mode is None:
            user_mode = os.geteuid() != 0
        domain = f"gui/{os.getuid()}" if user_mode else "system"
        return _launchctl("kickstart", "-k", f"{domain}/{name}").returncode == 0
    if user_mode is None:
        if _systemctl(False, "restart", name).returncode == 0:
            return True
        return _systemctl(True, "restart", name).returncode == 0
    if _systemctl(user_mode, "restart", name).returncode == 0:
        return True
    if not user_mode and os.geteuid() != 0:
        # The usual cause, and `sudo hle ...` is not the answer: hle lives in
        # ~/.local/bin, which sudo's secure_path drops, so it answers "command
        # not found". Name the command that does work.
        console.print(
            f"[dim]        {name} is a system unit — restart it with:\n"
            f"          sudo systemctl restart {name}[/dim]"
        )
    return False


def _install_from_spec(
    spec: dict[str, Any],
    *,
    plat: str,
    start: bool,
    harden: bool = False,
    force_restart: bool = False,
) -> None:
    """Write and start one service from its spec, on whichever manager runs here.

    The single place a service gets generated, so ``hle daemon install`` and a
    later ``hle daemon refresh`` cannot drift apart — a refresh that rebuilt
    something subtly different from what install writes would be worse than no
    refresh at all.

    ``harden`` is set only by a new ``hle daemon install``: it defaults a system
    unit to the ``sudo`` caller and refuses a root unit that would execute from
    a user-writable tree. A refresh and a remote install leave it off, so an
    existing service keeps running as it was installed.
    """
    label = str(spec["label"])
    env: dict[str, str] = {}
    extra_stamp: dict[str, Any] = {}
    tunnel = stamped_tunnel_spec(spec)
    allow: list[str] = [str(a) for a in spec.get("allow") or ()]
    stamped_args = [str(a) for a in spec["run_args"]]
    if tunnel is None and (stamped_args[:1] == ["expose"] or stamped_args[:2] == TUNNEL_CREATE):
        # A tunnel stamped before TunnelSpec: argv only. Read it back through
        # the real `expose` parser so it is rebuilt like a new install — which
        # is what moves a secret written into argv out of ExecStart and the
        # process list and into an owner-only environment, and what moves the
        # exec line from `expose` to `tunnel create`.
        migrated = _tunnel_spec_from_legacy_argv(stamped_args)
        if migrated is None:
            logger.warning(
                "Service %s: could not read its expose arguments back; replaying them unchanged",
                spec.get("name") or label,
            )
        else:
            tunnel, allow = migrated
            extra_stamp = {"tunnel": tunnel.model_dump(), "allow": allow}
    if tunnel is not None:
        # Rebuilt from the TunnelSpec rather than replayed, so a refresh after
        # an upgrade writes the argv this client version would write.
        run_args = build_expose_args(tunnel, allow=allow)
        env = expose_env(tunnel)
    else:
        # Agent and forward stamps carry only argv, which is replayed — with a
        # forward's legacy `fp`/`forward` head renamed to the canonical
        # `firepuncher`. It is the same command object, so every argv those
        # accepted parses identically; rebuilding it instead would have to
        # reproduce repeated --to/--port pairs exactly.
        run_args = (
            ["firepuncher", *stamped_args[1:]]
            if stamped_args[:1] in (["fp"], ["forward"])
            else stamped_args
        )
    name = spec.get("name")
    user_mode = bool(spec.get("user_mode"))
    stamped = {**spec, **extra_stamp, "version": __version__, "run_args": run_args}
    if run_args[:2] == ["agent", "run"]:
        # A self-update ends the agent on purpose (exit 1) and relies on the
        # manager to start it from `current`; a rollback does the same. Older
        # specs may carry on-failure, so a refresh upgrades them.
        stamped["restart"] = "always"
    if plat == "freebsd":
        _rcd_reject_user_mode(user_mode)
        _rcd_install(
            label=label,
            run_args=run_args,
            name=name,
            run_as=spec.get("run_as"),
            start=start,
            description=spec.get("description"),
            restart=stamped.get("restart", "on-failure") != "no",
            agent_config=spec.get("agent_config"),
            spec=stamped,
            env=env,
            home=spec.get("home"),
            harden=harden,
        )
    elif plat == "darwin":
        _launchd_install(
            label=label,
            run_args=run_args,
            name=name,
            user_mode=user_mode,
            run_as=spec.get("run_as"),
            start=start,
            force_restart=force_restart,
            agent_config=spec.get("agent_config"),
            spec=stamped,
            env=env,
            harden=harden,
        )
    else:
        _systemd_install(
            label=label,
            run_args=run_args,
            name=name,
            user_mode=user_mode,
            run_as=spec.get("run_as"),
            start=start,
            description=spec.get("description"),
            restart=str(stamped.get("restart", "on-failure")),
            agent_config=spec.get("agent_config"),
            spec=stamped,
            env=env,
            harden=harden,
        )


def service_file(name: str, user_mode: bool) -> Path | None:
    """Where the service manager keeps the file for an installed service."""
    plat = current_platform()
    if plat == "freebsd":
        return _rcd_path(name)
    if plat == "darwin":
        return _launchd_dir(user_mode) / (name if name.endswith(".plist") else f"{name}.plist")
    return _unit_dir(user_mode) / name


def installed_scope(name: str) -> bool | None:
    """Which scope a service is installed in: ``True`` per-user, ``False`` system.

    ``None`` when no file is found in either. A service is rebuilt where it
    lives; `hle daemon refresh --label X` used to assume the system scope, so a
    per-user unit was looked for in /etc, not found, and "restarted only" — or
    worse, a new system-scope copy was written next to the per-user one.

    When both scopes carry the file, the one the caller can act on wins: system
    for root, per-user otherwise.
    """
    if current_platform() == "freebsd":  # rc.d has one scope
        path = service_file(name, False)
        return False if path is not None and path.exists() else None
    on_disk = [
        is_user
        for is_user in (False, True)
        if (path := service_file(name, is_user)) is not None and path.exists()
    ]
    if not on_disk:
        return None
    if len(on_disk) == 1:
        return on_disk[0]
    return os.geteuid() != 0


def service_spec(name: str, user_mode: bool) -> dict[str, Any] | None:
    """The spec a service was generated from, or None if it predates stamping."""
    path = service_file(name, user_mode)
    if path is None:
        return None
    try:
        return parse_service_spec(path.read_text(errors="replace"))
    except OSError:
        return None


def refresh_service(name: str, user_mode: bool) -> str:
    """Rebuild one service against the installed client, then start it.

    Returns one of ``"refreshed"``, ``"restarted"`` or ``"failed"``.

    An upgrade replaces the client underneath a service whose file still
    encodes where the previous one lived and what environment it needed. The
    service manager will happily keep starting the old command: on a firewall
    that showed up as an agent that had been "running" for weeks while the
    dashboard reported it offline on a version no longer installed. Restarting
    could not fix that, because the thing being restarted was wrong.

    Without a spec there is nothing to rebuild from, so this falls back to a
    plain restart rather than inventing arguments — but a pfSense agent from
    before the boot hook is still rebuilt, because its spec can be read back
    from the rc.d script, and its hook is healed either way.
    """
    if current_platform() == "freebsd" and is_pfsense():
        # `hle update` and an installer re-run restart the agent without
        # touching service files. Heal the pre-2610.6 boot hook here too, so a
        # reboot after the upgrade starts the agent.
        try:
            ensure_pfsense_boot_hook(name)
        except (HleError, OSError):
            logger.warning("Could not heal the pfSense boot hook for %s", name)
    spec = service_spec(name, user_mode)
    if spec is None:
        spec = _legacy_agent_spec(name, user_mode)
    if spec is None:
        return "restarted" if restart_service(name, user_mode) else "failed"
    try:
        # An explicit restart: a refresh exists to move a running service onto
        # the installed client, so an unchanged plist must still kick it.
        _install_from_spec(spec, plat=current_platform(), start=True, force_restart=True)
    except HleError:
        # The backend says why on its way out; here it is one of N services
        # being refreshed, and the caller reports per service.
        return "failed"
    return "refreshed"


def _label_from_service_name(target: str) -> tuple[str, str | None]:
    """``(label, explicit name)`` for a NAME argument.

    NAME is normally the label (``ha``, ``agent``). ``hle daemon list`` prints
    unit names, though, and people paste what they were shown — so a systemd
    unit or launchd label is accepted too and read back to its label, with
    the name kept so the exact file is the one acted on.
    """
    for prefix, suffix in (("hle-", ".service"), (f"{_LAUNCHD_LABEL_PREFIX}.", ".plist")):
        stem = target.removesuffix(suffix)
        if stem.startswith(prefix) and (target.endswith(suffix) or prefix != "hle-"):
            return stem[len(prefix) :], target
    return target, None


def _resolve_target(
    target: str | None,
    agent_mode: bool,
    label: str | None,
    name: str | None,
    *,
    extra_hint: str = "",
) -> tuple[str, str | None]:
    """``(label, name)`` for delete/logs/status/restart/refresh.

    NAME is the positional form; ``--label``, ``--agent`` and ``--name`` are
    the old spellings, hidden but still read, because units, scripts and
    support answers carry them. ``extra_hint`` names any other way out that the
    calling command offers, so the error doesn't hide the flag that is usually
    the right answer.
    """
    if target is not None:
        from_target, target_name = _label_from_service_name(target)
        if label is not None and label != from_target:
            raise UsageError(f"NAME {target!r} and --label {label!r} disagree; pass one.")
        if agent_mode and from_target != AGENT_LABEL:
            raise UsageError(f"NAME {target!r} and --agent disagree; pass one.")
        return from_target, name or target_name
    if label:
        return label, name
    if agent_mode:
        return AGENT_LABEL, name
    raise UsageError(
        f"NAME is required: the service's label, e.g. `agent` or `ha`{extra_hint}.",
        hint="hle daemon list shows what is installed.",
    )


def _target_options(f: F) -> F:
    """NAME, plus the flag spellings it replaced (hidden, still honoured)."""
    f = deprecated_option(
        "--name", default=None, replacement="NAME", help="Explicit unit/plist name"
    )(f)
    f = deprecated_option("--label", default=None, replacement="NAME", help="Service label")(f)
    f = deprecated_option(
        "--agent",
        "agent_mode",
        is_flag=True,
        default=False,
        replacement="agent",
        help="Target the agent service",
    )(f)
    return click.argument("target", metavar="NAME", required=False)(f)


@click.group(cls=AliasedGroup, hidden_aliases={"uninstall": "delete"})
def service() -> None:
    """Install and manage background services (systemd/launchd/rc.d).

    \b
    Examples:
      hle daemon install tunnel ha http://localhost:8123
      hle daemon install agent
      hle daemon list
      hle daemon logs agent
    """


@service.group(
    "install",
    cls=ModeGroup,
    hidden_aliases={"forward": "firepuncher"},
    deprecated_modes={
        "--agent": "agent",
        "--fp": "firepuncher AGENT TARGET",
        "--service": "tunnel LABEL URL",
        "--label": "tunnel LABEL URL",
    },
)
def install_group() -> None:
    """Install and start a background service.

    \b
    One of three things, each with only the options that apply to it:
      tunnel       a single tunnel, always up
      agent        the dashboard-driven agent, serving every endpoint you declare
      firepuncher  a firepuncher forward, so a remote port is always local

    The old flag form (--agent, --fp, --service/--label) still works.
    """


@install_group.command(ModeGroup.LEGACY, hidden=True, cls=LegacyModeCommand)
@click.option(
    "--agent",
    "agent_mode",
    is_flag=True,
    default=False,
    help="Install the dashboard-driven agent (`hle agent run`) instead of a single tunnel",
)
@click.option(
    "--fp",
    "fp_mode",
    is_flag=True,
    default=False,
    help="Install a firepuncher forward (`hle firepuncher`) — needs --agent-name and --to",
)
@click.option("--agent-name", default=None, help="fp mode: agent to forward through")
@click.option("--to", "fp_target", default=None, metavar="HOST:PORT", help="fp mode: target")
@click.option("--port", "fp_port", default=None, type=int, help="fp mode: local port to bind")
@click.option("--bind", "fp_bind", default=None, help="fp mode: local address to bind")
@click.option("--relay-host", default=None, help="Agent/fp mode: relay host (default hle.world)")
@click.option(
    "--relay-port", default=None, type=int, help="Agent/fp mode: relay port (default 443)"
)
@click.option("--service", "service_url", default=None, help="Local service URL")
@click.option("--label", default=None, help="Service label (also names the unit hle-<label>)")
@tunnel_options
@click.option("--name", default=None, help="Override the unit/plist name")
@click.option("--user", "user_mode", is_flag=True, default=False, help="Install a per-user service")
@click.option(
    "--system", "system_mode", is_flag=True, default=False, help="Install a system-wide service"
)
@click.option("--run-as", "run_as", default=None, help="System service user (default: current)")
@click.option(
    "--restart",
    "force_restart",
    is_flag=True,
    default=False,
    help="Restart even if nothing changed (macOS launchd)",
)
@click.option("--start/--no-start", default=True, help="Enable + start the service now")
def install(
    agent_mode: bool,
    fp_mode: bool,
    agent_name: str | None,
    fp_target: str | None,
    fp_port: int | None,
    fp_bind: str | None,
    relay_host: str | None,
    relay_port: int | None,
    service_url: str | None,
    label: str | None,
    allow: tuple[str, ...],
    name: str | None,
    user_mode: bool,
    system_mode: bool,
    run_as: str | None,
    start: bool,
    force_restart: bool,
    **tunnel_params: Any,
) -> None:
    """Install (and start) a background service — the flag form.

    Kept working for the unit files and install scripts already written
    against it. Each mode is now its own command, carrying only the options
    that apply to it:

    \b
      --service/--label  →  hle daemon install tunnel <label> <url>
      --agent            →  hle daemon install agent
      --fp               →  hle daemon install firepuncher <agent> <target>

    Credentials are never written into the service file. They are read at
    runtime from the running user's ~/.config/hle/ (config.toml for the API key,
    agent.toml for the agent token) or from HLE_API_KEY / HLE_AGENT_TOKEN. For a
    system service, pass --run-as <user> (defaults to the current user) so the
    service reads that user's config.

    The one exception is --upstream-basic-auth, which the local service needs
    and nothing else holds: it goes into an owner-only environment file the
    service reads at start (never its command line, and never the service
    manager's visible environment), and the service file is then written
    owner-only.

    Scope is auto-detected when neither --user nor --system is given: root
    installs a system service, a normal user installs a per-user one.
    """
    plat = _require_supported()
    user_mode = resolve_user_mode(user_flag=user_mode, system_flag=system_mode)

    if agent_mode and fp_mode:
        raise UsageError("Pass either --agent or --fp, not both.")

    tunnel: TunnelSpec | None = None

    if fp_mode:
        if not agent_name or not fp_target:
            raise UsageError(
                "--agent-name and --to are required with --fp.",
                hint="Example: hle daemon install firepuncher rpi 22 --port 9922",
            )
        label = label or fp_label(agent_name, fp_target)
        run_args = build_fp_args(
            agent=agent_name,
            target=fp_target,
            bind_port=fp_port,
            bind_host=fp_bind,
            relay_host=relay_host,
            relay_port=relay_port,
        )
        description = f"HLE firepuncher: {agent_name} {fp_target}"
        # A forward is only useful if it's there when you reach for it, so keep
        # it up across relay blips rather than only on failure.
        restart = "always"
    elif agent_mode:
        if service_url:
            raise UsageError(
                "--service is not used with --agent.",
                hint=(
                    "Endpoints come from the dashboard. Drop --service, or drop --agent "
                    "for a single tunnel."
                ),
            )
        label = label or AGENT_LABEL
        run_args = build_agent_args(relay_host=relay_host, relay_port=relay_port)
        description = "HLE agent (dashboard-managed tunnels)"
        # The agent is the homelab's front door: always bring it back, not just
        # on failure (a clean exit from a dropped control channel still needs a
        # restart).
        restart = "always"
    else:
        if not service_url or not label:
            raise UsageError(
                "--service and --label are required (or pass --agent to install "
                "the dashboard-managed agent)."
            )
        tunnel = spec_from_params(service_url=service_url, label=label, **tunnel_params)
        validate_label_and_apex(tunnel)
        run_args = build_expose_args(tunnel, allow=allow)
        description = f"HLE tunnel: {label}"
        restart = "on-failure"

    # Resolve the token file here, while still running as the user who enrolled,
    # and hand the service an absolute path. Deriving it later from whatever
    # environment the service manager supplies is what left agents restarting
    # forever next to a token file they could not see. It must name the same
    # account as the unit's User=, which under sudo is not the installer's HOME.
    run_as_user = _system_run_as(run_as, user_mode, harden=True)
    agent_config = _agent_config_for(run_as_user, user_mode) if agent_mode else None
    # A system unit runs as run_as_user, so that account has to be able to
    # reach and execute the binary. Refuse before writing anything: the unit
    # would otherwise be installed, "start", and crash-loop somewhere the
    # installer could not see.
    if not user_mode and run_as_user:
        exec_path = find_hle_path()
        if not _user_can_execute(Path(exec_path), run_as_user):
            raise UsageError(
                f"Cannot run the service as {run_as_user}: {exec_path} is not executable by "
                "that user.",
                hint=(
                    "Run it as root with --run-as root, or install the client as "
                    f"{run_as_user} so that user can execute it."
                ),
            )
    if agent_mode and not Path(str(agent_config)).exists():
        console.print(
            f"[yellow]No agent token at {agent_config}.[/yellow] "
            "The service will start and immediately exit until you run "
            "[cyan]hle auth login --agent-token <token>[/cyan]."
        )

    spec: dict[str, Any] = {
        "version": __version__,
        "label": label,
        "run_args": run_args,
        "name": name,
        "run_as": run_as,
        "description": description,
        "restart": restart,
        "agent_config": agent_config,
        "user_mode": user_mode,
    }
    if tunnel is not None:
        # What a refresh rebuilds from. run_args stays alongside it, so a
        # client older than TunnelSpec can still replay this stamp.
        spec["tunnel"] = tunnel.model_dump()
        spec["allow"] = list(allow)
    _install_from_spec(spec, plat=plat, start=start, harden=True, force_restart=force_restart)

    if agent_mode:
        console.print(
            f"\n[dim]Add endpoints at {server_url()}/dashboard — the agent picks them "
            "up within seconds, no restart needed.[/dim]"
        )
    elif fp_mode:
        port_hint = fp_port or "the bound port"
        console.print(
            f"\n[dim]The forward is now always on. Point your client at "
            f"{fp_bind or '127.0.0.1'}:{port_hint}.[/dim]"
        )


def _scope_options(f: F) -> F:
    """The scope flags every install mode shares."""
    f = click.option("--name", default=None, help="Override the unit/plist name")(f)
    f = click.option(
        "--user", "user_mode", is_flag=True, default=False, help="Install a per-user service"
    )(f)
    f = click.option(
        "--system", "system_mode", is_flag=True, default=False, help="Install a system-wide service"
    )(f)
    f = click.option("--run-as", "run_as", default=None, help="System service user")(f)
    f = click.option("--start/--no-start", default=True, help="Enable + start it now")(f)
    return click.option(
        "--restart",
        "force_restart",
        is_flag=True,
        default=False,
        help="Restart even if nothing changed (macOS launchd)",
    )(f)


@install_group.command("tunnel")
@click.argument("label")
@click.argument("url")
@tunnel_options
@_scope_options
@click.pass_context
def install_tunnel(ctx: click.Context, /, label: str, url: str, **kwargs: Any) -> None:
    """Install one always-on tunnel.

    \b
    Example:
      hle daemon install tunnel ha http://localhost:8123
      hle daemon install tunnel ha http://localhost:8123 --system --run-as ian
    """
    ctx.invoke(install, service_url=url, label=label, **kwargs)


@install_group.command("agent")
@click.option("--relay-host", default=None, help="Relay host (default hle.world)")
@click.option("--relay-port", default=None, type=int, help="Relay port (default 443)")
@_scope_options
@click.pass_context
def install_agent(ctx: click.Context, /, **kwargs: Any) -> None:
    """Install the dashboard-driven agent.

    One process serves every endpoint you declare in the dashboard, so adding
    a service later needs no change on this machine.

    \b
    Example:
      hle daemon install agent
    """
    ctx.invoke(install, agent_mode=True, **kwargs)


@install_group.command("firepuncher")
@click.argument("agent_name")
@click.argument("target")
@click.option("--port", "fp_port", default=None, type=int, help="Local port to bind")
@click.option("--bind", "fp_bind", default=None, help="Local address to bind")
@click.option("--relay-host", default=None, help="Relay host (default hle.world)")
@click.option("--relay-port", default=None, type=int, help="Relay port (default 443)")
@_scope_options
@click.pass_context
def install_firepuncher(ctx: click.Context, /, agent_name: str, target: str, **kwargs: Any) -> None:
    """Install a permanent forward from a remote port to this machine.

    \b
    Example:
      hle daemon install firepuncher rpi 22 --port 9922
      hle daemon install firepuncher rpi 192.168.1.50:8006 --port 8006
    """
    ctx.invoke(install, fp_mode=True, agent_name=agent_name, fp_target=target, **kwargs)


@service.command("delete")
@_target_options
@click.option("--user", "user_mode", is_flag=True, default=False, help="Target a per-user service")
@click.option(
    "--system", "system_mode", is_flag=True, default=False, help="Target a system service"
)
def uninstall(
    target: str | None,
    agent_mode: bool,
    label: str | None,
    name: str | None,
    user_mode: bool,
    system_mode: bool,
) -> None:
    """Stop, disable, and remove a background service.

    \b
    Examples:
      hle daemon delete ha
      hle daemon delete agent --user
    """
    from hle_client.ops import daemon as ops_daemon

    _require_supported()
    label, name = _resolve_target(target, agent_mode, label, name)
    user_mode = resolve_user_mode(user_flag=user_mode, system_flag=system_mode)
    asyncio.run(ops_daemon.uninstall(label, name=name, user_mode=user_mode))


@service.command("logs")
@_target_options
@click.option("--user", "user_mode", is_flag=True, default=False, help="Target a per-user service")
@click.option(
    "--system", "system_mode", is_flag=True, default=False, help="Target a system service"
)
@click.option("-n", "--lines", default=50, show_default=True, help="How many lines to show")
@click.option("-f", "--follow", is_flag=True, default=False, help="Keep printing new lines")
def logs(
    target: str | None,
    agent_mode: bool,
    label: str | None,
    name: str | None,
    user_mode: bool,
    system_mode: bool,
    lines: int,
    follow: bool,
) -> None:
    """Show a service's log.

    The command that was missing: a service reports "active (running)" while
    doing nothing useful — an agent with no token exits and is restarted
    forever — and the only way to see why was to know journalctl's flags, or
    where launchd was told to put the file.

    \b
    Examples:
      hle daemon logs agent
      hle daemon logs ha -n 200
      hle daemon logs agent -f
    """
    plat = _require_supported()
    label, name = _resolve_target(target, agent_mode, label, name)
    user_mode = resolve_user_mode(user_flag=user_mode, system_flag=system_mode)

    from hle_client.ops import daemon as ops_daemon

    unit = ops_daemon.service_name(label, name, plat=plat)

    if not follow:
        # One reader for both this command and the TUI, so the two cannot
        # disagree about where a service logs.
        tail = asyncio.run(ops_daemon.log_tail(unit, lines=lines, user_mode=user_mode))
        if tail:
            console.print(tail, markup=False)
        return

    path = ops_daemon.log_path(unit, user_mode=user_mode)
    if path is None:
        cmd = [
            "journalctl",
            *(["--user"] if user_mode else []),
            "-u",
            unit,
            "-n",
            str(lines),
            "--no-pager",
            "-f",
        ]
    else:
        if not path.exists():
            raise HleError(
                f"No log file at {path}",
                hint="The service may never have started. Try: hle daemon status",
            )
        cmd = ["tail", "-n", str(lines), "-f", str(path)]

    try:
        subprocess.run(cmd, check=False)  # noqa: S603 — argv built here, no shell
    except KeyboardInterrupt:  # `-f` is meant to be interrupted
        pass
    except FileNotFoundError:
        raise HleError(f"{cmd[0]} not found.") from None


@service.command("status")
@_target_options
@click.option("--user", "user_mode", is_flag=True, default=False, help="Target a per-user service")
@click.option(
    "--system", "system_mode", is_flag=True, default=False, help="Target a system service"
)
def status(
    target: str | None,
    agent_mode: bool,
    label: str | None,
    name: str | None,
    user_mode: bool,
    system_mode: bool,
) -> None:
    """Show status for a background service.

    \b
    Examples:
      hle daemon status agent
      hle daemon status ha --user
    """
    from hle_client.ops import daemon as ops_daemon

    plat = _require_supported()
    label, name = _resolve_target(target, agent_mode, label, name)
    user_mode = resolve_user_mode(user_flag=user_mode, system_flag=system_mode)
    asyncio.run(ops_daemon.status(label, name=name, user_mode=user_mode))

    if user_mode and plat == "linux":
        # "active (running)" is true and useless if the unit dies at logout.
        # The status a per-user service is asked for is precisely the one that
        # has to say lingering is off.
        user = getpass.getuser()
        if _linger_state(user) != "yes":
            console.print(
                f"\n[yellow]Lingering is off[/yellow] — this service stops when {user} logs out."
            )
            console.print(f"Fix with: [cyan]sudo loginctl enable-linger {user}[/cyan]")

    # A service manager reports on a process, not on whether it works. An agent
    # with no token exits immediately and is restarted forever, so "running as
    # pid 87998" is true, reassuring, and useless. Say the part it cannot know.
    if label == AGENT_LABEL and config.load_credentials().agent_token is None:
        console.print(
            "\n[yellow]No agent token is configured[/yellow] — if the service is "
            "running it is restarting in a loop."
        )
        console.print(
            "Fix with: [cyan]hle auth login --agent-token <token>[/cyan], then restart it."
        )


@service.command("restart")
@_target_options
@click.option("--all", "restart_all", is_flag=True, default=False, help="Restart every hle service")
def restart(
    target: str | None,
    agent_mode: bool,
    label: str | None,
    name: str | None,
    restart_all: bool,
) -> None:
    """Restart a background service, or all of them with --all.

    Exists because there was no way to do this through the CLI: the docs told
    people to reach for systemctl or service(8) directly, which differs per
    platform and is the sort of detail a tool should absorb.
    """
    from hle_client.ops import daemon as ops_daemon

    _require_supported()
    if restart_all:
        daemons = asyncio.run(ops_daemon.list_daemons())
        if not daemons:
            console.print("No hle services installed.")
            return
        failed: list[str] = []
        for d in daemons:
            if asyncio.run(ops_daemon.restart(d.name, d.user_mode)):
                console.print(f"{d.name} ({d.scope}): [green]restarted[/green]")
            else:
                # Named by scope, because a host can carry both and "failed"
                # against a bare unit name does not say which one.
                console.print(f"{d.name} ({d.scope}): [red]failed[/red]")
                failed.append(f"{d.name} ({d.scope})")
        if failed:
            raise HleError(f"Could not restart {', '.join(failed)}.")
        return

    label, name = _resolve_target(
        target, agent_mode, label, name, extra_hint=", or --all for every service"
    )
    svc = ops_daemon.service_name(label, name)
    if asyncio.run(ops_daemon.restart(svc)):
        console.print(f"[green]Restarted[/green] {svc}")
    else:
        raise HleError(f"Could not restart {svc}")


@service.command("refresh")
@_target_options
@click.option("--all", "refresh_all", is_flag=True, default=False, help="Refresh every hle service")
def refresh(
    target: str | None,
    agent_mode: bool,
    label: str | None,
    name: str | None,
    refresh_all: bool,
) -> None:
    """Rebuild a service file against the installed client, then start it.

    For after an upgrade, or after anything that moved the client on disk. A
    restart re-runs whatever the service file says; this rewrites the file
    first, from the arguments recorded in it when it was installed.

    `hle update` does this for you. Reach for it directly when a client was
    upgraded some other way — a package manager, a rebuilt venv, a restored
    backup — and the service is still pointing at the old one.
    """
    from hle_client.ops import daemon as ops_daemon

    _require_supported()
    if refresh_all:
        daemons = asyncio.run(ops_daemon.list_daemons())
        if not daemons:
            console.print("No hle services installed.")
            return
        failed: list[str] = []
        for d in daemons:
            outcome = asyncio.run(ops_daemon.refresh(d.name, d.user_mode))
            if outcome == "refreshed":
                console.print(f"{d.name} ({d.scope}): [green]rebuilt and started[/green]")
            elif outcome == "restarted":
                # No recorded spec, so there was nothing to rebuild from. Say
                # so: the user may be looking at exactly the stale file this
                # command exists to replace, and a plain restart will not fix
                # it. Reinstalling is then the honest next step.
                console.print(
                    f"{d.name} ({d.scope}): [yellow]restarted only[/yellow] "
                    "— installed before this client recorded how, so it cannot be rebuilt"
                )
            else:
                console.print(f"{d.name} ({d.scope}): [red]failed[/red]")
                failed.append(d.name)
        if failed:
            raise HleError(f"Could not refresh {', '.join(failed)}.")
        return

    label, name = _resolve_target(
        target, agent_mode, label, name, extra_hint=", or --all for every service"
    )
    svc = ops_daemon.service_name(label, name)
    unit_scope = installed_scope(svc)
    if unit_scope is None:
        raise HleError(
            f"{svc} is not installed in either scope.",
            hint="hle daemon list shows what is installed.",
        )
    outcome = asyncio.run(ops_daemon.refresh(svc, unit_scope))
    if outcome == "refreshed":
        console.print(f"[green]Rebuilt and started[/green] {svc}")
    elif outcome == "restarted":
        console.print(
            f"[yellow]Restarted {svc} without rebuilding it.[/yellow] It was installed "
            "before this client recorded how, so there is nothing to rebuild from.\n"
            "Reinstall it to fix that: [cyan]hle daemon install agent[/cyan]"
        )
    else:
        raise HleError(f"Could not refresh {svc}")


@service.command("list")
@click.option("--user", "user_only", is_flag=True, default=False, help="Only per-user services")
@click.option("--system", "system_only", is_flag=True, default=False, help="Only system services")
def list_services(user_only: bool, system_only: bool) -> None:
    """List installed hle services, in both scopes by default."""
    plat = _require_supported()
    if user_only and system_only:
        raise UsageError("Pass either --user or --system, not both.")
    scope: bool | None = True if user_only else (False if system_only else None)
    if plat == "darwin":
        _launchd_list(user_mode=scope)
    elif plat == "freebsd":
        _rcd_list()
    else:
        _systemd_list(user_mode=scope)
