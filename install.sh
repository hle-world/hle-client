#!/bin/sh
# HLE Client installer
#
# Usage:
#   curl -fsSL https://get.hle.world | sh
#   curl -fsSL https://get.hle.world | sh -s -- --version 2612.4
#
#   # Install the agent and run it as a service (prompts for the token):
#   curl -fsSL https://get.hle.world | sh -s -- --agent
#
#   # Enroll with the account key this machine is logged in with:
#   curl -fsSL https://get.hle.world | sh -s -- --agent --name laptop
#
#   # Fully unattended (CI, cloud-init, Ansible). The token comes from the
#   # environment, so it never appears in this script's argv (visible to every
#   # local user via `ps`) or in shell history:
#   curl -fsSL https://get.hle.world | HLE_AGENT_TOKEN=hle_xxxxx sh -s -- --agent
set -e

PACKAGE="hle-client"
VERSION=""
# The oldest release this installer will install. Below it the client predates
# the flags the installer calls with: 2610.13 is the first whose
# `hle agent enroll` takes --stdin, so the token never reaches a command line
# that `ps` can read. Deliberately higher than MIN_REMOTE_VERSION in
# src/hle_client/agent_update.py, which only bounds remote rollbacks.
MIN_VERSION="2610.13"
MIN_PYTHON_MAJOR=3
MIN_PYTHON_MINOR=11

AGENT=0
AGENT_TOKEN=""
AGENT_NAME=""
AGENT_NAME_SET=0
INSTALL_SERVICE=1
SERVICE_SCOPE=""   # "", "--user", or "--system"; empty lets the CLI auto-detect
SYSTEM_LINK=""     # set when hle was linked into a directory already on PATH
MODIFY_PATH=1      # every published instruction says to run `hle`; make it work
REINSTALL=0        # force a from-scratch build over an upgrade in place

usage() {
    cat <<'EOF'
HLE Client installer

Options:
  --version <v>     Install a specific hle-client version
  --agent           Enroll this machine as an HLE agent and run it as a service
  --token <token>   Agent token (hle_...) from the dashboard; implies --agent.
                    Because it is on this command line it is visible to other
                    local users via `ps`; prefer HLE_AGENT_TOKEN in the
                    environment. Without a token, --agent prompts on the terminal.
  --name <name>     With --agent: enroll using your saved account key, naming
                    the agent <name>; implies --agent. Mutually exclusive with
                    --token. Needs no terminal prompt.
  --no-service      With --agent: enroll only, don't install a service
  --no-modify-path  Don't add ~/.local/bin to your shell's PATH
  --reinstall       Rebuild from scratch instead of upgrading in place
  --user            Install a per-user service (no sudo; needs linger on Linux)
  --system          Install a system-wide service (starts at boot; needs sudo)
  -h, --help        Show this help

Without --agent this installs the CLI only, exactly as before.
EOF
}

# An agent name is matched by the server: non-blank and at most 100 characters.
validate_agent_name() {
    [ -n "$1" ] || return 1
    [ "${#1}" -le 100 ] || return 1
    [ -n "$(printf '%s' "$1" | tr -d '[:space:]')" ] || return 1
    return 0
}

# Parse arguments
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --version) VERSION="$2"; shift 2 ;;
            --version=*) VERSION="${1#*=}"; shift ;;
            --agent) AGENT=1; shift ;;
            --token) AGENT_TOKEN="$2"; AGENT=1; shift 2 ;;
            --token=*) AGENT_TOKEN="${1#*=}"; AGENT=1; shift ;;
            --name) AGENT_NAME="$2"; AGENT_NAME_SET=1; AGENT=1; shift 2 ;;
            --name=*) AGENT_NAME="${1#*=}"; AGENT_NAME_SET=1; AGENT=1; shift ;;
            --no-service) INSTALL_SERVICE=0; shift ;;
            --no-modify-path) MODIFY_PATH=0; shift ;;
            --reinstall) REINSTALL=1; shift ;;
            --user) SERVICE_SCOPE="--user"; shift ;;
            --system) SERVICE_SCOPE="--system"; shift ;;
            -h|--help) usage; exit 0 ;;
            *) echo "Unknown option: $1"; usage; exit 1 ;;
        esac
    done

    # With --agent, the token can come from the environment, so curl|sh and
    # cloud-init need not put it on the command line where `ps` and shell
    # history expose it. Only an explicit --agent opts in (HLE_AGENT_TOKEN is
    # also set on machines that already run an agent, and a plain upgrade must
    # not re-enroll them), and --name or an explicit --token take precedence.
    if [ "$AGENT" -eq 1 ] && [ -z "$AGENT_TOKEN" ] && [ "$AGENT_NAME_SET" -ne 1 ] \
        && [ -n "${HLE_AGENT_TOKEN:-}" ]; then
        AGENT_TOKEN="$HLE_AGENT_TOKEN"
    fi

    if [ "$AGENT_NAME_SET" -eq 1 ]; then
        if [ -n "$AGENT_TOKEN" ]; then
            echo "Pass either --token or --name, not both" >&2
            usage
            exit 1
        fi
        if ! validate_agent_name "$AGENT_NAME"; then
            echo "Invalid agent name: '$AGENT_NAME'" >&2
            usage
            exit 1
        fi
    fi
}

parse_args "$@"

if [ -n "$VERSION" ]; then
    INSTALL_SPEC="${PACKAGE}==${VERSION}"
else
    INSTALL_SPEC="${PACKAGE}"
fi

# --- Helpers ---

info() { printf '\033[0;34m[hle]\033[0m %s\n' "$1"; }
success() { printf '\033[0;32m[hle]\033[0m %s\n' "$1"; }
error() { printf '\033[0;31m[hle]\033[0m %s\n' "$1" >&2; }
warn() { printf '\033[0;33m[hle]\033[0m %s\n' "$1" >&2; }

# True when version $1 is at least version $2. Both are dotted decimals, e.g.
# 2610.19 and 2609.9. POSIX sh only: compare component by component, so a
# missing component counts as zero and leading zeros are ignored.
version_ge() {
    va="$1"
    vb="$2"
    while [ -n "$va" ] || [ -n "$vb" ]; do
        a="${va%%.*}"
        b="${vb%%.*}"
        if [ "$a" = "$va" ]; then va=""; else va="${va#*.}"; fi
        if [ "$b" = "$vb" ]; then vb=""; else vb="${vb#*.}"; fi
        a="${a:-0}"
        b="${b:-0}"
        a="$(printf '%s' "$a" | sed 's/^0*//')"
        b="$(printf '%s' "$b" | sed 's/^0*//')"
        [ -n "$a" ] || a=0
        [ -n "$b" ] || b=0
        if [ "$a" -gt "$b" ]; then return 0; fi
        if [ "$a" -lt "$b" ]; then return 1; fi
    done
    return 0
}

# True when we can talk to a human. Under `curl ... | sh` stdin is the script
# itself, so every prompt must read from /dev/tty instead.
has_tty() { [ -r /dev/tty ] && [ -w /dev/tty ]; }

prompt_yn() {
    has_tty || return 1
    printf '\033[0;34m[hle]\033[0m %s [y/N] ' "$1" > /dev/tty
    read -r answer < /dev/tty
    case "$answer" in
        [yY]|[yY][eE][sS]) return 0 ;;
        *) return 1 ;;
    esac
}

# Detect OS
detect_os() {
    case "$(uname -s)" in
        Linux*) echo "linux" ;;
        Darwin*) echo "macos" ;;
        FreeBSD*) echo "freebsd" ;;
        *) error "Unsupported OS: $(uname -s)"; exit 1 ;;
    esac
}

# Any 3.11+ interpreter will do, and which one is available differs by
# platform: pfSense 2.7 carries python311 as a dependency of unbound, while
# OPNsense ships python313 and has no python311 package at all. So never name a
# version — suggest the meta-package and a search, or the advice is wrong on
# somebody's box. Every dependency is pure Python as of 2608.2, so pip needs no
# compiler; the interpreter is the only prerequisite.
FREEBSD_PKGS="python3"

# Find Python 3.11+
find_python() {
    for cmd in python3.13 python3.12 python3.11 python3 python; do
        if command -v "$cmd" >/dev/null 2>&1; then
            version=$("$cmd" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null)
            major=$(echo "$version" | cut -d. -f1)
            minor=$(echo "$version" | cut -d. -f2)
            if [ "$major" -ge "$MIN_PYTHON_MAJOR" ] && [ "$minor" -ge "$MIN_PYTHON_MINOR" ]; then
                echo "$cmd"
                return 0
            fi
        fi
    done
    return 1
}

# Ensure ~/.local/bin is in PATH
ensure_local_bin() {
    mkdir -p "$HOME/.local/bin"
    case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *)
            # Already reachable from a system directory, so there is nothing to
            # add and no shell to guess at.
            if [ -n "${SYSTEM_LINK:-}" ]; then
                export PATH="$HOME/.local/bin:$PATH"
                return 0
            fi
            SHELL_NAME=$(basename "${SHELL:-}" 2>/dev/null || echo "")
            # $SHELL is the login shell from /etc/passwd, which is not always
            # the shell you are typing into. pfSense's admin account has
            # /etc/rc.initial — its console menu — and picking the shell option
            # execs tcsh without updating $SHELL, so this used to resolve to
            # "rc.initial", fall through to .profile, and write a file tcsh
            # never reads. The install then reported success and changed
            # nothing. Ask the parent process what it actually is whenever
            # $SHELL names something that isn't a shell we know.
            case "$SHELL_NAME" in
                zsh|bash|fish|csh|tcsh|sh|ksh|dash) ;;
                *)
                    PARENT=$(ps -o comm= -p "$PPID" 2>/dev/null | tr -d ' ') || PARENT=""
                    # A login shell shows up as "-tcsh"; the dash is not part
                    # of the name.
                    PARENT=${PARENT#-}
                    [ -n "$PARENT" ] && SHELL_NAME=$(basename "$PARENT")
                    ;;
            esac

            # csh/tcsh use a different syntax and never read .profile.
            PATH_LINE='export PATH="$HOME/.local/bin:$PATH"'
            RELOAD_HINT="restart your shell or run: . $HOME/.profile"
            case "$SHELL_NAME" in
                zsh) RC_FILE="$HOME/.zshrc"; RELOAD_HINT="restart your shell" ;;
                bash) RC_FILE="$HOME/.bashrc"; RELOAD_HINT="restart your shell" ;;
                fish)
                    RC_FILE="$HOME/.config/fish/config.fish"
                    PATH_LINE='set -gx PATH $HOME/.local/bin $PATH'
                    RELOAD_HINT="restart your shell"
                    ;;
                csh|tcsh)
                    RC_FILE="$HOME/.cshrc"
                    PATH_LINE='set path = ( $HOME/.local/bin $path )'
                    # tcsh caches what is on the path and will keep saying
                    # "Command not found." until told to look again.
                    RELOAD_HINT="run: rehash"
                    ;;
                *) RC_FILE="$HOME/.profile" ;;
            esac
            # Written without asking. Every instruction we publish says to run
            # `hle`, so an install that leaves it off PATH has not finished the
            # job — and the prompt defaulted to No, which meant the common
            # answer was the broken one. --no-modify-path opts out.
            if [ "$MODIFY_PATH" -eq 1 ] && [ -n "$RC_FILE" ]; then
                if [ -f "$RC_FILE" ] && grep -qF '.local/bin' "$RC_FILE" 2>/dev/null; then
                    info "PATH already set up in $RC_FILE"
                elif echo "$PATH_LINE" >> "$RC_FILE" 2>/dev/null; then
                    info "Added ~/.local/bin to PATH in $RC_FILE"
                    info "  For this shell: $RELOAD_HINT"
                else
                    warn "Could not write $RC_FILE. Add this line yourself:"
                    warn "    $PATH_LINE"
                fi
            elif [ "$MODIFY_PATH" -eq 0 ]; then
                # Say exactly what to run, in the right syntax. "Add it
                # yourself" leaves csh users to discover that the obvious
                # export line does nothing.
                info "Left PATH alone (--no-modify-path). Use $HOME/.local/bin/hle, or add:"
                info "    $PATH_LINE"
                info "  to $RC_FILE"
            fi
            export PATH="$HOME/.local/bin:$PATH"
            ;;
    esac
}

# Report the version that ended up installed. This is not an integrity check:
# it compares version strings, nothing more, so it is named for what it does.
check_installed_version() {
    PYTHON="$1"
    info "Checking installed version..."
    # Check the installed package metadata matches what was asked for
    INSTALLED_VERSION=$("$PYTHON" -c "import hle_client; print(hle_client.__version__)" 2>/dev/null) || return 0
    if [ -n "$VERSION" ] && [ "$INSTALLED_VERSION" != "$VERSION" ]; then
        error "Version mismatch: expected $VERSION, got $INSTALLED_VERSION"
        exit 1
    fi
    info "Installed: hle-client==$INSTALLED_VERSION"
}

# --- Installation methods ---

install_with_pipx() {
    if pipx list --short 2>/dev/null | grep -q "^${PACKAGE} "; then
        info "Upgrading with pipx..."
        pipx upgrade "$PACKAGE"
    else
        info "Installing with pipx..."
        pipx install "$INSTALL_SPEC"
    fi
}

install_with_uv() {
    if uv tool list 2>/dev/null | grep -q "^${PACKAGE} "; then
        info "Upgrading with uv tool..."
        uv tool upgrade "$PACKAGE"
    else
        info "Installing with uv tool..."
        uv tool install "$INSTALL_SPEC"
    fi
}

# Latest hle-client on PyPI, or nothing if the index can't be reached directly.
pypi_latest() {
    "$1" -c 'import json, urllib.request
print(json.load(urllib.request.urlopen("https://pypi.org/pypi/hle-client/json", timeout=15))["info"]["version"])' 2>/dev/null
}

# Debian and Ubuntu split ensurepip out of the base interpreter into a
# separate python3.X-venv package, so `python3 -m venv` fails on a fresh cloud
# image with Python's generic "ensurepip is not available" message. Install the
# package ourselves when that needs no password, otherwise stop before touching
# anything and print the one command that fixes it.
ensure_venv_support() {
    PYTHON="$1"
    if "$PYTHON" -c 'import ensurepip, venv' >/dev/null 2>&1; then
        return 0
    fi

    PYVER=$("$PYTHON" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')
    PKG="python${PYVER}-venv"

    if ! command -v apt-get >/dev/null 2>&1; then
        error "Python's venv module is unavailable (ensurepip missing). Install your distribution's python venv package and re-run."
        exit 1
    fi

    if [ "$(id -u)" = 0 ]; then
        AS_ROOT=""
    elif sudo -n true 2>/dev/null; then
        AS_ROOT="sudo -n"
    else
        error "Python's venv module is unavailable (ensurepip missing). Install it and re-run:"
        error "  sudo apt install $PKG"
        exit 1
    fi

    # A fresh cloud image often has empty apt lists, so retry once after an update.
    info "Installing $PKG (needed for Python virtual environments)..."
    if ! $AS_ROOT apt-get install -y "$PKG" >/dev/null 2>&1; then
        $AS_ROOT apt-get update -qq >/dev/null 2>&1 || true
        $AS_ROOT apt-get install -y "$PKG" >/dev/null 2>&1 \
            || $AS_ROOT apt-get install -y python3-venv >/dev/null 2>&1 \
            || true
    fi

    if ! "$PYTHON" -c 'import ensurepip, venv' >/dev/null 2>&1; then
        error "Python's venv module is still unavailable after installing $PKG. Install it and re-run:"
        error "  sudo apt install $PKG"
        exit 1
    fi
    return 0
}

# Versioned layout, so the agent can update itself and roll back:
#
#   $HLE_HOME/versions/<v>/   one venv per version
#   $HLE_HOME/current         -> versions/<v>, what ~/.local/bin/hle and
#                                every service unit run
#   $HLE_HOME/previous        the version current pointed at before
#
# An install from before this layout (a flat $HLE_HOME/venv) is left where it
# is: a running agent may still be executing from it. The services are
# repointed at current by refresh_existing_services below; the old venv can be
# deleted by hand once nothing runs from it.
install_with_venv() {
    PYTHON="$1"
    ensure_venv_support "$PYTHON"
    HLE_HOME="${HLE_HOME:-$HOME/.local/share/hle}"
    VERSIONS_DIR="$HLE_HOME/versions"
    mkdir -p "$VERSIONS_DIR"

    # The venv has to be built at its final path (venvs don't survive a move),
    # so the version is needed up front.
    TARGET_VERSION="$VERSION"
    if [ -z "$TARGET_VERSION" ]; then
        TARGET_VERSION=$(pypi_latest "$PYTHON") || TARGET_VERSION=""
    fi
    if [ -z "$TARGET_VERSION" ]; then
        # pypi.org itself is unreachable, but pip may still have an index (a
        # mirror in pip.conf). Let pip choose, then build at that version.
        PROBE_DIR="$VERSIONS_DIR/.probe"
        rm -rf "$PROBE_DIR"
        "$PYTHON" -m venv "$PROBE_DIR"
        "$PROBE_DIR/bin/pip" install --quiet "$INSTALL_SPEC"
        TARGET_VERSION=$("$PROBE_DIR/bin/python" -c "import hle_client; print(hle_client.__version__)")
        rm -rf "$PROBE_DIR"
    fi
    VERSION="$TARGET_VERSION"
    VENV_DIR="$VERSIONS_DIR/$TARGET_VERSION"

    info "Installing hle-client==$TARGET_VERSION in isolated venv at $VENV_DIR..."
    rm -rf "$VENV_DIR"
    "$PYTHON" -m venv "$VENV_DIR"
    "$VENV_DIR/bin/pip" install --quiet --upgrade pip
    "$VENV_DIR/bin/pip" install --quiet "${PACKAGE}==${TARGET_VERSION}"

    # Verify before pointing anything at it
    check_installed_version "$VENV_DIR/bin/python"

    # Remember what current pointed at, then repoint it in one rename.
    if [ -L "$HLE_HOME/current" ]; then
        PREV_VERSION=$(basename "$(readlink "$HLE_HOME/current")")
        if [ "$PREV_VERSION" != "$TARGET_VERSION" ]; then
            printf '%s\n' "$PREV_VERSION" > "$HLE_HOME/previous"
        fi
    fi
    rm -f "$HLE_HOME/current.tmp"
    ln -s "versions/$TARGET_VERSION" "$HLE_HOME/current.tmp"
    # mv can't replace a symlink to a directory portably (GNU -T vs BSD -h).
    "$PYTHON" -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' \
        "$HLE_HOME/current.tmp" "$HLE_HOME/current"

    if [ -d "$HLE_HOME/venv" ]; then
        info "Left the previous install at $HLE_HOME/venv in place."
        info "Delete it once no service runs from it (hle daemon list)."
    fi

    # Symlink the hle binary
    mkdir -p "$HOME/.local/bin"
    ln -sfn "$HLE_HOME/current/bin/hle" "$HOME/.local/bin/hle"
    link_into_system_path "$HLE_HOME/current/bin/hle"
    ensure_local_bin
}

# Directories link_into_system_path links into, in order. Fixed to the system
# paths in production; an override is a test seam so the refusal logic can run
# against a scratch directory instead of the machine's /usr/local/bin.
SYSTEM_PATH_DIRS="${SYSTEM_PATH_DIRS:-/usr/local/bin /usr/bin}"

# True when $1 is a symlink into a Homebrew prefix or keg. brew puts its own
# link at /usr/local/bin/hle (or /opt/homebrew/bin/hle) pointing into its
# Cellar, so it looks exactly like the link the installer would write. Matching
# either form — absolute `/usr/local/Cellar/...` or the relative `../Cellar/...`
# brew normally uses — is enough to tell brew's link from ours.
is_brew_symlink() {
    [ -L "$1" ] || return 1
    # Not `target`: sh has no local, and link_into_system_path's $target (the
    # path to link to) must survive this call.
    brew_dest=$(readlink "$1" 2>/dev/null) || return 1
    case "$brew_dest" in
        */Cellar/*|*/opt/homebrew/*) return 0 ;;
    esac
    return 1
}

# Put hle somewhere already on PATH, rather than trusting a shell rc file.
#
# Editing an rc file is a guess about which shell will read it, and on FreeBSD
# firewalls the guess was wrong: pfSense and OPNsense give root csh/tcsh, which
# never reads .profile, so the install reported success and `hle` was still not
# found. A symlink in a directory that is already on the default PATH needs no
# guess and works in every shell, including the console menu's.
link_into_system_path() {
    target="$1"
    # Root only: writing outside $HOME as a normal user is not ours to do.
    [ "$(id -u)" -eq 0 ] || return 0
    # SYSTEM_PATH_DIRS is unquoted on purpose: it is a space-separated list.
    for d in $SYSTEM_PATH_DIRS; do
        case ":$PATH:" in
            *":$d:"*) ;;
            *) continue ;;
        esac
        [ -d "$d" ] && [ -w "$d" ] || continue
        # Never clobber something we did not put there. brew's link is a
        # symlink too, so it has to be recognised before the symlink check
        # below waves it through.
        if is_brew_symlink "$d/hle"; then
            warn "$d/hle is managed by Homebrew — leaving it alone."
            warn "Upgrade the client with: brew upgrade hle-client"
            return 0
        fi
        if [ -e "$d/hle" ] && [ ! -L "$d/hle" ]; then
            warn "$d/hle exists and is not a symlink — leaving it alone."
            return 0
        fi
        if ln -sf "$target" "$d/hle" 2>/dev/null; then
            info "Linked $d/hle — available in every shell, no PATH change needed"
            SYSTEM_LINK="$d/hle"
            return 0
        fi
    done
    return 0
}

# --- Upgrading an existing install ---
#
# Re-running this script used to be the documented way to upgrade, and it was
# the wrong tool for it. It rebuilds the venv from scratch — `rm -rf` first —
# which pulls the files out from under an agent that is still running, leaves
# the service file pointing at the previous install, and never restarts
# anything. On a firewall that produced an agent serving traffic from deleted
# files until the next restart, then silently failing to come back.
#
# `hle update` was written for exactly this: it upgrades in place, rebuilds the
# service against the new client and restarts it. Hand off to it when it exists.

have_working_hle() {
    command -v hle >/dev/null 2>&1 && hle --version >/dev/null 2>&1
}

hle_can_self_update() {
    hle update --help >/dev/null 2>&1
}

upgrade_in_place() {
    info "Already installed: $(hle --version 2>/dev/null). Upgrading in place."
    if [ -n "$VERSION" ]; then
        hle update --yes --version "$VERSION" || return 1
    else
        hle update --yes || return 1
    fi
    return 0
}

refresh_existing_services() {
    if [ -z "$(hle daemon list 2>/dev/null | grep -v '^No hle services')" ]; then
        return 0
    fi
    info "Rebuilding installed services against the new client..."
    hle daemon refresh --all || warn "Some services did not come back. Check: hle daemon status"
}

# --- Agent setup ---

# True when an agent token is already configured. `hle agent status` exits 0
# whether or not one exists — "no token" is an answer, not a failure — so the
# output is what tells the two apart.
agent_is_enrolled() {
    ! hle agent status 2>/dev/null | grep -q "No agent token"
}

# Enroll this machine as an agent. The token is piped to `hle agent enroll
# --stdin`, which checks its shape and writes ~/.config/hle/agent.toml (0600),
# so the token never lands in a command line that `ps` can read. It is never
# written to disk by this script, nor echoed back.
#
# Every client at or above MIN_VERSION (2610.13) has both flags used here.
agent_enroll() {
    if [ -n "$AGENT_TOKEN" ]; then
        # --force: an explicit token on a re-run replaces the saved one, as it
        # always did; `hle agent enroll` refuses to overwrite without it.
        # --stdin: read the token from stdin instead of argv.
        printf '%s' "$AGENT_TOKEN" | hle agent enroll --stdin --force || return 1
        return 0
    fi

    # Already enrolled: re-running --agent to pick up a new client version is
    # the common case, and demanding a fresh token for it is both pointless and
    # unanswerable — the token is shown once, at creation, and re-enrolling
    # against a new one abandons the agent identity the dashboard knows.
    if agent_is_enrolled; then
        info "This machine is already enrolled — keeping its existing agent token."
        return 0
    fi

    # --name borrows the account key the machine is logged in with, so there is
    # nothing to prompt for. If it is not logged in, `hle agent enroll --name`
    # says so and fails, which is the message we want.
    if [ -n "$AGENT_NAME" ]; then
        hle agent enroll --name "$AGENT_NAME" || return 1
        return 0
    fi

    if ! has_tty; then
        warn "No agent token and no terminal to prompt on."
        warn "Re-run with HLE_AGENT_TOKEN set, or: --agent --token hle_xxxxx"
        return 1
    fi

    info "The token is shown only once."
    # `hle agent enroll` prompts (with echo off) and validates; bind its stdin
    # to the terminal so it works under `curl ... | sh`.
    hle agent enroll < /dev/tty || return 1
}

agent_install_service() {
    if [ "$INSTALL_SERVICE" -eq 0 ]; then
        info "Skipping service install (--no-service). Start it with: hle agent run"
        return 0
    fi

    # `sudo hle` fails: sudo's secure_path does not include ~/.local/bin, so
    # resolve the binary first and name it by absolute path when escalating.
    HLE_BIN=$(command -v hle)

    # Under `sudo sh` the installer itself is root and SUDO_USER still names
    # the caller, so the CLI's hardening (#239/#281) would switch the service
    # to that user. But this run created the versioned layout and token as
    # root, in root's home: the sudo user could neither execute the binary nor
    # read the token. Say explicitly that root is the user for this unit.
    RUN_AS=""
    if [ "$(id -u)" -eq 0 ] && [ "$SERVICE_SCOPE" != "--user" ]; then
        RUN_AS="--run-as root"
    fi

    if [ "$SERVICE_SCOPE" = "--system" ] && [ "$(id -u)" -ne 0 ]; then
        # --system as a normal user has to write /etc/systemd/system, which
        # needs root. Escalate here rather than fail and tell the user to run a
        # command sudo cannot find; with no sudo, fall through to the hint.
        if command -v sudo >/dev/null 2>&1; then
            if sudo "$HLE_BIN" daemon install agent --system; then
                return 0
            fi
        fi
    else
        # Scope is auto-detected by the CLI (root -> system, otherwise per-user)
        # unless the caller pinned it with --user / --system.
        # shellcheck disable=SC2086  # SERVICE_SCOPE and RUN_AS are intentionally unquoted
        if hle daemon install agent $SERVICE_SCOPE $RUN_AS; then
            return 0
        fi
    fi

    warn "Could not install the service automatically."
    warn "Install it manually with: sudo $HLE_BIN daemon install agent --system"
    warn "Or just run the agent in the foreground: hle agent run"
    return 1
}

# `systemctl restart` reports success when the process starts and exits a
# second later. A service handed to a user who cannot run the binary, or one
# with no token, then crash-loops while the installer prints "Agent is set up."
# Poll the unit, and show its log when it is not actually up.
agent_verify_service() {
    [ "$INSTALL_SERVICE" -eq 1 ] || return 0
    [ "$OS" = "linux" ] || return 0
    command -v systemctl >/dev/null 2>&1 || return 0

    # --user when pinned, or auto-detected from a non-root caller. Root's auto
    # scope is system-wide.
    if [ "$SERVICE_SCOPE" = "--system" ]; then
        SCOPE_FLAG=""
    elif [ "$SERVICE_SCOPE" = "--user" ] || [ "$(id -u)" -ne 0 ]; then
        SCOPE_FLAG="--user"
    else
        SCOPE_FLAG=""
    fi

    TRIES=0
    while [ "$TRIES" -lt 10 ]; do
        # shellcheck disable=SC2086  # SCOPE_FLAG may be empty
        if [ "$(systemctl $SCOPE_FLAG is-active hle-agent 2>/dev/null)" = "active" ]; then
            return 0
        fi
        sleep 1
        TRIES=$((TRIES + 1))
    done

    error "hle-agent is not running after install. Recent log:"
    # shellcheck disable=SC2086  # SCOPE_FLAG may be empty
    journalctl $SCOPE_FLAG -u hle-agent -n 20 --no-pager 2>&1 | while IFS= read -r line; do
        error "$line"
    done
    return 1
}

setup_agent() {
    if ! command -v hle >/dev/null 2>&1; then
        error "hle is not on PATH yet — cannot set up the agent."
        error "Restart your shell, then run: hle agent enroll && hle daemon install agent"
        exit 1
    fi

    if ! agent_enroll; then
        error "Agent enrollment failed. The client is installed; you can retry with:"
        error "  hle agent enroll"
        error "  hle daemon install agent"
        exit 1
    fi

    # Confirm a token actually landed before installing anything that depends
    # on one. A service started without a token does not fail — it respawns
    # forever, logging "No agent token" while `service ... status` reports a
    # healthy pid, so the install looks successful and the agent never
    # connects. Better to stop here and say so.
    if ! agent_is_enrolled; then
        error "Enrollment reported success but no agent token is readable."
        error "Not installing the service: it would restart forever without one."
        error "Retry with:  hle agent enroll"
        exit 1
    fi
    success "Agent enrolled."

    agent_install_service || exit 1
    agent_verify_service || exit 1

    success "Agent is set up."
    info "Check on it with: hle daemon status agent"
}

# --- Main ---

main() {
    if [ -n "$VERSION" ] && ! version_ge "$VERSION" "$MIN_VERSION"; then
        error "hle-client $VERSION is older than the minimum supported ${MIN_VERSION}."
        error "Install ${MIN_VERSION} or a newer release."
        exit 1
    fi
    OS=$(detect_os)
    info "Detected OS: $OS"

    if [ "$REINSTALL" -eq 0 ] && have_working_hle && hle_can_self_update; then
        if upgrade_in_place; then
            if [ "$AGENT" -eq 1 ]; then
                setup_agent
            fi
            exit 0
        fi
        warn "Upgrading in place failed. Rebuilding from scratch instead."
    fi

    if [ "$OS" = "freebsd" ]; then
        PYTHON=$(find_python) || {
            error "Python ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}+ is required but not found."
            echo ""
            echo "    pkg install $FREEBSD_PKGS"
            echo ""
            echo "  If that package does not exist on this system, find one that does:"
            echo ""
            echo "    pkg search '^python3'"
            echo ""
            exit 1
        }
        info "Found Python: $PYTHON ($($PYTHON --version 2>&1))"
        # pipx and uv are rarely packaged here; the venv path needs nothing but
        # the interpreter, and every dependency is pure Python.
        install_with_venv "$PYTHON"
    else
        PYTHON=$(find_python) || {
            error "Python ${MIN_PYTHON_MAJOR}.${MIN_PYTHON_MINOR}+ is required but not found."
            error "Install Python from https://python.org or via your package manager."
            exit 1
        }
        info "Found Python: $PYTHON ($($PYTHON --version 2>&1))"

        # Try install methods in order of preference
        if command -v pipx >/dev/null 2>&1; then
            install_with_pipx
        elif command -v uv >/dev/null 2>&1; then
            install_with_uv
        else
            install_with_venv "$PYTHON"
        fi
    fi

    # Verify installation
    if command -v hle >/dev/null 2>&1; then
        success "HLE client installed successfully!"
        info "Version: $(hle --version)"
        # csh/tcsh cache the executables on PATH and keep reporting a new one
        # as missing until told to look again. pfSense and OPNsense both give
        # root tcsh, so this is the common case on a firewall.
        case "$(basename "${SHELL:-}" 2>/dev/null)" in
            csh|tcsh) info "In this shell, run 'rehash' first so it finds hle." ;;
        esac
    else
        success "HLE client installed. Restart your shell or run:"
        info "  export PATH=\"\$HOME/.local/bin:\$PATH\""
        if [ "$AGENT" -eq 1 ]; then
            warn "Then finish agent setup with:"
            warn "  hle agent enroll && hle daemon install agent"
        fi
        exit 0
    fi

    # A from-scratch build replaces the client underneath any service already
    # installed here, which keeps starting the old path until something
    # rewrites it. Nothing did, and the result was an agent that had been
    # "running" for weeks against a client that no longer existed.
    refresh_existing_services

    if [ "$AGENT" -eq 1 ]; then
        setup_agent
    else
        info "Run 'hle tunnel create web http://localhost:8080' to expose one service,"
        info "or re-run this installer with --agent to manage many from the dashboard."
    fi
}

main
