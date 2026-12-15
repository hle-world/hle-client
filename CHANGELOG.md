# Changelog

## v2612.6 — 2026-12-15

<!-- TODO: Fill in release notes before merging -->

## Unreleased

### Added

- Opt-in live stats for local supervisors: set `HLE_AGENT_STATS_SOCKET` to a
  path and `hle agent run` serves `GET /stats` on that private Unix socket
  (mode 0600). It returns version, connection state, requests, 5xx responses,
  bytes in and out, and active WebSocket and Firepuncher streams. Counters live
  in memory only; nothing is written to disk or sent anywhere. The Home
  Assistant add-on uses it for its live activity panel (#319).

### Fixed

- Home Assistant add-on discovery no longer labels non-HTTP add-on ports as
  `http://` (Terminal & SSH's 22, Mosquitto's 1883): a `network` port known not
  to be web is reported as `tcp://` with `app_protocol="tcp"`, so the dashboard
  offers a firepuncher forward instead of a broken HTTP tunnel (#318).

## v2612.5 — 2026-12-14

### Fixed

- `hle fp` no longer drops busy forwards (such as VNC) on a too-short
  keepalive, keeps quiet sessions open past the relay's one-hour idle limit,
  and no longer prints a traceback when a local connection arrives just as the
  relay connection drops.

## v2612.4 — 2026-12-10

### Fixed

- Home Assistant add-on discovery found nothing on real installs: it listed
  add-ons through a Supervisor call the add-on is not allowed to make.

## v2612.3 — 2026-12-10

### Added

- Discovery: an agent running as the Home Assistant add-on now reports Home
  Assistant and its started add-ons in the dashboard's Discovered tab, so they
  can be exposed with one click (#309).

## v2612.2 — 2026-12-10

### Fixed

- macOS: re-running the same `hle daemon install` no longer rewrites or reloads
  an unchanged launchd agent, so macOS stops showing the "hle can run in the
  background" notice on every re-run. A changed argument still reloads the job;
  pass `--restart` to force a restart when the file is unchanged.
- Fix SSH and other server-speaks-first connections through `hle fp`
  intermittently failing with a banner exchange error (#306).
- macOS: a system service that runs as a normal user (`sudo hle daemon install`,
  or `--run-as`) now starts. Its log files in `/var/log` are created for that
  user; before, launchd could not open them and the job exited with code 78.

## v2612.1 — 2026-12-04

### Fixed

- Installer: `curl … | sudo sh -s -- --agent` now installs a working agent
  service (it ran as the sudo user against root's install and token, and never
  started); the installer verifies the service is active before reporting
  success (#300).
- `hle daemon install` refuses to write a system service for a user who cannot
  execute the `hle` binary, instead of installing one that crash-loops.

### Added

- `AgentClient` accepts `extra_capabilities` so an embedder can advertise
  additional hello capabilities without replacing hle-client's internal
  classes (hle-client#292).
- The relay can tune a tunnel's streaming settings (read size, flush delay,
  memory budgets); nothing changes unless the relay opts in (#295).
- `hle expose` reaches a relay on the same machine over plain `ws://` when the
  server URL is an `http://` loopback URL (#296).

## v2611.4 — 2026-11-18

### Fixed

- Streamed responses that arrive slowly (Server-Sent Events, long polls) are
  forwarded as data arrives instead of waiting for 256 KiB.

### Added

- Agent protocol 1.6: declared endpoints can carry allowed visitor IP ranges.
- Agent protocol 1.7: a declared endpoint's ack can flag that the dashboard
  currently controls it.

## v2611.3 — 2026-11-13

### Fixed

- `sudo hle daemon install agent --system` no longer writes a service that
  crash-loops: the service runs as the user who ran sudo, and now also reads
  that user's agent token instead of root's (#280).
- The installer's `--agent --system` now runs `sudo` itself as a normal user,
  instead of failing and suggesting a `sudo hle …` command sudo cannot find.
- `hle auth login` and agent enrollment fail with a clear error naming the path
  when the config directory is not writable, instead of reporting success
  (#278).
- `hle-tui` plugin versions are bumped and published with each release.

### Added

- `HLE_CONFIG_DIR` sets where HLE keeps its config and credentials;
  `XDG_CONFIG_HOME` is honoured too. An existing `~/.config/hle` keeps being
  used, so nobody is logged out by upgrading.

## v2611.2 — 2026-11-11

### Fixed

- Server-Sent Events (live-update) streams through a tunnel are no longer cut
  after 30 seconds of silence: a `text/event-stream` response has no read
  timeout between events. Other responses keep the timeout between reads, and
  response headers must still arrive within it (hle-client#275).
- When the local service fails after its response has started, the stream now
  ends with an error instead of a second `HTTP_RESPONSE_START`, which the relay
  had to abort as a protocol error. An unexpected client failure mid-stream also
  ends the stream instead of leaving the relay to time out (hle-client#275).

## v2611.1 — 2026-11-02

### Added

- Protocol 1.7: large HTTP request bodies (uploads) are streamed from the relay
  to the local service with credit-based flow control, instead of being
  buffered whole first. A cancelled upload now drops the upstream connection
  (hle-client#269).
- `HLE_SERVER_URL` (or `server_url` in `config.toml`) points the client at an
  HLE server other than `https://hle.world`. `--relay-host` / `--relay-port`
  still win (hle-client#267).

### Changed

- Old CLI spellings (hidden aliases, pre-v2609.5 commands and flag forms) now
  print a one-line deprecation notice naming the replacement. Set
  `HLE_NO_DEPRECATION_WARNINGS=1` to silence it; generated service units set
  it already (hle-client#271).
- Installer: `--version` older than 2610.13 is refused, and the agent token is
  always passed to `hle agent enroll --stdin`, never on the command line
  (hle-client#271, hle-client#272).

### Removed

- Code that only served relays the hosted relay no longer runs: the buffered
  HTTP response path, unused protocol message types, `AgentWelcome.api_key`,
  and old-relay fallbacks (hle-client#271).

## v2610.19 — 2026-10-25

### Changed

- Docker agents can be updated remotely once the image runs the agent from a
  versioned layout on `/data` (needs a matching hle-docker image). Agents now
  exit with code 75 after swapping versions so a supervisor can restart them
  (hle-client#259).

### Added

- `ApiClient`'s per-tunnel settings methods (access rules, PIN, share links,
  basic auth, auth mode) accept a keyword-only `zone=`. A label held on two
  zones by the same account needs it: without it the relay answers 409 and
  asks the caller to pick. Omitting it behaves as before (hle-client#263).

### CI

- Main pushes are no longer re-tested; Security Scan runs nightly plus one
  light job per PR; the PR test matrix is trimmed (hle-client#262).

## v2610.18 — 2026-10-23

### Fixed

- Apps behind the Kubernetes operator or k8s agent targets that redirect to
  themselves (Plex's `/web`, for example) now load through the tunnel. Those
  tunnels dial a pinned ClusterIP and present the Service's name as Host, but
  registered the IP with the relay. The relay only rewrites an upstream's own
  redirects when the host matches, so the browser was sent to an in-cluster
  name it can't reach. The client now registers the presented URL; what it
  dials is unchanged (hle-client#256).

### Changed

- CI fails if tracked files mention private repositories, the maintainer's
  LAN or session URLs (`scripts/check-public-hygiene.sh`). The out-of-date
  `SECURITY_AUDIT.md` (v1.15.0) was removed; `SECURITY.md` stays
  (hle-client#254).

## v2610.17 — 2026-10-22

### Fixed

- Large downloads through a tunnel finish for slow viewers. The client
  re-streams a decoded body, so it drops `Content-Length`. Without it, the
  relay's range paging (hle v2610.39) never engaged, and a big file such as
  an Audiobookshelf book was cut off at the relay's per-stream cap. The
  client now passes the upstream length to the relay as
  `x-hle-content-length` when the body is not content-encoded. The relay
  uses it to page any file type and never shows it to the viewer
  (hle-client#251). Relays from v2610.43 on already page common binary
  downloads without it.

## v2610.16 — 2026-10-22

### Security

- PyPI releases carry provenance again. Since 1.5.0 the package was uploaded
  with an API token, which PyPI cannot attest, so PyPI showed "Loss of
  provenance". Uploads now use Trusted Publishing with PEP 740 attestations,
  and the release fails if PyPI shows no provenance for the new files
  (hle-client#248). Earlier releases were checked: each matches a GitHub
  release, and the 2610.15 wheel is file-for-file identical to a build from
  its tag. No client code changed in this release.

## v2610.15 — 2026-10-22

### Fixed

- The installer (`get.hle.world`, `--agent`) no longer claims a machine is
  already enrolled when it has no agent token. It used `hle agent status`'s
  exit code, which is 0 either way, so it skipped the token prompt and the
  service then failed with "No agent token". It now reads the output, so an
  interactive install asks for the token again (hle-client#245).
- pfSense: `service hle_agent start` refused with "Cannot 'start' hle_agent …
  use 'onestart'" on boxes where `/etc/rc.conf.local` is not read. The enable
  flag is now also written to `/etc/rc.conf.d/hle_agent` (removed on
  uninstall), and the service install falls back to `onestart` if `start`
  still refuses (hle-client#245).

## v2610.14 — 2026-10-22

### Changed

- `hle auth login` takes any credential from the dashboard and works out
  which kind it is: `hle auth login <key>`, or run it bare and paste. An account
  key is saved for your account; an agent token enrols this machine. The
  separate agent-token option is gone from `--help` (`--agent-token` still
  works as a hidden alias, and so does `--api-key`). The client asks the relay
  (`GET /api/auth/credential`, relay v2610.40 or later); if the relay is older
  or unreachable it falls back to the key prefix, so a legacy `hlea_` token
  still enrols as an agent (hle-client#241).

### Fixed

- `hle fp ... python3 script.py` no longer crashes a-Shell on iPad/iPhone.
  a-Shell runs commands inside its own process, so starting a second Python
  interpreter from `hle` segfaulted. On iOS, `hle fp` now refuses a Python
  command with exit code 126 and explains how to run the forward and the
  program in two windows (hle-client#242).

## v2610.13 — 2026-10-20

Everything here is backward compatible: existing installs, existing service
files and scripts that pass credentials the old way keep working.

### Security

- A new `sudo hle daemon install` runs the system service as the user who ran
  `sudo` instead of root, so the service no longer executes from that user's
  writable install tree as root. `--run-as` still wins. A new install that
  would still run as root (for example `--run-as root`) from a tree a
  non-root user can write is refused, with a hint to use `--run-as <user>` or a
  root-owned copy. `daemon refresh`, self-updates and remote installs leave an
  existing service as it was installed (they log a warning for a root service
  in a writable tree); reinstall the daemon to move it to the new default.
- `hle agent enroll --stdin` reads the agent token from stdin, keeping it out
  of the process list and shell history. The installer now takes the token from
  `HLE_AGENT_TOKEN` (with `--agent`) and pipes it to `hle agent enroll
  --stdin`; `--token` still works but is visible to other local users via `ps`.
  Older clients without `--stdin` fall back to the argument form.
- The installer's "Verifying package integrity" step only compared version
  strings; it is now called "Checking installed version".
- CI: a pinned Semgrep job (`p/python`, `p/security-audit`, `p/owasp-top-ten`)
  scans `src/hle_client` (hle-client#238).

## v2610.12 — 2026-10-19

Security hardening release. Everything is backward compatible with existing
installs and current relays; no configuration changes are required.

### Security

- A `--service` URL with credentials (`http://user:pass@host`) no longer sends
  them to the relay. The client keeps them for upstream Basic auth, as before,
  and registers the URL without them. `hle expose` warns when the URL carries
  credentials and no longer echoes them.
- `hle daemon install --upstream-basic-auth` writes the credential to an
  owner-only file the service reads at start, not to the service manager's
  visible environment. Existing installs keep working; reinstall the daemon to
  move its credential into the file.
- Agent remote updates: a move to an older release is refused unless the update
  request asks for a rollback or `HLE_ALLOW_DOWNGRADE=true` is set (and
  `HLE_ALLOW_DOWNGRADE=false` always refuses). `HLE_REMOTE_UPDATE=off` disables
  remote updates on a host. A wheel digest, from the request or from a local
  `HLE_UPDATE_MANIFEST`, is verified before install when one is given.
- Forwarded paths can no longer climb out of the service's base path with dot
  segments, and webhook tunnels reject encoded dot and slash tricks. Other
  encoded characters pass through unchanged.
- Secrets are redacted from the agent log tail, diagnostics, WebSocket close
  reasons and logged WebSocket URLs.
- Relay-supplied text is stripped of terminal control characters and printed
  literally, not as rich markup.
- Relay discovery only accepts known relay hosts, the configured relay host and
  hosts under `relay.hle.world`, on the relay tunnel path.
- The agent control channel is plain `ws://` only for exactly `localhost`,
  `127.0.0.1` and `::1`.
- Config and credential files are written owner-only through a temporary file;
  an existing loose file is rewritten to 0600 and stays readable.
- Firepuncher's default allowlist no longer includes link-local ranges, and the
  cloud metadata endpoints are refused unless
  `HLE_FIREPUNCHER_ALLOW_METADATA=true` is set on the agent host.
- CI: pull requests from forks run on GitHub-hosted runners, not the
  self-hosted pool.

## v2610.11 — 2026-10-18

### Fixed

- Streaming throughput regression in 2610.10. The default upstream chunk size
  drops from 64 KiB to 256 KiB, because each chunk is one frame with a fixed cost
  on both ends. Measured through a real tunnel, one stream went from about 21 to
  about 66 Mbit/s, back above 2610.9's speed. Memory stays bounded by the byte
  budget (100 parallel downloads: 173 MB). `HLE_HTTP_CHUNK_SIZE` still overrides
  it.

## v2610.10 — 2026-10-18

### Changed

- Memory stays bounded however many downloads run at once. Streamed HTTP
  responses now draw from a process-wide byte budget (8 MiB by default,
  `HLE_CHUNK_BUDGET_BYTES`) and read the upstream in 64 KiB chunks (was 512 KiB,
  `HLE_HTTP_CHUNK_SIZE`). A stream over budget waits instead of failing, and
  there is no cap on connections. Each tunnel can hold at most half the budget,
  so one busy tunnel never starves the others in the same process. Before, a
  client opening ~60 parallel downloads could grow memory without bound and get
  a memory-limited process (such as the Kubernetes operator) OOM-killed, which
  dropped every tunnel it served. In a benchmark, 100 parallel downloads went
  from 346 MB to 76 MB of extra memory at the same throughput.
- `hle firepuncher` is the canonical name again (it was renamed to `hle forward`
  in #151). `hle fp` is a visible short alias, shown beside the command in
  `--help`, and `hle forward` keeps working as a hidden alias, so existing daemon
  units keep running. Neither prints a deprecation note. Newly generated units
  exec `hle firepuncher …`, and `hle daemon refresh` rewrites old `fp`/`forward`
  units to it. `hle daemon install firepuncher` is the canonical kind;
  `hle daemon install forward` is a hidden alias there too. Protocol and message
  names (`fp_*`, firepuncher internals) are unchanged.

### Fixed

- The agent stops its tunnel endpoints cleanly when a stop signal arrives while it
  is waiting to reconnect to the relay, instead of leaving them to close with 1011
  during shutdown and drop in-flight browser WebSockets abruptly.
- pfSense: an agent installed before the boot hook (2610.6) now repairs itself
  instead of staying down after a reboot. `hle update`, an installer re-run,
  `hle daemon refresh` and the agent's own startup all re-write the
  `/usr/local/etc/rc.d/<svc>.sh` hook and move the enable flag to
  `rc.conf.local`; `hle daemon status` and `hle daemon list` warn when a service
  has no hook. The rc.d script also refuses to start and logs one line when its
  venv interpreter is missing, instead of respawning forever.

## v2610.9 — 2026-10-11

### Fixed

- Kubernetes operator: an agent-mode pod now advertises handover, so a rolling upgrade or `kubectl rollout restart` hands the tunnels to the new pod instead of wedging with 'token already in use'.

## v2610.8 — 2026-10-11

### Added

- `hle agent enroll --name NAME` enrolls this machine using the account key you're
  logged in with: no dashboard trip. The agent gets its own tunnel-scoped key. The
  installer accepts `--agent --name NAME` too. Needs HLE server v2610.17 or newer.

## v2610.7 — 2026-10-10

### Fixed

- `hle update` and re-running the installer now restart the agent onto the new
  version. Before, the service file was rewritten but an already-running agent
  kept running the previous release until the next reboot, and service fixes in
  a new release only applied after a second `hle daemon refresh`.
- The update is carried out by the client you are updating *from*, so this fix
  takes effect from your next update onwards. Updating from 2610.6 or older,
  finish with `hle daemon restart --all` (and on pfSense, `hle daemon refresh
  --agent` once, which adds the boot hook from 2610.6).

## v2610.6 — 2026-10-10

### Fixed

- pfSense: the agent now starts again after a reboot. pfSense only runs
  `rc.d/*.sh` scripts at boot, so the agent's service was never started.
  Existing installs pick the fix up with `hle update`.

## v2610.5 — 2026-10-10

### Fixed

- An agent installed over SSH as a normal user keeps running after you log
  out. Without sudo the agent is a per-user systemd service, and Linux stops
  those at logout unless "lingering" is on, so the tunnel went dark (502) the
  moment the install session closed. Installing the service now turns
  lingering on when that needs no password. Otherwise it shows a clear warning
  with the one command to run (`sudo loginctl enable-linger <user>`), and
  `hle daemon status` says when lingering is off.

## v2610.4 — 2026-10-09

### Fixed

- The one-line installer works on a fresh Debian or Ubuntu server. These
  systems ship Python without `ensurepip` (it lives in `python3.X-venv`), so
  the install used to stop halfway with Python's "ensurepip is not available"
  error. The installer now installs that package itself when it runs as root
  or with passwordless sudo, refreshing the package lists first if needed.
  Otherwise it stops before changing anything and prints the one command to
  run: `sudo apt install python3.12-venv` (or your Python version).

## v2610.3 — 2026-10-08

### Fixed

- `hle agent enroll` now says where the token was actually saved. It used to
  name `~/.config/hle/agent.toml` even when `HLE_AGENT_CONFIG` put it
  somewhere else.
- The installer's messages use the current command spellings:
  `hle daemon install agent`, `hle daemon status agent` and
  `hle tunnel create`. They used to show the hidden older forms
  (`hle service install --agent`, `hle expose --service`).

### Changed

- The agent-credential format is shared with the relay through `hle_common`
  (`hle_common.credentials`). The client and server now check the same
  definition, so a server-side change to the key format can't silently break
  `hle agent enroll` again. There is no behaviour change.

### Internal

- docs-guard: a check that every HLE repo runs in CI. It catches retired
  claims in the docs (old token prefixes, dashboard paths, CLI spellings) and
  code changes that land without the docs that describe them. It lives in
  `.github/actions/docs-guard/`.

## v2610.2 — 2026-10-08

### Fixed

- **Agents created in the dashboard can enrol again.** Since server
  v2609.2, the New Agent dialog hands out an ordinary `hle_` key scoped to
  tunnels, and tells you to run `hle agent enroll <key>`. The client still
  demanded the old `hlea_` prefix and refused it with *"Invalid agent token.
  Expected one starting with 'hlea_'"*. `hle agent enroll`,
  `hle auth login --agent-token` and the installer
  (`get.hle.world --agent --token`) now accept `hle_` keys. Existing `hlea_`
  tokens keep working, and nobody needs to re-enrol.
- A pasted token's leading and trailing whitespace is ignored. The error for
  a malformed token now points to **Connections → Agents → New** in the
  dashboard.

## v2610.1 — 2026-10-02

### Added

- **Large messages through the tunnel.** Any message over 1 MiB is now split
  into 256 KiB fragments and rejoined on the other side, in both directions,
  on tunnels and agents. WebSocket messages and HTTP bodies are no longer
  capped at 4 MB per message. The limit is now 64 MiB, and a relay may set a
  lower one. Big Home Assistant registries and similar no longer drop the
  connection. This only takes effect when the relay supports it; older relays
  see exactly the same traffic as before. Tunnel protocol 1.6, agent
  protocol 1.5.
- **Zero-drop agent updates.** A remote update now starts the new agent
  alongside the old one and switches over only once it is healthy. If the
  new version doesn't come up, the old one keeps running and the update
  rolls back.
- **Kubernetes agents** (used by the hle-operator Helm chart):
  - **Target guard.** Endpoints may only target in-cluster Services. The
    Kubernetes API, cloud metadata and node addresses are always refused.
    Raw URLs need `HLE_ALLOW_RAW_URLS=true`.
  - **Firepuncher** is off on Kubernetes unless `HLE_FIREPUNCHER_ENABLED=true`.
  - **Readiness probe.** `hle agent status --ready` passes only while the
    agent is connected.
  - **Namespace exclusions.** `HLE_DISCOVERY_EXCLUDE_NAMESPACES` hides
    namespaces from discovery and refuses them as targets.
  - **Discovery** now reports port names, app protocols and ready-endpoint
    counts.
- **Agent logs in the dashboard.** The agent answers log requests from the
  relay with lines from its own in-memory log, with credentials redacted. It
  never reads files or other processes.
- **Operator hooks** on `AgentClient` for declaring endpoints from the
  cluster: `send_declared_endpoints`, `spec_resolver`, `endpoint_statuses`
  and `HLE_HANDOVER_GROUP`.
- The package now ships `py.typed`.

### Fixed

- **Reconnect backoff** resets only after a session has stayed up for a
  while, so a flapping connection no longer reconnects in a tight loop.
- **The API client** reuses one HTTP session across requests.
- **`install.sh`** no longer overwrites a Homebrew-owned `hle` symlink.
- **The TUI** shows canonical verbs in its equivalent commands and honours
  the root `--api-key`.
- **`hle update`** gives clear guidance for Docker, Home Assistant add-on,
  Kubernetes and development installs.

## v2609.10 — 2026-09-25

### Added

- **`--events jsonl` on tunnel/webhook/agent commands** for supervisors.
  Outputs one JSON object per line on stdout (human output goes to stderr).
  Events include `connected`, `registered`, `disconnected`, `notice`, `error`
  and `fatal`, with timestamp, source (tunnel/agent), label, code and message.
  Schema in `docs/events.md`.

### Changed

- **One verb set across every noun: `list / get / create / set / delete`.** All
  old spellings (`add`, `remove`, `status`, etc.) still work but are hidden
  from help, silent and no longer suggested. Daemon commands now accept
  positional names like `hle daemon status agent` instead of `--label agent`.
  `agent enroll` → `auth login --agent-token`.
- **New CLI tree with canonical commands visible, old spellings hidden.**
  `tunnel set LABEL --auth MODE` replaces the old `--auth-mode`. `tunnel
  access create|delete` replace `add|remove`. `tunnel pin/basic-auth get|delete`
  replace `status|remove`. `tunnel share delete` replaces `revoke`. `daemon
  delete` replaces `uninstall`.
- **Daemon units emit the new grammar when refreshed.** `hle daemon refresh`
  rewrites systemd/launchd/rc.d units to use `tunnel create` instead of
  `expose` and `forward` instead of `fp`. Old units still work; refresh
  updates them automatically.

## v2609.9 — 2026-09-25

### Added

- **The agent can update itself when the relay asks.** Stage A: the agent
  installs a new version into a versioned layout, flips one symlink, and
  restarts through its service manager. The new process proves itself within
  a timeout or the old version rolls back automatically. Supported on
  installer venvs, pipx and uv; Homebrew, Docker, k8s and the HA addon use
  their usual update paths. `hle update` uses the same staged mechanism.
- **`--response-timeout SECONDS` on every tunnel command.** Set how long the
  relay waits for your service to respond (1–1200 seconds; relay default 30).
- **`--upstream-basic-auth` can now be daemonised.** When stored in a daemon
  unit, it lives in the environment (not argv) with the unit file mode 0600
  for safety.
- **hle-tui: tunnel detail pane.** Enter opens a right-hand pane with the
  public URL, state and gate; edit access rules, PIN, basic-auth and
  share-links in place; tail daemon logs; view agent details. Every
  destructive action asks first. The status bar shows the equivalent
  `hle` command.

### Changed

- **One tunnel option set shared by expose, tunnel create and daemon install.**
  Help text is now consistent across all four (using expose's wording). The
  CLI tree was regenerated; options now appear in TunnelSpec field order.
- **Dashboard-managed agent endpoints accept every tunnel option** (protocol 1.3).
  Endpoints with specs the agent cannot map are reported as disconnected with
  the reason, not silently dropped.
- **Agent units now use `Restart=always`** so systemd keeps them running.
- **Fresh installs use a versioned layout** under `~/.local/share/hle` with
  a `current` symlink (existing installs migrate on their first relay update).

### Fixed

- **`daemon refresh` moves `--upstream-basic-auth` out of argv** into the
  environment for units created before this release.
- **An endpoint the agent cannot start** is now reported as disconnected with
  the reason, instead of vanishing from status.
- **Ctrl-C during a rollback** no longer aborts it.

## v2609.8 — 2026-09-25

### Added

- **The agent reports how it's installed and what it's running on.** The
  hello sent to the relay now includes install method (venv, pipx, uv,
  brew, pip, or Docker), platform, Python version, and service manager
  (systemd, launchd, or none detected). This is groundwork for a future
  remote-update flow — the relay can't yet ask an agent to update itself,
  but it can now tell which agents would even be able to.
- **A clean way for the relay to hand an agent off to its successor.**
  A new close code lets the relay tell a running agent "stop, a
  replacement has taken over" without treating it as an error and without
  the agent reconnecting and taking the tunnel back.

### Changed

- **One consistent set of exit codes across every command:** `1` for a
  general error, `2` for bad usage, `3` for an auth problem, `4` for
  "not found", `5` when the relay can't be reached. Errors now always go
  to stderr instead of sometimes mixing into stdout, and `-o json` reports
  an error as a single JSON object instead of partial output.
- **Root-level `--api-key` now works on every command that talks to the
  server.** Several commands — tunnel access, basic-auth, PIN, share
  management, and `agent list` — were quietly ignoring it and falling
  back to the config file or environment variable instead.
- **`--no-input` now actually prevents every prompt**, including ones that
  previously slipped through and asked for confirmation anyway; declining
  a confirmation now consistently exits with `Aborted.` and status code 1.
- **`agent status` no longer exits with an error just because no token is
  set** — it exits cleanly and reports the absence instead.
- **The 401 message is now the same everywhere:** `Invalid or missing API
  key.` A transport failure now names the underlying error, e.g. `Could
  not reach the relay server (ConnectError: ...)`, instead of a generic
  "could not connect" message.
- **`hle-tui` now requires `hle-client` 2609.8 or newer**, and shows the
  real public URL for tunnels on a custom zone instead of always
  assuming `hle.world`.
- Internally, the CLI, `hle status`, and the TUI now share one service
  layer for tunnels, access rules, auth, agents, and daemons — the same
  operation is implemented once, so a field can only be wrong in one
  place. No user-visible behavior changes from this beyond the fixes
  and consistency work described above.

### Fixed

- **`hle status` and the TUI dashboard can no longer disagree about
  whether an agent is online.** Both now read the same status field from
  the same underlying data.

## v2609.7 — 2026-09-24

### Fixed

- **`hle status` no longer reports a live agent as offline.** The status
  check was comparing against the wrong field, so a fully connected agent
  could show up dead on the dashboard with no way to tell it apart from one
  that actually was.

- **Hyphenated tunnel and agent labels resolve again.** Anything named with
  a hyphen — a common shape for hostnames — silently failed to match, so
  commands that took a label as an argument acted as if it didn't exist.

- **`hle update` no longer corrupts a Homebrew install.** Updating a
  Homebrew-managed install through the client's own updater wrote into the
  keg in a way `brew` doesn't expect, leaving it broken until reinstalled
  from scratch. `hle update` now detects an externally managed system
  Python and refuses instead of guessing, pointing at `brew upgrade
  hle-client` for that case.

- **Shutdown closes tunnels instead of dropping them.** Stopping the client
  with SIGTERM or SIGINT now sends a proper WebSocket close frame before
  exiting, so the relay sees a clean disconnect rather than a broken
  connection it has to time out.

- **A dropped control connection no longer takes running tunnels down with
  it.** The control channel and the tunnels it manages were tied together
  more tightly than they needed to be — losing the former used to stop the
  latter even though the data path was still fine. Tunnels now keep running
  through a control-connection drop and reattach when it comes back.

### Changed

- **`tunnel webhook` and `tunnel preflight` show up in `hle tunnel
  --help`.** Both commands worked before this release; they just weren't
  listed, so finding them meant already knowing they existed.

- **Daemon scope handling fixed on macOS**, including `daemon refresh`,
  which was building service definitions against the wrong scope on that
  platform.

- **README rewritten in the current command grammar.** It still described
  the pre-`noun verb` command shapes retired in v2609.5; every example now
  matches what `--help` actually shows.

## v2609.6 — 2026-09-11

Upgrading an installed agent is now a supported operation. It was not, and on
a firewall that was expensive.

### Fixed

- **Upgrading no longer breaks the thing it upgrades.** The documented way to
  update was to re-run the install script. That script builds from scratch: it
  deletes the virtual environment and recreates it, which pulls the files out
  from under a running agent, and it leaves the service file describing the
  install it replaced. The agent kept serving traffic from deleted files until
  the next restart, then failed to come back and wrote nothing to its log. The
  only visible sign was a dashboard reporting it offline on a version that was
  no longer installed.

  The installer now hands off to `hle update`, which upgrades in place,
  rebuilds the service and restarts it. `--reinstall` forces the old
  from-scratch build for the cases that want it.

- **`--agent` no longer asks an enrolled machine for a token.** Re-running the
  installer to pick up a new version prompted for an enrollment token, which
  is shown exactly once at creation and cannot be produced again. Answering it
  with a fresh token abandons the agent identity the dashboard knows.

- **A failed start is reported as one.** On FreeBSD, `service … start` exits 0
  as soon as `daemon(8)` has forked, whether or not the process it supervises
  can run at all. An install that could never work reported success and a
  healthy pid. Installs now check the service is still up a moment later and
  print the tail of its log when it is not.

- **Restarting an agent cannot lock you out of the machine.** On a firewall the
  agent usually carries the tunnel the operator is connected through, so
  stopping it drops their session — and a restart running in that session dies
  between the stop and the start, leaving the agent down and the box
  unreachable. rc.d restarts now run detached.

### Added

- **`hle daemon refresh`** rebuilds a service file against the installed client
  and starts it. Restarting only re-runs whatever the file already says; when
  an upgrade has moved the client, that is the problem rather than the fix.

  To make this exact, generated units, plists and rc scripts now record the
  arguments they were built from in a one-line comment. Services installed by
  an earlier version have no such record, so they fall back to a plain restart
  and say so — reinstall them once to get the rest.

- **`hle version`**, which was a usage error in a CLI whose whole claim is that
  every command is a word you can guess. `--version` still works.

## v2609.5 — 2026-09-08

The CLI has one grammar now: **`hle <noun> <verb>`**. Every old spelling still
works, so nothing you have written needs changing today.

### Changed

- **One shape, instead of four.** The top level mixed bare verbs (`expose`,
  `webhook`, `preflight`), an abbreviation (`fp`), noun-verb (`agent list`),
  and a noun that named the wrong thing — `config` meant *tunnels*, while the
  client's actual config is what `auth login` writes. There was no rule to
  learn, so every command had to be looked up.

  ```
  hle tunnel create ha http://localhost:8123
  hle tunnel list | get ha | delete ha
  hle forward rpi 22 --port 9922
  hle daemon install tunnel|agent|forward
  hle status
  ```

  `config` → `tunnel`, `service` → `daemon` (it meant three unrelated things,
  two of them in `hle service install --service http://…`), `fp` → `forward`.
  Old names are hidden from `--help` and print one line to stderr naming the
  replacement — they are in unit files, scripts and years of support answers,
  and they keep working.

- **Arguments instead of required flags.** `hle tunnel create ha <url>` and
  `hle forward rpi 22`. A flag you must always pass is an argument wearing a
  costume; `--service X --label ha` was the longest way to say two words.
  `--service`, `--label`, `--agent` and `--to` are all still accepted.

- **`daemon install` is three commands.** It carried twenty flags across three
  mutually exclusive modes, with help text that had to prefix options with
  "fp mode:". Each mode now shows only what applies to it. The flag form still
  dispatches.

- **`hle auth login --agent-token`** saves an enrollment token, so there is one
  place to put a credential whichever kind you were handed. `auth status` now
  reports both, rather than the first one it finds.

- **rich is optional.** It buys appearance, not function, and the client has to
  fit on a pfSense or OpenWrt box. `pip install hle-client` no longer pulls it
  in; output degrades to plain text. `pip install hle-client[pretty]` restores
  colour and tables, and is what you want anywhere a human reads the output.

### Added

- **`hle status`** — what this machine is set up to do, on one screen:
  credentials, installed services, published tunnels, agents. The data existed,
  spread across four commands a new user has no reason to know about.
- **`hle tunnel delete`** — creating without deleting was the gap people hit
  first. Requires the tunnel to be disconnected, since deleting its record
  takes the access rules with it.
- **`hle daemon logs`** — a service manager reports "active (running)" for an
  agent that has no token, exits immediately and is restarted forever. Seeing
  why meant knowing journalctl's flags, or where launchd had been told to write.
- **`hle completion bash|zsh|fish`** — Click could always generate this; it was
  never exposed.
- **`-o json`** on the commands that read a resource, so scripting does not
  depend on parsing tables. Global flags are declared once at the root and work
  wherever you type them.
- **`NO_COLOR`, `--no-color`, and TTY detection**, none of which existed —
  piping output wrote escape codes into the file.
- **Plugins.** A `hle_client.plugins` entry point can add commands. The first
  is **`hle-tui`**: `pip install hle-tui` and `hle tui` appears — an
  interactive dashboard for tunnels, agents and services. The core never
  imports textual, so a constrained device carries none of it. A plugin that
  fails to import is skipped rather than taking the CLI down, and one that
  tries to shadow a built-in is refused.

### Fixed

- **`hle tunnel create <url>` with no label** failed with "Missing argument
  URL" — Click fills an optional argument before a required one. Both forms
  work now.
- **`hle stop <label>` never existed**, and the Docker docs told people to run
  it. It has not been added: the relay's close for a user-initiated disconnect
  is deliberately non-fatal, so the client reconnects a second later — the
  command would report success and change nothing. Stopping a tunnel means
  stopping the process serving it.
- **httpx narrated every HTTP request at INFO**, so `hle status` opened with
  two lines of log before saying anything you asked for.
- A machine enrolled before scoped credentials, carrying an `hlea_` token in
  `HLE_API_KEY`, is read correctly instead of looking like it has none.

## v2609.4 — 2026-09-07

### Fixed

- **An upgrade could restart the wrong copy of a service and call it done.**
  `hle update` restarted a system unit, was told `Access denied`, quietly
  retried in the per-user scope, and reported the result of *that*:

  ```
  Failed to restart hle-agent.service: Access denied
    restarted hle-agent.service
  ```

  On a machine carrying the same unit in both scopes — the duplicate
  `hle service install` now refuses to create — this restarted the per-user
  copy onto the new version while the system unit actually serving traffic
  stayed on the old one. The upgrade then said it had finished.

  A restart now happens in the scope the service was found in and does not
  cross into the other. Every line names its scope, because
  "hle-agent.service: restarted" cannot say which of two identically-named
  units it means.

- **`hle service list` could not show a duplicate**, which is a problem for the
  command people are sent to in order to find one — the install guard added in
  v2609.2 says, in as many words, to run it on each machine. It listed a single
  scope, defaulting to system, so a per-user unit beside a system one of the
  same name simply did not appear. Both scopes are listed now, with `--user`
  and `--system` to narrow, and a unit present in both is called out by name.
  Nothing else on the machine says so: systemd treats the two as unrelated and
  both report healthy.

- **A denied restart suggested a command that cannot work.** `sudo hle service
  restart --all` answers `sudo: hle: command not found`, because `hle` lives in
  `~/.local/bin` and sudo's `secure_path` drops it. The message now names
  `sudo systemctl restart <unit>`, and says nothing about sudo when the unit is
  per-user or you are already root.

- **`hle agent list` and `hle fp` ignored `HLE_API_KEY`** despite both
  promising "API key (else env/config)" in their own help. Only `expose` and
  `config` ever declared it. So a host whose key arrives from a systemd
  `EnvironmentFile` — which is how the installer sets one up — could export it,
  run either command, and be told there was no API key. It also made `hle fp`
  unusable anywhere a key comes from the environment: CI, a container, a unit.

- **A machine enrolled the old way looked like it had no credential.** Agents
  now enrol with a scoped `hle_` API key, so there is one credential shape;
  earlier enrolments left an `hlea_` agent token in `HLE_API_KEY`, which is
  what the unit file sets and what the relay still accepts for registering
  tunnels. The tunnel therefore ran fine while everything reading
  `HLE_AGENT_TOKEN` — the variable an agent token now belongs in — saw nothing
  there at all.

  A legacy token found in `HLE_API_KEY` is read as an agent token too, with a
  one-line note on stderr saying so. `HLE_API_KEY` is left exactly as it was:
  the relay accepts it there, and clearing it would break the installs this is
  meant to help.

### Changed

- **A rejected credential now explains itself in the relay's words.** On a 401
  the client prints the reason the relay gave rather than a message composed
  locally. The relay knows which credential arrived: an agent enrollment token
  is a real, working credential of the wrong kind, and "API key rejected, run
  hle auth login" is advice that cannot help — as one host found, where the
  tunnel had been running for weeks on exactly that token.

  Keeping the reasoning on the relay means an installation from months ago gets
  the better answer the moment the relay is deployed, rather than every client
  carrying its own copy of the rules to drift from.

## v2609.3 — 2026-09-07

### Changed

- **Firepuncher now reaches your homelab by default, not just the agent's own
  box.** The default allowlist was loopback only, which answered the wrong
  question: an agent exists to reach a network, and this allowed exactly the
  one machine it happened to run on. Meanwhile `hle expose --service
  https://192.168.100.200:8006` — same agent, same LAN, same credential — has
  never been restricted at all. There is no threat model in which one of those
  is safe and the other is not; if anything the tunnel is the more exposed,
  since it publishes a host on the open internet while a forward binds to
  loopback on your own machine.

  Fixed private ranges were the obvious replacement and are wrong in both
  directions: they admit any Docker bridge while refusing Tailscale, whose
  CGNAT range is not private, and refusing a homelab on native IPv6, whose
  addresses are globally routable by design.

  So the default is now the networks the agent is *actually* attached to,
  read from its own interface and route tables — LAN, Docker, Kubernetes, any
  VPN, whatever is really there, updating itself as those come and go. Nothing
  is probed: hop counts are filtered on most homelab gear, forgeable, and cost
  latency on a decision the route table already answers exactly.

  Public addresses stay excluded, so an agent still cannot be used as a
  general-purpose outbound proxy. Reaching one is a rule away.

  Agents older than this release keep working — they receive static private
  ranges alongside the new marker, which is already broader than the loopback
  they have today. The relay must also be new enough to send it; until then
  the static ranges apply.

### Fixed

- **`hle fp` told you to run a command it already knew would fail.** It
  received the agent's allowlist, printed it, and then ignored it —
  announcing the forward and suggesting `ssh -p 9923 ...` for a target that
  allowlist excluded. The refusal only arrived when ssh actually connected,
  as `Connection closed by 127.0.0.1 port 9923`, pointing at nothing:

  ```
  Forwarding 127.0.0.1:9923 → rpi trikala → 192.168.1.101:22
  Agent allows: localhost:*
  Try: ssh -p 9923 <user>@127.0.0.1
  Refused: 192.168.1.101:22 is not allowed. Allowed: localhost:*
  ```

  It now checks before offering anything, and says what to do:

  ```
  Refused: the agent does not allow 192.168.1.101:22.
  It allows: localhost:*
  Add a rule for this target on the agent's Firepuncher settings in the dashboard.
  ```

  Where it cannot judge — a marker only the agent can expand, or a name only
  the agent resolves — it stays quiet and lets the agent decide. A wrong
  refusal here would block a forward that would have worked, and the agent is
  the authority either way. The agent's own refusal now names the networks it
  resolved rather than the raw marker.

### Added

- **Several forwards from one command.** `--to` and `--port` repeat and pair
  in order; ports you leave out are derived, and two targets wanting the same
  local port is refused with the fix in the message.

  ```bash
  hle fp --agent rpi --to 22 --to nas:445 --to 192.168.1.50:5432
  ```

- **Run a command with the forwards up, and tear them down when it exits.**

  ```bash
  hle fp --agent rpi --to 22 -- ssh -p '{port}' me@127.0.0.1
  hle fp --agent rpi --to 22 --to 5432 -- ./backup.sh
  ```

  `{port}` is the first forward's local port and `{port1}`, `{port2}`, ... are
  each one's, so a derived port needn't be guessed; the same values arrive as
  `HLE_FP_PORT` and `HLE_FP_PORT_1`, `HLE_FP_PORT_2`, ... for scripts. The
  exit status is the command's, so it composes in a pipeline or a CI job.

## v2609.2 — 2026-09-07

### Fixed

- **`hle service install` refused a second, unrelated agent.** The guard added
  in v2609.1 rejected any install whose unit name already existed in the other
  systemd scope. That is the right answer for one agent installed twice, and
  the wrong one for two *different* agents on one machine — one per OS user for
  logical separation, or a spare picked up while learning how this works. Both
  are reasonable, and neither is distinguishable from the fault by a filename.

  The enrollment token decides now, and the unit already records where to find
  it. Two units are refused only when they provably share an identity: the same
  token, or the same token file read by the same user. Anything else installs,
  with a note saying the other unit is there and that `--name` keeps the two
  distinguishable.

  Erring toward allowing is deliberate. A false refusal blocks a working setup
  outright and leaves you arguing with your own tooling, while a duplicate that
  slips through is still caught where it can actually be seen — the relay has
  both connections in front of it. Often certainty isn't available anyway: a
  per-user install has no business reading root's token file.

### Added

- **Clients now say which process they are.** A registration described what the
  client wanted but never who was asking, so the relay could not tell one
  client reconnecting from two clients sharing a credential — both arrive as a
  request for the same label. `instance_id` (per process, never persisted, so a
  restart is not mistaken for a duplicate) and `hostname` (shown only back to
  the account's owner) now travel with tunnel registrations and agent hellos.

  The relay uses them to refuse the second of two agents on one token instead
  of letting the pair take every tunnel off each other, and to name the machine
  holding it. Both fields are optional and unknown fields were already ignored,
  so old clients and old relays keep working in every combination.

- **Close codes are now shared vocabulary**, in `hle_common.close_codes`, with
  whether a code may be retried defined alongside it. They were literals on
  both sides, which is how a code meaning "stop" came to be retried: the number
  said one thing where it was sent and another where it was read.

  Two are new. `4010` is sent to a connection turned away because a healthy
  instance already holds its identity — the opposite end from `4009`, and fatal
  for the same reason: if either side retries, the two trade the identity
  forever. `4029` says a client is registering far faster than any healthy one
  needs to and is deliberately *not* fatal — the usual cause is a supervisor
  restarting something, and giving up would turn a restart loop into an outage.

- **The agent stops when the relay says to stop.** A fatal close now ends the
  agent rather than starting the argument again a second later: endpoints are
  torn down, the reason is printed with the machine to go and look at, and it
  exits non-zero — an agent that exits 0 under `Restart=always` just comes back.

## v2609.1 — 2026-09-07

### Fixed

- **The reconnect backoff never started over.** `delay` was set once before the
  reconnect loop and only ever doubled, so it carried every failure a process
  had ever seen. A tunnel up for weeks that had ridden out six unrelated blips
  then waited the full 60-second cap to come back from a routine relay deploy —
  the longer a tunnel had been reliable, the worse it recovered. It now resets
  after any session that got as far as `TUNNEL_ACK`, which is the rule the
  agent's own control loop already used; the two loops finally agree.

- **A tunnel that lost its label kept fighting for it.** When two copies of the
  same label run under one account — a second `hle` left running, or an agent
  and a hand-started tunnel — the relay hands the label to whichever registered
  most recently. Until now nothing told the loser: it held a socket it believed
  was working, received no requests, reported healthy, and never reconnected.

  The relay now closes that socket with code `4009`, and this release treats
  4009 as fatal rather than retrying it. Retrying is what makes it dangerous:
  reconnecting takes the label straight back from whoever just claimed it, and
  two clients end up trading the tunnel between them about once a second — a
  reconnect storm that reads like a network fault and is really a duplicate
  instance. Instead the client stops and says which one to go and find:

  ```
  Tunnel 'workstation-ssh' was taken over by another connection using the same account.
  Another copy of hle (or an hle agent) is running this same label — stop the
  duplicate, or give this one a different --label.
  ```

  Both fixes came out of diagnosing a tunnel that re-registered every 1.4
  seconds for hours. The constant cadence was itself the clue: exponential
  backoff would have shown 1s, 2s, 4s, so a metronomic 1.4s proved a fresh
  connection each cycle rather than one loop backing off.

- **`hle service install` would happily install a second copy of a service that
  was already running.** It wrote its unit and started it without ever looking
  at the other systemd scope, so a `--user` install did not notice a
  system-wide unit of the same name, and a system install did not notice a
  per-user one. Afterwards nothing on the host looked wrong: two units, both
  enabled, both active, neither aware of the other.

  That is what produced the storm above. One host carried
  `/etc/systemd/system/hle-agent.service` from August and
  `~/.config/systemd/user/hle-agent.service` added in September; both agents
  read the same enrollment token, registered the same endpoints, and took the
  tunnel off each other roughly once a second for a day, burning 67 minutes of
  CPU each.

  Installing now stops with the path of the existing unit and the uninstall
  command for the scope it is in. Reinstalling within the same scope is
  unchanged — that is an upgrade, not a duplicate.

  This catches the case on one machine. Preventing it across *different*
  machines needs the relay to tell one agent from another, which is coming
  next.

## v2608.6 — 2026-08-10

### Fixed

- **A failed relay discovery said nothing at all.** On every connection the
  client asks the relay where to connect, and falls back to the default relay
  when that fails. The failure was logged at `debug`, so the fallback was
  completely silent: the tunnel connects, everything looks healthy, and
  discovery has simply stopped working with no symptom to notice.

  Agent-managed tunnels were being turned away here on *every single reconnect*,
  because an agent's token is a credential for carrying traffic that the REST
  API did not accept. No client ever mentioned it. It came to light only from
  the relay's side, as a cluster of rejections in a server error report.

  Discovery failures now log at `warning` with the status code, and say the
  tunnel still works so the message can be read calmly rather than as an
  outage. A 404 stays quiet — that means the relay is older than the endpoint,
  which is expected rather than broken, and warning about it would only teach
  you to ignore the warning that matters.

  The matching relay-side fix shipped in server v2608.23, so the specific
  rejection this exposed is already gone.

## v2608.5 — 2026-08-05

### Fixed

- **Docker discovery offered addresses the agent could not reach.** Every
  discovered container was reported as `http://<container-name>:<port>`, and that
  name only resolves through Docker's embedded DNS at `127.0.0.11` — which exists
  inside a container attached to the same user-defined network. An agent
  installed on the host, via pipx or a venv or on pfSense, has no such resolver,
  so the address was NXDOMAIN and exposing a discovered container produced a
  tunnel to nothing.

  A published container was no better: the port helper sorted published ports
  first but returned the *container-side* number, so `0.0.0.0:32768->8096/tcp`
  still came out as `http://name:8096` — the one address that would have worked
  from the host was found and then discarded.

  Addressing is not a property of the container; it depends on where the agent
  runs. Each container now produces a ladder of candidates — the published host
  port, the container's own bridge address, then the alias or name — and the
  first one that answers a TCP connect is what gets reported. Whether the agent
  is itself containerised decides only the order; the probe decides the answer.

  Containers nothing can reach are still reported, labelled
  `hle.discovery.reachable=false`, rather than dropped — "unreachable from here"
  and "discovery found nothing" are very different problems to debug. The chosen
  rung is recorded in `hle.discovery.address_source`.

- **`hle update` reported success after upgrading nothing.**

  ```
  Latest on PyPI: 2608.4
  $ pipx upgrade hle-client
  hle-client is already at latest version 2608.3
  Updated to 2608.3.
  ```

  `pipx upgrade` and `uv tool upgrade` exit 0 when they decide no upgrade is due,
  and the exit code was the only thing checked — so a green "Updated to 2608.3."
  printed directly under "Latest on PyPI: 2608.4", followed by an offer to
  restart services onto code that had not been replaced.

  The no-op itself was a race rather than a bug, and it will recur every release:
  the version check reads PyPI's JSON API, which updates the moment a release is
  cut, while pipx resolves through the simple index, which trails it. Run
  `hle update` in that window and pip caches the older index page for ten
  minutes.

  So the installed version is now verified against the one requested. A mismatch
  is retried once with the version pinned — `pipx install --force pkg==X` names
  the version outright and cannot no-op — and if it still hasn't moved, that is
  an error naming the cause, the command to force it, and a non-zero exit.
  "Updated to unknown." is gone too: an unreadable version no longer reports
  success.

- **`hle service restart` hid the flag you wanted.** A bare invocation answered
  "--label is required (or pass --agent for the agent service)" and stopped
  there, sending people to look up a label when `--all` was what they needed
  after an upgrade. It now names `--all`, and both this and `uninstall`/`status`
  point at `hle service list`.

## v2608.4 — 2026-08-05

### Fixed

- **`hle` is now on the path on pfSense and OPNsense.** The installer wrote
  `~/.local/bin` into a shell startup file, which pfSense's `tcsh` root login
  never read — so `hle: Command not found.` immediately after an install that
  reported success. When running as root the installer now also symlinks
  `/usr/local/bin/hle`, which is on the default path for every shell on the
  system and survives changing shells. An existing non-symlink at that path is
  left alone rather than clobbered. The startup-file edit remains as the
  fallback for non-root installs, with `--no-modify-path` to skip it.

### Added

- **`hle update` offers to restart what it just made stale.** Upgrading replaces
  the code on disk, not the process already running it: the service kept serving
  the previous release while `hle --version` reported the new one, and nothing
  looked wrong. `update` now lists the installed services and offers to restart
  them, defaulting to yes. Declining prints the command to do it later; a
  restart that fails exits non-zero and says the old version is still serving,
  rather than reporting a successful upgrade.

- **`hle service restart [--all]`**, so restarting doesn't mean knowing the
  platform's own service manager and the generated unit's name.

## v2608.3 — 2026-08-05

### Fixed

- **The agent service now finds its enrollment token.** On FreeBSD and pfSense
  the generated rc.d script set no `HOME`, so the running agent looked for its
  token somewhere other than where enrollment wrote it and failed with
  `No agent token` on every restart — while the file sat on disk. Reported by a
  user on pfSense 26.03, whose service had been restarting every few seconds
  since installation.

  Rather than only setting `HOME`, the token file is now resolved at install
  time — while still running as whoever enrolled — and passed to the service by
  absolute path in `HLE_AGENT_CONFIG`. rc.d, systemd and launchd all carry it.
  Enrollment and the service can run under different environments, so any path
  derived from `HOME` could disagree between them; an explicit path cannot.

- **Nothing reports success over a broken agent any more.** Three separate
  things had to agree the failure above was fine for it to stay invisible:
  `hle agent status` exited 0 with no token, `hle service status --agent`
  reported a healthy pid for a process in a crash loop, and the installer
  installed a service after enrollment had silently failed. All three now say
  what is actually true, and the installer refuses to install a service that
  would restart forever.

- **The PATH prompt named the wrong file on the platform it was written for.**
  It offered to write `~/.profile` on a tcsh box, where that file is never
  read: answering yes would have reported success and changed nothing.
  `$SHELL` is the login shell from `/etc/passwd`, and pfSense's `admin` account
  has `/etc/rc.initial` — its console menu — which execs tcsh without updating
  it. The shell is now taken from the parent process when `$SHELL` isn't a
  shell we recognise.

### Changed

- **`~/.local/bin` is added to PATH without asking**, since every published
  instruction says to run `hle` and the prompt defaulted to No — which made the
  broken answer the likely one. Pass `--no-modify-path` to opt out. Declining
  now prints the exact line for your shell, in its own syntax, and the full
  path to the binary.

## v2608.2 — 2026-08-04

### Changed

- **The client no longer depends on `pydantic`, so it installs without a
  compiler.** `pydantic-core` is compiled Rust and publishes no FreeBSD wheel,
  so `pip install hle-client` tried to build it from source. On a pfSense box
  that meant downloading a Rust toolchain onto a firewall:

  ```
  Collecting pydantic-core==2.46.4
    Downloading pydantic_core-2.46.4.tar.gz (471 kB)
        Unsupported platform: 311
        Rust not found, installing into a temporary directory
  ```

  The remaining four dependencies — `click`, `rich`, `httpx`, `websockets` —
  are pure Python and install there without complaint. This one library was the
  entire reason the agent could not run on pfSense, or on anything else with a
  stock interpreter and no build tools.

  The shared protocol models are now stdlib dataclasses over a small
  serialisation base (`hle_common.wire`). Outside `TunnelRegistration` they were
  plain data containers with no validators, used only for JSON in and out. The
  method names are unchanged, so this is invisible to callers.

  **The wire format is byte-for-byte identical.** A baseline captured while the
  models were still pydantic is asserted against on every test run, covering all
  39 message types: same JSON, same round-trip, same tolerance of unknown fields
  from a newer peer. Old clients and old servers are unaffected.

  `TunnelRegistration` keeps all four of its validators, including the
  `service_label` normalisation. The two `Literal` fields that cross the wire
  keep their checks, since dataclasses ignore `Literal`.

  Two deliberate differences: constructing a model with an unknown keyword now
  raises instead of silently dropping it, and a missing required argument raises
  `TypeError` rather than `ValueError` — parsing from the wire still raises
  `ValueError`.

  On FreeBSD, `pkg install python311` is now the only prerequisite.

## v2608.1 — 2026-08-04

### Added

- **The agent runs as a service on FreeBSD, pfSense and OPNsense.**
  `hle service install --agent` previously knew only systemd and launchd, so on
  a FreeBSD-based firewall the agent had to be started by hand and did not
  survive a reboot. It now generates an rc.d script, enabled through `sysrc`
  and supervised by `daemon(8)`, which restarts it if it exits — the same
  behaviour the systemd unit has. `uninstall`, `status` and `list` work there
  too. rc.d has no per-user services, so `--user` is rejected with an
  explanation rather than failing later on a permission error.
- **The installer handles FreeBSD.** `pydantic` has no FreeBSD wheel on PyPI,
  so a plain `pip install` would try to build Rust on the firewall. On FreeBSD
  the dependencies now come from `pkg` as prebuilt packages, the venv is
  created with `--system-site-packages` to see them, and pip installs the
  client with `--no-deps` — pure Python only, no compiler. Missing packages are
  reported up front with the exact `pkg install` line.

  See the [pfSense guide](https://hle.world/docs/integrations/pfsense/).

### Fixed

- **The release script no longer corrupts shell redirects.** Its version bump
  matched the `2` in `$($PYTHON --version 2>&1)` and rewrote it to
  `--version 2607.8>&1`, which `install.sh` had been shipping since an earlier
  release. The pattern is now anchored to a full CalVer, and the mangled line
  is repaired.

## v2607.8 — 2026-07-25

### Fixed

- **`hle fp` recovers quickly when the agent is briefly offline.** Waiting for
  an agent shared the backoff counter that unreachable-relay retries grow, so
  after a relay deploy it was already at 8s and kept doubling toward 30s — the
  forward stayed dead for up to half a minute after the agent was back.

  Those two situations aren't alike. If the relay answered "that agent isn't
  connected", the network is demonstrably fine and only the agent is missing —
  usually for a few seconds while it reconnects. That now polls on its own
  schedule (2s, capped at 5s), and reaching the relay clears any stale
  connection backoff.

- **Status lines no longer repeat.** The same line every couple of seconds with
  no countdown read like a fault rather than a retry working as intended:

  ```
  Agent 'rpi trikala' is not connected right now. — retrying...
  Agent 'rpi trikala' is not connected right now. — retrying...
  ```

  Each message is printed once and repeated only when the situation changes.
  Recovery is announced with `Reconnected. Forward is live again.`

## v2607.7 — 2026-07-25

### Added

- **`hle agent list`** — shows your agents and whether they're online:

  ```console
  $ hle agent list
                            Agents
  ┏━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━┓
  ┃ Name     ┃ Status  ┃ Endpoints ┃ Version ┃ Last seen ┃
  ┡━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━┩
  │ trikala  │ online  │         2 │ 2607.7  │ 4s ago    │
  │ nas      │ offline │         1 │ 2607.5  │ 3h ago    │
  └──────────┴─────────┴───────────┴─────────┴───────────┘
  ```

  There was previously no way to see this from the CLI — `hle agent status`
  only inspects the local machine — so finding the name that `hle fp --agent`
  expects meant opening the dashboard. `--json` for scripting.

  It authenticates with your API key rather than the agent token, since it's an
  account-level question. Needs hle-server 2607.12, which is what made
  `/api/agents` reachable with a key at all.

### Fixed

- **The agent's reconnect backoff never reset.** It only reset when a session
  ended cleanly, but a relay restart ends it with an exception, so a session
  that had been healthy for 19 minutes still inherited the delay from an
  earlier unrelated blip:

  ```
  18:46:25  lost -> retry in 1.0s
  18:46:29  502  -> retry in 4.0s
  18:46:34  Agent registered           # healthy for 19 minutes
  19:05:55  lost -> retry in 8.0s      # should have been 1.0s
  ```

  The delay only ever grew over a process's lifetime, so a long-running agent
  drifted toward the 60s ceiling and every routine relay deploy cost up to a
  minute of downtime for no reason. It now resets after any session that got as
  far as registering.

## v2607.6 — 2026-07-25

### Fixed

- **`hle fp` survives losing the relay.** It connected once with no recovery, so
  a relay restart — which sends `1012 service restart`, and happens on every
  deploy — crashed the command with a raw `ConnectionClosedError` traceback and
  the forward was gone.

  It now reconnects with backoff (1s, capped at 30s), the way the agent already
  did. The asymmetry was the actual defect.

  The listener stays bound across reconnects, so the local port doesn't
  disappear: `ssh rpi` works again as soon as the relay returns, without
  restarting anything. That matters most for forwards installed via
  `hle service install --fp`, where the port is expected to simply be there.

  Streams open at the moment of disconnect are closed — the far end is gone and
  they can't be recovered, so existing SSH sessions break either way — but new
  connections work immediately.

  Connections arriving during an outage are refused straight away instead of
  hanging until the dial timeout for a relay we already know is absent.

  Close codes are classified: `4001`/`4003` mean the credential or request was
  rejected, so retrying only repeats it and the command exits with a clear
  message. Restarts, network loss, and a briefly-offline agent are all retried.

  No failure path prints a traceback any more.

## v2607.5 — 2026-07-25

### Added

- **Firepuncher (`hle fp`)** — forward a TCP port that only a remote agent can
  reach to a local port, with no inbound port anywhere:

  ```bash
  hle fp --agent rpi --to 22 --port 9922
  ```

  Then point your SSH client at `localhost:9922`. One session multiplexes many
  connections, so `scp`, `rsync`, and SSH's own forwarding work too.

  Both ends authenticate over WSS and there is never a public TCP port.
  Authorization is enforced twice: the relay proves you own the agent, and the
  agent independently checks the target against an allowlist — so a leaked API
  key can't turn an agent into a pivot into the network behind it. The allowlist
  defaults to loopback only, and an empty rule list denies everything.

- **`hle service install --fp`** — install a forward as a systemd unit or
  launchd job, so a remote port is simply always available locally:

  ```bash
  hle service install --fp --agent-name rpi --to 22 --port 9922
  ```

- **Service discovery** — an agent on a Kubernetes cluster or Docker host
  reports what's running there, so you can expose it from the dashboard instead
  of copying URLs by hand. `hle agent services` lists the same inventory
  locally. Providers self-detect; an agent on a plain VM reports nothing.

  Both providers are read-only and add no dependencies — they use httpx rather
  than the Docker SDK or the Kubernetes client.

### Security

- The Kubernetes discovery provider never skips TLS verification. An earlier
  draft fell back to an unverified connection when the cluster CA was missing,
  which would have sent the ServiceAccount bearer token to an unverified
  endpoint. It now fails closed.

### Fixed

- Agent protocol 1.1: `forward_rules` in `welcome` / `state_sync`, so changing
  what an agent may forward to takes effect within seconds without a restart.

## v2607.4 — 2026-07-25

### Added
- **`hle service install --agent`** — install the dashboard-managed agent as a
  background service, so every endpoint you declare in the dashboard survives
  reboots. Unit is `hle-agent.service` (systemd) / `world.hle.agent` (launchd),
  with `Restart=always`.
  - `hle service uninstall --agent` and `hle service status --agent` target it
    without needing to remember the label.
  - The enrollment token is read at runtime from `~/.config/hle/agent.toml` or
    `HLE_AGENT_TOKEN` — never written into the service file.
- **Service scope auto-detection** — with neither `--user` nor `--system`, root
  installs a system service and a normal user installs a per-user one (with a
  `loginctl enable-linger` hint). Both flags remain available to force it.
- **Installer agent flags** — `--agent`, `--token`, `--no-service`, `--user`,
  `--system`, and `--help`. `--agent` installs the client, enrolls the machine,
  and installs the service in one command; without `--token` it prompts on the
  terminal.

### Fixed
- Installer prompts read from `/dev/tty` instead of stdin. When the installer is
  piped from the network, stdin is the script itself, so the "add ~/.local/bin to
  PATH?" prompt consumed script text rather than the user's answer.

### Changed
- Internal: `service_cmd` now builds `run_args` (was `expose_args`) and takes
  `description` / `restart`, so single-tunnel and agent modes share the systemd
  and launchd backends. No change to existing `hle expose` or
  `hle service install` behaviour.

## v2607.3 — 2026-07-17

### Added
- **`hle update`** — self-upgrade regardless of install method. Detects pipx /
  uv tool / installer venv / pip and runs the right upgrade. `--check` reports
  current vs. latest without changing anything; `--version X` pins a version.
- **`hle service`** — install and manage a background service for a tunnel so
  it survives reboots and restarts on failure, without hand-writing unit files.
  - **Linux** → systemd unit (system or `--user`).
  - **macOS** → launchd plist (LaunchDaemons or `--user` LaunchAgents).
  - Windows is unsupported (use Task Scheduler / NSSM); the command exits with
    a clear message and no side effects.
  - The API key is read at runtime from config/`HLE_API_KEY` — never written
    into the service file.

### Fixed
- **Tunnel flapping under load / streaming** (`1011 keepalive ping timeout`):
  relaxed the control-WebSocket keepalive (`ping_interval=30`, `ping_timeout=120`)
  so a large or continuous tunnel body (e.g. a live video stream) no longer
  starves the ping/pong and severs the tunnel. Pairs with a matching relay-side
  change (needs a relay running the corresponding server release).
- **Reconnect handshake**: a keepalive `PING` arriving before `TUNNEL_ACK`
  (common right after a reconnect) no longer aborts registration — the client
  now responds `PONG` and keeps waiting for the ACK.
- **Log noise**: a `WS_FRAME` arriving just after a local WebSocket failed to
  open or was closed (the browser's queued frames racing teardown) now logs at
  debug instead of `WARNING: WS_FRAME for unknown stream_id=...`.

## v2607.2 — 2026-07-17

### Fixed
- **Proxmox VM/CT consoles (and other WebSocket upstreams) over a tunnel**: a
  service URL with a trailing slash (`--service https://host:8006/`) produced a
  doubled slash in the upstream WebSocket URL (`wss://host:8006//api2/...`),
  which strict upstreams reject — Proxmox's vncwebsocket answers HTTP 500. The
  WS URL is now built without the doubled slash. HTTP was unaffected.

### Added — debug telemetry
When the relay enables debug capture for a tunnel (admin panel), the client now
pushes structured diagnostics back so failures are visible from the dashboard
without reading the client's local log:
- Failed upstream WebSocket connects report the sanitized upstream URL (query
  string / tickets stripped) and upstream HTTP status.
- `service.check` — on enable, the client probes its local service (reachable /
  status / scheme / TLS / redirect).
- `http.upstream_error` — synthetic upstream 502/504s (connect refused /
  timeout / SSL) are surfaced with the exception class.
- `log.line` — the client's own WARNING+ log lines stream to the relay,
  redacted (API keys / tickets / tokens / Authorization) and rate-limited.

All diagnostics are best-effort, gated on the relay opting in, and never touch
the data plane. Requires a relay running v2607.4+ to surface them.

## v2607.1 — 2026-07-16

### Fixed
- **Scheme-less service URLs** (`hle expose --service localhost:9998`) registered the
  tunnel successfully but failed every forwarded request with
  `UnsupportedProtocol` — visitors saw "Bad Gateway: unexpected error" while the
  tunnel looked healthy. Service URLs without a scheme are now normalized to
  `http://` across all entry points (expose, forward, agent endpoints).
- The catch-all 502 response now names the exception class
  (`Bad Gateway: unexpected error (UnsupportedProtocol)`) so unknown failure
  modes are diagnosable from the relay side.
- `install.sh`: repaired a `2>&1` redirect clobbered by an earlier version bump.

## v2606.1 — 2026-06-04

### Added
- **`hle agent`** — run one agent that hosts many tunnels, managed from the dashboard.
  - `hle agent enroll <token>` — save an agent enrollment token (created in the dashboard).
  - `hle agent run` — connect to the server, fetch the desired endpoints, and reconcile a
    pool of tunnels live (add/remove/change endpoints from the dashboard with no restart).
  - `hle agent status` / `hle agent logout`.
  - Shared agent control protocol in `hle_common.agent_protocol`.
- `TunnelConfig.zone` — publish a tunnel under a custom zone (not just the base domain).

Requires a server with the agent control plane enabled (`HLE_AGENTS_ENABLED`).

## v2605.5 — 2026-05-14

- **WebSocket subprotocol negotiation** (`PROTOCOL_VERSION` 1.4 → 1.5): forward `Sec-WebSocket-Protocol` end-to-end so upstreams that require subprotocol negotiation (ttyd, mqtt, graphql-ws, etc.) work through a tunnel. Previously the client stripped the header as if it were hop-by-hop, causing browsers to close the WS with code 1006. New `WS_ACCEPT` message carries the upstream-selected subprotocol back to the relay so it can echo it in the 101 response.
- Requires server protocol 1.5 to take effect; older relays ignore the new message and fall back to no-subprotocol acceptance (no regression for WS flows that don't negotiate one).

## v2604.4 — 2026-04-26

- **Server notices on the CLI** (`PROTOCOL_VERSION` 1.2 → 1.3): the relay can now push informational messages to a connected client, rendered inline with the rest of the `hle expose` output. Wording is server-controlled so new notices do not require a client release. First use case: dashboard "auto-protect" toggles surface immediately on the CLI.
- **`hle config` command group** for declarative tunnel configuration:
  - `hle config show <label>` — full status (auth mode, access rules, PIN, basic-auth, live state) in one call.
  - `hle config auth-mode <label> --set sso|none` — change the SSO gate. Webhook tunnels are always public and rejected.
  - `hle config access <label> --replace [provider:]email ...` — declarative reconcile: rules in the dashboard but not in the flags are removed. Unlike `hle expose --allow`, which only adds.
- **Install docs reordered**: curl one-liner (`curl -fsSL https://get.hle.world | sh`) is now the primary path, followed by `pipx install hle-client` and `brew install hle-world/tap/hle-client`.
- **Fix:** stray `2604.2` version literal in `install.sh`'s `--version 2>&1` invocation, leftover from a previous `sed` pass.

## v2604.2 — 2026-04-16

- **Required `--label` flag**: Both `hle expose` and `hle webhook` now require `--label`. Labels are the stable identity for tunnels — the server uses them to persist subdomain mappings across reconnections.
- **Required `service_label` in protocol**: `TunnelRegistration.service_label` is now a required field. The validator raises on empty or all-invalid-character labels.

## v2604.1 — 2026-04-09

First CalVer release. Switches from SemVer to Calendar Versioning (YYMM.RELEASE).

- **Fix multi-value response headers**: Preserve multiple `Set-Cookie` headers through the tunnel proxy. Previously only the last cookie survived, breaking session persistence for services like Home Assistant.
- **CalVer migration**: Release tooling now validates YYMM.RELEASE format instead of SemVer.

## v1.19.0 — 2026-03-16

Branding: rename "Home Lab Everywhere" to "HomeLab Everywhere" across all user-facing text.

- **Branding consistency:** Standardise on "HomeLab Everywhere" (one word) in all CLI output, package metadata, README, and email templates

## v1.18.0 — 2026-03-12

Enterprise custom domain support preparation.

- **Fix subdomain extraction:** Use the `subdomain` field from the server's `TunnelRegistrationResponse` instead of parsing it from the public URL. The old approach assumed `*.hle.world` URL structure and would break for enterprise custom domain tunnels (e.g. `app.acme.com`).

## v1.17.0 — 2026-03-07

Webhook forwarding support — expose webhook endpoints through HLE tunnels without authentication.

- **`hle webhook` command:** New CLI command with `--path` and `--forward-to` options for forwarding webhooks to local services
- **Path filtering:** Client-side path prefix enforcement with segment boundary checks and `posixpath.normpath` to prevent traversal attacks
- **No-auth mode:** Webhook tunnels bypass authentication, designed for external services (GitHub, Stripe, etc.) that can't provide credentials
- **Validation:** Rejects empty, root, traversal, and oversized (>255 char) webhook paths at both model and CLI level

## v1.16.0 — 2026-03-07

Security hardening, custom zone support, and operator integration.

- **Security audit remediation:** 4MB WebSocket message limit, hardened CI pipelines (pip-audit fix, TruffleHog pinning), removed obsolete protocol test fixtures
- **Custom zones:** Enterprise delegated subdomain support — tunnels can register under custom DNS zones (e.g. `app.example.com`) with zone config persistence in `config.toml`
- **Managed tunnels:** `managed_by` field on `TunnelRegistration` for operator-managed tunnels (locks dashboard edits when set)
- **Operator notifications:** `notify-operator.yml` workflow dispatches to `hle-operator` on new client releases

## v1.15.0 — 2026-03-07

Auto-sanitize service labels and add HTTP_REQUEST_CANCEL protocol support.

- **Label auto-sanitization:** Invalid characters in `--label` (underscores, uppercase, spaces) are now auto-corrected instead of rejected with a validation error
- **HTTP_REQUEST_CANCEL:** Client now handles server cancel messages for orphaned chunked streams — stops streaming when the browser disconnects mid-request
- **Protocol v1.2:** New `HTTP_REQUEST_CANCEL` message type added (backward compatible — old servers simply don't send it)

## v1.14.0 — 2026-03-06

Speed test upload parity and chunk size tracking.

- **Upload speed test:** Added `chunk_size_bytes` to `SpeedTestData` for accurate upload throughput measurement

## v1.13.1 — 2026-03-04

Fix tunnel limit/auth error UX and CI reliability.

- **Fatal tunnel errors:** Tunnel limit (4003) and invalid API key (4001) now show a clear error message and exit immediately instead of retrying forever
- **CI secret fixes:** Workflow files referenced non-existent `HLE_PAT` secret — reverted to actual per-workflow secret names (`RELEASE_TOKEN`, `HOMEBREW_TAP_TOKEN`, `HA_ADDON_DISPATCH_TOKEN`, `HLE_DOCKER_DISPATCH_TOKEN`)
- **Pre-commit hook:** Added `scripts/pre-commit` (ruff check + format) to catch lint errors before they reach CI
- **Lint fix:** `raise SystemExit(1) from None` for ruff B904 compliance

## v1.13.0 — 2026-03-03

Documentation cross-check and missing CLI flags.

- **Docs:** Added missing `--verify-ssl`, `--forward-host` flags and `hle auth login/status/logout` commands to website docs
- **README:** Added `--verify-ssl`, `--upstream-basic-auth`, `--forward-host`, `hle basic-auth`, and `--label` for share create

## v1.12.0 — 2026-03-02

Relay discovery handshake — prepare for future multi-server support.

- **Relay discovery:** Client now calls `GET /api/v1/connect` before establishing the WebSocket tunnel. The server can return the optimal relay URL based on geolocation, latency, load balancing, or per-user policy. Falls back gracefully to `hle.world` when the endpoint is unavailable.
- **New shared model:** `RelayDiscoveryResponse` in `hle_common` with `relay_url`, `relay_region`, `ttl`, `fallback_urls`, and `metadata` fields. Only `relay_url` is required.
- **Type safety:** Fixed all 43 pre-existing mypy errors across `api.py`, `tunnel.py`, and `cli.py` — proper dict type parameters, updated websockets v16 types, corrected function signatures.

## v1.11.0 — 2026-03-01

Sticky Host header auto-detection — detect once, apply for the session.

- **Sticky detection:** Instead of retrying with/without Host on every 502 response, detect the correct behavior on the first request and lock it in for the entire session. Zero retry overhead after the first request.
- Logs which mode was selected at INFO level: `"Forwarding browser Host header resolved 502 — locked in for this session"` or `"Host header stripping confirmed working"`

<details>
<summary>Technical details</summary>

- `proxy.py`: `_detected_forward_host: bool | None` on `LocalProxy` — `None` = undetermined, `True` = forward Host, `False` = strip Host
- `_should_forward_host` property checks `--forward-host` flag first, then sticky detection, then defaults to strip
- `_build_forwarded_headers()` accepts `include_host: bool | None` override for the retry path
- First non-502 response locks in "strip Host"; first 502 triggers retry, outcome locks in the winner

</details>

## v1.10.0 — 2026-03-01

Fix Host header handling for services behind reverse proxies (Traefik, nginx, Caddy).

- **Fix 502 errors for proxied services:** Strip the browser's Host header by default so httpx sets it from the target URL. Services behind virtual-host reverse proxies route by Host and returned 502 when they saw the HLE public hostname (e.g. `j-demo.hle.world`) instead of the target hostname.
- **Auto-detection:** If the target returns 502, automatically retry with the browser's original Host header forwarded. Logs the detection and result at INFO level.
- **New `--forward-host` flag:** Explicitly forward the browser's Host header to the local service. Use for services like Home Assistant that validate the Host header against `external_url`. Skips auto-detection when set.

<details>
<summary>Technical details</summary>

- `proxy.py`: New `_build_forwarded_headers()` helper centralizes header filtering and Basic Auth injection for both `forward_http()` and `stream_http()`
- `proxy.py`: `forward_http()` auto-retries on 502 with Host included, logs outcome
- `proxy.py`: `ProxyConfig.forward_host: bool` controls behavior
- `tunnel.py`: `TunnelConfig.forward_host: bool` threaded through to `ProxyConfig`
- `cli.py`: `--forward-host` flag on `hle expose`

</details>

## v1.9.0 — 2026-03-01

Chunked HTTP response streaming — fixes 504 Gateway Timeout for video streaming and large file downloads.

- Stream large HTTP responses in 512KB chunks over the WebSocket tunnel instead of buffering the entire body in memory
- Bump wire protocol to 1.1 with 3 new message types: `HTTP_RESPONSE_START`, `HTTP_RESPONSE_CHUNK`, `HTTP_RESPONSE_END`
- Capability negotiation (`chunked_response`) ensures full backward compatibility with older servers
- New `stream_http()` async generator on `LocalProxy` using `httpx.stream()` with configurable chunk size (`HLE_HTTP_CHUNK_SIZE` env var, default 512KB)
- Inject upstream Basic Auth credentials on streaming path (consistency with buffered path)

<details>
<summary>Technical details</summary>

- `hle_common/protocol.py`: `PROTOCOL_VERSION` bumped from `"1.0"` to `"1.1"`, 3 new `MessageType` values
- `hle_common/models.py`: `CAPABILITY_CHUNKED_RESPONSE` constant, `capabilities` on `TunnelRegistration`, `server_capabilities` on `TunnelRegistrationResponse`, `HttpResponseStart`, `HttpResponseChunk`, `HttpResponseEnd` models
- `hle_client/proxy.py`: `stream_http()` async generator — first yield is `(status, headers, None)`, subsequent yields are `(None, None, chunk_bytes)`
- `hle_client/tunnel.py`: `_handle_http_request` branches to chunked path when server advertises `chunked_response`; sends START/CHUNK/END messages over the WebSocket
- 512KB binary → ~700KB base64 → well under WebSocket 2MB default `max_size`

</details>

## v1.8.0 — 2026-02-28

Upstream Basic Auth support and CLI auth conflict warnings.

- Add `--upstream-basic-auth USER:PASS` flag to inject HTTP Basic Auth toward the local service
- CLI warns when auth methods conflict (e.g. setting Basic Auth when PIN is active)

## v1.7.1 — 2026-02-28

Add CLI warnings when auth methods conflict.

- `hle basic-auth set` warns if the tunnel already has a PIN or email rules configured (they will be bypassed)
- `hle pin set` warns if Basic Auth is currently active (PIN won't be checked)
- `hle access add` warns if Basic Auth is currently active (email rules won't be checked)
- All warnings prompt for confirmation before proceeding; network errors during the check are silently ignored

<details>
<summary>Technical details</summary>

- Two async helpers `_warn_if_basic_auth_active` and `_warn_if_pin_or_rules_exist` added to cli.py
- Helpers call the respective status/list endpoints before the primary action, consuming no additional round-trips since clients already have the API connection open
- `SystemExit` is re-raised so "Continue? N" exits cleanly with code 0
- Test updated to mock `get_tunnel_pin_status` and `list_access_rules` returning no-conflict state

</details>

## v1.7.0 — 2026-02-28

<!-- TODO: Fill in release notes before merging -->

## v1.7.0 — 2026-02-28

Add HTTP Basic Auth support — both for protecting tunnel URLs and for forwarding credentials to local services.

- **`hle basic-auth set <subdomain>`** — Set username/password on a tunnel (prompts securely, validates length and no `:` in username)
- **`hle basic-auth status <subdomain>`** — Show whether Basic Auth is active and the configured username
- **`hle basic-auth remove <subdomain>`** — Remove Basic Auth from a tunnel
- **`hle expose --upstream-basic-auth USER:PASS`** — Inject `Authorization: Basic` into every request forwarded to the local service (e.g. for Home Assistant requiring credentials)
- 7 new CLI unit tests covering set/status/remove including validation edge cases

<details>
<summary>Technical details</summary>

- `api.py`: Added `get_tunnel_basic_auth_status`, `set_tunnel_basic_auth`, `remove_tunnel_basic_auth` to `ApiClient`
- `proxy.py`: `ProxyConfig.upstream_basic_auth: tuple[str, str] | None` — if set, overrides any `Authorization` header from the browser before forwarding to the local service
- `tunnel.py`: `TunnelConfig.upstream_basic_auth` threaded through to `ProxyConfig` and also injected in the WebSocket connection path
- CLI command group registered as `hle basic-auth` (with hyphen) matching the `hle pin` / `hle access` / `hle share` pattern

</details>

## v1.6.0 — 2026-02-26

Forward the original `Host` header to local services instead of stripping it.

- **Fix Host header forwarding:** The local proxy previously stripped the `Host` header, causing httpx to set it from the `base_url` (e.g. `homeassistant.local.hass.io:8123`). Services like Home Assistant (2023.6+) validate the `Host` header and reject requests that don't match their configured `external_url`. The original `Host` from the browser (e.g. `ha-demo.hle.world`) is now forwarded — matching standard reverse-proxy behaviour.

## v1.5.0 — 2026-02-26

Fix auto-release pipeline so GitHub releases trigger PyPI publish.

- **Fix release token:** Switch auto-release workflow from `GITHUB_TOKEN` to a PAT (`RELEASE_TOKEN`) so release events trigger the publish workflow. GitHub's anti-infinite-loop protection blocks `GITHUB_TOKEN`-created events from cascading.

## v1.4.0 — 2026-02-26

Automated release pipeline and PyPI publish fix.

- **Auto-release on PR merge:** Merging a `chore/release-*` PR now automatically creates the GitHub release (which triggers PyPI + Homebrew). No manual `--tag` step needed.
- **Fix PyPI publish:** Switch from OIDC token exchange (broken on ARC runners) to `PYPI_API_TOKEN` secret for reliable uploads.
- **Release script improvements:** `scripts/release.sh` updated to document the fully automated flow; `--tag` kept as manual fallback.

## v1.3.0 — 2026-02-26

Fix PyPI publishing on ARC runners and add automated release tooling.

- **Fix PyPI publish workflow:** Replace `pypa/gh-action-pypi-publish` Docker action with direct `twine` upload using OIDC token exchange (`python -m id`). Docker container actions don't work inside ARC runner container jobs.
- **Fix ha-addon dispatch:** Replace `peter-evans/repository-dispatch` action with `curl` for ARC runner compatibility.
- **Add `scripts/release.sh`:** Automates the full release workflow — bumps version in all files (`pyproject.toml`, `__init__.py`, `README.md`, `install.sh`), adds CHANGELOG stub, creates branch/PR, and creates GitHub release.
- **Fix stale version references:** README.md and install.sh now show the current version instead of outdated `1.1.0` / `1.0.1`.

## v1.2.0 — 2026-02-26

Accept self-signed SSL certificates by default, simplify CLI by removing internal relay flags, and add protocol versioning.

- **Self-signed SSL support:** SSL certificate verification is now disabled by default — homelab services (Proxmox, Unraid, TrueNAS, etc.) almost always use self-signed certs. Use `--verify-ssl` to opt in to strict checking.
- **Better error messages:** `ConnectError` now distinguishes SSL failures from TCP connection refused, showing a clear hint instead of a misleading "connection refused" message.
- **Remove `--relay-host` / `--relay-port`** from all CLI commands — HLE is a hosted service; the relay is always `hle.world`.
- Add `PROTOCOL_VERSION = "1.0"` to `hle_common/protocol.py` for wire-format version negotiation
- Add `protocol_version` field to `TunnelRegistration` (optional, backward compatible with older servers)
- Bump `hle_common` version to `0.2.0`
- Add `security.yml` workflow (Bandit SAST, pip-audit, TruffleHog secret scanning)
- Switch all CI workflows to ARC self-hosted runners with job containers

## v1.1.2 — 2026-02-21

Fix README badges: use static license badge (repo is private), bust GitHub camo cache for PyPI version badge.

## v1.1.1 — 2026-02-21

Fix outdated version in README curl installer example (`0.4.0` → `1.1.1`).

## v1.1.0 — 2026-02-21

Add `hle auth` command for explicit API key management.

- `hle auth login` — Opens dashboard in browser and prompts for API key paste (hidden input), or accepts `--api-key` flag for headless/CI use
- `hle auth status` — Shows current API key source (env var, config file, or none) with masked key
- `hle auth logout` — Removes saved API key from config file
- `--api-key` flag on `hle expose` is now purely ephemeral (never auto-saved to config)
- Updated error messages to suggest `hle auth login`

<details>
<summary>Technical details</summary>

- Removed auto-save block from `tunnel.py:_connect_once()` — API keys are only persisted via `hle auth login`
- Added `_remove_api_key()` to `tunnel.py` for config file cleanup
- API key format validation: `hle_` prefix + 32 hex chars (36 total)
- Interactive login uses `click.prompt(hide_input=True)` to prevent shoulder surfing

</details>

## v1.0.2 — 2026-02-21

- Fix API key config file permissions: `~/.config/hle/config.toml` now created with `0600` (owner-only), config directory with `0700`

## v1.0.1 — 2026-02-21

Security hardening release.

- Cap concurrent WebSocket streams at 100 to prevent resource exhaustion
- Cap speed test chunks at 100 (~6.4 MB) to prevent bandwidth exhaustion
- Warn when API key is passed via --api-key flag (visible in process listings)
- Stop printing partial API key to console
- Install script now prompts before modifying shell RC files
- Install script verifies package version after installation

## v0.4.0 — 2026-02-19

Initial public release of the HLE client, extracted from the monorepo as a standalone package.

- First PyPI release with `pip install hle-client`
- Curl installer script at `https://get.hle.world`
- Homebrew tap at `hle-world/tap/hle-client`
- Fixed race condition in WebSocket stream handling (`_ws_streams` now protected by `asyncio.Lock`)
- Fixed empty body handling: `is not None` checks instead of truthiness for base64 bodies
- CLI commands: `expose`, `tunnels`, `access` (list/add/remove), `pin` (set/remove/status), `share` (create/list/revoke), `webhook` (placeholder)
- API key resolution: `--api-key` flag > `HLE_API_KEY` env var > `~/.config/hle/config.toml`
- WebSocket multiplexing with automatic reconnection and exponential backoff
- CI with Python 3.11/3.12/3.13 matrix testing
