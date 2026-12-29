# topocheck

[![CI](https://github.com/vibhavs015-droid/topocheck/actions/workflows/ci.yml/badge.svg)](https://github.com/vibhavs015-droid/topocheck/actions/workflows/ci.yml)

`topocheck` is a strictly read-only, key-names-only, zero-network Go CLI, minimal two-tool stdio MCP server, and Agent Skill that checks local developer topology before you start Docker Compose or debug environment, port, mount, or Git worktree errors.

It inspects four local surfaces and correlates them:

1. **Git worktrees** — active checkout, linked worktrees, `.env` / `.env.local` parity, and Compose project-name collisions.
2. **Environment and code parity** — key names referenced by Go, JavaScript/TypeScript, and Python code versus `.env`, `.env.example`, and shell keys.
3. **Docker Compose configuration** — `docker compose config` JSON when available, with a pure-Go `go.yaml.in/yaml/v3` fallback inside `*os.Root` containment.
4. **Live local state** — read-only local Docker socket mounts/container names and host TCP listeners from the OS.

It never edits files, never starts or stops containers, never prints secret values, and never makes a network connection.

## Agent directive (1 line)

Copy this exact line into your repository's `AGENTS.md` (also shipped as `hooks/AGENTS.snippet.md`, and usable verbatim in `CLAUDE.md`):

Run `topocheck --json` (read-only, key-names only) before starting Compose or debugging env, port, mount, or worktree errors.

## Install

### Live now

#### `go install`

Requires Go 1.27.5+ (CVE-2026-39822-safe and govulncheck-clean) with `CGO_ENABLED=0` supported:

```sh
go install github.com/vibhavs015-droid/topocheck/cmd/topocheck@v1.0.0
topocheck version
```

`go install` builds populate the version from Go module build metadata (`runtime/debug.ReadBuildInfo()`), falling back to `dev` for untagged local builds.

#### Prebuilt archives, checksums, and provenance

Tagged releases (`v*`) build six `CGO_ENABLED=0 -trimpath` static binaries for `linux`, `darwin`, and `windows` on `amd64` and `arm64` via GoReleaser v2 and attach GitHub build-provenance attestations. Archives include `LICENSE`, `README.md`, and `skills/topocheck/SKILL.md`.

Every release publishes a `SHA256SUMS` file containing SHA-256 checksums for all archives. Download the archive for your OS/architecture and `SHA256SUMS` from the same GitHub release (`https://github.com/vibhavs015-droid/topocheck/releases/latest`), then verify before extracting:

```sh
sha256sum --ignore-missing -c SHA256SUMS
# macOS: shasum -a 256 -c SHA256SUMS
# Windows (PowerShell): Get-FileHash topocheck_*_windows_amd64.zip -Algorithm SHA256
```

Verify the GitHub build-provenance attestation for the downloaded archive:

```sh
gh attestation verify topocheck_*_linux_amd64.tar.gz --repo vibhavs015-droid/topocheck
```

Only trust checksums obtained from the same provenance-attested GitHub release. The binaries perform zero update checks and zero telemetry.

### Pending publication

These channels are configured in `.goreleaser.yaml` and `npm/` but are **not yet published** to their registries; avoid these commands until publication so you do not hit unexpected 404s.

#### Homebrew Cask (macOS and Linux) — pending tap publication

Releases will be published as a GoReleaser v2 Homebrew Cask in the `vibhavs015-droid/homebrew-tap` repository (`vibhavs015-droid/tap`):

```sh
brew tap vibhavs015-droid/tap
brew install --cask topocheck
```

Upgrade with `brew upgrade --cask topocheck` once the tap is live.

#### npm (`npx @topocheck/cli`) — pending npm publication

The zero-postinstall npm wrapper ships six optional platform packages (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`, `win32-arm64`) with no install scripts and no network code:

```sh
npx @topocheck/cli --json
# or install the command globally
npm install --global @topocheck/cli
```

## Usage

```text
topocheck                              full 4-surface preflight
topocheck env                          zero-Docker env/worktree/code parity
topocheck mcp                          stdio JSON-RPC 2.0 MCP server
topocheck hook <harness>               silent-on-healthy SessionStart adapter
topocheck version                      print binary version (also --version, -v)
topocheck --help                       print usage (also -h, help, help <command>)
```

Every subcommand accepts `--help` (`topocheck env --help`, `topocheck hook --help`, `topocheck mcp --help`, `topocheck version --help`), and `topocheck help <env|hook|mcp|version>` prints the same concise usage to stdout.

Flags (15): `--json`, `--brief` (default on TTY, `NO_COLOR`-aware), `--strict`, `--require-full-coverage`, `--dir`, `-f`/`--file` (repeatable), `--profile` (repeatable), `--env-file`, `--example-file`, `--docker-host`, `--no-docker`, `--no-ports`, `--no-code-scan`, `--include-tests`, `--timeout`.

Common examples:

```sh
topocheck --json
topocheck env --json --dir .
topocheck --brief --strict
topocheck --dir ../linked-worktree --profile dev --no-docker
topocheck --json --require-full-coverage
```

## Compact JSON and `--brief` output

`--json` (and non-TTY default output) emits a single compact JSON line:

- Top-level: `v` (`1`), `ok` (bool), `ms` (int64), optional `wt` (`{cur, br, linked, main}`), optional `env` (`{engine, os, cov}`), optional `f` (`[]Finding`).
- `Finding`: `id`, `s` (`"B"|"W"|"I"`), and optional `svc`, `loc`, `port`, `owner`, `keys` (key names only), `msg`, `fix`.

Clean example:

```json
{"v":1,"ok":true,"ms":4,"wt":{"cur":"/home/dev/app","br":"main","linked":false,"main":"/home/dev/app"},"env":{"engine":"docker","os":"linux","cov":"full"}}
```

Blocker example (keys are key names only, never values):

```json
{"v":1,"ok":false,"ms":18,"wt":{"cur":"/home/dev/app-wt","br":"feature","linked":true,"main":"/home/dev/app"},"env":{"engine":"docker","os":"linux","cov":"full"},"f":[{"id":"BIND_MOUNT_WORKTREE_MISMATCH","s":"B","svc":"web","owner":"/app-web-1","msg":"container mounts or sets working_dir to another worktree","fix":"recreate the stack from the active worktree"},{"id":"ENV_KEY_MISSING_IN_WORKTREE","s":"B","loc":".env","keys":["DATABASE_URL"],"msg":"linked worktree .env is missing keys present in the main env, template, or required by code","fix":"add the missing keys to the worktree .env or .env.local"},{"id":"PORT_COLLISION","s":"B","svc":"web","port":8080,"owner":"nginx","msg":"host port is already in use","fix":"stop the conflicting listener/container or change the published port"}]}
```

`--brief` prints concise human-readable lines, with severity `B` (blocker), `W` (warning), or `I` (info), and honors `NO_COLOR` and `TERM=dumb`:

```text
B BIND_MOUNT_WORKTREE_MISMATCH web /app-web-1 - container mounts or sets working_dir to another worktree (fix: recreate the stack from the active worktree)
B ENV_KEY_MISSING_IN_WORKTREE .env keys=DATABASE_URL - linked worktree .env is missing keys present in the main env, template, or required by code (fix: add the missing keys to the worktree .env or .env.local)
B PORT_COLLISION web port=8080 nginx - host port is already in use (fix: stop the conflicting listener/container or change the published port)
summary: 3 blocker(s), 0 warning(s), 0 info
```

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Clean pass, or advisory-only (`W`/`I`) findings without `--strict` and no gaps under `--require-full-coverage`. For `topocheck hook *`, healthy emits 0 bytes stdout and exits `0`; blocker fault emits the harness envelope and exits `0`. |
| `1` | One or more `B` blockers, or `W` warnings when `--strict` is set. |
| `2` | Usage/flag error, unparseable YAML/`.env` syntax-as-fatal, symlink escape (`ENV_SYMLINK_ESCAPE`), non-regular/FIFO input, output tripwire failure, or any `COVERAGE_GAP` under `--require-full-coverage`. |

## Canonical findings (17)

| ID | Default severity | Exit override | Trigger |
| :--- | :---: | :--- | :--- |
| `BIND_MOUNT_WORKTREE_MISMATCH` | `B` | `1` | A live container mounts or sets `working_dir` to another checkout/worktree. |
| `ENV_KEY_MISSING_IN_WORKTREE` | `B` | `1` | A key in `.env.example` or main `.env` is missing from a linked worktree's `.env` / `.env.local`. |
| `ENV_KEY_MISSING_IN_ENV` | `B` | `1` | A key required by code or Compose `${VAR:?}` is missing from `.env`/`.env.local`/shell. |
| `ENV_SYMLINK_ESCAPE` | `B` | `2` | A `.env*` or Compose path escapes the repo `*os.Root` via symlink. |
| `COMPOSE_ENV_FILE_MISSING` | `B` | `1` | A Compose service `env_file` is missing inside `*os.Root` and is not `required: false`. |
| `PORT_COLLISION` | `B` | `1` | A host port is held by another Compose project, host process, or duplicate stack binding. |
| `CONTAINER_NAME_COLLISION` | `B`/`W` | `1` (live) | Static `container_name:` collides with a running container from another worktree (`B`) or a sibling worktree statically (`W`). |
| `COMPOSE_PROJECT_COLLISION` | `W` | `0` / `1` with `--strict` | Two active worktrees normalize to the same Compose project name. |
| `COMPOSE_ENV_VS_ENVFILE_GAP` | `W` | `0` / `1` with `--strict` | Surface A `${VAR}` without default is absent from `.env`/shell but declared in Surface B `env_file:`. |
| `ENV_KEY_UNDOCUMENTED` | `W` | `0` / `1` with `--strict` | A non-allowlisted code key is missing from `.env.example` and `.env`. |
| `ENV_PLACEHOLDER_VALUE` | `W` | `0` / `1` with `--strict` | A non-example env entry matches a placeholder token (`CHANGE_ME`, `TODO`, `YOUR_*_HERE`, etc.). |
| `ENV_SYNTAX_ERROR` | `W` | `2` for FIFO/unparseable fatal input | Malformed line, bad delimiter, duplicate key, unclosed quote, or non-regular/FIFO file. |
| `PORT_DUAL_STACK_UNCERTAIN` | `W` | `0` / `1` with `--strict` | Cross-family IPv4/IPv6 wildcard or loopback overlap. |
| `ENV_KEY_UNUSED` | `I` | `0` | A `.env`/template key has zero static references (suppressed when dynamic env access is detected). |
| `COMPOSE_STATIC_FALLBACK` | `I` | `0` | The pure-Go YAML fallback was used instead of `docker compose config`. |
| `DESKTOP_VM_SCOPE` | `I` | `0` | A VM/hypervisor boundary or macOS unprivileged `lsof` root-listener boundary limits visibility. |
| `COVERAGE_GAP` | `I` | `2` with `--require-full-coverage` | Partial probe coverage (remote `DOCKER_HOST`, rootless UID, nested Compose, dynamic env refs, unresolved port var). |

## Platform and VM scope matrix

| Environment | Worktree & env parity | Compose config | Live Docker / mounts | Host TCP listeners | Known scope notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Linux native (Docker Engine, rootful) | Full | CLI + pure-Go fallback | Local Unix socket `/var/run/docker.sock` (or `XDG_RUNTIME_DIR`) | `/proc/net/tcp` and `/proc/net/tcp6` | Full visibility. |
| Linux rootless / Podman | Full (env parity) | CLI + pure-Go fallback | Local rootless/Podman sockets when present | Own processes visible | May emit `COVERAGE_GAP` for rootless/other-user namespaces. |
| macOS (Docker Desktop, OrbStack, Colima, Rancher Desktop) | Full; `/private` paths unified with `/var`, `/tmp`, `/etc` | CLI + pure-Go fallback | Desktop Linux VM boundary; local desktop sockets (`~/.docker/run`, OrbStack, Colima, `~/.rd`) | Unprivileged `lsof` sees only accessible processes; root listeners may be partially visible | VM/hypervisor boundary emits `DESKTOP_VM_SCOPE`; validate root listeners when needed. |
| Windows native (Docker Desktop / WSL2 backend) | Full; drive paths normalized case-insensitively and `/` separators | CLI + pure-Go fallback | Named pipes `//./pipe/docker_engine` / `dockerDesktopLinuxEngine` | Windows TCP table (`GetExtendedTcpTable`, IPv4 + IPv6) | VM-backed Docker paths are canonicalized to `hostOS` rules. |
| WSL2 with UNC paths (`\\wsl.localhost\<distro>\...`, `\\wsl$\<distro>\...`) | Full; WSL UNC normalized to POSIX `/<path>` with distro tracking; different distros do not compare equal | CLI + pure-Go fallback | Uses local Linux socket inside WSL when available | `/proc/net/tcp*` | Cross-distro path equality is rejected. |
| Remote `DOCKER_HOST` (`tcp://`, `http://`, `https://`, `ssh://`) | Local env parity only | Local fallback/CLI | Refused with zero network dials; emits `COVERAGE_GAP` | Local listeners only | Remote hosts are never contacted. |

## Multi-harness integration

### 1-line repository directive

Add the exact directive from the top of this README to `AGENTS.md` (or `CLAUDE.md`). Machine-readable hook templates live in `hooks/`:

| Harness | Hook / integration | Invocation |
| :--- | :--- | :--- |
| Claude Code | `hooks/claude.json` (`SessionStart`, no `if`) | `topocheck hook claude` |
| Codex | `hooks/codex.json` | `topocheck hook codex` |
| GitHub Copilot | `hooks/copilot.json` (`version: 1`, `sessionStart`, bash/PowerShell) | `topocheck hook copilot` |
| Cursor | `hooks/cursor.json` (`version: 1`, `sessionStart`) | `topocheck hook cursor` |
| Portable / Agent Plugins 1.1 | `hooks/portable.hooks.json` (top-level `$schema` and `hooks`) | `topocheck hook portable` |
| OpenCode | `hooks/opencode/index.ts` (`Plugin.define`, `@opencode/plugin`) | Runs `topocheck --json` at setup and pushes context on faults |
| Hermes | `hooks/hermes.yaml` | Stdio MCP server `topocheck mcp` |

Copy the relevant template into your harness configuration. Hooks are silent-on-healthy: when there are no blockers, `topocheck hook <harness>` writes **0 bytes to stdout** and exits `0`. When blockers exist it emits a single-line harness envelope containing compact JSON and still exits `0` (usage, unknown harness, tripwire, or fatal check errors exit `2`).

### Minimal 2-tool stdio MCP server

Add `topocheck` as a local stdio MCP server:

```json
{
  "mcpServers": {
    "topocheck": {
      "command": "topocheck",
      "args": ["mcp"]
    }
  }
}
```

The server is pure Go stdlib newline-delimited JSON-RPC 2.0 and exposes only two read-only tools:

- `check_topology` — full 4-surface preflight (`dir`, `profiles`, `files`).
- `inspect_env_parity` — zero-Docker env/worktree/code parity (`dir`, `env`, `example`).

Both tools carry all four MCP annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`), return plain JSON `text` content only, and never expose secret values. Topology blockers are returned as normal tool text (`isError: false`); handler/containment/tripwire failures return `isError: true` with sanitized non-secret text.

### Agent Skill

`skills/topocheck/SKILL.md` is a single-file, Agent Skills–compatible skill (`name: topocheck`, MIT license, read-only allowed tools) that instructs agents to run `topocheck --json` before Compose work and how to act on finding IDs.

## Threat model and security boundaries

`topocheck` treats the repository, `.env` files, Compose YAML, process environment, Docker metadata, and OS listener tables as untrusted input:

- **Read-only by construction:** no filesystem writes, no `.env` edits, no Compose override generation, no process signals, no Docker mutations, and no worktree operations.
- **Key names only, never values:** `.env` lexing stores only key names, line numbers, value classes, referenced key names, and numeric port hints. Non-port values are never retained in report structs, logs, JSON, or brief output. Go reflection tests on `EnvEntry` guard against reintroducing value/raw-line fields.
- **Containment:** all workspace reads go through `*os.Root` (`internal/safefs`), rejecting absolute paths, `..` traversal, symlink escapes (including trailing-slash CVE-2026-39822 cases), non-regular files, and FIFOs that could block reads. Reads are capped at 1 MiB; `.env` scratch buffers are wiped with `clear(...)`.
- **Zero network:** no outbound HTTP, DNS, SSH, or remote Docker TCP dials. Remote `DOCKER_HOST` values are refused with `ErrRemoteDockerHost`. No update checks, analytics, or telemetry.
- **No repo code execution:** never runs Makefiles, npm scripts, Python `settings.py`, `.envrc`, or shell code from the repository. Compose and Docker interaction is limited to read-only local socket/CLI queries; `docker compose config` receives a stripped environment and no service filters.
- **Output hygiene:** findings pass tripwire checks for secret-like patterns (`sk-`, `ghp_`, `github_pat_`, `AKIA`, private key headers, credentialed URLs, bearer tokens, JWTs), control-character sanitization, and bidi/line-separator stripping before emission; rejected buffers are wiped. Findings never include secret values.
- **Scope limits are explicit:** partial visibility (VM/hypervisor Docker Desktop, macOS unprivileged `lsof`, rootless Docker, remote hosts, nested Compose, dynamic env references, unresolved port variables) is surfaced as `DESKTOP_VM_SCOPE` or `COVERAGE_GAP` rather than guessed.

## Permanent Non-Goals

1. **Zero Mutations:** Never create/delete worktrees, copy/edit `.env`, rewrite ports, generate Compose overrides, kill processes, or invoke `docker compose up/down`.
2. **Zero Secret Values:** Never store non-port `.env` or container env values in memory structs, never print secret values in errors/logs/JSON, never perform live token verification.
3. **Zero Network & Zero Telemetry:** Zero outbound HTTP/DNS/SSH/remote-Docker-TCP dials, zero update checks, zero analytics.
4. **Zero Repo Code Execution:** Never execute repo Makefiles, npm scripts, Python `settings.py`, or `.envrc`.
5. **No Image CVE or OWASP Compose Linting:** Do not duplicate `compose-lint` or Trivy/Docker Scout.

## Development

```sh
go test ./...
go test -race ./...
CGO_ENABLED=0 go build ./cmd/topocheck
```

The project uses only the Go standard library, `go.yaml.in/yaml/v3`, and `//go:build windows`-only `golang.org/x/sys/windows` and `github.com/Microsoft/go-winio`. Archived `gopkg.in/yaml.v3`, CGO, MCP SDKs, and Docker SDKs are intentionally excluded.

## License

MIT. See [LICENSE](LICENSE).
