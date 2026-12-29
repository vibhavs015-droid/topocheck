Run `topocheck --json` (read-only, key-names only) before starting Compose or debugging env, port, mount, or worktree errors.

# Agent & Contributor Guide

## Repository Layout

- `cmd/topocheck/` — CLI entrypoints and subcommands
- `internal/safefs/` — `*os.Root` confinement and path canonicalization
- `internal/envlex/` — zero-value `.env` lexer and parity checks
- `internal/worktree/` — Git worktree topology discovery
- `internal/codescan/` — Go, JS/TS, and Python env reference scanners
- `internal/compose/`, `internal/dockerapi/`, `internal/ports/` — read-only runtime inspection
- `internal/correlate/`, `internal/render/` — correlation, output tripwire, JSON/brief/hook renderers
- `internal/mcp/`, `hooks/`, `skills/topocheck/` — agent integrations
- `npm/`, `.goreleaser.yaml`, `.github/`, `evals/` — distribution, CI, and evaluation assets

## Git & Auto-Commit Standards (for direct work on `main`)

- Use Conventional Commits: `type(scope): imperative summary`, subject line 72 characters or fewer. Examples: `feat(compose): support profile wildcards`, `fix(ports): handle dual-stack loopback overlap`.
- Use the conventional types `feat`, `fix`, `docs`, `ci`, `chore`, and `test`.
- Keep each commit atomic by logical change; do not mix unrelated refactors or formatting churn with behavior changes.
- Run `go vet ./...` and `CGO_ENABLED=1 go test -race -count=1 ./...` before committing.
- Never commit `.env*`, temporary logs, `audit_packet.md`, or `repo_snapshot.xml`.
- Never add internal task IDs or AI co-author trailers to commit messages.
- Only push when requested or during an approved release flow.
- If `loop.sh` is running, let `loop.sh` manage Git commits.

## Engineering Invariants

- **Zero-CGO builds:** production code must build with `CGO_ENABLED=0` for `linux/amd64`, `darwin/arm64`, and `windows/amd64`.
- **Approved dependencies only:** Go standard library, `go.yaml.in/yaml/v3`, and `//go:build windows`-only `golang.org/x/sys/windows` and `github.com/Microsoft/go-winio`. No `gopkg.in/yaml.v3`, MCP SDKs, or Docker SDKs.
- **Zero-secret memory boundary:** never retain non-port `.env` or container env values in structs, logs, or output; wipe scratch buffers with `clear(...)`; keep the output tripwire active.
- **`*os.Root` containment:** all workspace reads stay inside `*os.Root` with regular-file, symlink, FIFO, and 1 MiB bounds.
- **Zero network dials:** no outbound HTTP, DNS, SSH, or remote Docker TCP connections; refuse remote `DOCKER_HOST` values.
- **Read-only behavior:** no file mutations, worktree changes, process signals, or Docker mutations.
