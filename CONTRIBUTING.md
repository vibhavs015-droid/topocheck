# Contributing to topocheck

Thanks for helping improve `topocheck`. The project is a small, dependency-light Go CLI with strict read-only, zero-secret, and zero-network guarantees.

## Prerequisites

- Go 1.27.5 or newer (`go version`)
- Git (for worktree and repository tests)
- Docker Engine with `docker compose` only if you want to exercise live-container checks; unit tests do not require it
- Node.js 18+ only when touching `npm/cli/bin/topocheck.js`

## Local Setup

```sh
git clone https://github.com/vibhavs015-droid/topocheck.git
cd topocheck
go mod download
```

## Verification

Run these before opening a pull request:

```sh
go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/topocheck
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/topocheck
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/topocheck
```

Use a temporary output path such as `-o /tmp/topocheck-build/...` so build artifacts do not enter the working tree.

## Security Invariants

Every change must preserve these boundaries:

- **Read-only:** never write to the inspected repository, never mutate Compose or Docker state, and never create, modify, or remove worktrees.
- **Zero secret values:** never retain non-port `.env` or container env values in structs, logs, errors, or output. Use key names only. Wipe scratch buffers with `clear(...)`.
- **Root confinement:** keep workspace reads behind `*os.Root` in `internal/safefs`; reject traversal, symlink escapes, non-regular files, FIFOs, and files over 1 MiB.
- **Zero network:** never add outbound HTTP, DNS, SSH, or remote Docker dials. Refuse remote `DOCKER_HOST` values.
- **Approved dependencies only:** Go standard library, `go.yaml.in/yaml/v3`, and `//go:build windows`-only `golang.org/x/sys/windows` and `github.com/Microsoft/go-winio`. Do not add `gopkg.in/yaml.v3`, CGO runtime deps, MCP SDKs, or Docker SDKs.
- **Output hygiene:** findings must pass the output tripwire and must never contain secret values, raw env lines, control characters, or bidi controls.

## Tests and Fixtures

- Add or update focused table-driven tests alongside the code you change.
- Regression tests covering canonical finding IDs must keep finding IDs and JSON output stable.
- Do not weaken or skip tests to make a change pass.
- Keep test fixtures synthetic; never include real credentials.

## Commit and Pull Request Style

Use Conventional Commits:

```text
feat(scope): imperative summary
fix(scope): imperative summary
docs: imperative summary
ci: imperative summary
chore: imperative summary
test: imperative summary
```

Keep the subject line at 72 characters or fewer and keep each commit atomic by logical change. Examples: `feat(compose): support profile wildcards`, `fix(ports): handle dual-stack loopback overlap`.

A pull request should explain the problem, the change, and the verification performed. Confirm that the read-only, zero-secret, and zero-network boundaries remain intact. Do not include `.env` contents, tokens, temporary logs, or unrelated generated files.
