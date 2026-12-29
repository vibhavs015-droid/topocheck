# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `--help` / `-h` / `help` (plus `topocheck help <env|hook|mcp|version>` and per-subcommand `--help`) and `--version` / `-v` aliases, with all usage text printed to stdout and exiting `0`.
- `resolveVersion()` falls back to `runtime/debug.ReadBuildInfo()` module metadata for `go install` builds while preserving `-ldflags` version overrides.

### Changed

- Aligned install documentation to mark `go install` and GitHub Releases (`SHA256SUMS` + `gh attestation verify`) as live, and Homebrew Cask (`vibhavs015-droid/tap`) and npm (`@topocheck/cli`) as pending publication.

## [1.0.0] - 2026-12-29

### Added

- **Core foundation:** root-confined `*os.Root` filesystem access (`internal/safefs`), streaming zero-value `.env` lexer with parity checks (`internal/envlex`), and Git worktree topology discovery (`internal/worktree`).
- **Codebase scanners:** comment-safe Go AST, JavaScript/TypeScript, and Python env-reference scanners with ambient variable allowlisting (`internal/codescan`).
- **Runtime inspection:** hybrid Docker Compose loader with pure-Go YAML fallback (`internal/compose`), read-only local Docker Engine socket/named-pipe API client (`internal/dockerapi`), and cross-OS host TCP listener attribution for Linux, macOS, and Windows (`internal/ports`).
- **Correlation and output:** four-surface correlation engine (`internal/correlate`), compact JSON, `--brief` human output, output tripwire, and CLI subcommands `topocheck`, `topocheck env`, `topocheck version`, `topocheck hook`, and `topocheck mcp` (`internal/render`, `cmd/topocheck`).
- **Canonical findings (17):** `BIND_MOUNT_WORKTREE_MISMATCH`, `ENV_KEY_MISSING_IN_WORKTREE`, `ENV_KEY_MISSING_IN_ENV`, `ENV_SYMLINK_ESCAPE`, `COMPOSE_ENV_FILE_MISSING`, `PORT_COLLISION`, `CONTAINER_NAME_COLLISION`, `COMPOSE_PROJECT_COLLISION`, `COMPOSE_ENV_VS_ENVFILE_GAP`, `ENV_KEY_UNDOCUMENTED`, `ENV_PLACEHOLDER_VALUE`, `ENV_SYNTAX_ERROR`, `PORT_DUAL_STACK_UNCERTAIN`, `ENV_KEY_UNUSED`, `COMPOSE_STATIC_FALLBACK`, `DESKTOP_VM_SCOPE`, and `COVERAGE_GAP`.
- **Agent integrations:** silent-on-healthy `topocheck hook <harness>` adapters for Claude Code, Codex, GitHub Copilot, Cursor, portable hooks, OpenCode, and Hermes, a minimal two-tool stdio MCP server (`check_topology`, `inspect_env_parity`), an `agentskills.io`-compatible `skills/topocheck/SKILL.md`, and the one-line `AGENTS.md` directive.
- **Distribution:** GoReleaser v2 configuration producing six `CGO_ENABLED=0` `-trimpath` archives with `SHA256SUMS` and build-provenance attestations, optional Homebrew Cask publication, zero-postinstall npm wrapper (`@topocheck/cli`) with six platform packages, and GitHub Actions CI gates for tests, live Docker E2E, and skill security scanning.
- **Documentation and evals:** production `README.md`, MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, and a 12-scenario paired evaluation harness with VHS demo scripts under `evals/`.

[Unreleased]: https://github.com/vibhavs015-droid/topocheck/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/vibhavs015-droid/topocheck/releases/tag/v1.0.0
