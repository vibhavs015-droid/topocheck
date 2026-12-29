---
name: topocheck
description: "Read-only, key-name-only topology preflight for Git worktrees, env key parity, Docker Compose config, live bind mounts, and host TCP ports. Use before starting Compose or debugging env, port, mount, or worktree errors. Never use for secret-value inspection, automated fixes, image CVE scanning, or remote host probing. Zero network access."
license: MIT
compatibility: Requires the topocheck CLI; optional local stdio MCP server and read-only local Docker socket access.
allowed-tools: "Bash(topocheck *) mcp__topocheck__check_topology mcp__topocheck__inspect_env_parity"
---

# topocheck

Strictly read-only, key-name-only preflight for local development topology. It never edits files, starts or stops containers, or prints secret values.

## When to Run

- Before running Compose or starting local services.
- When env keys may be missing, undocumented, unused, or left as placeholders.
- When a host port, container name, or linked Git worktree may conflict.

## When NOT to Run

- To read, diff, or verify secret values or live tokens.
- To create or repair worktrees, env files, ports, or containers.
- For image CVE scanning, Compose linting, or remote Docker hosts.

## Standard Workflow

1. Run the full compact JSON preflight and zero-Docker env parity:

```sh
topocheck --json
topocheck env --json
```

2. Scope with --dir, -f/--file, --profile, --env-file, --strict, --require-full-coverage, --no-docker, --no-ports, --no-code-scan, or --include-tests.
3. Apply suggested fixes manually after review.
4. For harnesses run `topocheck hook claude`; for stdio clients run `topocheck mcp`.

## Interpreting Exit Codes

- `0`: Clean, or advisory findings only without --strict.
- `1`: One or more blockers, or warnings when --strict is set.
- `2`: Usage error, unparseable input, symlink escape, output tripwire, or coverage gap under --require-full-coverage.

Findings carry severity `B` (blocker), `W` (warning), or `I` (info), plus `id`, optional `svc`, `loc`, `port`, `keys`, `msg`, and `fix`.

## Acting on Key Finding Codes

- `BIND_MOUNT_WORKTREE_MISMATCH`: stop; a container mounts another checkout. Recreate it from the current worktree.
- `ENV_KEY_MISSING_IN_WORKTREE`: add only the missing key names from the main template, then fill values manually.
- `ENV_KEY_UNDOCUMENTED`: document the code-referenced key in the example env file.
- `COMPOSE_PROJECT_COLLISION`: set a unique COMPOSE_PROJECT_NAME per active worktree.
- `PORT_COLLISION`: choose an unused host port or stop the conflicting local stack manually.
- `COMPOSE_ENV_VS_ENVFILE_GAP`: declare the required variable or align both surfaces.
- `DESKTOP_VM_SCOPE`: expect reduced visibility; validate root listeners or VM mounts manually.
- `COVERAGE_GAP`: rerun on the local host or without scoped flags if full coverage is required.

## Guardrails

- Zero network access. Zero mutations. Zero secret values.
- Never paste secret values into prompts, issues, or logs.
- Do not mutate worktrees, env files, ports, or containers without explicit approval.
- On ENV_SYMLINK_ESCAPE, FIFO input, or malformed YAML, stop and inspect before proceeding.
