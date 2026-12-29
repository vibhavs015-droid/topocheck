# Security Policy

`topocheck` runs inside repositories and worktrees that may contain untrusted files, `.env` data, Compose manifests, and live local container metadata. Security boundaries are treated as product requirements, not optional hardening.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v1.0.x` | Yes |
| `< v1.0.0` | No |

## Reporting a Vulnerability

Do not open a public issue for a security report. Use GitHub Security Advisories for this repository:

https://github.com/vibhavs015-droid/topocheck/security/advisories/new

Include the affected version, reproduction steps, impact, and any suggested fix. Never paste real credentials, tokens, or production `.env` values into a report; sanitized key names and synthetic test values are sufficient. We aim to acknowledge reports within 3 business days and coordinate disclosure after a fix is available.

## Security Model

- **Zero-secret memory boundary:** `.env` parsing retains key names, line numbers, value classes, referenced key names, and numeric port hints only. Non-port values are not stored in report structs, logs, JSON, or human output. Scratch byte buffers are wiped with `clear(...)` after use, and an output tripwire rejects secret-like patterns before emission.
- **Root-confined filesystem access:** All workspace reads are anchored to an `*os.Root` (`internal/safefs`). Absolute paths, `..` traversal, symlink escapes, non-regular files, and FIFOs are rejected. File reads are capped at 1 MiB.
- **Read-only operation:** `topocheck` does not edit files, rewrite `.env` files, generate Compose overrides, create or remove worktrees, signal processes, or mutate Docker state.
- **Zero network:** There are no outbound HTTP, DNS, SSH, or remote Docker TCP dials. Remote `DOCKER_HOST` values are refused. There are no update checks, analytics, or telemetry.
- **No repository code execution:** Makefiles, npm scripts, Python application modules, `.envrc`, and shell startup code from the repository are never executed. Docker and Compose probes are limited to local read-only queries.
- **Explicit coverage boundaries:** VM/hypervisor Docker boundaries, unprivileged macOS `lsof` limitations, rootless Docker namespaces, nested Compose files, dynamic env access, and unresolved port variables are reported as `DESKTOP_VM_SCOPE` or `COVERAGE_GAP` rather than guessed.

## Scope

Out of scope: image CVE scanning, OWASP Compose linting, secret-value verification, remote host inspection, and vulnerabilities in third-party tools invoked locally (for example `docker`, `git`, `lsof`). Reports about `topocheck` itself are in scope.
