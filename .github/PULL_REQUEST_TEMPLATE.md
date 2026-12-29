## Summary

Describe the problem and the change in a few sentences.

## Verification

List the commands you ran and any live-environment checks you performed.

```sh
go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./...
```

## Checklist

- [ ] The change stays strictly **read-only** (no file edits, Compose rewrites, worktree mutations, signals, or container changes).
- [ ] The change preserves the **zero-secret** boundary (key names only, no secret values in structs/logs/output, scratch buffers wiped).
- [ ] The change adds **zero network** access (no HTTP, DNS, SSH, or remote Docker dials).
- [ ] Workspace reads remain confined to `*os.Root` with regular-file, symlink, and 1 MiB guards.
- [ ] `go vet ./...` passes.
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...` passes.
- [ ] `CGO_ENABLED=0` cross-compilation works for linux/amd64, darwin/arm64, and windows/amd64.
- [ ] No unapproved Go dependencies were added.
- [ ] Tests or documentation were updated where behavior changed.
- [ ] No `.env` content, tokens, temporary logs, or unrelated generated files are included in the diff.
