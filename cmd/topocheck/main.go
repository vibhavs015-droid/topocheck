package main

import (
	"fmt"
	"os"
	"runtime/debug"
)

var version = "dev"

func resolveVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

const checkFlagsUsage = `Check flags:
  --json                     emit compact JSON report
  --brief                    emit concise human-readable output (default on TTY, NO_COLOR-aware)
  --strict                   return exit 1 on warnings as well as blockers
  --require-full-coverage    return exit 2 when COVERAGE_GAP findings are present
  --dir <path>               repository or worktree directory to check (default ".")
  -f, --file <path>          Compose file to load (repeatable)
  --profile <name>           Compose profile to enable (repeatable)
  --env-file <path>          repo-relative env file to check (default ".env")
  --example-file <path>      repo-relative env template file
  --docker-host <endpoint>   local Docker endpoint override (remote endpoints refused)
  --no-docker                skip local Docker inspection
  --no-ports                 skip host TCP listener inspection
  --no-code-scan             skip code env-reference scanning
  --include-tests            include test files in code env-reference scanning
  --timeout <duration>       overall check timeout (default 5s; bare integer = seconds)
`

const topLevelUsage = `Usage:
  topocheck [flags]
  topocheck <command> [flags]

Read-only preflight for Docker Compose, environment, port, mount, and Git worktree issues.
Key names only: secret values are never printed, and no network connections are made.

Commands:
  env        zero-Docker env/worktree/code parity check
  hook       SessionStart adapter for claude, codex, copilot, cursor, or portable
  mcp        minimal two-tool stdio JSON-RPC 2.0 MCP server
  version    print binary version (also --version, -v)

` + checkFlagsUsage + `
Exit codes:
  0  clean pass, advisory findings only, or help/version output
  1  one or more blockers (or warnings with --strict)
  2  usage/flag error, fatal containment/parse error, tripwire failure, or coverage gap with --require-full-coverage

Run 'topocheck help <env|hook|mcp|version>' for subcommand details.
`

const envUsage = `Usage: topocheck env [flags]

Zero-Docker env/worktree/code parity check. Inspects only .env parity, worktree
topology, and code env references (key names only, no secret values, no Docker
or host port probes, zero network access).

` + checkFlagsUsage + `
Exit codes:
  0  clean pass or advisory findings only
  1  one or more blockers (or warnings with --strict)
  2  usage/flag error, fatal containment/parse error, or coverage gap with --require-full-coverage
`

const hookUsage = `Usage: topocheck hook <claude|codex|copilot|cursor|portable> [flags]

SessionStart adapter: reads an optional JSON {"cwd":"..."} payload on stdin,
writes nothing to stdout when healthy, and emits one harness envelope line on
blockers (key names only, zero network). Exit 0 for healthy or blocker reports,
exit 2 for usage/unknown harness or fatal check errors.

` + checkFlagsUsage

const mcpUsage = `Usage: topocheck mcp

Minimal read-only stdio JSON-RPC 2.0 MCP server (newline-delimited). Exposes
only two key-names-only tools: check_topology and inspect_env_parity. Zero
network access; stdin/stdout only. Any unexpected argument exits 2.
`

const versionUsage = `Usage: topocheck version
       topocheck --version
       topocheck -v

Print "topocheck <version>" to stdout. Resolves the version from build
metadata when available (for example go install builds), falling back to dev.
`

func printUsage(topic string) int {
	switch topic {
	case "":
		fmt.Fprint(os.Stdout, topLevelUsage)
	case "env":
		fmt.Fprint(os.Stdout, envUsage)
	case "hook":
		fmt.Fprint(os.Stdout, hookUsage)
	case "mcp":
		fmt.Fprint(os.Stdout, mcpUsage)
	case "version":
		fmt.Fprint(os.Stdout, versionUsage)
	default:
		writeSafeErr("topocheck", fmt.Errorf("unknown help topic %q", topic))
		return 2
	}
	return 0
}

func runVersion(args []string) int {
	if len(args) == 0 {
		fmt.Printf("topocheck %s\n", resolveVersion())
		return 0
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
		fmt.Fprint(os.Stdout, versionUsage)
		return 0
	}
	writeSafeErr("topocheck", fmt.Errorf("unexpected argument %q", args[0]))
	return 2
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			os.Exit(runVersion(args[1:]))
		case "env":
			os.Exit(runCheck(args[1:], true))
		case "mcp":
			os.Exit(runMCP(args[1:]))
		case "hook":
			os.Exit(runHook(args[1:]))
		case "--help", "-h", "-help":
			if len(args) > 1 {
				writeSafeErr("topocheck", fmt.Errorf("unexpected argument %q", args[1]))
				os.Exit(2)
			}
			os.Exit(printUsage(""))
		case "help":
			if len(args) == 1 {
				os.Exit(printUsage(""))
			}
			if len(args) == 2 {
				os.Exit(printUsage(args[1]))
			}
			writeSafeErr("topocheck", fmt.Errorf("unexpected argument %q", args[2]))
			os.Exit(2)
		}
	}
	os.Exit(runCheck(args, false))
}
