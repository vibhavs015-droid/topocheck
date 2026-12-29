package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/vibhavs015-droid/topocheck/internal/mcp"
	"github.com/vibhavs015-droid/topocheck/internal/render"
)

func isKnownHarness(harness string) bool {
	switch strings.ToLower(strings.TrimSpace(harness)) {
	case "claude", "codex", "copilot", "cursor", "portable":
		return true
	default:
		return false
	}
}

func runHook(args []string) int {
	if len(args) == 0 {
		writeSafeErr("topocheck", errors.New("usage: topocheck hook <claude|codex|copilot|cursor|portable>"))
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "-help" {
		fmt.Fprint(os.Stdout, hookUsage)
		return 0
	}
	harness := args[0]
	if !isKnownHarness(harness) {
		writeSafeErr("topocheck", render.ErrUnknownHarness)
		return 2
	}
	opts, dirSet, err := parseCheckArgsTracked(args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(os.Stdout, hookUsage)
			return 0
		}
		writeSafeErr("topocheck", err)
		return 2
	}
	if !dirSet && stdinCarriesPayload() {
		if cwd := render.ParseHookCWD(os.Stdin); cwd != "" {
			opts.dir = cwd
		}
	}

	rep, exit, err := executeCheck(context.Background(), opts, false)
	if err != nil {
		writeSafeErr("topocheck", err)
		return 2
	}
	if exit == 2 {
		// Fatal check failure (e.g. symlink escape) keeps hook's exit 2 contract.
		return 2
	}

	out, err := render.RenderHook(harness, rep)
	if err != nil {
		writeSafeErr("topocheck", err)
		return 2
	}
	if len(out) > 0 {
		if _, err := os.Stdout.Write(out); err != nil {
			return 2
		}
		clear(out)
	}
	return 0
}

// stdinCarriesPayload reports whether stdin may carry the harness JSON `cwd`
// payload (pipe or redirected file). Character devices (TTY, /dev/null) never
// carry it, and reading a TTY would block until the user sends EOF.
func stdinCarriesPayload() bool {
	if os.Stdin == nil {
		return false
	}
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice == 0
}

func runMCP(args []string) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "-help") {
		fmt.Fprint(os.Stdout, mcpUsage)
		return 0
	}
	if len(args) > 0 {
		writeSafeErr("topocheck", fmt.Errorf("unexpected argument %q", args[0]))
		return 2
	}
	srv := mcp.NewServer(&agentHandler{}, resolveVersion())
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		writeSafeErr("topocheck", err)
		return 2
	}
	return 0
}

type agentHandler struct{}

func (h *agentHandler) CheckTopology(ctx context.Context, args mcp.CheckTopologyArgs) (render.Report, error) {
	opts := defaultCheckOptions()
	if strings.TrimSpace(args.Dir) != "" {
		opts.dir = args.Dir
	}
	opts.files = stringList(args.Files)
	opts.profiles = stringList(args.Profiles)
	rep, exit, err := executeCheck(ctx, opts, false)
	return agentCheckResult(rep, exit, err)
}

func (h *agentHandler) InspectEnvParity(ctx context.Context, args mcp.InspectEnvParityArgs) (render.Report, error) {
	opts := defaultCheckOptions()
	if strings.TrimSpace(args.Dir) != "" {
		opts.dir = args.Dir
	}
	opts.envFile = args.Env
	opts.exampleFile = args.Example
	rep, exit, err := executeCheck(ctx, opts, true)
	return agentCheckResult(rep, exit, err)
}

// agentCheckResult maps fatal check failures (exit 2: containment escapes,
// non-regular files, broken YAML, inaccessible dirs) to a fixed non-secret
// error so MCP tools/call reports isError:true. Topology blockers (exit 1)
// remain reportable results with isError:false.
func agentCheckResult(rep render.Report, exit int, err error) (render.Report, error) {
	if err != nil || exit == 2 {
		return render.Report{}, errors.New("fatal check error: unsafe or invalid input")
	}
	return rep, nil
}
