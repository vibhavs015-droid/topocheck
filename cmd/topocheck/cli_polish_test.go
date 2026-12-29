package main_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func normalizeCLIOutput(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimSpace(s)
}

func runBinaryCLI(t *testing.T, bin string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = os.Environ()
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec error: %v", err)
		}
	}
	return code, outBuf.String(), errBuf.String()
}

func TestCLI_HelpOutputs(t *testing.T) {
	allCheckFlags := []string{
		"--json",
		"--brief",
		"--strict",
		"--require-full-coverage",
		"--dir",
		"-f, --file",
		"--profile",
		"--env-file",
		"--example-file",
		"--docker-host",
		"--no-docker",
		"--no-ports",
		"--no-code-scan",
		"--include-tests",
		"--timeout",
	}
	topLevelTokens := append([]string{
		"env", "hook", "mcp", "version",
		"Read-only", "Key names only", "network",
		"Exit codes", "0", "1", "2",
	}, allCheckFlags...)
	envTokens := append([]string{"topocheck env", "Zero-Docker"}, allCheckFlags...)
	hookTokens := append([]string{
		"topocheck hook", "claude", "codex", "copilot", "cursor", "portable",
	}, allCheckFlags...)
	mcpTokens := []string{"topocheck mcp", "check_topology", "inspect_env_parity"}
	versionTokens := []string{"topocheck version", "--version", "-v"}

	cases := []struct {
		name       string
		args       []string
		wantTokens []string
	}{
		{"top-level --help", []string{"--help"}, topLevelTokens},
		{"top-level -h", []string{"-h"}, topLevelTokens},
		{"top-level help", []string{"help"}, topLevelTokens},
		{"help env", []string{"help", "env"}, envTokens},
		{"help hook", []string{"help", "hook"}, hookTokens},
		{"help mcp", []string{"help", "mcp"}, mcpTokens},
		{"help version", []string{"help", "version"}, versionTokens},
		{"env --help", []string{"env", "--help"}, envTokens},
		{"env -h", []string{"env", "-h"}, envTokens},
		{"hook --help", []string{"hook", "--help"}, hookTokens},
		{"hook claude --help", []string{"hook", "claude", "--help"}, hookTokens},
		{"mcp --help", []string{"mcp", "--help"}, mcpTokens},
		{"version --help", []string{"version", "--help"}, versionTokens},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, nil, tc.args...)
			if code != 0 {
				t.Fatalf("expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
			}
			if normalizeCLIOutput(stderr) != "" {
				t.Fatalf("expected empty stderr, got %q", stderr)
			}
			out := normalizeCLIOutput(stdout)
			if out == "" {
				t.Fatal("expected non-empty usage on stdout")
			}
			for _, tok := range tc.wantTokens {
				if !strings.Contains(out, tok) {
					t.Fatalf("usage output missing %q:\n%s", tok, out)
				}
			}
		})
	}
}

func TestCLI_VersionOutputs(t *testing.T) {
	for _, args := range [][]string{
		{"version"},
		{"--version"},
		{"-v"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := runCLI(t, nil, args...)
			if code != 0 {
				t.Fatalf("expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
			}
			if normalizeCLIOutput(stderr) != "" {
				t.Fatalf("expected empty stderr, got %q", stderr)
			}
			out := normalizeCLIOutput(stdout)
			const prefix = "topocheck "
			if !strings.HasPrefix(out, prefix) {
				t.Fatalf("expected output to start with %q, got %q", prefix, out)
			}
			ver := strings.TrimPrefix(out, prefix)
			if ver == "" || strings.ContainsAny(ver, " \t\r\n") {
				t.Fatalf("expected a single non-empty version token, got %q", out)
			}
		})
	}
}

func TestCLI_VersionLDFlagsOverride(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "topocheck")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "-ldflags", "-X main.version=v1.2.3", ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	for _, args := range [][]string{
		{"version"},
		{"--version"},
		{"-v"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := runBinaryCLI(t, bin, args...)
			if code != 0 {
				t.Fatalf("expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
			}
			if normalizeCLIOutput(stderr) != "" {
				t.Fatalf("expected empty stderr, got %q", stderr)
			}
			if got := normalizeCLIOutput(stdout); got != "topocheck v1.2.3" {
				t.Fatalf("expected %q, got %q", "topocheck v1.2.3", got)
			}
		})
	}
}

func TestCLI_InvalidInvocationsExit2(t *testing.T) {
	cases := [][]string{
		{"--bogus-flag"},
		{"hook"},
		{"hook", "bogus"},
		{"mcp", "extra"},
		{"version", "extra"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			code, stdout, stderr := runCLI(t, nil, args...)
			if code != 2 {
				t.Fatalf("expected exit 2, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
			}
		})
	}
}
