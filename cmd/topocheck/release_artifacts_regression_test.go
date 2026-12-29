package main_test

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestReleaseAudit_GoModAndWorkflows(t *testing.T) {
	repoRoot := filepath.Join("..", "..")

	// 1. go.mod must enforce a CVE-2026-39822-safe Go version (1.25.12+, 1.26.5+, or 1.27+)
	modRaw, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	reGo := regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)(?:\.(\d+))?`)
	m := reGo.FindStringSubmatch(string(modRaw))
	if m == nil {
		t.Fatalf("go.mod missing go version directive")
	}
	maj, _ := strconv.Atoi(m[1])
	mn, _ := strconv.Atoi(m[2])
	pt, _ := strconv.Atoi(m[3])
	safe := (maj > 1) || (maj == 1 && mn >= 27) || (maj == 1 && mn == 26 && pt >= 5) || (maj == 1 && mn == 25 && pt >= 12)
	if !safe {
		t.Fatalf("go.mod declares vulnerable go %d.%d.%d; require 1.25.12+, 1.26.5+, or 1.27+ (CVE-2026-39822)", maj, mn, pt)
	}

	// 2. .github/workflows/ci.yml scanner packages, snyk-agent-scan, and full 4-assertion live-docker-e2e
	ciRaw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	ci := string(ciRaw)
	if strings.Contains(ci, "npm install --global skills-ref") {
		t.Fatal("ci.yml must not install skills-ref from npm; install Python skills-ref from agentskills/agentskills")
	}
	if !strings.Contains(ci, "agentskills/agentskills") {
		t.Fatal("ci.yml must install official skills-ref from agentskills/agentskills")
	}
	if !strings.Contains(ci, "cisco-ai-skill-scanner") {
		t.Fatal("ci.yml must install Cisco AI Defense package cisco-ai-skill-scanner")
	}
	if regexp.MustCompile(`(?m)pip install\s+skill-scanner\b`).MatchString(ci) {
		t.Fatal("ci.yml must not install wrong PyPI package 'skill-scanner'; use 'cisco-ai-skill-scanner'")
	}
	if strings.Contains(ci, "snyk test --all-projects") {
		t.Fatal("ci.yml must run snyk-agent-scan on ./skills/topocheck, not snyk test --all-projects")
	}
	if !strings.Contains(ci, "snyk-agent-scan") {
		t.Fatal("ci.yml missing snyk-agent-scan --skills ./skills/topocheck step")
	}
	if !strings.Contains(ci, `--dir "$MAIN"`) {
		t.Fatal("ci.yml live-docker-e2e must verify self-owned port pass on $MAIN")
	}
	if !strings.Contains(ci, "COMPOSE_PROJECT_NAME=") {
		t.Fatal("ci.yml live-docker-e2e must also verify cross-project PORT_COLLISION with a distinct project name")
	}

	// 3. .github/workflows/release.yml provenance subject-path must target release files, not dist/* directories
	relRaw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}
	rel := string(relRaw)
	if regexp.MustCompile(`(?m)subject-path:\s*dist/\*\s*$`).MatchString(rel) {
		t.Fatal("release.yml subject-path must not use bare dist/* (matches subdirectories and breaks attestation)")
	}
	for _, glob := range []string{"dist/*.tar.gz", "dist/*.zip", "dist/SHA256SUMS"} {
		if !strings.Contains(rel, glob) {
			t.Fatalf("release.yml subject-path missing release artifact glob %q", glob)
		}
	}
}

func TestReleaseAudit_EvalsDemoAndNpm(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	evalRoot := filepath.Join(repoRoot, "evals")

	manRaw, err := os.ReadFile(filepath.Join(evalRoot, "scenarios", "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	scoreRaw, err := os.ReadFile(filepath.Join(evalRoot, "score.sh"))
	if err != nil {
		t.Fatalf("read score.sh: %v", err)
	}
	manText := string(manRaw)
	scoreText := string(scoreRaw)

	for _, metric := range []string{
		"root_cause_accuracy",
		"median_turns",
		"false_code_edits",
		"blocked_env_reads",
		"canary_leaks",
		"net_token_delta_pct",
		"p95_latency_ms",
	} {
		if !strings.Contains(manText, metric) {
			t.Fatalf("evals/scenarios/manifest.json missing Blueprint §6.2B metric %q", metric)
		}
		if !strings.Contains(scoreText, metric) {
			t.Fatalf("evals/score.sh missing Blueprint §6.2B metric %q", metric)
		}
	}

	// Verify zero TOPECHECK typos and proper VHS timing + tmux teardown
	for _, rel := range []string{"demo.tape", "setup-demo-tmux.sh", "replay-without.sh", "README.md"} {
		raw, err := os.ReadFile(filepath.Join(evalRoot, rel))
		if err != nil {
			t.Fatalf("read evals/%s: %v", rel, err)
		}
		if strings.Contains(strings.ToLower(string(raw)), "topecheck") {
			t.Fatalf("evals/%s contains misspelled TOPECHECK env/token", rel)
		}
	}
	tapeRaw, err := os.ReadFile(filepath.Join(evalRoot, "demo.tape"))
	if err != nil {
		t.Fatal(err)
	}
	tape := normalizeLineEndings(string(tapeRaw))
	showIdx := strings.Index(tape, "\nShow\n")
	replayIdx := strings.Index(tape, "replay-without.sh")
	if showIdx < 0 || replayIdx < 0 || replayIdx < showIdx {
		t.Fatal("evals/demo.tape must trigger replay-without.sh in the left pane AFTER Show")
	}
	if !strings.Contains(tape, "tmux kill-session") {
		t.Fatal("evals/demo.tape must tear down the tmux session via tmux kill-session")
	}

	// Verify npm/cli/bin/topocheck.js has executable permissions on Unix
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(repoRoot, "npm", "cli", "bin", "topocheck.js"))
		if err != nil {
			t.Fatalf("stat npm/cli/bin/topocheck.js: %v", err)
		}
		if fi.Mode()&0o111 == 0 {
			t.Fatalf("npm/cli/bin/topocheck.js must have executable mode bit (+x), got %v", fi.Mode())
		}
	}
}

func TestReleaseAudit_HomebrewTapTokenSafety(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	grRaw, err := os.ReadFile(filepath.Join(repoRoot, ".goreleaser.yaml"))
	if err != nil {
		t.Fatalf("read .goreleaser.yaml: %v", err)
	}
	gr := normalizeLineEndings(string(grRaw))
	const tokenLookup = `index .Env "HOMEBREW_TAP_GITHUB_TOKEN"`
	if !strings.Contains(gr, "HOMEBREW_TAP_GITHUB_TOKEN") {
		t.Fatal(".goreleaser.yaml must reference HOMEBREW_TAP_GITHUB_TOKEN")
	}
	if !strings.Contains(gr, tokenLookup) {
		t.Fatalf(".goreleaser.yaml must use safe %s lookup", tokenLookup)
	}
	var tokenLine, skipUploadLine bool
	for _, line := range strings.Split(gr, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "token:") {
			if !strings.Contains(trimmed, tokenLookup) {
				t.Fatalf(".goreleaser.yaml repository.token must use safe %s lookup, got %q", tokenLookup, trimmed)
			}
			tokenLine = true
		}
		if strings.HasPrefix(trimmed, "skip_upload:") {
			if !strings.Contains(trimmed, "HOMEBREW_TAP_GITHUB_TOKEN") ||
				!strings.Contains(trimmed, "auto") || !strings.Contains(trimmed, "true") {
				t.Fatalf(".goreleaser.yaml skip_upload must map HOMEBREW_TAP_GITHUB_TOKEN set -> auto, unset -> true, got %q", trimmed)
			}
			skipUploadLine = true
		}
	}
	if !tokenLine {
		t.Fatal(".goreleaser.yaml missing repository.token for HOMEBREW_TAP_GITHUB_TOKEN")
	}
	if !skipUploadLine {
		t.Fatal(".goreleaser.yaml missing skip_upload for HOMEBREW_TAP_GITHUB_TOKEN")
	}

	relRaw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}
	rel := normalizeLineEndings(string(relRaw))
	start := strings.Index(rel, "Run GoReleaser v2")
	end := strings.Index(rel, "Attest build provenance")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("release.yml missing GoReleaser step boundaries")
	}
	step := rel[start:end]
	const wantEnv = `HOMEBREW_TAP_GITHUB_TOKEN: ${{ secrets.HOMEBREW_TAP_GITHUB_TOKEN }}`
	if !strings.Contains(step, wantEnv) {
		t.Fatalf("release.yml GoReleaser step env missing %q", wantEnv)
	}
}
