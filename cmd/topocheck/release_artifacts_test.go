package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestCIWorkflow_GatesCompliance(t *testing.T) {
	ciPath := filepath.Join("..", "..", ".github", "workflows", "ci.yml")
	ciRaw, err := os.ReadFile(ciPath)
	if err != nil {
		t.Fatalf("missing .github/workflows/ci.yml: %v", err)
	}
	var ciDoc map[string]any
	if err := yaml.Unmarshal(ciRaw, &ciDoc); err != nil {
		t.Fatalf("invalid YAML in ci.yml: %v", err)
	}
	if _, ok := ciDoc["jobs"].(map[string]any); !ok {
		t.Fatal("ci.yml missing jobs map")
	}
	ciText := string(ciRaw)
	for _, req := range []string{
		"unit-matrix",
		"ubuntu-latest",
		"macos-latest",
		"windows-latest",
		"go test -race",
		"govulncheck",
		"live-docker-e2e",
		"BIND_MOUNT_WORKTREE_MISMATCH",
		"PORT_COLLISION",
		"ENV_KEY_MISSING_IN_WORKTREE",
		"down -v",
		"skill-security-gate",
		"skills-ref validate ./skills/topocheck",
		"skill-scanner scan ./skills/topocheck --policy balanced --fail-on-severity low",
		"SNYK_TOKEN",
	} {
		if !strings.Contains(ciText, req) {
			t.Fatalf("ci.yml missing required gate/token %q", req)
		}
	}

	relPath := filepath.Join("..", "..", ".github", "workflows", "release.yml")
	relRaw, err := os.ReadFile(relPath)
	if err != nil {
		t.Fatalf("missing .github/workflows/release.yml: %v", err)
	}
	var relDoc map[string]any
	if err := yaml.Unmarshal(relRaw, &relDoc); err != nil {
		t.Fatalf("invalid YAML in release.yml: %v", err)
	}
	relText := string(relRaw)
	for _, req := range []string{"goreleaser", "actions/attest-build-provenance"} {
		if !strings.Contains(relText, req) {
			t.Fatalf("release.yml missing required token %q", req)
		}
	}
}

func TestGoReleaser_ConfigCompliance(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".goreleaser.yaml"))
	if err != nil {
		t.Fatalf("missing .goreleaser.yaml: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid YAML in .goreleaser.yaml: %v", err)
	}
	if v, ok := doc["version"].(int); !ok || v != 2 {
		t.Fatalf(".goreleaser.yaml must set version: 2, got %v", doc["version"])
	}
	if _, hasLegacy := doc["brews"]; hasLegacy {
		t.Fatal(".goreleaser.yaml must use homebrew_casks, not deprecated brews")
	}
	if _, hasCasks := doc["homebrew_casks"]; !hasCasks {
		t.Fatal(".goreleaser.yaml missing homebrew_casks section")
	}
	text := string(raw)
	for _, req := range []string{
		"CGO_ENABLED=0",
		"-trimpath",
		"main.version=",
		"SHA256SUMS",
		"linux",
		"darwin",
		"windows",
		"amd64",
		"arm64",
	} {
		if !strings.Contains(text, req) {
			t.Fatalf(".goreleaser.yaml missing required setting %q", req)
		}
	}
}

func TestNpmPackages_ZeroPostinstallAndSixPlatforms(t *testing.T) {
	npmRoot := filepath.Join("..", "..", "npm")
	cliPkgRaw, err := os.ReadFile(filepath.Join(npmRoot, "cli", "package.json"))
	if err != nil {
		t.Fatalf("missing npm/cli/package.json: %v", err)
	}
	var cliPkg struct {
		Name                 string            `json:"name"`
		Version              string            `json:"version"`
		Bin                  map[string]string `json:"bin"`
		Scripts              map[string]string `json:"scripts"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(cliPkgRaw, &cliPkg); err != nil {
		t.Fatalf("invalid npm/cli/package.json: %v", err)
	}
	if cliPkg.Name != "@topocheck/cli" || cliPkg.Version == "" {
		t.Fatalf("unexpected npm/cli name/version: %q / %q", cliPkg.Name, cliPkg.Version)
	}
	if cliPkg.Bin["topocheck"] != "bin/topocheck.js" {
		t.Fatalf("npm/cli bin.topocheck = %q, want bin/topocheck.js", cliPkg.Bin["topocheck"])
	}
	for _, forbidden := range []string{"preinstall", "install", "postinstall"} {
		if _, exists := cliPkg.Scripts[forbidden]; exists {
			t.Fatalf("npm/cli/package.json must not declare %q script", forbidden)
		}
	}

	platforms := []struct {
		dir string
		pkg string
		os  string
		cpu string
	}{
		{"linux-x64", "@topocheck/cli-linux-x64", "linux", "x64"},
		{"linux-arm64", "@topocheck/cli-linux-arm64", "linux", "arm64"},
		{"darwin-arm64", "@topocheck/cli-darwin-arm64", "darwin", "arm64"},
		{"darwin-x64", "@topocheck/cli-darwin-x64", "darwin", "x64"},
		{"win32-x64", "@topocheck/cli-win32-x64", "win32", "x64"},
		{"win32-arm64", "@topocheck/cli-win32-arm64", "win32", "arm64"},
	}
	if len(cliPkg.OptionalDependencies) != len(platforms) {
		t.Fatalf("optionalDependencies count = %d, want %d", len(cliPkg.OptionalDependencies), len(platforms))
	}

	launcherRaw, err := os.ReadFile(filepath.Join(npmRoot, "cli", "bin", "topocheck.js"))
	if err != nil {
		t.Fatalf("missing npm/cli/bin/topocheck.js: %v", err)
	}
	launcher := string(launcherRaw)
	if !strings.HasPrefix(launcher, "#!/usr/bin/env node") {
		t.Fatal("npm/cli/bin/topocheck.js must start with #!/usr/bin/env node")
	}
	for _, banned := range []string{"http://", "https://", "fetch(", "curl"} {
		if strings.Contains(launcher, banned) {
			t.Fatalf("npm/cli/bin/topocheck.js must be zero-network, found %q", banned)
		}
	}

	for _, p := range platforms {
		if gotVer := cliPkg.OptionalDependencies[p.pkg]; gotVer != cliPkg.Version {
			t.Fatalf("optionalDependencies[%s] = %q, want exact version %q", p.pkg, gotVer, cliPkg.Version)
		}
		if !strings.Contains(launcher, p.pkg) {
			t.Fatalf("npm/cli/bin/topocheck.js missing platform package %q", p.pkg)
		}
		pRaw, err := os.ReadFile(filepath.Join(npmRoot, "platforms", p.dir, "package.json"))
		if err != nil {
			t.Fatalf("missing npm/platforms/%s/package.json: %v", p.dir, err)
		}
		var pPkg struct {
			Name    string            `json:"name"`
			Version string            `json:"version"`
			OS      []string          `json:"os"`
			CPU     []string          `json:"cpu"`
			Scripts map[string]string `json:"scripts"`
		}
		if err := json.Unmarshal(pRaw, &pPkg); err != nil {
			t.Fatalf("invalid npm/platforms/%s/package.json: %v", p.dir, err)
		}
		if pPkg.Name != p.pkg || pPkg.Version != cliPkg.Version {
			t.Fatalf("platform %s name/version mismatch: %+v", p.dir, pPkg)
		}
		if len(pPkg.OS) != 1 || pPkg.OS[0] != p.os || len(pPkg.CPU) != 1 || pPkg.CPU[0] != p.cpu {
			t.Fatalf("platform %s os/cpu mismatch: os=%v cpu=%v", p.dir, pPkg.OS, pPkg.CPU)
		}
		for _, forbidden := range []string{"preinstall", "install", "postinstall"} {
			if _, exists := pPkg.Scripts[forbidden]; exists {
				t.Fatalf("platform %s must not declare %q script", p.dir, forbidden)
			}
		}
	}
}

func TestEvalsAndDemo_TwelveScenariosAndVHSTape(t *testing.T) {
	evalRoot := filepath.Join("..", "..", "evals")
	manRaw, err := os.ReadFile(filepath.Join(evalRoot, "scenarios", "manifest.json"))
	if err != nil {
		t.Fatalf("missing evals/scenarios/manifest.json: %v", err)
	}
	var man struct {
		Scenarios []struct {
			ID               string   `json:"id"`
			Category         string   `json:"category"`
			Title            string   `json:"title"`
			ExpectedFindings []string `json:"expected_findings"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(manRaw, &man); err != nil {
		t.Fatalf("invalid evals/scenarios/manifest.json: %v", err)
	}
	if len(man.Scenarios) != 12 {
		t.Fatalf("expected 12 paired evaluation scenarios, got %d", len(man.Scenarios))
	}
	seenIDs := make(map[string]bool)
	seenFindings := make(map[string]bool)
	cleanControls := 0
	for _, sc := range man.Scenarios {
		if sc.ID == "" || sc.Title == "" || sc.Category == "" {
			t.Fatalf("scenario missing required fields: %+v", sc)
		}
		seenIDs[sc.ID] = true
		if len(sc.ExpectedFindings) == 0 {
			cleanControls++
		}
		for _, f := range sc.ExpectedFindings {
			seenFindings[f] = true
		}
	}
	if len(seenIDs) != 12 {
		t.Fatalf("expected 12 unique scenario IDs, got %d", len(seenIDs))
	}
	if cleanControls < 1 {
		t.Fatal("expected at least 1 clean benign control scenario with empty expected_findings")
	}
	for _, want := range []string{
		"ENV_KEY_MISSING_IN_WORKTREE",
		"BIND_MOUNT_WORKTREE_MISMATCH",
		"PORT_COLLISION",
		"COMPOSE_PROJECT_COLLISION",
		"COMPOSE_ENV_VS_ENVFILE_GAP",
		"CONTAINER_NAME_COLLISION",
	} {
		if !seenFindings[want] {
			t.Fatalf("evals/scenarios/manifest.json missing coverage for %q", want)
		}
	}

	for _, sh := range []string{"score.sh", "setup-demo-tmux.sh", "replay-without.sh"} {
		b, err := os.ReadFile(filepath.Join(evalRoot, sh))
		if err != nil {
			t.Fatalf("missing evals/%s: %v", sh, err)
		}
		if !strings.HasPrefix(string(b), "#!/usr/bin/env bash") {
			t.Fatalf("evals/%s must start with #!/usr/bin/env bash", sh)
		}
	}

	tapeRaw, err := os.ReadFile(filepath.Join(evalRoot, "demo.tape"))
	if err != nil {
		t.Fatalf("missing evals/demo.tape: %v", err)
	}
	tape := string(tapeRaw)
	for _, req := range []string{"Output assets/demo.gif", "Require tmux", "Require topocheck", "topocheck --brief"} {
		if !strings.Contains(tape, req) {
			t.Fatalf("evals/demo.tape missing %q", req)
		}
	}
}

func TestDocsAndLicense_Compliance(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	licRaw, err := os.ReadFile(filepath.Join(repoRoot, "LICENSE"))
	if err != nil {
		t.Fatalf("missing LICENSE: %v", err)
	}
	if !strings.Contains(string(licRaw), "MIT License") {
		t.Fatal("LICENSE must contain MIT License text")
	}

	readmeRaw, err := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if err != nil {
		t.Fatalf("missing README.md: %v", err)
	}
	readme := string(readmeRaw)
	for _, req := range []string{
		"Run `topocheck --json` (read-only, key-names only) before starting Compose or debugging env, port, mount, or worktree errors.",
		"@topocheck/cli",
		"Permanent Non-Goals",
		"BIND_MOUNT_WORKTREE_MISMATCH",
		"ENV_KEY_MISSING_IN_WORKTREE",
		"ENV_KEY_MISSING_IN_ENV",
		"ENV_SYMLINK_ESCAPE",
		"COMPOSE_ENV_FILE_MISSING",
		"PORT_COLLISION",
		"CONTAINER_NAME_COLLISION",
		"COMPOSE_PROJECT_COLLISION",
		"COMPOSE_ENV_VS_ENVFILE_GAP",
		"ENV_KEY_UNDOCUMENTED",
		"ENV_PLACEHOLDER_VALUE",
		"ENV_SYNTAX_ERROR",
		"PORT_DUAL_STACK_UNCERTAIN",
		"ENV_KEY_UNUSED",
		"COMPOSE_STATIC_FALLBACK",
		"DESKTOP_VM_SCOPE",
		"COVERAGE_GAP",
	} {
		if !strings.Contains(readme, req) {
			t.Fatalf("README.md missing required section/token %q", req)
		}
	}

	modRaw, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(modRaw), "gopkg.in/yaml.v3") {
		t.Fatal("go.mod must never depend on archived gopkg.in/yaml.v3")
	}
}
