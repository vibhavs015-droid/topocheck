package compose_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/compose"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

// Fixtures 31-36, 53: override merge, profiles, !override/!reset, required:false env_file, zero secret retention
func TestLoadStatic_Fixtures31To36And53(t *testing.T) {
	dir := t.TempDir()
	canary := "sk-" + "compose_envfile_canary_99887766"
	inlineCanary := "ghp_" + "ComposeInlineSecret1234567890"

	if err := os.WriteFile(filepath.Join(dir, "service.env"), []byte("REDIS_URL="+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseYAML := `
x-common: &common
  environment:
    COMMON_KEY: literal_ignored
    INLINE_SECRET: ` + inlineCanary + `

name: demoapp
services:
  api:
    <<: *common
    image: app:${API_TAG:-latest}
    container_name: demo-api
    ports:
      - "${API_PORT:-8080}:8080"
      - target: 9000
        published: "9090"
        protocol: tcp
    environment:
      - REDIS_PASS=${REDIS_URL}
      - BARE_KEY
    env_file:
      - service.env
      - path: optional.env
        required: false
      - path: missing_required.env
        required: true
    volumes:
      - ./src:/app/src
  debug:
    image: alpine
    profiles: ["debug"]
    ports:
      - "9999:9999"
  hostnet:
    image: alpine
    network_mode: host
    ports:
      - "7777:7777"
`
	overrideYAML := `
services:
  api:
    ports: !override
      - "8081:8080"
    volumes: !reset []
`
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(baseYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "compose.override.yaml"), []byte(overrideYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	m, err := compose.LoadStatic(root, compose.LoadOptions{})
	if err != nil {
		t.Fatalf("LoadStatic failed: %v", err)
	}
	if !m.HasCompose || !m.UsedFallback || m.ProjectName != "demoapp" {
		t.Fatalf("unexpected Model header: %+v", m)
	}

	// Fixture 53: Zero secret canary retained anywhere in Model
	dumped := fmt.Sprintf("%#v", m)
	if strings.Contains(dumped, canary) || strings.Contains(dumped, inlineCanary) {
		t.Fatal("SECURITY VIOLATION: compose.Model retained secret canary from env_file or inline environment")
	}

	// Fixture 35: inactive profile service excluded
	if _, hasDebug := m.Services["debug"]; hasDebug {
		t.Fatal("Fixture 35: inactive profile service 'debug' must be excluded when --profile not set")
	}

	// Fixture 31 + 36: !override replaced ports, !reset cleared volumes
	api, ok := m.Services["api"]
	if !ok {
		t.Fatal("missing api service")
	}
	if len(api.Ports) != 1 || api.Ports[0].PublishedStart != 8081 {
		t.Fatalf("Fixture 36 !override ports failed: %+v", api.Ports)
	}
	if len(api.BindMounts) != 0 {
		t.Fatalf("Fixture 36 !reset volumes failed: %+v", api.BindMounts)
	}

	// network_mode: host skips published host ports
	if hn, ok := m.Services["hostnet"]; ok && len(hn.Ports) != 0 {
		t.Fatalf("network_mode: host must not collect published host ports: %+v", hn.Ports)
	}

	// Fixture 34: required:false missing vs required:true missing
	foundOptMissing := false
	foundReqMissing := false
	for _, ef := range api.EnvFiles {
		if ef.Path == "optional.env" && !ef.Required && ef.Missing {
			foundOptMissing = true
		}
		if ef.Path == "missing_required.env" && ef.Required && ef.Missing {
			foundReqMissing = true
		}
	}
	if !foundOptMissing || !foundReqMissing {
		t.Fatalf("Fixture 34 env_file missing/required flags wrong: %+v", api.EnvFiles)
	}

	// Fixture 35 active profile
	mProf, err := compose.LoadStatic(root, compose.LoadOptions{Profiles: []string{"debug"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, hasDebug := mProf.Services["debug"]; !hasDebug {
		t.Fatal("Fixture 35: active profile service 'debug' must be included when Profiles=['debug']")
	}
}

// Fixture 39: Broken YAML returns error
func TestLoadStatic_BrokenYAML_Fixture39(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  api:\n    ports: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if _, err := compose.LoadStatic(root, compose.LoadOptions{}); err == nil {
		t.Fatal("Fixture 39: expected parse error on broken YAML")
	}
}

// Fixture 58: Committed symlink compose.yaml -> outside repo rejected with ErrSymlinkEscape
func TestLoadStatic_SymlinkEscape_Fixture58(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink privileges vary on Windows")
	}
	outer := t.TempDir()
	repo := filepath.Join(outer, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(outer, "outside_hosts")
	if err := os.WriteFile(outside, []byte("services:\n  x:\n    image: alpine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "compose.yaml")); err != nil {
		t.Fatal(err)
	}
	root, err := safefs.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	_, err = compose.LoadStatic(root, compose.LoadOptions{})
	if !errors.Is(err, safefs.ErrSymlinkEscape) {
		t.Fatalf("Fixture 58 expected ErrSymlinkEscape, got %v", err)
	}
}
