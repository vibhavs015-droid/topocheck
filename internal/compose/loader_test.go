package compose_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/compose"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

func TestStrippedComposeEnv(t *testing.T) {
	secret := "sk-" + "child_env_leak_canary_123456"
	in := []string{
		"PATH=/usr/bin",
		"HOME=/home/dev",
		"USER=dev",
		"DOCKER_HOST=unix:///var/run/docker.sock",
		"DOCKER_CONTEXT=default",
		"COMPOSE_PROFILES=dev",
		"COMPOSE_FILE=compose.yaml",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"AWS_SECRET_ACCESS_KEY=" + secret,
		"DATABASE_URL=postgres://u:p@h/db",
	}
	got := compose.StrippedComposeEnv(in)
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, secret) || strings.Contains(joined, "AWS_SECRET_ACCESS_KEY") || strings.Contains(joined, "DATABASE_URL") {
		t.Fatalf("StrippedComposeEnv leaked secret env vars: %v", got)
	}
	for _, keep := range []string{"PATH=", "HOME=", "DOCKER_HOST=", "XDG_RUNTIME_DIR="} {
		if !strings.Contains(joined, keep) {
			t.Fatalf("StrippedComposeEnv dropped required key %s: %v", keep, got)
		}
	}
}

// Fixture 37: Failing/unavailable compose CLI triggers COMPOSE_STATIC_FALLBACK cleanly
func TestLoad_DynamicIncludeTriggersFallback_Fixture37(t *testing.T) {
	dir := t.TempDir()
	yamlBody := `
include:
  - ${INCLUDE_A}/base.yaml
services:
  api:
    image: alpine
    ports:
      - "${API_PORT:-8080}:8080"
`
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(yamlBody), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Point ComposeBin to a nonexistent binary to deterministically force fallback without touching host Docker
	m, err := compose.Load(context.Background(), root, compose.LoadOptions{
		ComposeBin: filepath.Join(dir, "nonexistent-docker-bin"),
	})
	if err != nil {
		t.Fatalf("Fixture 37 Load fallback failed: %v", err)
	}
	if !m.HasCompose || !m.UsedFallback {
		t.Fatalf("Fixture 37 expected HasCompose=true & UsedFallback=true, got %+v", m)
	}
	if api, ok := m.Services["api"]; !ok || len(api.Ports) != 1 || api.Ports[0].PublishedStart != 8080 {
		t.Fatalf("Fixture 37 fallback services mismatch: %+v", m.Services)
	}
}
