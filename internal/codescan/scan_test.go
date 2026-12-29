package codescan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

// Fixture 20: Ambient OS, CI, and toolchain allowlist
func TestAmbientAllowlist_Fixture20(t *testing.T) {
	allowed := []string{
		"PATH", "HOME", "USER", "SHELL", "PWD", "TMPDIR", "TERM", "LANG",
		"LC_ALL", "LC_CTYPE", "CI", "GITHUB_ACTIONS", "GITHUB_SHA",
		"NODE_ENV", "TZ", "PORT", "DEBUG",
		"GOPATH", "GOOS", "GOARCH", "GOTOOLCHAIN", "CGO_ENABLED",
		"PYTHONPATH", "VIRTUAL_ENV", "DOCKER_HOST", "COMPOSE_PROFILES",
	}
	for _, k := range allowed {
		if !codescan.IsAmbientAllowed(k) {
			t.Fatalf("expected %q to be ambient-allowed", k)
		}
	}

	notAllowed := []string{
		"DATABASE_URL", "JWT_SECRET", "GOOGLE_API_KEY", "GO_APP_TOKEN",
		"PORT_INTERNAL", "CUSTOM_CI_SECRET", "MY_NODE_ENV",
	}
	for _, k := range notAllowed {
		if codescan.IsAmbientAllowed(k) {
			t.Fatalf("expected %q NOT to be ambient-allowed", k)
		}
	}
}

func TestScanWalker_SkipAndCounts(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"src/app.go":            "package app\n",
		"src/app_test.go":       "package app\n",
		"web/index.ts":          "export const x = 1;\n",
		"web/index.test.ts":     "export const t = 1;\n",
		"web/__tests__/mock.js": "const m = 1;\n",
		"py/service.py":         "x = 1\n",
		"py/test_service.py":    "x = 1\n",
		"py/service_test.py":    "x = 1\n",
		"tests/helper.py":       "x = 1\n",
		"node_modules/pkg/a.js": "const n = 1;\n",
		"vendor/mod/a.go":       "package mod\n",
		"dist/bundle.js":        "const b = 1;\n",
		".next/server.js":       "const s = 1;\n",
		".venv/lib/a.py":        "x = 1\n",
		"__pycache__/a.py":      "x = 1\n",
		".git/hooks/sample.py":  "x = 1\n",
		"README.md":             "ignore non-code\n",
	}
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	res, err := codescan.ScanDir(context.Background(), root, codescan.Options{})
	if err != nil {
		t.Fatalf("ScanDir default failed: %v", err)
	}
	if res.FilesScanned != 3 {
		t.Fatalf("default FilesScanned = %d, want 3 (app.go, index.ts, service.py)", res.FilesScanned)
	}

	resTests, err := codescan.ScanDir(context.Background(), root, codescan.Options{IncludeTests: true})
	if err != nil {
		t.Fatalf("ScanDir IncludeTests failed: %v", err)
	}
	if resTests.FilesScanned != 9 {
		t.Fatalf("IncludeTests FilesScanned = %d, want 9 (3 prod + 6 test files, excluding vendor/node_modules/etc)", resTests.FilesScanned)
	}
}
