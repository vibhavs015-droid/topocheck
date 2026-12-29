package codescan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

func TestScanWalker_SkipsToolingAndNestedWorktrees(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"src/app.go":                    "package app\nimport \"os\"\nfunc f() { _ = os.Getenv(\"APP_KEY\") }\n",
		".tools/go/src/fake.go":         "package fake\nimport \"os\"\nfunc f(k string) { _ = os.Getenv(\"TOOLS_STDLIB_FAKE\"); _ = os.Getenv(k) }\n",
		".claude/worktrees/feat/app.go": "package feat\nimport \"os\"\nfunc f() { _ = os.Getenv(\"NESTED_WT_FAKE\") }\n",
		".worktrees/other/app.go":       "package other\nimport \"os\"\nfunc f() { _ = os.Getenv(\"NESTED_WT2_FAKE\") }\n",
		".cache/gen/app.js":             "const x = process.env.CACHE_FAKE;\n",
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
		t.Fatalf("ScanDir failed: %v", err)
	}
	if res.FilesScanned != 1 {
		t.Fatalf("FilesScanned = %d, want 1", res.FilesScanned)
	}
	if res.HasDynamicEnv {
		t.Fatal("HasDynamicEnv = true, want false (dynamic call only in skipped .tools)")
	}
	if !res.Keys["APP_KEY"] {
		t.Fatalf("Keys missing APP_KEY: %v", res.Keys)
	}
	for _, forbidden := range []string{
		"TOOLS_STDLIB_FAKE",
		"NESTED_WT_FAKE",
		"NESTED_WT2_FAKE",
		"CACHE_FAKE",
	} {
		if res.Keys[forbidden] {
			t.Fatalf("Keys unexpectedly contains %q from skipped directory: %v", forbidden, res.Keys)
		}
	}
}

func TestAmbientAllowlist_CLIConventions(t *testing.T) {
	for _, key := range []string{"NO_COLOR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME"} {
		if !codescan.IsAmbientAllowed(key) {
			t.Fatalf("expected %q to be ambient-allowed", key)
		}
	}
}
