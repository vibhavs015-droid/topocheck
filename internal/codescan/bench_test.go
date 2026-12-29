package codescan_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

func build500FileRepo(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	for i := 0; i < 500; i++ {
		sub := filepath.Join(dir, fmt.Sprintf("pkg%02d", i%20))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			tb.Fatal(err)
		}
		switch i % 3 {
		case 0:
			content := fmt.Sprintf("package p\nimport \"os\"\n// os.Getenv(\"FAKE_%d\")\nfunc F%d() string { return os.Getenv(\"GO_SVC_KEY_%d\") }\n", i, i, i%10)
			if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%03d.go", i)), []byte(content), 0o644); err != nil {
				tb.Fatal(err)
			}
		case 1:
			content := fmt.Sprintf("// process.env.FAKE_%d\nexport const v%d = process.env.JS_SVC_KEY_%d;\n", i, i, i%10)
			if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%03d.ts", i)), []byte(content), 0o644); err != nil {
				tb.Fatal(err)
			}
		case 2:
			content := fmt.Sprintf("import os\n\"\"\"os.getenv('FAKE_%d')\"\"\"\nv%d = os.getenv('PY_SVC_KEY_%d')\n", i, i, i%10)
			if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%03d.py", i)), []byte(content), 0o644); err != nil {
				tb.Fatal(err)
			}
		}
	}
	return dir
}

// Fixture 22: 500-file polyglot repo scan accuracy & parallel race safety
func TestScanDir_500Files_Fixture22(t *testing.T) {
	dir := build500FileRepo(t)
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	res, err := codescan.ScanDir(context.Background(), root, codescan.Options{})
	if err != nil {
		t.Fatalf("ScanDir 500 files failed: %v", err)
	}
	if res.FilesScanned != 500 {
		t.Fatalf("FilesScanned = %d, want 500", res.FilesScanned)
	}
	if res.HasDynamicEnv {
		t.Fatal("expected HasDynamicEnv=false on static 500-file fixture")
	}
	for k := range res.Keys {
		if len(k) >= 5 && k[:5] == "FAKE_" {
			t.Fatalf("false positive commented key %q in 500-file repo", k)
		}
	}
	if len(res.Keys) != 30 {
		t.Fatalf("expected 30 distinct keys (10 Go + 10 JS + 10 Py), got %d", len(res.Keys))
	}
}

func BenchmarkScanDir_500Files_Fixture22(b *testing.B) {
	dir := build500FileRepo(b)
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer root.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := codescan.ScanDir(context.Background(), root, codescan.Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
