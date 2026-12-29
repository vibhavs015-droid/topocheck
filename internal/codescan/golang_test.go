package codescan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

// Fixture 18 + Fixture 19 (Go): os.Getenv, os.LookupEnv, syscall.Getenv, aliases, comments ignored, *_test.go skipped
func TestScanGo_Fixture18And19(t *testing.T) {
	src := []byte(`package cfg

import (
	myos "os"
	"syscall"
)

// os.Getenv("COMMENTED_OUT_KEY")
/*
	myos.LookupEnv("BLOCK_COMMENT_KEY")
*/
func Load(prefix string) {
	_ = myos.Getenv("DATABASE_URL")
	_, _ = myos.LookupEnv("REDIS_URL")
	_, _ = syscall.Getenv("SYSCALL_TOKEN")
	_ = myos.Getenv("PATH")
}
`)
	refs, dyn, err := codescan.ScanGo("cfg.go", src)
	if err != nil {
		t.Fatalf("ScanGo error: %v", err)
	}
	if dyn {
		t.Fatal("expected hasDynamic=false for static Go calls")
	}
	got := make(map[string]bool)
	for _, r := range refs {
		got[r.Key] = true
		if r.Lang != "go" {
			t.Fatalf("unexpected Lang %q", r.Lang)
		}
	}
	for _, want := range []string{"DATABASE_URL", "REDIS_URL", "SYSCALL_TOKEN", "PATH"} {
		if !got[want] {
			t.Fatalf("missing Go key %q in %+v", want, refs)
		}
	}
	for _, forbidden := range []string{"COMMENTED_OUT_KEY", "BLOCK_COMMENT_KEY"} {
		if got[forbidden] {
			t.Fatalf("commented key %q must not be extracted", forbidden)
		}
	}

	dynSrc := []byte(`package cfg
import "os"
func Dyn(k string) string { return os.Getenv("PFX_" + k) }
`)
	_, dyn, err = codescan.ScanGo("dyn.go", dynSrc)
	if err != nil {
		t.Fatalf("ScanGo dyn error: %v", err)
	}
	if !dyn {
		t.Fatal("Fixture 19: expected hasDynamic=true for os.Getenv(\"PFX_\" + k)")
	}

	// Verify ScanDir skips *_test.go mocks by default
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	testMock := []byte(`package cfg
import "os"
func TestHelper() { _ = os.Getenv("TEST_ONLY_MOCK_KEY") }
`)
	if err := os.WriteFile(filepath.Join(dir, "main_test.go"), testMock, 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	res, err := codescan.ScanDir(context.Background(), root, codescan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Keys["TEST_ONLY_MOCK_KEY"] {
		t.Fatal("Fixture 18: *_test.go keys must be excluded by default")
	}
	if res.Keys["PATH"] || !res.AllowedKeys["PATH"] {
		t.Fatalf("PATH must be in AllowedKeys only, got Keys=%v AllowedKeys=%v", res.Keys, res.AllowedKeys)
	}
}
