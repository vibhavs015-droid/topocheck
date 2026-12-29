package safefs_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

func TestRootRegularReadSizeCapAndNotExist(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("a"), int(safefs.MaxFileBytes)+16)
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), big, 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot failed: %v", err)
	}
	defer root.Close()

	got, err := root.ReadFileLimited("ok.txt", safefs.MaxFileBytes)
	if err != nil {
		t.Fatalf("ReadFileLimited ok.txt failed: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q, want %q", string(got), "hello")
	}

	_, err = root.ReadFileLimited("big.txt", safefs.MaxFileBytes)
	if !errors.Is(err, safefs.ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge, got %v", err)
	}

	_, err = root.ReadFileLimited("does_not_exist.txt", safefs.MaxFileBytes)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing in-root file must return os.ErrNotExist, got %v", err)
	}
}

// Fixture 11 + CVE-2026-39822 trailing-slash symlink regression
func TestRootSymlinkContainment_Fixture11(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink privileges vary on Windows")
	}
	outer := t.TempDir()
	repo := filepath.Join(outer, "repo")
	outsideDir := filepath.Join(outer, "outside")
	if err := os.MkdirAll(filepath.Join(repo, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	insideFile := filepath.Join(repo, "sub", "real.env")
	if err := os.WriteFile(insideFile, []byte("PORT=8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Benign in-repo symlink
	if err := os.Symlink(filepath.Join("sub", "real.env"), filepath.Join(repo, "inrepo.env")); err != nil {
		t.Fatal(err)
	}
	// Escaping file symlink
	if err := os.Symlink(outsideFile, filepath.Join(repo, "escape.env")); err != nil {
		t.Fatal(err)
	}
	// Escaping dir symlink + trailing slash CVE-2026-39822 probe
	if err := os.Symlink(outsideDir, filepath.Join(repo, "escdir")); err != nil {
		t.Fatal(err)
	}

	root, err := safefs.OpenRoot(repo)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer root.Close()

	if data, err := root.ReadFileLimited("inrepo.env", safefs.MaxFileBytes); err != nil || string(data) != "PORT=8080\n" {
		t.Fatalf("benign in-repo symlink failed: data=%q err=%v", string(data), err)
	}

	if _, err := root.ReadFileLimited("escape.env", safefs.MaxFileBytes); !errors.Is(err, safefs.ErrSymlinkEscape) {
		t.Fatalf("escaping file symlink must return ErrSymlinkEscape, got %v", err)
	}

	if _, err := root.ReadFileLimited("escdir/secret.txt", safefs.MaxFileBytes); !errors.Is(err, safefs.ErrSymlinkEscape) {
		t.Fatalf("escaping dir symlink must return ErrSymlinkEscape, got %v", err)
	}

	if _, err := root.StatRegular("escdir/"); !errors.Is(err, safefs.ErrSymlinkEscape) && !errors.Is(err, safefs.ErrNonRegularFile) {
		t.Fatalf("trailing-slash escaping dir symlink must fail containment, got %v", err)
	}

	if _, err := root.ReadFileLimited("../outside/secret.txt", safefs.MaxFileBytes); !errors.Is(err, safefs.ErrSymlinkEscape) {
		t.Fatalf("parent traversal must return ErrSymlinkEscape, got %v", err)
	}
}
