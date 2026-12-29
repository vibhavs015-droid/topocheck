//go:build unix

package envlex_test

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

// Fixture 12 via LexFile: FIFO .env rejected cleanly without hang
func TestLexFile_FIFORejected_Fixture12(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, ".env"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	done := make(chan error, 1)
	go func() {
		_, lerr := envlex.LexFile(root, ".env")
		done <- lerr
	}()

	select {
	case err := <-done:
		if !errors.Is(err, safefs.ErrNonRegularFile) {
			t.Fatalf("expected ErrNonRegularFile, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LexFile hung on FIFO .env")
	}
}
