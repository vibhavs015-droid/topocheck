//go:build unix

package safefs_test

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

// Fixture 12: FIFO named pipe rejected immediately without hang
func TestRootRejectsFIFOWithoutHang_Fixture12(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "pipe.env")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer root.Close()

	done := make(chan error, 1)
	go func() {
		_, rerr := root.ReadFileLimited("pipe.env", safefs.MaxFileBytes)
		done <- rerr
	}()

	select {
	case err := <-done:
		if !errors.Is(err, safefs.ErrNonRegularFile) {
			t.Fatalf("expected ErrNonRegularFile for FIFO, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFileLimited hung on FIFO named pipe")
	}
}
