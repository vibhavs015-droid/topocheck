//go:build unix

package dockerapi_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/dockerapi"
)

func TestDiscoverEndpoint_FIFOConfigDoesNotHang(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".docker"), 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(home, ".docker", "config.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := dockerapi.DiscoverEndpoint(dockerapi.DiscoverOptions{
			HomeDir: home,
			HostOS:  "darwin",
		})
		done <- err
	}()

	select {
	case <-done:
		// Returning cleanly (without hanging) is the invariant.
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("DiscoverEndpoint hung on FIFO ~/.docker/config.json")
	}
}
