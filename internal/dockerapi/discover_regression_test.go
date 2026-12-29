package dockerapi_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/dockerapi"
)

func TestDiscoverEndpoint_MissingContextMetaFallsBackToPlatformSocket(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".docker", "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".docker", "config.json"), []byte(`{"currentContext":"missing-ctx"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wantSock := filepath.Join(home, ".docker", "run", "docker.sock")
	if err := os.WriteFile(wantSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	ep, err := dockerapi.DiscoverEndpoint(dockerapi.DiscoverOptions{
		HomeDir: home,
		HostOS:  "darwin",
	})
	if err != nil {
		t.Fatalf("expected fallback to platform socket when context meta is missing, got err=%v", err)
	}
	if ep.Kind != "unix" || ep.Address != wantSock {
		t.Fatalf("unexpected fallback endpoint: %+v, want %s", ep, wantSock)
	}
}

func TestDiscoverEndpoint_RemoteContextStillRefused(t *testing.T) {
	home := t.TempDir()
	ctxName := "remote-prod"
	if err := os.MkdirAll(filepath.Join(home, ".docker", "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".docker", "run", "docker.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".docker", "config.json"), []byte(`{"currentContext":"`+ctxName+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(ctxName))
	metaDir := filepath.Join(home, ".docker", "contexts", "meta", hex.EncodeToString(sum[:]))
	if err := os.MkdirAll(metaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	metaJSON := `{"Name":"remote-prod","Endpoints":{"docker":{"Host":"tcp://10.0.0.5:2376"}}}`
	if err := os.WriteFile(filepath.Join(metaDir, "meta.json"), []byte(metaJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := dockerapi.DiscoverEndpoint(dockerapi.DiscoverOptions{
		HomeDir: home,
		HostOS:  "darwin",
	})
	if !errors.Is(err, dockerapi.ErrRemoteDockerHost) {
		t.Fatalf("remote context must immediately return ErrRemoteDockerHost, got %v", err)
	}
}
