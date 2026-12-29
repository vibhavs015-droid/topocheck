package dockerapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/dockerapi"
)

// Fixture 50: Remote tcp:// and ssh:// refused with ErrRemoteDockerHost and ZERO network dials
func TestDiscoverEndpoint_RemoteRefusedAndContextPrecedence_Fixture50(t *testing.T) {
	for _, remote := range []string{"tcp://10.0.0.5:2376", "ssh://user@prod.example.com", "http://127.0.0.1:2375"} {
		_, err := dockerapi.DiscoverEndpoint(dockerapi.DiscoverOptions{
			DockerHostFlag: remote,
			HostOS:         "linux",
		})
		if !errors.Is(err, dockerapi.ErrRemoteDockerHost) {
			t.Fatalf("Fixture 50 remote %q expected ErrRemoteDockerHost, got %v", remote, err)
		}
	}

	// Context discovery via ~/.docker/config.json -> ~/.docker/contexts/meta/<sha256>/meta.json
	home := t.TempDir()
	ctxName := "orbstack"
	sockPath := filepath.Join(home, "orb.sock")
	if err := os.WriteFile(sockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".docker"), 0o755); err != nil {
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
	metaJSON := `{"Name":"orbstack","Endpoints":{"docker":{"Host":"unix://` + filepath.ToSlash(sockPath) + `"}}}`
	if err := os.WriteFile(filepath.Join(metaDir, "meta.json"), []byte(metaJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ep, err := dockerapi.DiscoverEndpoint(dockerapi.DiscoverOptions{
		HomeDir: home,
		HostOS:  "darwin",
	})
	if err != nil {
		t.Fatalf("context discovery failed: %v", err)
	}
	if ep.Kind != "unix" || ep.Address != filepath.ToSlash(sockPath) {
		t.Fatalf("unexpected context endpoint: %+v", ep)
	}
}

// Fixture 54: Decode-time EnvKeyList strips secret values
func TestEnvKeyList_DecodeTimeStrip_Fixture54(t *testing.T) {
	canary := "sk-" + "docker_config_env_canary_44332211"
	raw := []byte(`["DATABASE_URL=postgres://u:` + canary + `@db/app","JWT_SECRET=` + canary + `","BARE_KEY"]`)
	var keys dockerapi.EnvKeyList
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("EnvKeyList UnmarshalJSON failed: %v", err)
	}
	if len(keys) != 3 || keys[0] != "DATABASE_URL" || keys[1] != "JWT_SECRET" || keys[2] != "BARE_KEY" {
		t.Fatalf("unexpected stripped keys: %v", keys)
	}
	if strings.Contains(fmt.Sprintf("%#v", keys), canary) {
		t.Fatal("SECURITY VIOLATION: EnvKeyList retained container secret canary")
	}
}

func FuzzEnvKeyList(f *testing.F) {
	canary := "ghp_" + "FuzzDockerCanary99887766"
	f.Add(`["KEY=` + canary + `","EMPTY=","BARE"]`)
	f.Add(`["MULTI=a=b=` + canary + `"]`)
	f.Fuzz(func(t *testing.T, payload string) {
		var keys dockerapi.EnvKeyList
		_ = json.Unmarshal([]byte(payload), &keys)
		if strings.Contains(payload, canary) && strings.Contains(fmt.Sprintf("%#v", keys), canary) {
			t.Fatal("SECURITY VIOLATION: FuzzEnvKeyList retained canary bytes")
		}
	})
}

// Fixtures 41, 49, 54: Mock Unix-socket Docker Engine verifies GET-only, rootless detection, and 0 secret retention
func TestClient_MockUnixSocketEngine_Fixtures41_49_54(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket mock server test runs on Unix")
	}
	sockDir, err := os.MkdirTemp("", "tc-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "d.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	canary := "sk-" + "live_mock_docker_secret_77665544"
	var nonGetCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			atomic.AddInt32(&nonGetCalls, 1)
			http.Error(w, "write forbidden", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/info":
			_, _ = w.Write([]byte(`{"OperatingSystem":"Ubuntu 24.04","OSType":"linux","Name":"dev","ServerVersion":"27.5.0","SecurityOptions":["name=seccomp","name=rootless"]}`))
		case "/containers/json":
			_, _ = w.Write([]byte(`[{"Id":"abc123","Names":["/myapp-api-1"],"Labels":{"com.docker.compose.project":"myapp","com.docker.compose.service":"api","com.docker.compose.project.working_dir":"/repo/main"},"Ports":[{"IP":"0.0.0.0","PrivatePort":8080,"PublicPort":8080,"Type":"tcp"}],"Mounts":[{"Type":"bind","Source":"/repo/main","Destination":"/app"}]}]`))
		case "/containers/abc123/json":
			_, _ = w.Write([]byte(`{"Id":"abc123","Name":"/myapp-api-1","Config":{"Env":["API_KEY=` + canary + `","PORT=8080"]}}`))
		default:
			http.NotFound(w, r)
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cli, err := dockerapi.NewClient(dockerapi.Endpoint{Kind: "unix", Address: sockPath, Source: "test"}, 1500*time.Millisecond)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	snap, err := cli.Collect(context.Background(), map[string]bool{"myapp": true}, nil)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if atomic.LoadInt32(&nonGetCalls) != 0 {
		t.Fatal("SECURITY VIOLATION: Docker client issued non-GET HTTP request")
	}
	if !snap.Available || !snap.Info.IsRootless || len(snap.Containers) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if strings.Contains(fmt.Sprintf("%#v", snap), canary) {
		t.Fatal("SECURITY VIOLATION: Snapshot retained container secret canary")
	}
	c := snap.Containers[0]
	if c.Name != "myapp-api-1" || c.Project != "myapp" || c.Service != "api" || len(c.EnvKeys) != 2 || c.EnvKeys[0] != "API_KEY" {
		t.Fatalf("unexpected container metadata: %+v", c)
	}
}
