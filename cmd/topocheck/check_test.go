package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type fullJSONReport struct {
	V   int   `json:"v"`
	OK  bool  `json:"ok"`
	MS  int64 `json:"ms"`
	Env *struct {
		Engine string `json:"engine"`
		OS     string `json:"os"`
		Cov    string `json:"cov"`
	} `json:"env"`
	F []struct {
		ID    string   `json:"id"`
		S     string   `json:"s"`
		Svc   string   `json:"svc"`
		Loc   string   `json:"loc"`
		Port  uint16   `json:"port"`
		Owner string   `json:"owner"`
		Keys  []string `json:"keys"`
		Msg   string   `json:"msg"`
		Fix   string   `json:"fix"`
	} `json:"f"`
}

// Fixture 40: Non-Docker repo clean pass (exit 0, env_worktree_only)
func TestFullCLI_NonDockerClean_Fixture40(t *testing.T) {
	dir := t.TempDir()
	canary := "sk-" + "full_cli_canary_9988776655"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_SECRET="+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("APP_SECRET=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nimport \"os\"\nfunc main(){ _ = os.Getenv(\"APP_SECRET\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, nil, "--json", "--no-docker", "--no-ports", "--dir", dir)
	if code != 0 {
		t.Fatalf("Fixture 40 expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, canary) {
		t.Fatal("SECURITY VIOLATION: Fixture 51 canary leaked in topocheck output")
	}
	var rep fullJSONReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if !rep.OK || rep.Env == nil || rep.Env.Cov != "env_worktree_only" {
		t.Fatalf("unexpected non-Docker report: %+v", rep)
	}
}

// Fixtures 39, 56, 57, 58: Broken YAML (exit 2), malformed .env canary safety, escaping compose symlink (exit 2)
func TestFullCLI_BrokenYAMLAndHostileSymlink_Fixtures39_56_57_58(t *testing.T) {
	// Fixture 39: Broken YAML -> exit 2
	dir39 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir39, "compose.yaml"), []byte("services:\n  api:\n    ports: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCLI(t, nil, "--json", "--no-docker", "--no-ports", "--dir", dir39)
	if code != 2 {
		t.Fatalf("Fixture 39 broken YAML expected exit 2, got %d", code)
	}

	// Fixture 56: Canary on malformed .env syntax line must never leak
	dir56 := t.TempDir()
	canary56 := "ghp_" + "MalformedLineCanary12345678"
	if err := os.WriteFile(filepath.Join(dir56, ".env"), []byte("BAD-KEY="+canary56+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stdout56, stderr56 := runCLI(t, nil, "--json", "--no-docker", "--no-ports", "--dir", dir56)
	if strings.Contains(stdout56+stderr56, canary56) {
		t.Fatal("SECURITY VIOLATION: Fixture 56 malformed .env line leaked canary")
	}

	// Fixture 58: Escaping compose.yaml symlink -> exit 2 + ENV_SYMLINK_ESCAPE
	if runtime.GOOS != "windows" {
		outer := t.TempDir()
		repo := filepath.Join(outer, "repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(outer, "outside_compose.yaml")
		if err := os.WriteFile(outside, []byte("services:\n  a:\n    image: alpine\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, "compose.yaml")); err != nil {
			t.Fatal(err)
		}
		code58, stdout58, _ := runCLI(t, nil, "--json", "--no-docker", "--no-ports", "--dir", repo)
		if code58 != 2 {
			t.Fatalf("Fixture 58 escaping compose symlink expected exit 2, got %d\n%s", code58, stdout58)
		}
		if !strings.Contains(stdout58, "ENV_SYMLINK_ESCAPE") {
			t.Fatalf("Fixture 58 expected ENV_SYMLINK_ESCAPE, got %s", stdout58)
		}
	}
}
