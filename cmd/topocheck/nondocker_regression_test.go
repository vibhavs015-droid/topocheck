package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Fixture 40 bare invocation: topocheck --json --dir <non-docker> skips Docker/port probes automatically
func TestFullCLI_BareNonDockerSkipsDaemon_Fixture40(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_KEY=real_val\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("APP_KEY=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nimport \"os\"\nfunc main(){ _ = os.Getenv(\"APP_KEY\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, nil, "--json", "--dir", dir)
	if code != 0 {
		t.Fatalf("bare non-Docker topocheck expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	var rep fullJSONReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if !rep.OK || rep.Env == nil || rep.Env.Cov != "env_worktree_only" || len(rep.F) != 0 {
		t.Fatalf("bare non-Docker repo must emit ok=true, cov=env_worktree_only, 0 findings; got %+v", rep)
	}
}
