package main_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var testBinPath string

func TestMain(m *testing.M) {
	tmp, err := os.MkdirTemp("", "topocheck-cli-test-*")
	if err != nil {
		panic(err)
	}
	binName := "topocheck"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	testBinPath = filepath.Join(tmp, binName)
	cmd := exec.Command("go", "build", "-o", testBinPath, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, berr := cmd.CombinedOutput(); berr != nil {
		_ = os.RemoveAll(tmp)
		panic("go build failed: " + berr.Error() + "\n" + string(out))
	}
	code := m.Run()
	_ = os.RemoveAll(tmp)
	os.Exit(code)
}

type envJSONReport struct {
	V   int   `json:"v"`
	OK  bool  `json:"ok"`
	MS  int64 `json:"ms"`
	WT  *struct {
		Cur    string `json:"cur"`
		Br     string `json:"br"`
		Linked bool   `json:"linked"`
		Main   string `json:"main"`
	} `json:"wt"`
	Env *struct {
		OS  string `json:"os"`
		Cov string `json:"cov"`
	} `json:"env"`
	F []struct {
		ID   string   `json:"id"`
		S    string   `json:"s"`
		Loc  string   `json:"loc"`
		Keys []string `json:"keys"`
		Msg  string   `json:"msg"`
		Fix  string   `json:"fix"`
	} `json:"f"`
}

func runCLI(t *testing.T, extraEnv []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(testBinPath, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec error: %v", err)
		}
	}
	return code, outBuf.String(), errBuf.String()
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

// Fixture 21: Clean polyglot JS + Python + Go repo passes topocheck env --json with exit 0 and 0 false positives
func TestEnvCLI_CleanPolyglot_Fixture21(t *testing.T) {
	dir := t.TempDir()
	canary := "sk-" + "live_polyglot_canary_1234567890"
	files := map[string]string{
		".env":            "DATABASE_URL=postgres://localhost/app\nAPI_KEY=" + canary + "\nPY_TOKEN=realval\n",
		".env.example":    "DATABASE_URL=CHANGE_ME\nAPI_KEY=CHANGE_ME\nPY_TOKEN=CHANGE_ME\n",
		"main.go":         "package main\nimport \"os\"\n// os.Getenv(\"COMMENT_GO\")\nfunc main(){ _ = os.Getenv(\"DATABASE_URL\"); _ = os.Getenv(\"PATH\") }\n",
		"main_test.go":    "package main\nimport \"os\"\nfunc TestX(){ _ = os.Getenv(\"TEST_GO_MOCK\") }\n",
		"web/app.ts":      "// process.env.COMMENT_TS\nexport const k = process.env.API_KEY;\nexport const e = process.env.NODE_ENV;\n",
		"web/app.test.ts": "process.env.TEST_TS_MOCK = '1';\n",
		"worker/run.py":   "import os\n\"\"\"os.getenv('DOC_PY')\"\"\"\ntok = os.getenv('PY_TOKEN')\n",
	}
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	code, stdout, stderr := runCLI(t, nil, "env", "--json", "--dir", dir)
	if code != 0 {
		t.Fatalf("Fixture 21 expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, canary) {
		t.Fatal("SECURITY VIOLATION: canary leaked in topocheck env output")
	}
	var rep envJSONReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if rep.V != 1 || !rep.OK || rep.Env == nil || rep.Env.Cov != "env_worktree_only" {
		t.Fatalf("unexpected report header: %+v", rep)
	}
	if len(rep.F) != 0 {
		t.Fatalf("Fixture 21 expected 0 findings on clean polyglot repo, got %+v", rep.F)
	}
}

func TestEnvCLI_LinkedWorktreeDriftAndBriefNoColor(t *testing.T) {
	base := t.TempDir()
	mainDir := filepath.Join(base, "main")
	if err := os.MkdirAll(mainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, mainDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(mainDir, ".env.example"), []byte("DATABASE_URL=CHANGE_ME\nJWT_SECRET=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainDir, "app.go"), []byte("package a\nimport \"os\"\nfunc f(){ _=os.Getenv(\"DATABASE_URL\"); _=os.Getenv(\"JWT_SECRET\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, mainDir, "add", ".env.example", "app.go")
	runGitCmd(t, mainDir, "-c", "user.name=t", "-c", "user.email=t@e.com", "commit", "-m", "init")

	canary := "ghp_" + "WorktreeMainSecret987654321"
	if err := os.WriteFile(filepath.Join(mainDir, ".env"), []byte("DATABASE_URL=real\nJWT_SECRET="+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wtDir := filepath.Join(base, "wt-fix")
	runGitCmd(t, mainDir, "worktree", "add", "-b", "fix-auth", wtDir)

	code, stdout, stderr := runCLI(t, nil, "env", "--json", "--dir", wtDir)
	if code != 1 {
		t.Fatalf("expected exit 1 on linked worktree missing .env, got %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, canary) {
		t.Fatal("SECURITY VIOLATION: main .env canary leaked")
	}
	var rep envJSONReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if rep.OK || rep.WT == nil || !rep.WT.Linked {
		t.Fatalf("expected ok=false and linked=true, got %+v", rep)
	}
	found := false
	for _, f := range rep.F {
		if f.ID == "ENV_KEY_MISSING_IN_WORKTREE" && f.S == "B" && len(f.Keys) == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected BLOCKER ENV_KEY_MISSING_IN_WORKTREE with 2 keys, got %+v", rep.F)
	}

	// Brief mode respects NO_COLOR=1
	codeBrief, outBrief, _ := runCLI(t, []string{"NO_COLOR=1"}, "env", "--brief", "--dir", wtDir)
	if codeBrief != 1 {
		t.Fatalf("brief expected exit 1, got %d", codeBrief)
	}
	if strings.Contains(outBrief, "\x1b[") {
		t.Fatalf("NO_COLOR=1 must disable ANSI escapes: %q", outBrief)
	}
	if !strings.Contains(outBrief, "ENV_KEY_MISSING_IN_WORKTREE") {
		t.Fatalf("brief output missing finding ID: %s", outBrief)
	}
}

func TestEnvCLI_DynamicEnvCoverageGapAndSymlinkEscapeExit2(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("STALE_KEY=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dyn.js"), []byte("export const f = (k) => process.env[k];\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, _ := runCLI(t, nil, "env", "--json", "--dir", dir)
	if code != 0 {
		t.Fatalf("expected exit 0 on dynamic env advisory, got %d\n%s", code, stdout)
	}
	var rep envJSONReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatal(err)
	}
	hasGap := false
	for _, f := range rep.F {
		if f.ID == "ENV_KEY_UNUSED" {
			t.Fatalf("dynamic env must suppress ENV_KEY_UNUSED, got %+v", rep.F)
		}
		if f.ID == "COVERAGE_GAP" {
			hasGap = true
		}
	}
	if !hasGap {
		t.Fatalf("expected COVERAGE_GAP for dynamic env refs, got %+v", rep.F)
	}

	codeStrictCov, _, _ := runCLI(t, nil, "env", "--json", "--require-full-coverage", "--dir", dir)
	if codeStrictCov != 2 {
		t.Fatalf("expected exit 2 under --require-full-coverage with COVERAGE_GAP, got %d", codeStrictCov)
	}

	// Shell env key satisfies ENV_KEY_MISSING_IN_ENV without leaking value
	shellDir := t.TempDir()
	shellCanary := "sk-" + "shell_env_canary_55443322"
	if err := os.WriteFile(filepath.Join(shellDir, ".env.example"), []byte("SHELL_SATISFIED_KEY=CHANGE_ME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shellDir, "app.go"), []byte("package a\nimport \"os\"\nfunc f(){ _=os.Getenv(\"SHELL_SATISFIED_KEY\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	codeShell, outShell, errShell := runCLI(t, []string{"SHELL_SATISFIED_KEY=" + shellCanary}, "env", "--json", "--dir", shellDir)
	if codeShell != 0 {
		t.Fatalf("shell key should satisfy ENV_KEY_MISSING_IN_ENV, got exit %d\n%s\n%s", codeShell, outShell, errShell)
	}
	if strings.Contains(outShell+errShell, shellCanary) {
		t.Fatal("SECURITY VIOLATION: shell env canary leaked")
	}

	// Symlink escape exits 2
	if runtime.GOOS != "windows" {
		outer := t.TempDir()
		repo := filepath.Join(outer, "repo")
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(outer, "outside.env")
		if err := os.WriteFile(outside, []byte("SECRET=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".env")); err != nil {
			t.Fatal(err)
		}
		codeEsc, outEsc, _ := runCLI(t, nil, "env", "--json", "--dir", repo)
		if codeEsc != 2 {
			t.Fatalf("expected exit 2 on symlink escape, got %d\n%s", codeEsc, outEsc)
		}
		if !strings.Contains(outEsc, "ENV_SYMLINK_ESCAPE") {
			t.Fatalf("expected ENV_SYMLINK_ESCAPE in output, got %s", outEsc)
		}
	}
}
