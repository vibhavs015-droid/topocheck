package worktree_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/worktree"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func initRepoWithCommit(t *testing.T, dir string) {
	t.Helper()
	runGit(t, dir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "README.md")
	runGit(t, dir, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "init")
}

func TestNormalizeAndResolveProjectName(t *testing.T) {
	if got := worktree.NormalizeProjectName("My_App.Prod!"); got != "my_appprod" {
		t.Fatalf("NormalizeProjectName = %q, want %q", got, "my_appprod")
	}
	if got := worktree.NormalizeProjectName("---_App-2"); got != "app-2" {
		t.Fatalf("NormalizeProjectName leading trim = %q, want %q", got, "app-2")
	}
	if got := worktree.ResolveProjectName("cli-p", "env-p", "yaml-p", "/tmp/dir-p"); got != "cli-p" {
		t.Fatalf("precedence cli failed: %q", got)
	}
	if got := worktree.ResolveProjectName("", "env-p", "yaml-p", "/tmp/dir-p"); got != "env-p" {
		t.Fatalf("precedence env failed: %q", got)
	}
	if got := worktree.ResolveProjectName("", "", "yaml-p", "/tmp/dir-p"); got != "yaml-p" {
		t.Fatalf("precedence yaml failed: %q", got)
	}
	if got := worktree.ResolveProjectName("", "", "", "/tmp/My.Dir"); got != "mydir" {
		t.Fatalf("precedence dir failed: %q", got)
	}
}

// Fixtures 23, 25, 26, 27, 28, 29: Real temporary Git worktrees, detached/locked/prunable, symlink root, project collisions
func TestDiscover_RealGitWorktrees_Fixtures23To29(t *testing.T) {
	base := t.TempDir()
	mainDir := filepath.Join(base, "main-repo")
	if err := os.MkdirAll(mainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	initRepoWithCommit(t, mainDir)

	// Fixture 28: top-level compose name causes project collision across worktrees
	if err := os.WriteFile(filepath.Join(mainDir, "compose.yaml"), []byte("name: sharedapp\nservices:\n  api:\n    image: alpine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainDir, ".worktreeinclude"), []byte("# sync list\n.env\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, mainDir, "add", "compose.yaml", ".worktreeinclude")
	runGit(t, mainDir, "-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-m", "add compose")

	wt1 := filepath.Join(base, "wt-feat")
	wt2 := filepath.Join(base, "wt-detached")
	runGit(t, mainDir, "worktree", "add", "-b", "feat-auth", wt1)
	runGit(t, mainDir, "worktree", "add", "--detach", wt2)
	runGit(t, mainDir, "worktree", "lock", "--reason", "active agent", wt2)

	// Test invocation from nested subdir inside wt1 + symlinked root (Fixture 27)
	nested := filepath.Join(wt1, "sub", "dir")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	probeDir := nested
	if runtime.GOOS != "windows" {
		symDir := filepath.Join(base, "sym-nested")
		if err := os.Symlink(nested, symDir); err != nil {
			t.Fatal(err)
		}
		probeDir = symDir
	}

	start := time.Now()
	topo, err := worktree.Discover(context.Background(), probeDir)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if !topo.InGitRepo || topo.Active == nil || topo.Main == nil {
		t.Fatalf("expected active & main worktrees, got %+v", topo)
	}
	if topo.Active.IsMain || topo.Active.Branch != "feat-auth" {
		t.Fatalf("expected linked worktree feat-auth, got %+v", topo.Active)
	}
	if len(topo.All) != 3 {
		t.Fatalf("expected 3 worktrees, got %d", len(topo.All))
	}
	foundDetachedLocked := false
	for _, w := range topo.All {
		if w.Detached && w.Locked {
			foundDetachedLocked = true
		}
	}
	if !foundDetachedLocked {
		t.Fatalf("expected detached+locked worktree metadata, got %+v", topo.All)
	}
	if len(topo.WorktreeInclude) != 1 || topo.WorktreeInclude[0] != ".env" {
		t.Fatalf("expected .worktreeinclude=[.env], got %v", topo.WorktreeInclude)
	}
	if len(topo.ProjectCollisions) == 0 {
		t.Fatalf("Fixture 28 expected COMPOSE_PROJECT_COLLISION via shared name:, got none")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Discover too slow: %v", elapsed)
	}

	// Fixture 29: COMPOSE_PROJECT_COLLISION via copied .env even without compose name:
	base2 := t.TempDir()
	m2 := filepath.Join(base2, "main2")
	if err := os.MkdirAll(m2, 0o755); err != nil {
		t.Fatal(err)
	}
	initRepoWithCommit(t, m2)
	w2 := filepath.Join(base2, "wt2")
	runGit(t, m2, "worktree", "add", "-b", "b2", w2)
	if err := os.WriteFile(filepath.Join(m2, ".env"), []byte("COMPOSE_PROJECT_NAME=dupproj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w2, ".env"), []byte("COMPOSE_PROJECT_NAME=dupproj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	topo2, err := worktree.Discover(context.Background(), w2)
	if err != nil {
		t.Fatalf("Discover Fixture 29: %v", err)
	}
	if len(topo2.ProjectCollisions) == 0 {
		t.Fatalf("Fixture 29 expected COMPOSE_PROJECT_COLLISION via copied .env")
	}
}

// Fixture 24: Bare repo + linked worktree
func TestDiscover_BareRepo_Fixture24(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	bare := filepath.Join(base, "repo.git")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	initRepoWithCommit(t, src)
	runGit(t, base, "clone", "--bare", src, bare)
	wt := filepath.Join(base, "wt-bare")
	runGit(t, bare, "worktree", "add", "-b", "work", wt)

	topo, err := worktree.Discover(context.Background(), wt)
	if err != nil {
		t.Fatalf("Discover bare: %v", err)
	}
	if !topo.InGitRepo || topo.Main == nil || !topo.Main.Bare || topo.Active == nil || topo.Active.Bare {
		t.Fatalf("Fixture 24 expected bare main + non-bare active worktree, got %+v", topo)
	}
}

// Fixture 30: Non-Git directory graceful fallback
func TestDiscover_NonGitDir_Fixture30(t *testing.T) {
	dir := t.TempDir()
	topo, err := worktree.Discover(context.Background(), dir)
	if err != nil {
		t.Fatalf("Non-Git dir must not error, got %v", err)
	}
	if topo.InGitRepo {
		t.Fatalf("expected InGitRepo=false, got true")
	}
}

func TestParsePorcelainZAndFallback(t *testing.T) {
	zSample := "worktree /repo/with space\x00HEAD 1111111\x00branch refs/heads/main\x00\x00worktree /repo/wt\x00HEAD 2222222\x00detached\x00locked active session\x00prunable missing dir\x00\x00"
	zwts, err := worktree.ParsePorcelainZ([]byte(zSample))
	if err != nil {
		t.Fatalf("ParsePorcelainZ failed: %v", err)
	}
	if len(zwts) != 2 || zwts[0].Path != "/repo/with space" || !zwts[0].IsMain || zwts[0].Branch != "main" {
		t.Fatalf("unexpected ParsePorcelainZ[0]: %+v", zwts)
	}
	if !zwts[1].Detached || !zwts[1].Locked || zwts[1].LockedReason != "active session" || !zwts[1].Prunable {
		t.Fatalf("unexpected ParsePorcelainZ[1]: %+v", zwts[1])
	}

	sample := "worktree /repo\nHEAD 1111111\nbranch refs/heads/main\n\nworktree /repo-wt\nHEAD 2222222\ndetached\nprunable gitdir file points to non-existent location\n\n"
	wts, err := worktree.ParsePorcelain([]byte(sample))
	if err != nil {
		t.Fatalf("ParsePorcelain failed: %v", err)
	}
	if len(wts) != 2 || !wts[0].IsMain || !wts[1].Detached || !wts[1].Prunable {
		t.Fatalf("unexpected parsed worktrees: %+v", wts)
	}
}
