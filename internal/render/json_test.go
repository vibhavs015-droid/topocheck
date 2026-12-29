package render_test

import (
	"math"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/render"
)

func approxTokens(b []byte) int {
	return int(math.Ceil(float64(len(b)) / 3.5))
}

func TestJSONTokenCeilingsAndBriefNoColor(t *testing.T) {
	// Clean pass JSON <= 50 tokens
	cleanRep := render.Report{
		V:   1,
		OK:  true,
		MS:  42,
		WT:  &render.WorktreeMeta{Cur: ".", Br: "main", Linked: false, Main: "/repo"},
		Env: &render.EnvMeta{Engine: "docker", OS: "linux", Cov: "full"},
	}
	cleanBytes, err := render.EncodeJSON(cleanRep)
	if err != nil {
		t.Fatalf("EncodeJSON clean failed: %v", err)
	}
	if tok := approxTokens(cleanBytes); tok > 50 {
		t.Fatalf("clean JSON exceeded 50-token gate: %d tokens (%d bytes): %s", tok, len(cleanBytes), string(cleanBytes))
	}

	// Worst-case 6-finding JSON <= 350 tokens
	worstRep := render.Report{
		V:   1,
		OK:  false,
		MS:  142,
		WT:  &render.WorktreeMeta{Cur: ".claude/worktrees/fix-auth", Br: "worktree-fix-auth", Linked: true, Main: "/repo"},
		Env: &render.EnvMeta{Engine: "docker-desktop", OS: "darwin", Cov: "desktop_vm"},
		F: []correlate.Finding{
			{ID: "BIND_MOUNT_WORKTREE_MISMATCH", S: "B", Svc: "api", Msg: "mounts /repo (main), not current worktree", Fix: "recreate stack from worktree"},
			{ID: "ENV_KEY_MISSING_IN_WORKTREE", S: "B", Loc: ".env", Keys: []string{"DATABASE_URL", "JWT_SECRET"}, Fix: "sync via .worktreeinclude"},
			{ID: "PORT_COLLISION", S: "B", Svc: "db", Port: 5432, Owner: "myapp-db-1", Fix: "set DB_PORT in worktree .env"},
			{ID: "COMPOSE_PROJECT_COLLISION", S: "W", Loc: ".env", Msg: "project=myapp matches main", Fix: "set unique COMPOSE_PROJECT_NAME"},
			{ID: "COMPOSE_ENV_VS_ENVFILE_GAP", S: "W", Svc: "api", Keys: []string{"REDIS_URL"}, Fix: "move ${VAR} key from env_file to .env"},
			{ID: "DESKTOP_VM_SCOPE", S: "I", Msg: "root listeners hidden to unprivileged lsof"},
		},
	}
	worstBytes, err := render.EncodeJSON(worstRep)
	if err != nil {
		t.Fatalf("EncodeJSON worst failed: %v", err)
	}
	if tok := approxTokens(worstBytes); tok > 350 {
		t.Fatalf("worst-case 6-finding JSON exceeded 350-token gate: %d tokens (%d bytes): %s", tok, len(worstBytes), string(worstBytes))
	}

	briefNoColor, err := render.RenderBrief(worstRep, false)
	if err != nil {
		t.Fatalf("RenderBrief failed: %v", err)
	}
	if strings.Contains(briefNoColor, "\x1b[") {
		t.Fatalf("RenderBrief(color=false) emitted ANSI escapes: %q", briefNoColor)
	}
	if !strings.Contains(briefNoColor, "BIND_MOUNT_WORKTREE_MISMATCH") || !strings.Contains(briefNoColor, "PORT_COLLISION") {
		t.Fatalf("RenderBrief missing expected findings: %s", briefNoColor)
	}
}
