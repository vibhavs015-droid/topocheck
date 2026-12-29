package envlex_test

import (
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/envlex"
)

func mustLex(t *testing.T, body string) *envlex.LexResult {
	t.Helper()
	res, err := envlex.LexReader(strings.NewReader(body))
	if err != nil {
		t.Fatalf("LexReader: %v", err)
	}
	return &res
}

func hasFinding(fs []envlex.ParityFinding, id string) (envlex.ParityFinding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return envlex.ParityFinding{}, false
}

// Fixtures 06-10: Worktree drift (partial & completely absent .env), .env.local overlay, .env.test ignore, undocumented, unused, dynamic suppression
func TestCheckParity_Fixtures06To10(t *testing.T) {
	// Fixture 08: .env.test and .env.production ignored by default
	if !envlex.IsIgnoredDefaultEnvFile(".env.test") || !envlex.IsIgnoredDefaultEnvFile(".env.production") {
		t.Fatal("expected .env.test and .env.production to be ignored by default")
	}
	if envlex.IsIgnoredDefaultEnvFile(".env") || envlex.IsIgnoredDefaultEnvFile(".env.local") {
		t.Fatal(".env and .env.local must not be ignored by default")
	}

	// Fixture 06a: Linked worktree missing main's .env keys
	findings := envlex.CheckParity(envlex.ParityInput{
		WorktreeEnv:      mustLex(t, "PORT=3000\n"),
		MainEnv:          mustLex(t, "PORT=3000\nDATABASE_URL=x\nJWT_SECRET=y\n"),
		ExampleEnv:       mustLex(t, "PORT=3000\nDATABASE_URL=CHANGE_ME\nJWT_SECRET=CHANGE_ME\n"),
		CodeKeys:         map[string]bool{"PORT": true, "DATABASE_URL": true, "JWT_SECRET": true},
		IsLinkedWorktree: true,
	})
	f, ok := hasFinding(findings, "ENV_KEY_MISSING_IN_WORKTREE")
	if !ok || f.Severity != "B" || len(f.Keys) != 2 {
		t.Fatalf("Fixture 06a expected BLOCKER ENV_KEY_MISSING_IN_WORKTREE with 2 keys, got %+v", findings)
	}

	// Fixture 06b: Linked worktree with NO .env file at all (WorktreeEnv == nil)
	findings = envlex.CheckParity(envlex.ParityInput{
		WorktreeEnv:      nil,
		MainEnv:          mustLex(t, "DATABASE_URL=x\nJWT_SECRET=y\n"),
		ExampleEnv:       mustLex(t, "DATABASE_URL=CHANGE_ME\nJWT_SECRET=CHANGE_ME\n"),
		CodeKeys:         map[string]bool{"DATABASE_URL": true, "JWT_SECRET": true},
		IsLinkedWorktree: true,
	})
	f, ok = hasFinding(findings, "ENV_KEY_MISSING_IN_WORKTREE")
	if !ok || f.Severity != "B" || len(f.Keys) != 2 {
		t.Fatalf("Fixture 06b nil WorktreeEnv expected BLOCKER ENV_KEY_MISSING_IN_WORKTREE with 2 keys, got %+v", findings)
	}

	// Fixture 07: .env.local additive overlay satisfies missing keys
	findings = envlex.CheckParity(envlex.ParityInput{
		WorktreeEnv:      mustLex(t, "PORT=3000\n"),
		LocalOverlay:     mustLex(t, "DATABASE_URL=x\nJWT_SECRET=y\n"),
		MainEnv:          mustLex(t, "PORT=3000\nDATABASE_URL=x\nJWT_SECRET=y\n"),
		ExampleEnv:       mustLex(t, "PORT=3000\nDATABASE_URL=CHANGE_ME\nJWT_SECRET=CHANGE_ME\n"),
		CodeKeys:         map[string]bool{"PORT": true, "DATABASE_URL": true, "JWT_SECRET": true},
		IsLinkedWorktree: true,
	})
	if _, ok := hasFinding(findings, "ENV_KEY_MISSING_IN_WORKTREE"); ok {
		t.Fatalf("Fixture 07 .env.local overlay should satisfy worktree parity, got %+v", findings)
	}
	if _, ok := hasFinding(findings, "ENV_PLACEHOLDER_VALUE"); ok {
		t.Fatalf("Fixture 07 placeholders in .env.example must NOT trigger ENV_PLACEHOLDER_VALUE")
	}

	// Fixture 09 + Fixture 10: Undocumented code key, unused key, placeholder in local .env
	findings = envlex.CheckParity(envlex.ParityInput{
		WorktreeEnv: mustLex(t, "USED_KEY=CHANGE_ME\nSTALE_KEY=1\n"),
		ExampleEnv:  mustLex(t, "USED_KEY=CHANGE_ME\nSTALE_KEY=1\n"),
		CodeKeys:    map[string]bool{"USED_KEY": true, "SECRET_UNDOC": true},
	})
	if _, ok := hasFinding(findings, "ENV_KEY_UNDOCUMENTED"); !ok {
		t.Fatalf("Fixture 09 expected ENV_KEY_UNDOCUMENTED, got %+v", findings)
	}
	if _, ok := hasFinding(findings, "ENV_KEY_UNUSED"); !ok {
		t.Fatalf("Fixture 10 expected ENV_KEY_UNUSED, got %+v", findings)
	}
	if _, ok := hasFinding(findings, "ENV_PLACEHOLDER_VALUE"); !ok {
		t.Fatalf("expected ENV_PLACEHOLDER_VALUE for CHANGE_ME in local .env, got %+v", findings)
	}

	// Dynamic env suppresses ENV_KEY_UNUSED
	findings = envlex.CheckParity(envlex.ParityInput{
		WorktreeEnv:   mustLex(t, "USED_KEY=real\nSTALE_KEY=1\n"),
		ExampleEnv:    mustLex(t, "USED_KEY=CHANGE_ME\nSTALE_KEY=1\n"),
		CodeKeys:      map[string]bool{"USED_KEY": true},
		HasDynamicEnv: true,
	})
	if _, ok := hasFinding(findings, "ENV_KEY_UNUSED"); ok {
		t.Fatalf("HasDynamicEnv=true must suppress ENV_KEY_UNUSED, got %+v", findings)
	}
}
