package render_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/render"
)

func TestParseHookCWD(t *testing.T) {
	if got := render.ParseHookCWD(strings.NewReader(`{"cwd":"/tmp/wt-auth","event":"SessionStart"}`)); got != "/tmp/wt-auth" {
		t.Fatalf("ParseHookCWD = %q, want /tmp/wt-auth", got)
	}
	if got := render.ParseHookCWD(strings.NewReader("")); got != "" {
		t.Fatalf("empty input = %q, want empty", got)
	}
	if got := render.ParseHookCWD(strings.NewReader("{bad json")); got != "" {
		t.Fatalf("malformed input = %q, want empty", got)
	}
}

func TestRenderHook_SilentOnHealthyAndFiveHarnessEnvelopes(t *testing.T) {
	healthyWithWarn := render.Report{
		V:   1,
		OK:  true,
		MS:  25,
		Env: &render.EnvMeta{OS: "linux", Cov: "full"},
		F: []correlate.Finding{
			{ID: "COMPOSE_PROJECT_COLLISION", S: "W", Loc: ".env", Msg: "shared project"},
			{ID: "DESKTOP_VM_SCOPE", S: "I", Msg: "vm scope"},
		},
	}
	if render.HasBlockers(healthyWithWarn) {
		t.Fatal("HasBlockers must be false when only W/I findings exist")
	}

	harnesses := []string{"claude", "codex", "copilot", "cursor", "portable"}
	for _, h := range harnesses {
		out, err := render.RenderHook(h, healthyWithWarn)
		if err != nil {
			t.Fatalf("RenderHook(%q, healthy) unexpected error: %v", h, err)
		}
		if len(out) != 0 {
			t.Fatalf("Silent-on-Healthy violated for %q: emitted %d bytes: %s", h, len(out), string(out))
		}
	}

	if _, err := render.RenderHook("unknown-harness", healthyWithWarn); !errors.Is(err, render.ErrUnknownHarness) {
		t.Fatalf("unknown harness must return ErrUnknownHarness even when healthy, got %v", err)
	}

	fault := render.Report{
		V:   1,
		OK:  false,
		MS:  48,
		Env: &render.EnvMeta{OS: "linux", Cov: "full"},
		F: []correlate.Finding{
			{ID: "PORT_COLLISION", S: "B", Svc: "db", Port: 5432, Owner: "myapp-db-1", Fix: "set DB_PORT"},
		},
	}
	if !render.HasBlockers(fault) {
		t.Fatal("HasBlockers must be true when severity B finding exists")
	}

	// Claude, Codex, Portable: hookSpecificOutput.hookEventName == "SessionStart"
	for _, h := range []string{"claude", "codex", "portable"} {
		out, err := render.RenderHook(h, fault)
		if err != nil {
			t.Fatalf("RenderHook(%q, fault): %v", h, err)
		}
		var env struct {
			HookSpecificOutput struct {
				HookEventName     string `json:"hookEventName"`
				AdditionalContext string `json:"additionalContext"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(out, &env); err != nil {
			t.Fatalf("RenderHook(%q) invalid JSON: %v\n%s", h, err, string(out))
		}
		if env.HookSpecificOutput.HookEventName != "SessionStart" {
			t.Fatalf("%q hookEventName = %q, want SessionStart", h, env.HookSpecificOutput.HookEventName)
		}
		if !strings.Contains(env.HookSpecificOutput.AdditionalContext, "PORT_COLLISION") {
			t.Fatalf("%q additionalContext missing finding: %q", h, env.HookSpecificOutput.AdditionalContext)
		}
	}

	// Copilot: hookSpecificOutput.hookEventName == "sessionStart"
	outCopilot, err := render.RenderHook("copilot", fault)
	if err != nil {
		t.Fatalf("RenderHook(copilot, fault): %v", err)
	}
	var copEnv struct {
		HookSpecificOutput struct {
			HookEventName     string `json:"hookEventName"`
			AdditionalContext string `json:"additionalContext"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(outCopilot, &copEnv); err != nil {
		t.Fatalf("copilot invalid JSON: %v\n%s", err, string(outCopilot))
	}
	if copEnv.HookSpecificOutput.HookEventName != "sessionStart" || !strings.Contains(copEnv.HookSpecificOutput.AdditionalContext, "PORT_COLLISION") {
		t.Fatalf("copilot envelope mismatch: %+v", copEnv)
	}

	// Cursor: snake_case {"additional_context": "..."}
	outCursor, err := render.RenderHook("cursor", fault)
	if err != nil {
		t.Fatalf("RenderHook(cursor, fault): %v", err)
	}
	var curEnv struct {
		AdditionalContext string `json:"additional_context"`
	}
	if err := json.Unmarshal(outCursor, &curEnv); err != nil {
		t.Fatalf("cursor invalid JSON: %v\n%s", err, string(outCursor))
	}
	if !strings.Contains(curEnv.AdditionalContext, "PORT_COLLISION") {
		t.Fatalf("cursor additional_context missing finding: %q", curEnv.AdditionalContext)
	}

	// Tripwire blocks secret canary in hook output
	canary := "sk-" + "hook_canary_secret_99887766"
	leaky := render.Report{
		V:   1,
		OK:  false,
		Env: &render.EnvMeta{OS: "linux", Cov: "full"},
		F:   []correlate.Finding{{ID: "ENV_SYNTAX_ERROR", S: "B", Msg: canary}},
	}
	outLeaky, err := render.RenderHook("claude", leaky)
	if !errors.Is(err, render.ErrTripwireTriggered) {
		t.Fatalf("expected ErrTripwireTriggered on canary hook output, got err=%v out=%s", err, string(outLeaky))
	}
	if strings.Contains(string(outLeaky), canary) {
		t.Fatal("SECURITY VIOLATION: RenderHook returned canary bytes")
	}
}
