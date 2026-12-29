package render_test

import (
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/render"
)

func TestParseHookCWD_OversizedPayloadRejected(t *testing.T) {
	oversized := `{"cwd":"/tmp/wt"}` + strings.Repeat(" ", 65536)
	if got := render.ParseHookCWD(strings.NewReader(oversized)); got != "" {
		t.Fatalf("oversized >64 KiB hook stdin must return empty string, got %q", got)
	}
}

func TestRenderHook_SanitizesCWE117AndBidi(t *testing.T) {
	rep := render.Report{
		V:   1,
		OK:  false,
		MS:  10,
		Env: &render.EnvMeta{OS: "linux", Cov: "full"},
		F:   []correlate.Finding{{ID: "PORT_COLLISION", S: "B", Svc: "::error::pwn\u202E", Port: 5432}},
	}
	out, err := render.RenderHook("claude", rep)
	if err != nil {
		t.Fatalf("RenderHook failed: %v", err)
	}
	s := string(out)
	if strings.Contains(s, "::") || strings.ContainsRune(s, '\u202E') {
		t.Fatalf("RenderHook emitted unsanitized CWE-117/bidi chars: %s", s)
	}
}
