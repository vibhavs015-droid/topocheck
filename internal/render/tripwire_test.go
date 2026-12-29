package render_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/render"
)

// Fixtures 51, 52, 55, 56, 59, 60: Secret canary tripwire & CWE-117 / bidi / null scrubbing
func TestTripwireAndSanitizer_Fixtures51_52_55_56_59_60(t *testing.T) {
	canaries := []string{
		"sk-" + "live_51_canary_1234567890",
		"ghp_" + "51_canary_token_987654321",
		"AKIA" + "IOSFODNN7EXAMPLE",
		"-----BEGIN " + "RSA PRIVATE KEY-----",
		"postgres://" + "admin:SuperSecret99@db:5432/app",
		"Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.canarypayload.sig",
	}
	for _, c := range canaries {
		if err := render.CheckTripwire([]byte(`{"msg":"leaked ` + c + `"}`)); !errors.Is(err, render.ErrTripwireTriggered) {
			t.Fatalf("CheckTripwire failed to catch canary %q: err=%v", c, err)
		}
		rep := render.Report{
			V:  1,
			OK: false,
			F:  []correlate.Finding{{ID: "ENV_SYNTAX_ERROR", S: "W", Msg: c}},
		}
		if _, err := render.EncodeJSON(rep); !errors.Is(err, render.ErrTripwireTriggered) {
			t.Fatalf("EncodeJSON failed to abort on canary %q: err=%v", c, err)
		}
	}

	// Fixtures 59 & 60: Hostile ::error:: workflow command, bidi override, and null byte scrubbed
	hostile := "::error::pwn\u202E\x00\x1b[31m::set-env::BAD"
	clean := render.SanitizeText(hostile)
	if strings.Contains(clean, "::") || strings.ContainsRune(clean, '\u202E') || strings.ContainsRune(clean, 0) || strings.ContainsRune(clean, '\x1b') {
		t.Fatalf("Fixtures 59/60 unsanitized characters remained: %q", clean)
	}

	rep := render.Report{
		V:   1,
		OK:  false,
		MS:  12,
		Env: &render.EnvMeta{OS: "linux", Cov: "full"},
		F:   []correlate.Finding{{ID: "PORT_COLLISION", S: "B", Svc: hostile, Port: 5432}},
	}
	b, err := render.EncodeJSON(rep)
	if err != nil {
		t.Fatalf("EncodeJSON sanitized report failed: %v", err)
	}
	out := string(b)
	if strings.Contains(out, "::") || strings.ContainsRune(out, '\u202E') || strings.Contains(out, `\u0000`) || strings.Contains(out, `\u001b`) {
		t.Fatalf("EncodeJSON emitted unsanitized CWE-117/bidi chars: %s", out)
	}
}
