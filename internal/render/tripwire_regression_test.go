package render_test

import (
	"errors"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/render"
)

func TestTripwire_AllowsBenignShortPrefixes(t *testing.T) {
	benign := []string{
		"sk-app",
		"sk-1",
		"ghp_dev",
		"AKIA1",
		"eyJ0",
		"Bearer short",
	}
	for _, s := range benign {
		if err := render.CheckTripwire([]byte(`{"svc":"` + s + `"}`)); err != nil {
			t.Fatalf("benign token %q falsely tripped CheckTripwire: %v", s, err)
		}
		rep := render.Report{
			V:   1,
			OK:  false,
			MS:  5,
			Env: &render.EnvMeta{OS: "linux", Cov: "full"},
			F:   []correlate.Finding{{ID: "PORT_COLLISION", S: "B", Svc: s, Port: 8080}},
		}
		if _, err := render.EncodeJSON(rep); err != nil {
			t.Fatalf("benign service %q falsely aborted EncodeJSON: %v", s, err)
		}
	}

	realCanaries := []string{
		"sk-" + "live_1234567890ab",
		"ghp_" + "1234567890ab",
		"github_pat_" + "1234567890ab",
		"AKIA" + "IOSFODNN7EXAMPLE",
		"eyJ" + "hbGciOiJIUzI1NiJ9",
	}
	for _, c := range realCanaries {
		if err := render.CheckTripwire([]byte(`{"msg":"` + c + `"}`)); !errors.Is(err, render.ErrTripwireTriggered) {
			t.Fatalf("real canary %q must trigger ErrTripwireTriggered, got %v", c, err)
		}
	}
}
