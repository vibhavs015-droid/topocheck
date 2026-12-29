package ports_test

import (
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/ports"
)

// Fixture 48: macOS lsof -iTCP -sTCP:LISTEN -n -P -F pcn machine format parsing
func TestParseLsofOutput_Fixture48(t *testing.T) {
	sample := strings.Join([]string{
		"p1234",
		"cnode",
		"n127.0.0.1:3000",
		"n[::1]:3000",
		"p5678",
		"ccom.docker.backend",
		"n*:5432",
		"n[::]:8080",
	}, "\n") + "\n"

	got, err := ports.ParseLsofOutput(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseLsofOutput: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 listeners, got %+v", got)
	}
	if got[0].PID != 1234 || got[0].Process != "node" || got[0].IP != "127.0.0.1" || got[0].Port != 3000 || got[0].Family != 4 {
		t.Fatalf("listener 0 mismatch: %+v", got[0])
	}
	if got[1].IP != "::1" || got[1].Port != 3000 || got[1].Family != 6 {
		t.Fatalf("listener 1 mismatch: %+v", got[1])
	}
	if got[2].PID != 5678 || got[2].IP != "0.0.0.0" || got[2].Port != 5432 {
		t.Fatalf("listener 2 mismatch: %+v", got[2])
	}
	if got[3].IP != "::" || got[3].Port != 8080 || got[3].Family != 6 {
		t.Fatalf("listener 3 mismatch: %+v", got[3])
	}
}
