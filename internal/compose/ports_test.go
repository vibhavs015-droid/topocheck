package compose_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/compose"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

func TestExtractSurfaceAVars(t *testing.T) {
	raw := "postgres://${DB_USER}:${DB_PASS:?missing}@${DB_HOST:-localhost}:$DB_PORT/$$ESCAPED/${OPT:+alt}"
	vars := compose.ExtractSurfaceAVars(raw)
	byName := make(map[string]compose.VarRef)
	for _, v := range vars {
		byName[v.Name] = v
	}
	if _, ok := byName["ESCAPED"]; ok {
		t.Fatal("escaped $$ESCAPED must be ignored")
	}
	for _, want := range []string{"DB_USER", "DB_PASS", "DB_HOST", "DB_PORT", "OPT"} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("missing Surface A var %q in %+v", want, vars)
		}
	}
	if !byName["DB_PASS"].Required {
		t.Fatal("DB_PASS:?missing must set Required=true")
	}
	if !byName["DB_HOST"].HasDefault || byName["DB_HOST"].Default != "localhost" {
		t.Fatalf("DB_HOST default mismatch: %+v", byName["DB_HOST"])
	}
	if !byName["OPT"].HasAlternate {
		t.Fatalf("OPT:+alt must set HasAlternate=true: %+v", byName["OPT"])
	}
}

// Fixture 32: Parameterized "${WEB_PORT:-8080}:80", ranges 8080-8082:8080, long syntax string & int published
func TestParsePort_Fixture32(t *testing.T) {
	hints := map[string]uint16{"CUSTOM_PORT": 9091}
	shell := func(k string) (uint16, bool) {
		if k == "SHELL_PORT" {
			return 7070, true
		}
		return 0, false
	}

	ps, err := compose.ParsePortShort("web", "${WEB_PORT:-8080}:80", hints, shell)
	if err != nil || len(ps) != 1 || ps[0].PublishedStart != 8080 || ps[0].PublishedEnd != 8080 || ps[0].Target != 80 {
		t.Fatalf("parameterized default port failed: ps=%+v err=%v", ps, err)
	}

	ps, err = compose.ParsePortShort("web", "${CUSTOM_PORT:-8080}:80", hints, shell)
	if err != nil || len(ps) != 1 || ps[0].PublishedStart != 9091 {
		t.Fatalf("PortHint override failed: ps=%+v err=%v", ps, err)
	}

	ps, err = compose.ParsePortShort("web", "${SHELL_PORT}:80", hints, shell)
	if err != nil || len(ps) != 1 || ps[0].PublishedStart != 7070 {
		t.Fatalf("shell uint16 port failed: ps=%+v err=%v", ps, err)
	}

	ps, err = compose.ParsePortShort("web", "${UNKNOWN_PORT}:80", hints, shell)
	if err != nil || len(ps) != 1 || ps[0].UnresolvedVar != "UNKNOWN_PORT" || ps[0].PublishedStart != 0 {
		t.Fatalf("unresolved port var must set UnresolvedVar: ps=%+v err=%v", ps, err)
	}

	ps, err = compose.ParsePortShort("api", "127.0.0.1:8080-8082:8080/tcp", hints, shell)
	if err != nil || len(ps) != 1 || ps[0].HostIP != "127.0.0.1" || ps[0].PublishedStart != 8080 || ps[0].PublishedEnd != 8082 {
		t.Fatalf("port range failed: ps=%+v err=%v", ps, err)
	}

	ps, err = compose.ParsePortShort("worker", "3000", hints, shell)
	if err != nil || len(ps) != 1 || !ps[0].ContainerOnly {
		t.Fatalf("container-only port must set ContainerOnly=true: ps=%+v err=%v", ps, err)
	}

	ps, err = compose.ParsePortLong("web", "0.0.0.0", "9090", 80, "tcp", hints, shell)
	if err != nil || len(ps) != 1 || ps[0].PublishedStart != 9090 {
		t.Fatalf("long syntax string published failed: ps=%+v err=%v", ps, err)
	}

	ps, err = compose.ParsePortLong("web", "::1", 5432, 5432, "tcp", hints, shell)
	if err != nil || len(ps) != 1 || ps[0].PublishedStart != 5432 || ps[0].HostIP != "::1" {
		t.Fatalf("long syntax int published failed: ps=%+v err=%v", ps, err)
	}
}

func TestFindNestedCompose(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{
		"services/api/compose.yaml",
		"apps/web/docker-compose.yml",
		"a/b/c/compose.yaml",
		"node_modules/pkg/compose.yaml",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("services:\n  x:\n    image: alpine\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	nested := compose.FindNestedCompose(root, 2)
	if len(nested) != 2 || nested[0] != "apps/web/docker-compose.yml" || nested[1] != "services/api/compose.yaml" {
		t.Fatalf("FindNestedCompose depth 2 = %v", nested)
	}
}
