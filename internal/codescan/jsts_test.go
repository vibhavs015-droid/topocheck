package codescan_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

// Fixtures 13, 14, 19 (JS/TS): process.env, destructuring defaults, import.meta.env, comments/regex/mocks ignored, dynamic bracket
func TestScanJSTS_Fixtures13_14_19(t *testing.T) {
	src := []byte(`
// process.env.SINGLE_LINE_COMMENT
/*
  process.env.BLOCK_COMMENT
  import.meta.env.BLOCK_VITE
*/
const re = /process\.env\.REGEX_FAKE/;
const doc = "process.env.STRING_FAKE";

const db = process.env.DATABASE_URL;
const optChain = process.env?.API_TOKEN;
const bracket1 = process.env["STRIPE_KEY"];
const bracket2 = process.env['REDIS_HOST'];
const { JWT_SECRET, CACHE_TTL: ttl, LOG_LEVEL = 'info' } = process.env;
const vite = import.meta.env.VITE_API_URL;
const viteBracket = import.meta.env["VITE_PUBLIC_ID"];
const ambient = process.env.NODE_ENV;
`)
	refs, dyn := codescan.ScanJSTS("src/config.ts", src)
	if dyn {
		t.Fatal("expected hasDynamic=false for static JS/TS sample")
	}
	byKey := make(map[string]codescan.Ref)
	for _, r := range refs {
		byKey[r.Key] = r
		if r.Lang != "ts" {
			t.Fatalf("expected Lang=ts, got %q", r.Lang)
		}
	}
	for _, want := range []string{
		"DATABASE_URL", "API_TOKEN", "STRIPE_KEY", "REDIS_HOST",
		"JWT_SECRET", "CACHE_TTL", "LOG_LEVEL", "VITE_API_URL", "VITE_PUBLIC_ID", "NODE_ENV",
	} {
		if _, ok := byKey[want]; !ok {
			t.Fatalf("Fixture 13 missing JS/TS key %q in %+v", want, refs)
		}
	}
	if !byKey["LOG_LEVEL"].Optional {
		t.Fatal("destructured default LOG_LEVEL = 'info' must have Optional=true")
	}
	if byKey["JWT_SECRET"].Optional {
		t.Fatal("destructured JWT_SECRET without default must have Optional=false")
	}
	for _, forbidden := range []string{
		"SINGLE_LINE_COMMENT", "BLOCK_COMMENT", "BLOCK_VITE", "REGEX_FAKE", "STRING_FAKE",
	} {
		if _, ok := byKey[forbidden]; ok {
			t.Fatalf("Fixture 14 false positive %q extracted from comment/regex/string", forbidden)
		}
	}

	// Fixture 19: dynamic process.env[k]
	_, dyn = codescan.ScanJSTS("dyn.js", []byte(`export function get(k) { return process.env[k]; }`))
	if !dyn {
		t.Fatal("Fixture 19: expected hasDynamic=true for process.env[k]")
	}

	// Fixture 14: *.test.ts mocks skipped by ScanDir
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.ts"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.test.ts"), []byte(`process.env.MOCK_TEST_KEY = "1";`), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := safefs.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	res, err := codescan.ScanDir(context.Background(), root, codescan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Keys["MOCK_TEST_KEY"] {
		t.Fatal("Fixture 14: *.test.ts mock key must be skipped by default")
	}
	if res.Keys["NODE_ENV"] || !res.AllowedKeys["NODE_ENV"] {
		t.Fatalf("NODE_ENV should be in AllowedKeys only, got Keys=%v AllowedKeys=%v", res.Keys, res.AllowedKeys)
	}
}
