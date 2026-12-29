package envlex_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

func TestEnvEntryStructHasZeroValueFields(t *testing.T) {
	typ := reflect.TypeOf(envlex.EnvEntry{})
	forbidden := map[string]bool{
		"value": true, "rawline": true, "raw": true, "secret": true, "content": true, "body": true,
	}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if forbidden[strings.ToLower(f.Name)] {
			t.Fatalf("EnvEntry contains forbidden secret-retaining field %q", f.Name)
		}
	}
}

// Fixtures 01-05: Quotes, export, inline #, BOM/CRLF, placeholders, syntax errors, zero canary retention
func TestLexReader_Fixtures01To05(t *testing.T) {
	stripeCanary := "sk-" + "live_canary_998877665544332211"
	rsaCanary := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE_CANARY_MULTILINE_BODY\n-----END " + "RSA PRIVATE KEY-----"
	awsExample := "AKIA" + "IOSFODNN7EXAMPLE"
	badKeyCanary := "ghp_" + "BadKeySecret987654321"

	input := "\xEF\xBB\xBF" + strings.Join([]string{
		"# comment line",
		"export API_KEY=" + stripeCanary + " # inline comment",
		`RSA_KEY="` + rsaCanary + `"`,
		"SINGLE='line1\nline2'",
		"EMPTY_VAL=",
		"EMPTY_QUOTED=\"\"",
		"PLACEHOLDER_1=CHANGE_ME",
		"PLACEHOLDER_2=your_secret_here",
		"PLACEHOLDER_3=" + awsExample,
		"REF_URL=postgres://${DB_HOST}:${DB_PORT}/app",
		"DB_PORT=5432",
		"PORT=3000",
		"ZERO_PORT=0",
		"BAD_PORT=99999",
		"COMPOSE_PROJECT_NAME=myapp_dev-1",
		"BARE_LINE_NO_EQUALS",
		"BAD-KEY=" + badKeyCanary,
		"API_KEY=duplicate_secret_" + stripeCanary,
	}, "\r\n") + "\r\n"

	res, err := envlex.LexReader(strings.NewReader(input))
	if err != nil {
		t.Fatalf("LexReader unexpected error: %v", err)
	}

	// Strict zero-canary assertion on entire LexResult
	dumped := fmt.Sprintf("%#v", res)
	for _, canary := range []string{stripeCanary, "MIIE_CANARY_MULTILINE_BODY", badKeyCanary, "duplicate_secret_"} {
		if strings.Contains(dumped, canary) {
			t.Fatalf("SECURITY VIOLATION: LexResult retained secret canary %q", canary)
		}
	}

	if res.ByKey["API_KEY"].Class != envlex.ValNonEmpty {
		t.Fatalf("API_KEY class = %v, want ValNonEmpty", res.ByKey["API_KEY"].Class)
	}
	if res.ByKey["RSA_KEY"].Class != envlex.ValNonEmpty {
		t.Fatalf("RSA_KEY class = %v, want ValNonEmpty", res.ByKey["RSA_KEY"].Class)
	}
	if res.ByKey["SINGLE"].Class != envlex.ValNonEmpty {
		t.Fatalf("SINGLE class = %v, want ValNonEmpty", res.ByKey["SINGLE"].Class)
	}
	if res.ByKey["EMPTY_VAL"].Class != envlex.ValEmpty || res.ByKey["EMPTY_QUOTED"].Class != envlex.ValEmpty {
		t.Fatalf("empty values misclassified: %v / %v", res.ByKey["EMPTY_VAL"].Class, res.ByKey["EMPTY_QUOTED"].Class)
	}
	for _, k := range []string{"PLACEHOLDER_1", "PLACEHOLDER_2", "PLACEHOLDER_3"} {
		if res.ByKey[k].Class != envlex.ValPlaceholder {
			t.Fatalf("%s class = %v, want ValPlaceholder", k, res.ByKey[k].Class)
		}
	}
	if res.ByKey["REF_URL"].Class != envlex.ValVarRef {
		t.Fatalf("REF_URL class = %v, want ValVarRef", res.ByKey["REF_URL"].Class)
	}
	if len(res.ByKey["REF_URL"].Refs) != 2 || res.ByKey["REF_URL"].Refs[0] != "DB_HOST" || res.ByKey["REF_URL"].Refs[1] != "DB_PORT" {
		t.Fatalf("REF_URL refs = %v, want [DB_HOST DB_PORT]", res.ByKey["REF_URL"].Refs)
	}
	if res.ByKey["DB_PORT"].Class != envlex.ValPortInt || res.ByKey["DB_PORT"].PortHint != 5432 {
		t.Fatalf("DB_PORT = %+v, want ValPortInt/5432", res.ByKey["DB_PORT"])
	}
	if res.ByKey["PORT"].Class != envlex.ValPortInt || res.ByKey["PORT"].PortHint != 3000 {
		t.Fatalf("PORT = %+v, want ValPortInt/3000", res.ByKey["PORT"])
	}
	if res.ByKey["ZERO_PORT"].Class == envlex.ValPortInt || res.ByKey["ZERO_PORT"].PortHint != 0 {
		t.Fatalf("ZERO_PORT 0 must not parse as ValPortInt (1..65535): %+v", res.ByKey["ZERO_PORT"])
	}
	if res.ByKey["BAD_PORT"].Class == envlex.ValPortInt || res.ByKey["BAD_PORT"].PortHint != 0 {
		t.Fatalf("BAD_PORT 99999 must not parse as uint16 ValPortInt: %+v", res.ByKey["BAD_PORT"])
	}
	if res.ProjectSlug != "myapp_dev-1" {
		t.Fatalf("ProjectSlug = %q, want %q", res.ProjectSlug, "myapp_dev-1")
	}
	if len(res.SyntaxErrors) < 3 {
		t.Fatalf("expected >=3 syntax errors (bare line + bad key + duplicate key), got %+v", res.SyntaxErrors)
	}
}

func TestLexReader_UnclosedQuoteErrorNoSecretEcho(t *testing.T) {
	canary := "ghp_" + "CanaryUnclosedQuoteToken12345"
	res, err := envlex.LexReader(strings.NewReader("TOKEN=\"" + canary + "\n"))
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	if len(res.SyntaxErrors) == 0 {
		t.Fatal("expected syntax error for unclosed quote")
	}
	if strings.Contains(fmt.Sprintf("%#v", res), canary) {
		t.Fatal("SECURITY VIOLATION: unclosed quote syntax error echoed secret canary")
	}
}

// Fixture 11 via LexFile: symlink escape rejected
func TestLexFile_SymlinkEscape_Fixture11(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink privileges vary on Windows")
	}
	outer := t.TempDir()
	repo := filepath.Join(outer, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(outer, "etc_passwd_sim")
	if err := os.WriteFile(outside, []byte("ROOT=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, ".env")); err != nil {
		t.Fatal(err)
	}
	root, err := safefs.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	_, err = envlex.LexFile(root, ".env")
	if !errors.Is(err, safefs.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape, got %v", err)
	}
}
