package envlex_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/envlex"
)

func FuzzLexer(f *testing.F) {
	canary := "sk-" + "fuzz_canary_8877665544"
	f.Add("KEY=" + canary + "\n")
	f.Add("export PORT=8080 # comment\n")
	f.Add("MULTI=\"line1\n" + canary + "\nline3\"\n")
	f.Add("\xEF\xBB\xBFBAD LINE\r\nDUP=1\r\nDUP=2\r\n")
	f.Add("UNCLOSED='" + canary)

	f.Fuzz(func(t *testing.T, raw string) {
		res, _ := envlex.LexReader(strings.NewReader(raw))
		if strings.Contains(raw, canary) {
			dumped := fmt.Sprintf("%#v", res)
			if strings.Contains(dumped, canary) {
				t.Fatalf("SECURITY VIOLATION: FuzzLexer retained canary bytes in LexResult")
			}
		}
	})
}
