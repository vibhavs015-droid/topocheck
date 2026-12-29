package render

import (
	"errors"
	"strings"
)

// ErrTripwireTriggered is returned when rendered output matches a known
// credential or token canary pattern. It never embeds any of the matched bytes.
var ErrTripwireTriggered = errors.New("output secret tripwire triggered")

// SanitizeText removes CWE-117 log-injection vectors and control characters.
// Tab and newline are preserved; other C0 controls, DEL, bidi override/isolate
// characters, null/line/paragraph separators, and adjacent "::" pairs are
// neutralized.
func SanitizeText(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prevColon := false
	for _, r := range s {
		if r == '\t' || r == '\n' {
			b.WriteRune(r)
			prevColon = false
			continue
		}
		if r < 0x20 || r == 0x7f || isBidiOrLineSep(r) {
			b.WriteByte(' ')
			prevColon = false
			continue
		}
		if r == ':' {
			if prevColon {
				b.WriteByte(' ')
				prevColon = false
			}
			b.WriteRune(r)
			prevColon = true
			continue
		}
		prevColon = false
		b.WriteRune(r)
	}
	return b.String()
}

func isBidiOrLineSep(r rune) bool {
	switch r {
	case 0x061C, 0x200E, 0x200F, 0x2028, 0x2029,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
		0x2066, 0x2067, 0x2068, 0x2069:
		return true
	default:
		return false
	}
}

// CheckTripwire scans rendered output for common secret canary shapes.
func CheckTripwire(data []byte) error {
	s := string(data)
	if strings.Contains(s, "-----BEGIN") {
		return ErrTripwireTriggered
	}
	if hasSecretToken(s, "sk-", 12) ||
		hasSecretToken(s, "ghp_", 12) ||
		hasSecretToken(s, "github_pat_", 12) ||
		hasSecretToken(s, "AKIA", 12) ||
		hasSecretToken(s, "eyJ", 16) {
		return ErrTripwireTriggered
	}
	if hasURLCredentials(s, "postgres://") || hasURLCredentials(s, "postgresql://") {
		return ErrTripwireTriggered
	}
	if hasBearerToken(s) {
		return ErrTripwireTriggered
	}
	return nil
}

func hasSecretToken(s, prefix string, minAfter int) bool {
	from := 0
	for from < len(s) {
		idx := strings.Index(s[from:], prefix)
		if idx < 0 {
			return false
		}
		pos := from + idx
		if pos == 0 || !isTokenByte(s[pos-1]) {
			i := pos + len(prefix)
			n := 0
			for i < len(s) && isTokenByte(s[i]) {
				n++
				i++
			}
			if n >= minAfter {
				return true
			}
		}
		from = pos + len(prefix)
	}
	return false
}

func isTokenByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-' || c == '.'
}

func hasURLCredentials(s, scheme string) bool {
	from := 0
	for from < len(s) {
		idx := strings.Index(s[from:], scheme)
		if idx < 0 {
			return false
		}
		rest := s[from+idx+len(scheme):]
		stop := len(rest)
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			if c == '"' || c == '\'' || c == '<' || c == '>' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				stop = i
				break
			}
		}
		authority := rest[:stop]
		if at := strings.IndexByte(authority, '@'); at > 0 {
			userinfo := authority[:at]
			if colon := strings.IndexByte(userinfo, ':'); colon > 0 && colon < len(userinfo)-1 {
				return true
			}
		}
		from += idx + len(scheme)
	}
	return false
}

func hasBearerToken(s string) bool {
	lower := strings.ToLower(s)
	from := 0
	for from < len(lower) {
		idx := strings.Index(lower[from:], "bearer")
		if idx < 0 {
			return false
		}
		pos := from + idx
		i := pos + len("bearer")
		if pos > 0 && isTokenByte(lower[pos-1]) {
			from = i
			continue
		}
		ws := 0
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			ws++
			i++
		}
		n := 0
		for i < len(s) && isTokenByte(s[i]) {
			n++
			i++
		}
		if ws > 0 && n >= 20 {
			return true
		}
		from = pos + len("bearer")
	}
	return false
}

// SanitizeReport sanitizes every rendered string field of a report in place.
func SanitizeReport(rep *Report) {
	if rep == nil {
		return
	}
	if rep.WT != nil {
		rep.WT.Cur = SanitizeText(rep.WT.Cur)
		rep.WT.Br = SanitizeText(rep.WT.Br)
		rep.WT.Main = SanitizeText(rep.WT.Main)
	}
	if rep.Env != nil {
		rep.Env.Engine = SanitizeText(rep.Env.Engine)
		rep.Env.OS = SanitizeText(rep.Env.OS)
		rep.Env.Cov = SanitizeText(rep.Env.Cov)
	}
	for i := range rep.F {
		f := &rep.F[i]
		f.ID = SanitizeText(f.ID)
		f.S = SanitizeText(f.S)
		f.Svc = SanitizeText(f.Svc)
		f.Loc = SanitizeText(f.Loc)
		f.Owner = SanitizeText(f.Owner)
		f.Msg = SanitizeText(f.Msg)
		f.Fix = SanitizeText(f.Fix)
		for j := range f.Keys {
			f.Keys[j] = SanitizeText(f.Keys[j])
		}
	}
}
