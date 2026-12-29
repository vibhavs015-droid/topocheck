package envlex

import (
	"io"
	"strings"

	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

type ValueClass uint8

const (
	ValEmpty ValueClass = iota
	ValPlaceholder
	ValVarRef
	ValPortInt
	ValNonEmpty
)

func (c ValueClass) String() string {
	switch c {
	case ValEmpty:
		return "empty"
	case ValPlaceholder:
		return "placeholder"
	case ValVarRef:
		return "var_ref"
	case ValPortInt:
		return "port_int"
	case ValNonEmpty:
		return "non_empty"
	default:
		return "unknown"
	}
}

// EnvEntry structurally omits Value and RawLine fields to enforce zero-secret memory safety.
type EnvEntry struct {
	Key      string
	Line     int
	Class    ValueClass
	Refs     []string
	PortHint uint16
}

type LexError struct {
	Line int
	Code string
	Msg  string
}

type LexResult struct {
	Entries      []EnvEntry
	ByKey        map[string]EnvEntry
	SyntaxErrors []LexError
	ProjectSlug  string
}

const envSyntaxErrorCode = "ENV_SYNTAX_ERROR"

func IsPortKey(key string) bool {
	if len(key) == 4 && strings.EqualFold(key, "PORT") {
		return true
	}
	return len(key) >= 5 && strings.EqualFold(key[len(key)-5:], "_PORT")
}

const (
	stLineStart = iota
	stKey
	stAfterExport
	stKeyWS
	stValueLead
	stUnquoted
	stSingle
	stDouble
	stDoubleEsc
	stAfterQuote
	stComment
	stSkipLine
)

// LexReader streams a .env payload byte-by-byte. Value bytes live only in a
// fixed stack scratch buffer that is wiped after every line and on return.
func LexReader(r io.Reader) (LexResult, error) {
	res := LexResult{ByKey: make(map[string]EnvEntry)}
	var buf [256]byte
	defer clear(buf[:])

	var rb [1]byte
	defer clear(rb[:])
	var pre [3]byte
	defer clear(pre[:])

	preN := 0
	eof := false
	zeroReads := 0
	for preN < 3 && !eof {
		n, err := r.Read(rb[:])
		if n > 0 {
			pre[preN] = rb[0]
			preN++
			zeroReads = 0
		} else {
			zeroReads++
			if zeroReads > 100 {
				return res, io.ErrNoProgress
			}
		}
		if err != nil {
			if err == io.EOF {
				eof = true
			} else {
				return res, err
			}
		}
	}

	idx := 0
	if preN == 3 && pre[0] == 0xEF && pre[1] == 0xBB && pre[2] == 0xBF {
		idx = 3
	}

	state := stLineStart
	line := 1
	entryLine := 1
	key := ""
	keyLen := 0
	keyOverflow := false
	valLen := 0
	valOverflow := false
	pendingEntry := false
	prevWS := false
	leadingWS := false
	skipLF := false

	for {
		var b byte
		if idx < preN {
			b = pre[idx]
			idx++
		} else if eof {
			break
		} else {
			n, err := r.Read(rb[:])
			if n == 1 {
				b = rb[0]
				zeroReads = 0
			} else {
				zeroReads++
				if zeroReads > 100 {
					return res, io.ErrNoProgress
				}
				if err == io.EOF {
					eof = true
					break
				}
				if err != nil {
					return res, err
				}
				continue
			}
			if err != nil {
				if err == io.EOF {
					eof = true
				} else {
					return res, err
				}
			}
		}

		if b == '\r' {
			b = '\n'
			skipLF = true
		} else if b == '\n' && skipLF {
			skipLF = false
			continue
		} else {
			skipLF = false
		}

		endLine := false
		reprocess := true
		for reprocess && !endLine {
			reprocess = false
			switch state {
			case stLineStart:
				switch b {
				case ' ', '\t':
					// Leading whitespace.
				case '\n':
					endLine = true
				case '#':
					state = stComment
				default:
					entryLine = line
					keyLen = 0
					keyOverflow = false
					valLen = 0
					valOverflow = false
					prevWS = false
					leadingWS = false
					pendingEntry = false
					state = stKey
					reprocess = true
				}

			case stKey:
				switch b {
				case '=':
					if keyLen == 0 || keyLen > len(buf) || keyOverflow || !validKeyBytes(buf[:keyLen]) {
						res.SyntaxErrors = append(res.SyntaxErrors, LexError{
							Line: line, Code: envSyntaxErrorCode, Msg: "invalid key syntax",
						})
						state = stSkipLine
					} else {
						key = string(buf[:keyLen])
						clear(buf[:])
						keyLen = 0
						keyOverflow = false
						valLen = 0
						valOverflow = false
						leadingWS = false
						pendingEntry = true
						state = stValueLead
					}
				case '\n':
					res.SyntaxErrors = append(res.SyntaxErrors, LexError{
						Line: line, Code: envSyntaxErrorCode, Msg: "missing '=' delimiter",
					})
					endLine = true
				case ' ', '\t':
					if keyLen == 6 && !keyOverflow && string(buf[:keyLen]) == "export" {
						clear(buf[:])
						keyLen = 0
						keyOverflow = false
						state = stAfterExport
					} else if keyLen == 0 || keyLen > len(buf) || keyOverflow || !validKeyBytes(buf[:keyLen]) {
						res.SyntaxErrors = append(res.SyntaxErrors, LexError{
							Line: line, Code: envSyntaxErrorCode, Msg: "invalid key syntax",
						})
						state = stSkipLine
					} else {
						key = string(buf[:keyLen])
						clear(buf[:])
						keyLen = 0
						keyOverflow = false
						state = stKeyWS
					}
				default:
					if keyLen < len(buf) {
						buf[keyLen] = b
					} else {
						keyOverflow = true
					}
					keyLen++
				}

			case stAfterExport:
				switch b {
				case ' ', '\t':
					// Skip whitespace after export.
				case '\n':
					res.SyntaxErrors = append(res.SyntaxErrors, LexError{
						Line: line, Code: envSyntaxErrorCode, Msg: "missing key after export",
					})
					endLine = true
				default:
					clear(buf[:])
					keyLen = 0
					keyOverflow = false
					state = stKey
					reprocess = true
				}

			case stKeyWS:
				switch b {
				case ' ', '\t':
					// Whitespace before '='.
				case '=':
					valLen = 0
					valOverflow = false
					leadingWS = false
					pendingEntry = true
					state = stValueLead
				case '\n':
					res.SyntaxErrors = append(res.SyntaxErrors, LexError{
						Line: line, Code: envSyntaxErrorCode, Msg: "missing '=' delimiter",
					})
					endLine = true
				default:
					res.SyntaxErrors = append(res.SyntaxErrors, LexError{
						Line: line, Code: envSyntaxErrorCode, Msg: "unexpected delimiter",
					})
					state = stSkipLine
				}

			case stValueLead:
				switch b {
				case ' ', '\t':
					leadingWS = true
				case '\n':
					vn := valLen
					if vn > len(buf) {
						vn = len(buf)
					}
					appendEntry(&res, key, entryLine, buf[:vn], valOverflow)
					endLine = true
				case '\'':
					state = stSingle
				case '"':
					state = stDouble
				case '#':
					if leadingWS {
						state = stComment
					} else {
						valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, b)
						prevWS = false
						state = stUnquoted
					}
				default:
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, b)
					prevWS = false
					state = stUnquoted
				}

			case stUnquoted:
				if b == '\n' {
					vn := valLen
					if vn > len(buf) {
						vn = len(buf)
					}
					appendEntry(&res, key, entryLine, buf[:vn], valOverflow)
					endLine = true
				} else if b == '#' && prevWS {
					state = stComment
				} else {
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, b)
					prevWS = b == ' ' || b == '\t'
				}

			case stSingle:
				if b == '\'' {
					state = stAfterQuote
				} else {
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, b)
					if b == '\n' {
						line++
					}
				}

			case stDouble:
				switch b {
				case '\\':
					state = stDoubleEsc
				case '"':
					state = stAfterQuote
				default:
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, b)
					if b == '\n' {
						line++
					}
				}

			case stDoubleEsc:
				switch b {
				case 'n':
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, '\n')
				case 'r':
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, '\r')
				case 't':
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, '\t')
				default:
					valLen, valOverflow = appendValByte(buf[:], valLen, valOverflow, b)
					if b == '\n' {
						line++
					}
				}
				state = stDouble

			case stAfterQuote:
				switch b {
				case ' ', '\t':
					// Trailing whitespace after quote.
				case '\n':
					vn := valLen
					if vn > len(buf) {
						vn = len(buf)
					}
					appendEntry(&res, key, entryLine, buf[:vn], valOverflow)
					endLine = true
				case '#':
					state = stComment
				default:
					res.SyntaxErrors = append(res.SyntaxErrors, LexError{
						Line: line, Code: envSyntaxErrorCode, Msg: "unexpected characters after quote",
					})
					state = stSkipLine
				}

			case stComment:
				if b == '\n' {
					if pendingEntry {
						vn := valLen
						if vn > len(buf) {
							vn = len(buf)
						}
						appendEntry(&res, key, entryLine, buf[:vn], valOverflow)
					}
					endLine = true
				}

			case stSkipLine:
				if b == '\n' {
					endLine = true
				}
			}
		}

		if endLine {
			line++
			state = stLineStart
			key = ""
			keyLen = 0
			keyOverflow = false
			valLen = 0
			valOverflow = false
			pendingEntry = false
			prevWS = false
			leadingWS = false
			clear(buf[:])
		}
	}

	switch state {
	case stSingle, stDouble, stDoubleEsc:
		res.SyntaxErrors = append(res.SyntaxErrors, LexError{
			Line: entryLine, Code: envSyntaxErrorCode, Msg: "unclosed quote",
		})
	case stUnquoted, stAfterQuote, stValueLead, stComment:
		if pendingEntry {
			vn := valLen
			if vn > len(buf) {
				vn = len(buf)
			}
			appendEntry(&res, key, entryLine, buf[:vn], valOverflow)
		}
	case stKey:
		if keyLen > 0 || keyOverflow {
			res.SyntaxErrors = append(res.SyntaxErrors, LexError{
				Line: line, Code: envSyntaxErrorCode, Msg: "missing '=' delimiter",
			})
		}
	case stKeyWS, stAfterExport:
		res.SyntaxErrors = append(res.SyntaxErrors, LexError{
			Line: line, Code: envSyntaxErrorCode, Msg: "missing '=' delimiter",
		})
	}

	return res, nil
}

func appendEntry(res *LexResult, key string, line int, val []byte, overflow bool) {
	if _, exists := res.ByKey[key]; exists {
		res.SyntaxErrors = append(res.SyntaxErrors, LexError{
			Line: line, Code: envSyntaxErrorCode, Msg: "duplicate key",
		})
		return
	}
	class, refs, portHint := classifyValue(key, val, overflow)
	entry := EnvEntry{
		Key:      key,
		Line:     line,
		Class:    class,
		Refs:     refs,
		PortHint: portHint,
	}
	res.Entries = append(res.Entries, entry)
	res.ByKey[key] = entry
	if key == "COMPOSE_PROJECT_NAME" && !overflow {
		t := trimEnvBytes(val)
		if validSlugBytes(t) {
			res.ProjectSlug = string(t)
		}
	}
}

func LexFile(root *safefs.Root, rel string) (LexResult, error) {
	f, err := root.OpenRegular(rel)
	if err != nil {
		return LexResult{}, err
	}
	defer f.Close()

	lr := io.LimitReader(f, safefs.MaxFileBytes+1)
	cr := &countingReader{r: lr}
	res, err := LexReader(cr)
	if err != nil {
		return LexResult{}, err
	}
	if cr.n > safefs.MaxFileBytes {
		return LexResult{}, safefs.ErrFileTooLarge
	}
	return res, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func appendValByte(buf []byte, valLen int, overflow bool, b byte) (int, bool) {
	if valLen < len(buf) {
		buf[valLen] = b
	} else {
		overflow = true
	}
	return valLen + 1, overflow
}

func validKeyBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for i, c := range b {
		if i == 0 {
			if c != '_' && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') {
				return false
			}
			continue
		}
		if c != '_' && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func classifyValue(key string, val []byte, overflow bool) (ValueClass, []string, uint16) {
	if overflow {
		refs := extractRefs(val)
		if len(refs) > 0 {
			return ValVarRef, refs, 0
		}
		return ValNonEmpty, nil, 0
	}
	if len(val) == 0 {
		return ValEmpty, nil, 0
	}
	trimmed := trimEnvBytes(val)
	if isPlaceholderBytes(trimmed) {
		return ValPlaceholder, nil, 0
	}
	if refs := extractRefs(val); len(refs) > 0 {
		return ValVarRef, refs, 0
	}
	if IsPortKey(key) {
		if p, ok := parsePortBytes(trimmed); ok {
			return ValPortInt, nil, p
		}
	}
	return ValNonEmpty, nil, 0
}

func trimEnvBytes(b []byte) []byte {
	start := 0
	for start < len(b) {
		c := b[start]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			start++
			continue
		}
		break
	}
	end := len(b)
	for end > start {
		c := b[end-1]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			end--
			continue
		}
		break
	}
	return b[start:end]
}

func asciiUpper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

func equalFoldASCII(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := range b {
		if asciiUpper(b[i]) != asciiUpper(s[i]) {
			return false
		}
	}
	return true
}

func hasPrefixFoldASCII(b []byte, s string) bool {
	if len(b) < len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if asciiUpper(b[i]) != asciiUpper(s[i]) {
			return false
		}
	}
	return true
}

func hasSuffixFoldASCII(b []byte, s string) bool {
	if len(b) < len(s) {
		return false
	}
	off := len(b) - len(s)
	for i := 0; i < len(s); i++ {
		if asciiUpper(b[off+i]) != asciiUpper(s[i]) {
			return false
		}
	}
	return true
}

func isPlaceholderBytes(v []byte) bool {
	if len(v) == 0 {
		return false
	}
	if equalFoldASCII(v, "CHANGE_ME") ||
		equalFoldASCII(v, "CHANGEME") ||
		equalFoldASCII(v, "TODO") ||
		equalFoldASCII(v, "REPLACE_ME") ||
		equalFoldASCII(v, "XXX") ||
		equalFoldASCII(v, "AKIAIOSFODNN7EXAMPLE") {
		return true
	}
	if v[0] == '<' && v[len(v)-1] == '>' && len(v) >= 2 {
		return true
	}
	if len(v) >= len("YOUR_")+len("_HERE") &&
		hasPrefixFoldASCII(v, "YOUR_") &&
		hasSuffixFoldASCII(v, "_HERE") {
		return true
	}
	return false
}

func parsePortBytes(v []byte) (uint16, bool) {
	if len(v) == 0 {
		return 0, false
	}
	n := 0
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return 0, false
		}
	}
	if n < 1 {
		return 0, false
	}
	return uint16(n), true
}

func extractRefs(val []byte) []string {
	var refs []string
	var seen map[string]bool
	for i := 0; i+1 < len(val); i++ {
		if val[i] != '$' || val[i+1] != '{' {
			continue
		}
		j := i + 2
		start := j
		if j >= len(val) || !isRefKeyStart(val[j]) {
			continue
		}
		j++
		for j < len(val) && isRefKeyCont(val[j]) {
			j++
		}
		if j >= len(val) {
			continue
		}
		switch val[j] {
		case '}', ':', '-', '+', '?':
		default:
			continue
		}
		closed := false
		for k := j; k < len(val); k++ {
			if val[k] == '}' {
				closed = true
				break
			}
		}
		if !closed {
			continue
		}
		name := string(val[start:j])
		if seen == nil {
			seen = make(map[string]bool)
		}
		if !seen[name] {
			seen[name] = true
			refs = append(refs, name)
		}
	}
	return refs
}

func isRefKeyStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isRefKeyCont(c byte) bool {
	return isRefKeyStart(c) || (c >= '0' && c <= '9')
}

func validSlugBytes(v []byte) bool {
	if len(v) < 1 || len(v) > 64 {
		return false
	}
	for _, c := range v {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return !containsSlugSecretMarker(v)
}

func containsSlugSecretMarker(v []byte) bool {
	for _, marker := range []string{"sk-", "ghp_", "github_pat_", "AKIA", "eyJ"} {
		if hasByteSubstring(v, marker) {
			return true
		}
	}
	return false
}

func hasByteSubstring(b []byte, s string) bool {
	if len(s) == 0 || len(b) < len(s) {
		return false
	}
	for i := 0; i+len(s) <= len(b); i++ {
		match := true
		for j := 0; j < len(s); j++ {
			if b[i+j] != s[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
