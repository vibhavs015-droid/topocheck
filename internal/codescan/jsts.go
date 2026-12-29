package codescan

// ScanJSTS extracts environment variable references from JavaScript and
// TypeScript source using a small pure-Go lexer/state machine. Comments,
// regular expression literals, strings, and template text are ignored so that
// examples living inside them never produce false positives.
//
// Supported forms:
//   - process.env.KEY and process.env?.KEY (also process?.env.KEY)
//   - process.env["KEY"] and process.env['KEY']
//   - object destructuring assigned from process.env, with defaults
//   - import.meta.env.KEY / import.meta.env["KEY"]
//   - optional fallbacks via `??` and `||`
//
// Non-literal bracket access (e.g. process.env[name]) sets hasDynamic.
func ScanJSTS(filename string, src []byte) ([]Ref, bool) {
	tokens := lexJSTS(src)
	lang := langForFile(filename)
	if lang != "ts" {
		lang = "js"
	}

	var (
		refs    []Ref
		dynamic bool
	)
	n := len(tokens)
	for i := 0; i < n; i++ {
		t := tokens[i]

		if t.kind == jsIdent && t.lit == "process" {
			if j, ok := matchProcessEnv(tokens, i); ok {
				refs, dynamic = scanEnvTail(tokens, j, filename, lang, refs, dynamic)
			}
			continue
		}
		if t.kind == jsIdent && t.lit == "import" {
			if j, ok := matchImportMetaEnv(tokens, i); ok {
				refs, dynamic = scanEnvTail(tokens, j, filename, lang, refs, dynamic)
			}
			continue
		}
		if t.kind == jsPunct && t.lit == "=" {
			// Destructuring assignment: { A, B: alias, C = 'def' } = process.env
			if i > 0 && tokens[i-1].kind == jsPunct && tokens[i-1].lit == "}" {
				if end, ok := matchAnyEnvExpr(tokens, i+1); ok {
					outerOptional := isFallbackAt(tokens, end)
					refs = appendDestructuringRefs(tokens, i-1, filename, lang, outerOptional, refs)
				}
			}
		}
	}
	return refs, dynamic
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type jsTokKind uint8

const (
	jsIdent jsTokKind = iota
	jsNumber
	jsString
	jsTemplate
	jsRegex
	jsPunct
)

type jsToken struct {
	kind jsTokKind
	lit  string
	line int
}

type tplFrame struct {
	inRaw      bool
	interp     bool
	braceDepth int
	startLine  int
	buf        []byte
}

type jsLexer struct {
	src     []byte
	i       int
	line    int
	toks    []jsToken
	prev    jsToken
	hasPrev bool
	tpl     []tplFrame
}

func lexJSTS(src []byte) []jsToken {
	l := &jsLexer{src: src, line: 1}
	n := len(src)
	for l.i < n {
		if len(l.tpl) > 0 && l.tpl[len(l.tpl)-1].inRaw {
			l.scanTemplateRaw()
			continue
		}
		l.scanCode()
	}
	return l.toks
}

func (l *jsLexer) emit(t jsToken) {
	l.toks = append(l.toks, t)
	l.prev = t
	l.hasPrev = true
}

func (l *jsLexer) setPrevValue(t jsToken) {
	l.prev = t
	l.hasPrev = true
}

func (l *jsLexer) scanTemplateRaw() {
	top := &l.tpl[len(l.tpl)-1]
	n := len(l.src)
	for l.i < n {
		c := l.src[l.i]
		if c == '\\' {
			if l.i+1 < n {
				esc := l.src[l.i+1]
				if esc == '\n' {
					l.line++
				} else if !top.interp {
					top.buf = append(top.buf, esc)
				}
				l.i += 2
				continue
			}
			l.i++
			continue
		}
		if c == '`' {
			l.i++
			interp := top.interp
			buf := top.buf
			startLine := top.startLine
			l.tpl = l.tpl[:len(l.tpl)-1]
			if interp {
				l.setPrevValue(jsToken{kind: jsTemplate, line: l.line})
			} else {
				l.emit(jsToken{kind: jsTemplate, lit: string(buf), line: startLine})
			}
			return
		}
		if c == '$' && l.i+1 < n && l.src[l.i+1] == '{' {
			top.interp = true
			top.inRaw = false
			top.braceDepth = 1
			l.i += 2
			l.hasPrev = false
			l.prev = jsToken{}
			return
		}
		if c == '\n' {
			l.line++
		}
		if !top.interp {
			top.buf = append(top.buf, c)
		}
		l.i++
	}
	// Unterminated template: emit what we have so brackets can still parse.
	l.tpl = l.tpl[:len(l.tpl)-1]
	l.emit(jsToken{kind: jsTemplate, lit: string(top.buf), line: top.startLine})
}

func (l *jsLexer) scanCode() {
	src := l.src
	n := len(src)

	for l.i < n {
		c := src[l.i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
			l.i++
			continue
		}
		if c == '\n' {
			l.line++
			l.i++
			continue
		}
		break
	}
	if l.i >= n {
		return
	}
	c := src[l.i]

	if c == '/' && l.i+1 < n && src[l.i+1] == '/' {
		l.i += 2
		for l.i < n && src[l.i] != '\n' {
			l.i++
		}
		return
	}
	if c == '/' && l.i+1 < n && src[l.i+1] == '*' {
		l.i += 2
		for l.i < n {
			if src[l.i] == '*' && l.i+1 < n && src[l.i+1] == '/' {
				l.i += 2
				break
			}
			if src[l.i] == '\n' {
				l.line++
			}
			l.i++
		}
		return
	}
	if c == '`' {
		l.i++
		l.tpl = append(l.tpl, tplFrame{inRaw: true, startLine: l.line})
		return
	}
	if c == '"' || c == '\'' {
		l.scanString(c)
		return
	}
	if c == '/' {
		if l.canStartRegex() && l.tryRegex() {
			return
		}
		l.i++
		l.emit(jsToken{kind: jsPunct, lit: "/", line: l.line})
		return
	}
	if isJSIdentStart(c) {
		start := l.i
		line := l.line
		l.i++
		for l.i < n && isJSIdentPart(src[l.i]) {
			l.i++
		}
		l.emit(jsToken{kind: jsIdent, lit: string(src[start:l.i]), line: line})
		return
	}
	if isJSDigit(c) || (c == '.' && l.i+1 < n && isJSDigit(src[l.i+1])) {
		start := l.i
		line := l.line
		l.i++
		for l.i < n {
			ch := src[l.i]
			if isJSIdentPart(ch) || ch == '.' {
				l.i++
				continue
			}
			if (ch == '+' || ch == '-') && l.i > start {
				p := src[l.i-1]
				if p == 'e' || p == 'E' {
					l.i++
					continue
				}
			}
			break
		}
		l.emit(jsToken{kind: jsNumber, lit: string(src[start:l.i]), line: line})
		return
	}

	// Track braces inside template literal interpolations.
	if c == '{' && len(l.tpl) > 0 && !l.tpl[len(l.tpl)-1].inRaw {
		l.tpl[len(l.tpl)-1].braceDepth++
	}
	if c == '}' && len(l.tpl) > 0 && !l.tpl[len(l.tpl)-1].inRaw {
		if l.tpl[len(l.tpl)-1].braceDepth == 1 {
			l.tpl[len(l.tpl)-1].inRaw = true
			l.tpl[len(l.tpl)-1].braceDepth = 0
			l.i++
			l.hasPrev = false
			l.prev = jsToken{}
			return
		}
		l.tpl[len(l.tpl)-1].braceDepth--
	}

	op := matchJSPunct(src, l.i)
	l.i += len(op)
	l.emit(jsToken{kind: jsPunct, lit: op, line: l.line})
}

func (l *jsLexer) scanString(quote byte) {
	src := l.src
	n := len(src)
	line := l.line
	l.i++ // opening quote
	buf := make([]byte, 0, 16)
	for l.i < n {
		c := src[l.i]
		if c == quote {
			l.i++
			l.emit(jsToken{kind: jsString, lit: string(buf), line: line})
			return
		}
		if c == '\\' {
			if l.i+1 >= n {
				l.i++
				break
			}
			esc := src[l.i+1]
			switch esc {
			case '\n':
				l.line++
				l.i += 2
				continue
			case '\r':
				l.line++
				l.i += 2
				if l.i < n && src[l.i] == '\n' {
					l.i++
				}
				continue
			case 'n':
				buf = append(buf, '\n')
				l.i += 2
			case 'r':
				buf = append(buf, '\r')
				l.i += 2
			case 't':
				buf = append(buf, '\t')
				l.i += 2
			case 'b':
				buf = append(buf, '\b')
				l.i += 2
			case 'f':
				buf = append(buf, '\f')
				l.i += 2
			case 'v':
				buf = append(buf, '\v')
				l.i += 2
			case '0':
				buf = append(buf, 0)
				l.i += 2
			case 'x':
				if l.i+3 < n {
					if v, ok := parseHexByte(src[l.i+2 : l.i+4]); ok {
						buf = append(buf, v)
						l.i += 4
						continue
					}
				}
				buf = append(buf, 'x')
				l.i += 2
			case 'u':
				if l.i+5 < n {
					if v, ok := parseHexRune(src[l.i+2 : l.i+6]); ok {
						buf = append(buf, string(v)...)
						l.i += 6
						continue
					}
				}
				buf = append(buf, 'u')
				l.i += 2
			default:
				buf = append(buf, esc)
				l.i += 2
			}
			continue
		}
		if c == '\n' {
			l.line++
		}
		buf = append(buf, c)
		l.i++
	}
	l.emit(jsToken{kind: jsString, lit: string(buf), line: line})
}

func (l *jsLexer) canStartRegex() bool {
	if !l.hasPrev {
		return true
	}
	switch l.prev.kind {
	case jsIdent:
		switch l.prev.lit {
		case "return", "throw", "case", "delete", "void", "typeof",
			"yield", "await", "in", "of", "instanceof", "new", "do",
			"else", "extends":
			return true
		}
		return false
	case jsNumber, jsString, jsTemplate, jsRegex:
		return false
	case jsPunct:
		switch l.prev.lit {
		case ")", "]", "}", "++", "--":
			return false
		}
		return true
	}
	return true
}

func (l *jsLexer) tryRegex() bool {
	src := l.src
	n := len(src)
	start := l.i
	j := l.i + 1
	inClass := false
	for j < n {
		c := src[j]
		if c == '\\' {
			if j+1 >= n || src[j+1] == '\n' || src[j+1] == '\r' {
				return false
			}
			j += 2
			continue
		}
		if c == '\n' || c == '\r' {
			return false
		}
		if c == '[' {
			inClass = true
			j++
			continue
		}
		if c == ']' {
			inClass = false
			j++
			continue
		}
		if c == '/' && !inClass {
			j++
			for j < n && isJSIdentPart(src[j]) {
				j++
			}
			lit := string(src[start:j])
			l.i = j
			l.emit(jsToken{kind: jsRegex, lit: lit, line: l.line})
			return true
		}
		j++
	}
	return false
}

func isJSIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isJSIdentPart(c byte) bool {
	return isJSIdentStart(c) || isJSDigit(c)
}

func isJSDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func parseHexByte(b []byte) (byte, bool) {
	if len(b) != 2 {
		return 0, false
	}
	var v byte
	for _, c := range b {
		d, ok := hexVal(c)
		if !ok {
			return 0, false
		}
		v = v<<4 | d
	}
	return v, true
}

func parseHexRune(b []byte) (rune, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v rune
	for _, c := range b {
		d, ok := hexVal(c)
		if !ok {
			return 0, false
		}
		v = v<<4 | rune(d)
	}
	return v, true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

var jsPunct4 = []string{">>>="}

var jsPunct3 = []string{
	"===", "!==", ">>>", "**=", "<<=", ">>=", "&&=", "||=", "??=", "...",
}

var jsPunct2 = []string{
	"==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=",
	"%=", "&=", "|=", "^=", "=>", "?.", "??", "**", "<<", ">>",
}

func matchJSPunct(src []byte, i int) string {
	rem := src[i:]
	for _, op := range jsPunct4 {
		if hasPrefix(rem, op) {
			return op
		}
	}
	for _, op := range jsPunct3 {
		if hasPrefix(rem, op) {
			return op
		}
	}
	for _, op := range jsPunct2 {
		if op == "?." {
			if hasPrefix(rem, "?.") {
				// `?.` is not optional chaining when followed by a digit.
				if len(rem) <= 2 || !isJSDigit(rem[2]) {
					return "?."
				}
			}
			continue
		}
		if hasPrefix(rem, op) {
			return op
		}
	}
	return string(rem[:1])
}

func hasPrefix(b []byte, s string) bool {
	if len(b) < len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Reference extraction
// ---------------------------------------------------------------------------

func isDotAccess(t jsToken) bool {
	return t.kind == jsPunct && (t.lit == "." || t.lit == "?.")
}

func isPlainDot(t jsToken) bool {
	return t.kind == jsPunct && t.lit == "."
}

func matchProcessEnv(toks []jsToken, i int) (int, bool) {
	n := len(toks)
	if i+2 >= n {
		return 0, false
	}
	if toks[i].kind != jsIdent || toks[i].lit != "process" {
		return 0, false
	}
	if !isDotAccess(toks[i+1]) {
		return 0, false
	}
	if toks[i+2].kind != jsIdent || toks[i+2].lit != "env" {
		return 0, false
	}
	return i + 3, true
}

func matchImportMetaEnv(toks []jsToken, i int) (int, bool) {
	n := len(toks)
	if i+4 >= n {
		return 0, false
	}
	if toks[i].kind != jsIdent || toks[i].lit != "import" {
		return 0, false
	}
	if !isPlainDot(toks[i+1]) {
		return 0, false
	}
	if toks[i+2].kind != jsIdent || toks[i+2].lit != "meta" {
		return 0, false
	}
	if !isPlainDot(toks[i+3]) {
		return 0, false
	}
	if toks[i+4].kind != jsIdent || toks[i+4].lit != "env" {
		return 0, false
	}
	return i + 5, true
}

func matchAnyEnvExpr(toks []jsToken, i int) (int, bool) {
	if end, ok := matchProcessEnv(toks, i); ok {
		return end, true
	}
	if end, ok := matchImportMetaEnv(toks, i); ok {
		return end, true
	}
	return 0, false
}

func isFallbackAt(toks []jsToken, i int) bool {
	if i < 0 || i >= len(toks) {
		return false
	}
	t := toks[i]
	return t.kind == jsPunct && (t.lit == "??" || t.lit == "||")
}

var envObjectMethods = map[string]bool{
	"hasOwnProperty":       true,
	"isPrototypeOf":        true,
	"propertyIsEnumerable": true,
	"toLocaleString":       true,
	"toString":             true,
	"valueOf":              true,
}

func scanEnvTail(toks []jsToken, idx int, filename, lang string, refs []Ref, dynamic bool) ([]Ref, bool) {
	n := len(toks)
	if idx >= n {
		return refs, dynamic
	}
	accessor := toks[idx]

	if accessor.kind == jsPunct && (accessor.lit == "." || accessor.lit == "?.") {
		if idx+1 >= n {
			return refs, dynamic
		}
		next := toks[idx+1]
		if next.kind == jsIdent {
			// Skip Object.prototype methods invoked on the env object.
			if idx+2 < n && toks[idx+2].kind == jsPunct && toks[idx+2].lit == "(" && envObjectMethods[next.lit] {
				return refs, dynamic
			}
			optional := isFallbackAt(toks, idx+2)
			if next.lit != "" {
				refs = append(refs, Ref{
					Key:      next.lit,
					File:     filename,
					Line:     next.line,
					Optional: optional,
					Lang:     lang,
				})
			}
			return refs, dynamic
		}
		if accessor.lit == "?." && next.kind == jsPunct && next.lit == "[" {
			return scanEnvBracket(toks, idx+1, filename, lang, refs, dynamic)
		}
		return refs, dynamic
	}

	if accessor.kind == jsPunct && accessor.lit == "[" {
		return scanEnvBracket(toks, idx, filename, lang, refs, dynamic)
	}
	return refs, dynamic
}

func scanEnvBracket(toks []jsToken, bidx int, filename, lang string, refs []Ref, dynamic bool) ([]Ref, bool) {
	n := len(toks)
	if bidx+2 < n {
		keyTok := toks[bidx+1]
		closeTok := toks[bidx+2]
		if (keyTok.kind == jsString || keyTok.kind == jsTemplate) &&
			closeTok.kind == jsPunct && closeTok.lit == "]" {
			optional := isFallbackAt(toks, bidx+3)
			if keyTok.lit != "" {
				refs = append(refs, Ref{
					Key:      keyTok.lit,
					File:     filename,
					Line:     keyTok.line,
					Optional: optional,
					Lang:     lang,
				})
			}
			return refs, dynamic
		}
	}
	// Any non-literal bracket expression is dynamic environment access.
	return refs, true
}

func appendDestructuringRefs(toks []jsToken, closeIdx int, filename, lang string, outerOptional bool, refs []Ref) []Ref {
	// Find the matching opening brace for the destructuring pattern.
	open := -1
	depth := 0
	for k := closeIdx; k >= 0; k-- {
		t := toks[k]
		if t.kind != jsPunct {
			continue
		}
		switch t.lit {
		case "}":
			depth++
		case "{":
			depth--
			if depth == 0 {
				open = k
				k = -1
			}
		}
	}
	if open < 0 || open >= closeIdx {
		return refs
	}

	// Split top-level properties on commas and parse each one.
	depth = 0
	propStart := open + 1
	for k := open + 1; k < closeIdx; k++ {
		t := toks[k]
		if t.kind == jsPunct {
			switch t.lit {
			case "{", "[", "(":
				depth++
			case "}", "]", ")":
				if depth > 0 {
					depth--
				}
			}
			if t.lit == "," && depth == 0 {
				refs = appendDestructuringProp(toks[propStart:k], filename, lang, outerOptional, refs)
				propStart = k + 1
			}
		}
	}
	if propStart < closeIdx {
		refs = appendDestructuringProp(toks[propStart:closeIdx], filename, lang, outerOptional, refs)
	}
	return refs
}

func appendDestructuringProp(prop []jsToken, filename, lang string, outerOptional bool, refs []Ref) []Ref {
	if len(prop) == 0 {
		return refs
	}
	first := prop[0]
	// Rest elements (...rest) and computed keys ([expr]) don't name an env key.
	if first.kind == jsPunct && (first.lit == "..." || first.lit == "[" || first.lit == "{") {
		return refs
	}
	var key string
	switch first.kind {
	case jsIdent, jsString:
		key = first.lit
	default:
		return refs
	}
	if key == "" {
		return refs
	}

	optional := outerOptional
	depth := 0
	for _, t := range prop[1:] {
		if t.kind != jsPunct {
			continue
		}
		switch t.lit {
		case "{", "[", "(":
			depth++
		case "}", "]", ")":
			if depth > 0 {
				depth--
			}
		case "=":
			if depth == 0 {
				optional = true
			}
		}
	}

	refs = append(refs, Ref{
		Key:      key,
		File:     filename,
		Line:     first.line,
		Optional: optional,
		Lang:     lang,
	})
	return refs
}
