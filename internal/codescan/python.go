package codescan

import (
	"sort"
	"strings"
)

// ScanPython extracts environment variable references from Python source using
// a pure-Go tokenizer. Comments, docstrings, ordinary strings, raw strings and
// f-strings are tokenized so that text inside them never produces false
// positives. It recognizes os.getenv/os.environ access, django-environ Env()
// calls (gated on an environ import), and Pydantic BaseSettings fields with
// env_prefix, alias, validation_alias and AliasChoices.
func ScanPython(filename string, src []byte) ([]Ref, bool) {
	toks := lexPython(src)
	lines := pyLogicalLines(toks)

	st := pyFileState{
		osAliases:         map[string]bool{"os": true},
		environNames:      make(map[string]bool),
		getenvFuncs:       make(map[string]bool),
		environAliases:    make(map[string]bool),
		envCtorNames:      make(map[string]bool),
		djangoVars:        make(map[string]bool),
		baseSettingsNames: map[string]bool{"BaseSettings": true},
		settingsClasses:   make(map[string]bool),
		fieldNames:        map[string]bool{"Field": true},
		aliasChoicesNames: map[string]bool{"AliasChoices": true},
	}
	st.parseImports(lines)
	for _, ln := range lines {
		st.detectDjangoVar(ln)
	}

	var (
		refs    []Ref
		dynamic bool
	)
	for _, ln := range lines {
		r, d := st.scanLineEnv(ln, filename)
		refs = append(refs, r...)
		if d {
			dynamic = true
		}
	}
	refs = append(refs, st.scanPydantic(lines, filename)...)

	sort.SliceStable(refs, func(i, j int) bool {
		return refs[i].Line < refs[j].Line
	})
	return refs, dynamic
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

type pyTokKind uint8

const (
	pyIdent pyTokKind = iota
	pyNumber
	pyString
	pyPunct
	pyNL
)

type pyToken struct {
	kind    pyTokKind
	lit     string
	line    int
	col     int
	fString bool
}

type pyLexer struct {
	src  []byte
	i    int
	line int
	col  int
	toks []pyToken
}

func lexPython(src []byte) []pyToken {
	l := &pyLexer{src: src, line: 1, col: 1}
	n := len(src)
	for l.i < n {
		c := src[l.i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
			l.advance(1)
			continue
		}
		if c == '\n' {
			l.emit(pyToken{kind: pyNL, line: l.line, col: l.col})
			l.advance(1)
			continue
		}
		if c == '#' {
			for l.i < n && src[l.i] != '\n' {
				l.advance(1)
			}
			continue
		}
		if c == '\\' && l.i+1 < n && (src[l.i+1] == '\n' || (src[l.i+1] == '\r' && l.i+2 < n && src[l.i+2] == '\n')) {
			if src[l.i+1] == '\n' {
				l.advance(2)
			} else {
				l.advance(3)
			}
			continue
		}
		if plen, quote, triple, ok := pyStringStart(src, l.i); ok {
			l.scanString(plen, quote, triple)
			continue
		}
		if pyIsIdentStart(c) {
			start := l.i
			line, col := l.line, l.col
			l.advance(1)
			for l.i < n && pyIsIdentPart(src[l.i]) {
				l.advance(1)
			}
			l.emit(pyToken{kind: pyIdent, lit: string(src[start:l.i]), line: line, col: col})
			continue
		}
		if pyIsDigit(c) || (c == '.' && l.i+1 < n && pyIsDigit(src[l.i+1])) {
			start := l.i
			line, col := l.line, l.col
			l.advance(1)
			for l.i < n {
				ch := src[l.i]
				if pyIsIdentPart(ch) || ch == '.' {
					l.advance(1)
					continue
				}
				break
			}
			l.emit(pyToken{kind: pyNumber, lit: string(src[start:l.i]), line: line, col: col})
			continue
		}
		line, col := l.line, l.col
		op := pyMatchPunct(src, l.i)
		if op == "" {
			op = string(c)
		}
		l.advance(len(op))
		l.emit(pyToken{kind: pyPunct, lit: op, line: line, col: col})
	}
	return l.toks
}

func (l *pyLexer) emit(t pyToken) { l.toks = append(l.toks, t) }

func (l *pyLexer) advance(n int) {
	for k := 0; k < n && l.i < len(l.src); k++ {
		c := l.src[l.i]
		l.i++
		if c == '\n' {
			l.line++
			l.col = 1
		} else {
			l.col++
		}
	}
}

func pyIsIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func pyIsIdentPart(c byte) bool {
	return pyIsIdentStart(c) || pyIsDigit(c)
}

func pyIsDigit(c byte) bool { return c >= '0' && c <= '9' }

var pyValidPrefix1 = map[byte]bool{'r': true, 'u': true, 'b': true, 'f': true}
var pyValidPrefix2 = map[string]bool{"br": true, "rb": true, "fr": true, "rf": true}

func pyStringStart(src []byte, i int) (prefixLen int, quote byte, triple bool, ok bool) {
	n := len(src)
	if i >= n {
		return 0, 0, false, false
	}
	if src[i] == '"' || src[i] == '\'' {
		q := src[i]
		tr := i+2 < n && src[i+1] == q && src[i+2] == q
		return 0, q, tr, true
	}
	// Two-character prefixes first (rb, br, fr, rf).
	if i+2 < n && pyValidPrefix2[strings.ToLower(string(src[i:i+2]))] {
		q := src[i+2]
		if q == '"' || q == '\'' {
			tr := i+4 < n && src[i+3] == q && src[i+4] == q
			return 2, q, tr, true
		}
	}
	if i+1 < n && pyValidPrefix1[pyLowerByte(src[i])] {
		q := src[i+1]
		if q == '"' || q == '\'' {
			tr := i+3 < n && src[i+2] == q && src[i+3] == q
			return 1, q, tr, true
		}
	}
	return 0, 0, false, false
}

func pyLowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func (l *pyLexer) scanString(prefixLen int, quote byte, triple bool) {
	startLine, startCol := l.line, l.col
	prefix := strings.ToLower(string(l.src[l.i : l.i+prefixLen]))
	raw := strings.ContainsRune(prefix, 'r')
	fstr := strings.ContainsRune(prefix, 'f')

	l.advance(prefixLen)
	opener := 1
	if triple {
		opener = 3
	}
	l.advance(opener)

	buf := make([]byte, 0, 16)
	n := len(l.src)
	for l.i < n {
		c := l.src[l.i]
		if triple {
			if c == quote && l.i+2 < n && l.src[l.i+1] == quote && l.src[l.i+2] == quote {
				l.advance(3)
				break
			}
		} else {
			if c == quote {
				l.advance(1)
				break
			}
			if c == '\n' {
				break
			}
		}
		if c == '\\' {
			if l.i+1 < n {
				nxt := l.src[l.i+1]
				if nxt == '\n' {
					l.advance(2)
					continue
				}
				if nxt == '\r' && l.i+2 < n && l.src[l.i+2] == '\n' {
					l.advance(3)
					continue
				}
				if raw || fstr {
					buf = append(buf, '\\', nxt)
					l.advance(2)
					continue
				}
				switch nxt {
				case 'n':
					buf = append(buf, '\n')
				case 'r':
					buf = append(buf, '\r')
				case 't':
					buf = append(buf, '\t')
				case '\\', '\'', '"':
					buf = append(buf, nxt)
				default:
					buf = append(buf, '\\', nxt)
				}
				l.advance(2)
				continue
			}
			buf = append(buf, '\\')
			l.advance(1)
			continue
		}
		if c == '\n' {
			buf = append(buf, '\n')
			l.advance(1)
			continue
		}
		buf = append(buf, c)
		l.advance(1)
	}
	l.emit(pyToken{kind: pyString, lit: string(buf), line: startLine, col: startCol, fString: fstr})
}

var pyPunct3 = []string{"...", "**=", "//=", "<<=", ">>="}

var pyPunct2 = []string{
	"==", "!=", "<=", ">=", ":=", "->", "+=", "-=", "*=", "/=",
	"%=", "&=", "|=", "^=", "**", "//", "<<", ">>",
}

func pyMatchPunct(src []byte, i int) string {
	rem := src[i:]
	for _, op := range pyPunct3 {
		if hasPrefix(rem, op) {
			return op
		}
	}
	for _, op := range pyPunct2 {
		if hasPrefix(rem, op) {
			return op
		}
	}
	if len(rem) > 0 {
		return string(rem[:1])
	}
	return ""
}

// ---------------------------------------------------------------------------
// Logical lines
// ---------------------------------------------------------------------------

type pyLine struct {
	indent int
	line   int
	toks   []pyToken
}

func pyLogicalLines(toks []pyToken) []pyLine {
	var (
		lines     []pyLine
		cur       []pyToken
		started   bool
		indent    int
		lineNo    int
		bracketDp int
	)
	flush := func() {
		if started && len(cur) > 0 {
			lines = append(lines, pyLine{indent: indent, line: lineNo, toks: cur})
		}
		cur = nil
		started = false
		bracketDp = 0
	}
	for _, tok := range toks {
		if tok.kind == pyNL {
			if bracketDp == 0 {
				flush()
			}
			continue
		}
		if !started {
			started = true
			indent = tok.col
			lineNo = tok.line
		}
		cur = append(cur, tok)
		if tok.kind == pyPunct {
			switch tok.lit {
			case "(", "[", "{":
				bracketDp++
			case ")", "]", "}":
				if bracketDp > 0 {
					bracketDp--
				}
			}
		}
	}
	flush()
	return lines
}

// ---------------------------------------------------------------------------
// File state, imports and Django Env() tracking
// ---------------------------------------------------------------------------

type pyFileState struct {
	osAliases         map[string]bool
	environNames      map[string]bool
	getenvFuncs       map[string]bool
	environAliases    map[string]bool
	hasEnvironImport  bool
	envCtorNames      map[string]bool
	djangoVars        map[string]bool
	baseSettingsNames map[string]bool
	settingsClasses   map[string]bool
	fieldNames        map[string]bool
	aliasChoicesNames map[string]bool
}

func (st *pyFileState) parseImports(lines []pyLine) {
	for _, ln := range lines {
		toks := ln.toks
		if len(toks) == 0 || toks[0].kind != pyIdent {
			continue
		}
		switch toks[0].lit {
		case "import":
			st.parseImportStmt(toks[1:])
		case "from":
			st.parseFromStmt(toks[1:])
		}
	}
}

func (st *pyFileState) parseImportStmt(toks []pyToken) {
	// Split on top-level commas.
	segs := pySplitTopLevel(toks, ",")
	for _, seg := range segs {
		if len(seg) == 0 {
			continue
		}
		// Find optional "as".
		asIdx := -1
		for i, t := range seg {
			if t.kind == pyIdent && t.lit == "as" {
				asIdx = i
				break
			}
		}
		modToks := seg
		var local string
		if asIdx >= 0 {
			modToks = seg[:asIdx]
			if asIdx+1 < len(seg) && seg[asIdx+1].kind == pyIdent {
				local = seg[asIdx+1].lit
			}
		}
		mod := pyJoinDotted(modToks)
		if mod == "" {
			continue
		}
		if local == "" {
			// import os binds "os"; import os.path binds "os".
			local = mod
			if k := strings.IndexByte(local, '.'); k >= 0 {
				local = local[:k]
			}
		}
		switch mod {
		case "os":
			st.osAliases[local] = true
		case "environ":
			st.environAliases[local] = true
			st.hasEnvironImport = true
			st.envCtorNames["Env"] = true
		}
	}
}

func (st *pyFileState) parseFromStmt(toks []pyToken) {
	impIdx := -1
	for i, t := range toks {
		if t.kind == pyIdent && t.lit == "import" {
			impIdx = i
			break
		}
	}
	if impIdx < 0 {
		return
	}
	mod := pyJoinDotted(toks[:impIdx])
	nameToks := toks[impIdx+1:]
	nameToks = pyStripOuterParens(nameToks)
	segs := pySplitTopLevel(nameToks, ",")
	for _, seg := range segs {
		if len(seg) == 0 {
			continue
		}
		asIdx := -1
		for i, t := range seg {
			if t.kind == pyIdent && t.lit == "as" {
				asIdx = i
				break
			}
		}
		origToks := seg
		local := ""
		if asIdx >= 0 {
			origToks = seg[:asIdx]
			if asIdx+1 < len(seg) && seg[asIdx+1].kind == pyIdent {
				local = seg[asIdx+1].lit
			}
		}
		name := ""
		if len(origToks) > 0 && origToks[0].kind == pyIdent {
			name = origToks[0].lit
		}
		if name == "" {
			continue
		}
		if local == "" {
			local = name
		}
		switch mod {
		case "os":
			switch name {
			case "getenv":
				st.getenvFuncs[local] = true
			case "environ":
				st.environNames[local] = true
			}
		case "environ":
			st.hasEnvironImport = true
			if name == "Env" {
				st.envCtorNames[local] = true
			}
		case "pydantic", "pydantic_settings":
			switch name {
			case "BaseSettings":
				st.baseSettingsNames[local] = true
			case "Field":
				st.fieldNames[local] = true
			case "AliasChoices":
				st.aliasChoicesNames[local] = true
			}
		}
	}
}

func pyJoinDotted(toks []pyToken) string {
	var b strings.Builder
	for _, t := range toks {
		if t.kind == pyIdent || (t.kind == pyPunct && t.lit == ".") {
			b.WriteString(t.lit)
		}
	}
	return b.String()
}

func pySplitTopLevel(toks []pyToken, sep string) [][]pyToken {
	var (
		out   [][]pyToken
		start int
		depth int
	)
	for i, t := range toks {
		if t.kind != pyPunct {
			continue
		}
		switch t.lit {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && t.lit == sep {
			out = append(out, toks[start:i])
			start = i + 1
		}
	}
	out = append(out, toks[start:])
	return out
}

func pyStripOuterParens(toks []pyToken) []pyToken {
	for len(toks) >= 2 && toks[0].kind == pyPunct && toks[0].lit == "(" {
		close := pyMatchClose(toks, 0)
		if close != len(toks)-1 {
			break
		}
		toks = toks[1:close]
	}
	return toks
}

func (st *pyFileState) detectDjangoVar(ln pyLine) {
	toks := ln.toks
	eq := pyTopLevelAssign(toks)
	if eq <= 0 || eq+1 >= len(toks) {
		return
	}
	lhs := toks[:eq]
	// Use the first identifier (handles "env: Env = ...").
	var varName string
	for _, t := range lhs {
		if t.kind == pyIdent {
			varName = t.lit
			break
		}
	}
	if varName == "" {
		return
	}
	rhs := toks[eq+1:]
	if st.isEnvCtorCall(rhs) {
		st.djangoVars[varName] = true
	}
}

func (st *pyFileState) isEnvCtorCall(rhs []pyToken) bool {
	if len(rhs) == 0 {
		return false
	}
	if rhs[0].kind == pyIdent && st.envCtorNames[rhs[0].lit] && len(rhs) > 1 && rhs[1].lit == "(" {
		return true
	}
	if rhs[0].kind == pyIdent && st.environAliases[rhs[0].lit] &&
		len(rhs) > 3 && rhs[1].lit == "." && rhs[2].kind == pyIdent &&
		(st.envCtorNames[rhs[2].lit] || rhs[2].lit == "Env") && rhs[3].lit == "(" {
		return true
	}
	return false
}

func pyTopLevelAssign(toks []pyToken) int {
	depth := 0
	for i, t := range toks {
		if t.kind != pyPunct {
			continue
		}
		switch t.lit {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case "=":
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// Environment call extraction
// ---------------------------------------------------------------------------

func (st *pyFileState) scanLineEnv(ln pyLine, filename string) ([]Ref, bool) {
	toks := ln.toks
	n := len(toks)
	var (
		refs    []Ref
		dynamic bool
	)
	addRef := func(key string, line int, optional bool) {
		if key == "" {
			return
		}
		refs = append(refs, Ref{Key: key, File: filename, Line: line, Optional: optional, Lang: "py"})
	}
	nonLiteral := func() { dynamic = true }

	for i := 0; i < n; i++ {
		t := toks[i]
		if t.kind != pyIdent {
			continue
		}
		if i > 0 && toks[i-1].kind == pyPunct && toks[i-1].lit == "." {
			continue
		}
		lit := t.lit

		if st.osAliases[lit] {
			if i+2 < n && toks[i+1].lit == "." && toks[i+2].kind == pyIdent {
				member := toks[i+2].lit
				if member == "environ" {
					next := i + 3
					if next < n && toks[next].lit == "[" {
						k, line, ok, dynamicAccess := pyBracketKey(toks, next)
						if ok {
							addRef(k, line, false)
						} else if dynamicAccess {
							nonLiteral()
						}
						continue
					}
					if next+3 < n && toks[next].lit == "." && toks[next+1].kind == pyIdent &&
						toks[next+1].lit == "get" && toks[next+2].lit == "(" {
						args, _ := pyCallArgs(toks, next+2)
						k, line, optional, ok, dyn := pyEnvCallArgs(args)
						if ok {
							addRef(k, line, optional)
						} else if dyn {
							nonLiteral()
						}
						continue
					}
				}
				if member == "getenv" && i+3 < n && toks[i+3].lit == "(" {
					args, _ := pyCallArgs(toks, i+3)
					k, line, optional, ok, dyn := pyEnvCallArgs(args)
					if ok {
						addRef(k, line, optional)
					} else if dyn {
						nonLiteral()
					}
					continue
				}
			}
			continue
		}

		if st.environNames[lit] {
			if i+1 < n && toks[i+1].lit == "[" {
				k, line, ok, dynamicAccess := pyBracketKey(toks, i+1)
				if ok {
					addRef(k, line, false)
				} else if dynamicAccess {
					nonLiteral()
				}
				continue
			}
			if i+3 < n && toks[i+1].lit == "." && toks[i+2].kind == pyIdent &&
				toks[i+2].lit == "get" && toks[i+3].lit == "(" {
				args, _ := pyCallArgs(toks, i+3)
				k, line, optional, ok, dyn := pyEnvCallArgs(args)
				if ok {
					addRef(k, line, optional)
				} else if dyn {
					nonLiteral()
				}
				continue
			}
		}

		if st.getenvFuncs[lit] && i+1 < n && toks[i+1].lit == "(" {
			args, _ := pyCallArgs(toks, i+1)
			k, line, optional, ok, dyn := pyEnvCallArgs(args)
			if ok {
				addRef(k, line, optional)
			} else if dyn {
				nonLiteral()
			}
			continue
		}

		if st.djangoVars[lit] {
			parenIdx := -1
			if i+1 < n && toks[i+1].lit == "(" {
				parenIdx = i + 1
			} else if i+3 < n && toks[i+1].lit == "." && toks[i+2].kind == pyIdent &&
				pyDjangoEnvMethods[toks[i+2].lit] && toks[i+3].lit == "(" {
				parenIdx = i + 3
			}
			if parenIdx >= 0 {
				args, _ := pyCallArgs(toks, parenIdx)
				k, line, optional, ok, dyn := pyEnvCallArgs(args)
				if ok {
					addRef(k, line, optional)
				} else if dyn {
					nonLiteral()
				}
			}
		}
	}
	return refs, dynamic
}

var pyDjangoEnvMethods = map[string]bool{
	"str": true, "int": true, "bool": true, "list": true,
	"db": true, "float": true, "json": true, "url": true,
}

func pyMatchClose(toks []pyToken, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		t := toks[i]
		if t.kind != pyPunct {
			continue
		}
		switch t.lit {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func pyCallArgs(toks []pyToken, openIdx int) ([][]pyToken, int) {
	closeIdx := pyMatchClose(toks, openIdx)
	if closeIdx < 0 {
		closeIdx = len(toks)
	}
	inner := toks[openIdx+1 : closeIdx]
	if len(inner) == 0 {
		return nil, closeIdx
	}
	return pySplitTopLevel(inner, ","), closeIdx
}

func pyBracketKey(toks []pyToken, openIdx int) (key string, line int, ok bool, dynamic bool) {
	closeIdx := pyMatchClose(toks, openIdx)
	if closeIdx < 0 {
		return "", 0, false, true
	}
	inner := toks[openIdx+1 : closeIdx]
	if len(inner) == 0 {
		return "", 0, false, true
	}
	val, valLine, static := pyStringValue(inner)
	if !static {
		return "", 0, false, true
	}
	if val == "" {
		return "", valLine, false, false
	}
	return val, valLine, true, false
}

func pyEnvCallArgs(args [][]pyToken) (key string, line int, optional bool, ok bool, dynamic bool) {
	var (
		keySet      bool
		keyLit      string
		keyLine     int
		positional  int
		dynamicSeen bool
	)
	for _, arg := range args {
		if len(arg) == 0 {
			continue
		}
		isKW := len(arg) >= 2 && arg[0].kind == pyIdent && arg[1].kind == pyPunct && arg[1].lit == "="
		if isKW {
			name := arg[0].lit
			valToks := arg[2:]
			switch name {
			case "key":
				v, ln, static := pyStringValue(valToks)
				if !static {
					dynamicSeen = true
					continue
				}
				if !keySet {
					keySet = true
					keyLit = v
					keyLine = ln
				}
			case "default":
				optional = true
			}
			continue
		}
		positional++
		if positional == 1 {
			v, ln, static := pyStringValue(arg)
			if !static {
				dynamicSeen = true
				// Still treat a second positional/call presence as known.
				keySet = true
				continue
			}
			keySet = true
			keyLit = v
			keyLine = ln
		} else if positional == 2 {
			optional = true
		} else if positional > 2 {
			optional = true
		}
	}
	if !keySet {
		return "", 0, false, false, true
	}
	if dynamicSeen {
		return "", 0, false, false, true
	}
	if keyLit == "" {
		return "", keyLine, false, false, false
	}
	return keyLit, keyLine, optional, true, false
}

// pyStringValue extracts a static string literal value from a token slice.
// Adjacent literal tokens are concatenated (Python implicit concatenation).
func pyStringValue(toks []pyToken) (string, int, bool) {
	toks = pyStripOuterParens(toks)
	if len(toks) == 0 {
		return "", 0, false
	}
	var b strings.Builder
	line := toks[0].line
	for _, t := range toks {
		if t.kind != pyString {
			return "", 0, false
		}
		if t.fString && strings.ContainsAny(t.lit, "{}") {
			return "", 0, false
		}
		b.WriteString(t.lit)
	}
	return b.String(), line, true
}

// ---------------------------------------------------------------------------
// Pydantic BaseSettings
// ---------------------------------------------------------------------------

var pyReservedFieldNames = map[string]bool{
	"class": true, "def": true, "async": true, "if": true, "elif": true,
	"else": true, "for": true, "while": true, "try": true, "except": true,
	"finally": true, "with": true, "return": true, "yield": true, "pass": true,
	"import": true, "from": true, "raise": true, "assert": true, "del": true,
	"global": true, "nonlocal": true, "model_config": true, "Config": true,
}

func (st *pyFileState) scanPydantic(lines []pyLine, filename string) []Ref {
	var refs []Ref
	for i := 0; i < len(lines); i++ {
		name, bases, ok := pyParseClassHeader(lines[i].toks)
		if !ok || !st.isSettingsBase(bases) {
			continue
		}
		j := i + 1
		for j < len(lines) && lines[j].indent > lines[i].indent {
			j++
		}
		refs = append(refs, st.processSettingsClass(lines[i+1:j], filename)...)
		if name != "" {
			st.settingsClasses[name] = true
		}
		i = j - 1
	}
	return refs
}

func pyParseClassHeader(toks []pyToken) (name string, bases [][]pyToken, ok bool) {
	if len(toks) < 2 || toks[0].kind != pyIdent || toks[0].lit != "class" {
		return "", nil, false
	}
	if toks[1].kind != pyIdent {
		return "", nil, false
	}
	name = toks[1].lit
	i := 2
	if i < len(toks) && toks[i].lit == "(" {
		close := pyMatchClose(toks, i)
		if close < 0 || close <= i+1 {
			return "", nil, false
		}
		bases = pySplitTopLevel(toks[i+1:close], ",")
		i = close + 1
	}
	for ; i < len(toks); i++ {
		if toks[i].kind == pyPunct && toks[i].lit == ":" {
			return name, bases, true
		}
	}
	return "", nil, false
}

func (st *pyFileState) isSettingsBase(bases [][]pyToken) bool {
	for _, base := range bases {
		last := ""
		for _, t := range base {
			if t.kind == pyIdent {
				last = t.lit
			}
		}
		if last == "" {
			continue
		}
		if last == "BaseSettings" || st.baseSettingsNames[last] || st.settingsClasses[last] {
			return true
		}
	}
	return false
}

func (st *pyFileState) processSettingsClass(body []pyLine, filename string) []Ref {
	if len(body) == 0 {
		return nil
	}
	directIndent := body[0].indent
	prefix := ""
	for _, ln := range body {
		if p, ok := pyFindEnvPrefix(ln.toks); ok {
			prefix = p
			break
		}
	}

	var refs []Ref
	for _, ln := range body {
		if ln.indent != directIndent {
			continue
		}
		toks := ln.toks
		if len(toks) < 3 || toks[0].kind != pyIdent {
			continue
		}
		fieldName := toks[0].lit
		if pyReservedFieldNames[fieldName] || strings.HasPrefix(fieldName, "_") {
			continue
		}
		if toks[1].kind != pyPunct || toks[1].lit != ":" {
			continue
		}
		defaultIdx := pyFindFieldAssign(toks, 2)
		optional := false
		var keys []string
		if defaultIdx >= 0 {
			rhs := toks[defaultIdx+1:]
			if args, ok := st.parseFieldCall(rhs); ok {
				optional, keys = st.parseFieldArgs(args)
			} else {
				optional = true
			}
		}
		if len(keys) == 0 {
			keys = []string{strings.ToUpper(prefix + fieldName)}
		}
		for _, k := range keys {
			if k == "" {
				continue
			}
			refs = append(refs, Ref{
				Key:      k,
				File:     filename,
				Line:     toks[0].line,
				Optional: optional,
				Lang:     "py",
			})
		}
	}
	return refs
}

func pyFindEnvPrefix(toks []pyToken) (string, bool) {
	for i := 0; i+2 < len(toks); i++ {
		t := toks[i]
		if (t.kind == pyIdent || t.kind == pyString) && t.lit == "env_prefix" &&
			toks[i+1].kind == pyPunct && (toks[i+1].lit == "=" || toks[i+1].lit == ":") &&
			toks[i+2].kind == pyString {
			return toks[i+2].lit, true
		}
	}
	return "", false
}

func pyFindFieldAssign(toks []pyToken, start int) int {
	depth := 0
	for i := start; i < len(toks); i++ {
		t := toks[i]
		if t.kind != pyPunct {
			continue
		}
		switch t.lit {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case "=":
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func (st *pyFileState) parseFieldCall(rhs []pyToken) ([][]pyToken, bool) {
	if len(rhs) < 2 {
		return nil, false
	}
	paren := -1
	for i, t := range rhs {
		if t.kind == pyPunct && t.lit == "(" {
			paren = i
			break
		}
		if t.kind == pyIdent || (t.kind == pyPunct && t.lit == ".") {
			continue
		}
		return nil, false
	}
	if paren <= 0 {
		return nil, false
	}
	last := rhs[paren-1]
	if last.kind != pyIdent || !st.fieldNames[last.lit] {
		return nil, false
	}
	args, _ := pyCallArgs(rhs, paren)
	return args, true
}

func (st *pyFileState) parseFieldArgs(args [][]pyToken) (optional bool, aliases []string) {
	positionalSeen := false
	var aliasKeys, validationKeys []string
	for _, arg := range args {
		if len(arg) == 0 {
			continue
		}
		isKW := len(arg) >= 2 && arg[0].kind == pyIdent && arg[1].kind == pyPunct && arg[1].lit == "="
		if isKW {
			name := arg[0].lit
			val := arg[2:]
			switch name {
			case "default":
				optional = !pyIsEllipsis(val)
			case "default_factory":
				optional = true
			case "alias":
				aliasKeys = st.extractAliasKeys(val)
			case "validation_alias":
				validationKeys = st.extractAliasKeys(val)
			}
			continue
		}
		if !positionalSeen {
			positionalSeen = true
			if !pyIsEllipsis(arg) {
				optional = true
			}
		}
	}
	if len(validationKeys) > 0 {
		aliases = validationKeys
	} else {
		aliases = aliasKeys
	}
	return optional, aliases
}

func pyIsEllipsis(toks []pyToken) bool {
	toks = pyStripOuterParens(toks)
	if len(toks) == 0 {
		return false
	}
	if len(toks) == 1 {
		if toks[0].lit == "..." || toks[0].lit == "Ellipsis" {
			return true
		}
	}
	allDots := true
	for _, t := range toks {
		if t.lit != "." {
			allDots = false
			break
		}
	}
	return allDots && len(toks) >= 3
}

func (st *pyFileState) extractAliasKeys(val []pyToken) []string {
	val = pyStripOuterParens(val)
	if len(val) == 0 {
		return nil
	}
	// AliasChoices("A", "B") (optionally dotted module prefix).
	paren := -1
	for i, t := range val {
		if t.kind == pyPunct && t.lit == "(" {
			paren = i
			break
		}
		if t.kind == pyIdent || (t.kind == pyPunct && t.lit == ".") {
			continue
		}
		break
	}
	if paren > 0 {
		last := val[paren-1]
		if last.kind == pyIdent && st.aliasChoicesNames[last.lit] {
			args, _ := pyCallArgs(val, paren)
			var keys []string
			for _, arg := range args {
				if len(arg) >= 2 && arg[0].kind == pyIdent && arg[1].lit == "=" {
					continue
				}
				if v, _, ok := pyStringValue(arg); ok && v != "" {
					keys = append(keys, v)
				}
			}
			return keys
		}
	}
	if v, _, ok := pyStringValue(val); ok && v != "" {
		return []string{v}
	}
	return nil
}
