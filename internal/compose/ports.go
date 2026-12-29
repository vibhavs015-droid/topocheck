package compose

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

type VarRef struct {
	Name         string
	Required     bool
	HasDefault   bool
	Default      string
	HasAlternate bool
	ErrMsg       string
}

type PortSpec struct {
	Service        string
	HostIP         string
	PublishedRaw   string
	PublishedStart uint16
	PublishedEnd   uint16
	Target         uint16
	Protocol       string
	UnresolvedVar  string
	ContainerOnly  bool
}

type varToken struct {
	start int
	end   int
	ref   VarRef
	alt   string
}

func isVarStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isVarChar(b byte) bool {
	return isVarStart(b) || (b >= '0' && b <= '9')
}

// scanSurfaceAVars finds Surface A variable references while honoring the
// Compose "$$" escape (which emits a literal '$' and is never expanded).
func scanSurfaceAVars(s string) []varToken {
	var out []varToken
	for i := 0; i < len(s); {
		if s[i] != '$' {
			i++
			continue
		}
		if i+1 >= len(s) {
			i++
			continue
		}
		if s[i+1] == '$' {
			i += 2
			continue
		}
		if s[i+1] == '{' {
			tok, next, ok := parseBracedVar(s, i)
			if ok {
				out = append(out, tok)
				i = next
				continue
			}
			i += 2
			continue
		}
		if !isVarStart(s[i+1]) {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && isVarChar(s[j]) {
			j++
		}
		out = append(out, varToken{
			start: i,
			end:   j,
			ref:   VarRef{Name: s[i+1 : j]},
		})
		i = j
	}
	return out
}

func parseBracedVar(s string, start int) (varToken, int, bool) {
	// s[start:start+2] == "${"
	j := start + 2
	if j >= len(s) || !isVarStart(s[j]) {
		return varToken{}, start + 2, false
	}
	nameStart := j
	for j < len(s) && isVarChar(s[j]) {
		j++
	}
	name := s[nameStart:j]
	if j >= len(s) {
		return varToken{}, len(s), false
	}
	if s[j] == '}' {
		return varToken{
			start: start,
			end:   j + 1,
			ref:   VarRef{Name: name},
		}, j + 1, true
	}

	var op string
	switch s[j] {
	case ':':
		if j+1 >= len(s) {
			return varToken{}, start + 2, false
		}
		switch s[j+1] {
		case '-', '?', '+':
			op = s[j : j+2]
			j += 2
		default:
			return varToken{}, start + 2, false
		}
	case '-', '?', '+':
		op = s[j : j+1]
		j++
	default:
		return varToken{}, start + 2, false
	}

	// Locate the matching close brace, accounting for nested ${...}.
	depth := 1
	valStart := j
	closeIdx := -1
	for ; j < len(s); j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				closeIdx = j
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx < 0 {
		return varToken{}, len(s), false
	}
	val := s[valStart:closeIdx]
	ref := VarRef{Name: name}
	alt := ""
	switch op {
	case ":-", "-":
		ref.HasDefault = true
		ref.Default = val
	case ":?", "?":
		ref.Required = true
		ref.ErrMsg = val
	case ":+", "+":
		ref.HasAlternate = true
		alt = val
	}
	return varToken{start: start, end: closeIdx + 1, ref: ref, alt: alt}, closeIdx + 1, true
}

func ExtractSurfaceAVars(raw string) []VarRef {
	toks := scanSurfaceAVars(raw)
	if len(toks) == 0 {
		return nil
	}
	out := make([]VarRef, 0, len(toks))
	for _, t := range toks {
		out = append(out, t.ref)
	}
	return out
}

func parsePortUint16(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("compose: empty port number")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("compose: invalid port number %q", s)
		}
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("compose: port %q out of range 1..65535", s)
	}
	return uint16(n), nil
}

func parseLiteralPortRange(s string) (uint16, uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, fmt.Errorf("compose: empty published port")
	}
	if strings.Count(s, "-") == 1 {
		parts := strings.SplitN(s, "-", 2)
		start, err := parsePortUint16(parts[0])
		if err != nil {
			return 0, 0, err
		}
		end, err := parsePortUint16(parts[1])
		if err != nil {
			return 0, 0, err
		}
		if start > end {
			return 0, 0, fmt.Errorf("compose: invalid port range %q", s)
		}
		return start, end, nil
	}
	if strings.Contains(s, "-") {
		return 0, 0, fmt.Errorf("compose: invalid port range %q", s)
	}
	v, err := parsePortUint16(s)
	if err != nil {
		return 0, 0, err
	}
	return v, v, nil
}

// lookupPortVar returns only valid uint16 port values (1..65535), preferring
// .env PortHints over the shell environment.
func lookupPortVar(name string, hints map[string]uint16, shell func(string) (uint16, bool)) (uint16, bool) {
	if hints != nil {
		if v, ok := hints[name]; ok && v >= 1 {
			return v, true
		}
	}
	if shell != nil {
		if v, ok := shell(name); ok && v >= 1 {
			return v, true
		}
	}
	return 0, false
}

func resolvePublishedVar(raw string, hints map[string]uint16, shell func(string) (uint16, bool), depth int) (uint16, uint16, string, error) {
	if depth > 8 {
		return 0, 0, "", fmt.Errorf("compose: variable expansion too deep")
	}
	toks := scanSurfaceAVars(raw)
	if len(toks) == 0 {
		start, end, err := parseLiteralPortRange(raw)
		return start, end, "", err
	}
	if len(toks) == 1 && toks[0].start == 0 && toks[0].end == len(raw) {
		tok := toks[0]
		v, isSet := lookupPortVar(tok.ref.Name, hints, shell)
		if tok.ref.HasAlternate {
			if !isSet {
				return 0, 0, tok.ref.Name, nil
			}
			start, end, unresolved, err := resolvePublishedVar(tok.alt, hints, shell, depth+1)
			if err != nil || unresolved != "" {
				return 0, 0, tok.ref.Name, nil
			}
			return start, end, "", nil
		}
		if isSet {
			return v, v, "", nil
		}
		if tok.ref.HasDefault {
			start, end, unresolved, err := resolvePublishedVar(tok.ref.Default, hints, shell, depth+1)
			if err != nil || unresolved != "" {
				// Never retain arbitrary default strings as ports.
				return 0, 0, tok.ref.Name, nil
			}
			return start, end, "", nil
		}
		return 0, 0, tok.ref.Name, nil
	}

	// Mixed literal + variable expression: substitute only resolved uint16
	// values, then parse the resulting numeric literal/range.
	var b strings.Builder
	last := 0
	for _, tok := range toks {
		b.WriteString(raw[last:tok.start])
		v, isSet := lookupPortVar(tok.ref.Name, hints, shell)
		resolved := false
		var val uint16
		if tok.ref.HasAlternate {
			if isSet {
				start, end, unresolved, err := resolvePublishedVar(tok.alt, hints, shell, depth+1)
				if err == nil && unresolved == "" && start == end {
					val = start
					resolved = true
				}
			}
		} else if isSet {
			val = v
			resolved = true
		} else if tok.ref.HasDefault {
			start, end, unresolved, err := resolvePublishedVar(tok.ref.Default, hints, shell, depth+1)
			if err == nil && unresolved == "" && start == end {
				val = start
				resolved = true
			}
		}
		if !resolved {
			return 0, 0, tok.ref.Name, nil
		}
		b.WriteString(strconv.FormatUint(uint64(val), 10))
		last = tok.end
	}
	b.WriteString(raw[last:])
	start, end, err := parseLiteralPortRange(b.String())
	return start, end, "", err
}

func splitShortColons(s string) ([]string, error) {
	var parts []string
	braceDepth := 0
	inBracket := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if braceDepth > 0 {
			switch c {
			case '{':
				braceDepth++
			case '}':
				braceDepth--
			}
			continue
		}
		if c == '$' && i+1 < len(s) && s[i+1] == '{' {
			braceDepth++
			i++
			continue
		}
		if c == '[' && !inBracket {
			inBracket = true
			continue
		}
		if c == ']' && inBracket {
			inBracket = false
			continue
		}
		if c == ':' && !inBracket {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if braceDepth != 0 || inBracket {
		return nil, fmt.Errorf("compose: malformed port expression %q", s)
	}
	parts = append(parts, s[start:])
	return parts, nil
}

func stripPortProtocol(part string) (string, string, error) {
	braceDepth := 0
	inBracket := false
	slash := -1
	for i := 0; i < len(part); i++ {
		c := part[i]
		if braceDepth > 0 {
			switch c {
			case '{':
				braceDepth++
			case '}':
				braceDepth--
			}
			continue
		}
		if c == '$' && i+1 < len(part) && part[i+1] == '{' {
			braceDepth++
			i++
			continue
		}
		if c == '[' {
			inBracket = true
			continue
		}
		if c == ']' {
			inBracket = false
			continue
		}
		if c == '/' && !inBracket {
			slash = i
			break
		}
	}
	if slash < 0 {
		return part, "tcp", nil
	}
	proto := strings.ToLower(strings.TrimSpace(part[slash+1:]))
	if proto == "" || strings.Contains(proto, "/") {
		return "", "", fmt.Errorf("compose: invalid port protocol in %q", part)
	}
	if proto != "tcp" && proto != "udp" {
		return "", "", fmt.Errorf("compose: unsupported port protocol %q", proto)
	}
	return part[:slash], proto, nil
}

func normalizeHostIP(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) >= 2 {
		return s[1 : len(s)-1]
	}
	return s
}

func normalizeProtocol(protocol string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(protocol))
	if p == "" {
		return "tcp", nil
	}
	if p != "tcp" && p != "udp" {
		return "", fmt.Errorf("compose: unsupported port protocol %q", protocol)
	}
	return p, nil
}

func ParsePortShort(service, raw string, portHints map[string]uint16, shellPortEnv func(string) (uint16, bool)) ([]PortSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("compose: empty port specification")
	}
	parts, err := splitShortColons(raw)
	if err != nil {
		return nil, err
	}
	last := len(parts) - 1
	targetPart, proto, err := stripPortProtocol(parts[last])
	if err != nil {
		return nil, err
	}
	parts[last] = targetPart

	switch len(parts) {
	case 1:
		target, err := parsePortUint16(parts[0])
		if err != nil {
			return nil, err
		}
		return []PortSpec{{
			Service:       service,
			Target:        target,
			Protocol:      proto,
			ContainerOnly: true,
		}}, nil
	case 2, 3:
		var hostIP, publishedRaw, targetRaw string
		if len(parts) == 2 {
			publishedRaw = parts[0]
			targetRaw = parts[1]
		} else {
			hostIP = normalizeHostIP(parts[0])
			publishedRaw = parts[1]
			targetRaw = parts[2]
		}
		target, err := parsePortUint16(targetRaw)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(publishedRaw) == "" {
			return nil, fmt.Errorf("compose: missing published port in %q", raw)
		}
		spec := PortSpec{
			Service:      service,
			HostIP:       hostIP,
			PublishedRaw: publishedRaw,
			Target:       target,
			Protocol:     proto,
		}
		start, end, unresolved, err := resolvePublishedVar(publishedRaw, portHints, shellPortEnv, 0)
		if err != nil {
			return nil, err
		}
		if unresolved != "" {
			spec.UnresolvedVar = unresolved
		} else {
			spec.PublishedStart = start
			spec.PublishedEnd = end
		}
		return []PortSpec{spec}, nil
	default:
		return nil, fmt.Errorf("compose: malformed short port specification %q", raw)
	}
}

func publishedNumber(v uint64) (uint16, error) {
	if v < 1 || v > 65535 {
		return 0, fmt.Errorf("compose: published port %d out of range 1..65535", v)
	}
	return uint16(v), nil
}

func ParsePortLong(service, hostIP string, published any, target uint16, protocol string, portHints map[string]uint16, shellPortEnv func(string) (uint16, bool)) ([]PortSpec, error) {
	if target == 0 {
		return nil, fmt.Errorf("compose: target port must be 1..65535")
	}
	proto, err := normalizeProtocol(protocol)
	if err != nil {
		return nil, err
	}
	hostIP = normalizeHostIP(hostIP)

	if published == nil {
		return []PortSpec{{
			Service:       service,
			HostIP:        hostIP,
			Target:        target,
			Protocol:      proto,
			ContainerOnly: true,
		}}, nil
	}

	var publishedRaw string
	var numericPort uint16
	var isNumeric bool

	switch v := published.(type) {
	case string:
		publishedRaw = v
		if strings.TrimSpace(v) == "" {
			return []PortSpec{{
				Service:       service,
				HostIP:        hostIP,
				Target:        target,
				Protocol:      proto,
				ContainerOnly: true,
			}}, nil
		}
	case int:
		if v < 1 || v > 65535 {
			return nil, fmt.Errorf("compose: published port %d out of range 1..65535", v)
		}
		numericPort, isNumeric = uint16(v), true
	case int8:
		if v < 1 {
			return nil, fmt.Errorf("compose: published port %d out of range 1..65535", v)
		}
		numericPort, isNumeric = uint16(v), true
	case int16:
		if v < 1 {
			return nil, fmt.Errorf("compose: published port %d out of range 1..65535", v)
		}
		numericPort, isNumeric = uint16(v), true
	case int32:
		if v < 1 || v > 65535 {
			return nil, fmt.Errorf("compose: published port %d out of range 1..65535", v)
		}
		numericPort, isNumeric = uint16(v), true
	case int64:
		if v < 1 || v > 65535 {
			return nil, fmt.Errorf("compose: published port %d out of range 1..65535", v)
		}
		numericPort, isNumeric = uint16(v), true
	case uint:
		n, err := publishedNumber(uint64(v))
		if err != nil {
			return nil, err
		}
		numericPort, isNumeric = n, true
	case uint8:
		n, err := publishedNumber(uint64(v))
		if err != nil {
			return nil, err
		}
		numericPort, isNumeric = n, true
	case uint16:
		if v < 1 {
			return nil, fmt.Errorf("compose: published port %d out of range 1..65535", v)
		}
		numericPort, isNumeric = v, true
	case uint32:
		n, err := publishedNumber(uint64(v))
		if err != nil {
			return nil, err
		}
		numericPort, isNumeric = n, true
	case uint64:
		n, err := publishedNumber(v)
		if err != nil {
			return nil, err
		}
		numericPort, isNumeric = n, true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f < 1 || f > 65535 {
			return nil, fmt.Errorf("compose: published port %v out of range 1..65535", v)
		}
		numericPort, isNumeric = uint16(f), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < 1 || v > 65535 {
			return nil, fmt.Errorf("compose: published port %v out of range 1..65535", v)
		}
		numericPort, isNumeric = uint16(v), true
	default:
		return nil, fmt.Errorf("compose: unsupported published port type %T", published)
	}

	spec := PortSpec{
		Service:  service,
		HostIP:   hostIP,
		Target:   target,
		Protocol: proto,
	}
	if isNumeric {
		spec.PublishedRaw = strconv.FormatUint(uint64(numericPort), 10)
		spec.PublishedStart = numericPort
		spec.PublishedEnd = numericPort
		return []PortSpec{spec}, nil
	}

	spec.PublishedRaw = publishedRaw
	start, end, unresolved, err := resolvePublishedVar(publishedRaw, portHints, shellPortEnv, 0)
	if err != nil {
		return nil, err
	}
	if unresolved != "" {
		spec.UnresolvedVar = unresolved
	} else {
		spec.PublishedStart = start
		spec.PublishedEnd = end
	}
	return []PortSpec{spec}, nil
}

func isComposeFileName(name string) bool {
	if ok, _ := filepath.Match("compose*.y*ml", name); ok {
		return true
	}
	if ok, _ := filepath.Match("docker-compose*.y*ml", name); ok {
		return true
	}
	return false
}

func FindNestedCompose(root *safefs.Root, maxDepth int) []string {
	if root == nil || maxDepth <= 0 {
		return nil
	}
	base := root.Dir()
	var out []string
	var walk func(rel string, depth int)
	walk = func(rel string, depth int) {
		dir := base
		if rel != "" {
			dir = filepath.Join(base, filepath.FromSlash(rel))
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() {
				if depth+1 > maxDepth {
					continue
				}
				if codescan.IsSkippedDir(name) {
					continue
				}
				next := name
				if rel != "" {
					next = rel + "/" + name
				}
				walk(next, depth+1)
				continue
			}
			// Depth 0 (repository root) is handled by the root compose loader.
			if depth == 0 {
				continue
			}
			if !isComposeFileName(name) {
				continue
			}
			path := name
			if rel != "" {
				path = rel + "/" + name
			}
			out = append(out, path)
		}
	}
	walk("", 0)
	sort.Strings(out)
	return out
}
