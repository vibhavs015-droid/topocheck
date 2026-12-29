package compose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

const (
	composeCLITimeout = 3 * time.Second
	maxComposeJSON    = 16 << 20
	maxComposeStderr  = 64 << 10
)

// StrippedComposeEnv returns only the non-secret environment entries needed to
// locate the local Docker/Compose tooling and project configuration. All
// application environment variables are deliberately dropped so child Compose
// processes can never observe secrets.
func StrippedComposeEnv(environ []string) []string {
	if len(environ) == 0 {
		return nil
	}
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		if entry == "" {
			continue
		}
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(entry[:eq])
		keep := false
		switch key {
		case "PATH", "HOME", "USER", "DOCKER_HOST", "DOCKER_CONTEXT", "COMPOSE_PROFILES", "COMPOSE_FILE":
			keep = true
		default:
			if strings.HasPrefix(key, "XDG_") {
				keep = true
			}
		}
		if keep {
			out = append(out, entry)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Load implements the primary Docker Compose CLI tier with an automatic
// pure-Go static fallback. Compose files are validated inside root before any
// child process is started.
func Load(ctx context.Context, root *safefs.Root, opts LoadOptions) (Model, error) {
	model := Model{Services: make(map[string]ServiceSpec)}
	if root == nil {
		return model, errors.New("compose: nil safefs root")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	files, hasCompose, err := validateComposeFiles(root, opts, &model)
	if err != nil {
		return model, err
	}
	if !hasCompose {
		model.HasCompose = false
		model.UsedFallback = false
		model.NestedCompose = FindNestedCompose(root, 2)
		return model, nil
	}

	if opts.DisableCLI {
		return loadWithFallback(root, opts, "cli disabled")
	}

	stdout, varsOut, cliErr := runComposeCLI(ctx, root, opts)
	if cliErr != nil {
		clear(stdout)
		clear(varsOut)
		return loadWithFallback(root, opts, cliErr.Error())
	}
	defer clear(stdout)
	defer clear(varsOut)

	var doc cliComposeDoc
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return loadWithFallback(root, opts, "compose cli invalid json")
	}

	refs, err := scanJSONSurfaceAVars(stdout)
	if err != nil {
		return loadWithFallback(root, opts, "compose cli invalid json")
	}
	for _, ref := range parseComposeVariables(varsOut) {
		mergeVarRefMap(refs, ref)
	}

	built, err := buildComposeModel(root, opts, files, &doc, refs)
	if err != nil {
		return loadWithFallback(root, opts, "compose cli model decode failed")
	}
	return built, nil
}

func loadWithFallback(root *safefs.Root, opts LoadOptions, reason string) (Model, error) {
	m, err := LoadStatic(root, opts)
	if err != nil {
		return m, err
	}
	if m.HasCompose {
		m.UsedFallback = true
	}
	if reason != "" {
		m.FallbackReason = reason
	}
	return m, nil
}

// validateComposeFiles verifies explicit files (or discovers root Compose
// files) strictly inside root, without invoking any child process.
func validateComposeFiles(root *safefs.Root, opts LoadOptions, model *Model) ([]string, bool, error) {
	if len(opts.Files) > 0 {
		files := make([]string, 0, len(opts.Files))
		for _, f := range opts.Files {
			rel, err := normalizeConfigRel(root, f)
			if err != nil {
				if errors.Is(err, safefs.ErrSymlinkEscape) {
					model.SymlinkEscapePath = f
				}
				return nil, false, err
			}
			if _, err := root.StatRegular(filepath.FromSlash(rel)); err != nil {
				if errors.Is(err, safefs.ErrSymlinkEscape) {
					model.SymlinkEscapePath = rel
				}
				return nil, false, err
			}
			files = append(files, rel)
		}
		return files, true, nil
	}

	baseCandidates := []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
	var base string
	for _, c := range baseCandidates {
		_, err := root.StatRegular(c)
		if err == nil {
			base = c
			break
		}
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if errors.Is(err, safefs.ErrSymlinkEscape) {
			model.SymlinkEscapePath = c
		}
		return nil, false, err
	}
	if base == "" {
		return nil, false, nil
	}

	files := []string{base}
	prefix := "compose.override"
	if strings.HasPrefix(base, "docker-compose") {
		prefix = "docker-compose.override"
	}
	for _, ext := range []string{".yaml", ".yml"} {
		c := prefix + ext
		_, err := root.StatRegular(c)
		if err == nil {
			files = append(files, c)
			continue
		}
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if errors.Is(err, safefs.ErrSymlinkEscape) {
			model.SymlinkEscapePath = c
		}
		return nil, false, err
	}
	return files, true, nil
}

func composeBaseArgs(opts LoadOptions) []string {
	args := []string{"compose"}
	if len(opts.Files) > 0 {
		for _, f := range opts.Files {
			args = append(args, "-f", f)
		}
	}
	for _, p := range opts.Profiles {
		if strings.TrimSpace(p) == "" {
			continue
		}
		args = append(args, "--profile", p)
	}
	return args
}

func runComposeCLI(ctx context.Context, root *safefs.Root, opts LoadOptions) ([]byte, []byte, error) {
	bin := strings.TrimSpace(opts.ComposeBin)
	if bin == "" {
		bin = "docker"
	}
	base := composeBaseArgs(opts)
	jsonArgs := append(append([]string{}, base...),
		"config", "--format", "json",
		"--no-interpolate", "--no-env-resolution", "--no-path-resolution")
	varArgs := append(append([]string{}, base...), "config", "--variables")

	runCtx, cancel := context.WithTimeout(ctx, composeCLITimeout)
	defer cancel()

	var (
		wg      sync.WaitGroup
		jsonOut []byte
		varsOut []byte
		jsonErr error
		varsErr error
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		jsonOut, jsonErr = runComposeCommand(runCtx, root.Dir(), bin, jsonArgs)
	}()
	go func() {
		defer wg.Done()
		varsOut, varsErr = runComposeCommand(runCtx, root.Dir(), bin, varArgs)
	}()
	wg.Wait()

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		jsonErr = context.DeadlineExceeded
		varsErr = context.DeadlineExceeded
	}
	if jsonErr != nil {
		clear(varsOut)
		return jsonOut, nil, classifyCLIError(jsonErr)
	}
	if varsErr != nil {
		clear(jsonOut)
		return nil, varsOut, classifyCLIError(varsErr)
	}
	return jsonOut, varsOut, nil
}

func classifyCLIError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("compose cli timeout")
		}
		return errors.New("compose cli cancelled")
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return errors.New("compose cli unavailable")
	}
	var pe *os.PathError
	if errors.As(err, &pe) && errors.Is(pe.Err, os.ErrNotExist) {
		return errors.New("compose cli unavailable")
	}
	return errors.New("compose cli error")
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		b.limit = maxComposeJSON
	}
	remaining := b.limit - b.buf.Len()
	if remaining < len(p) {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:remaining])
		}
		b.overflow = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func runComposeCommand(ctx context.Context, dir, bin string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = StrippedComposeEnv(os.Environ())
	var stdout limitedBuffer
	stdout.limit = maxComposeJSON
	var stderr limitedBuffer
	stderr.limit = maxComposeStderr
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 250 * time.Millisecond
	runErr := cmd.Run()
	defer clear(stderr.buf.Bytes())
	if stdout.overflow {
		clear(stdout.buf.Bytes())
		return nil, errors.New("compose cli output too large")
	}
	if runErr != nil {
		clear(stdout.buf.Bytes())
		return nil, runErr
	}
	return stdout.buf.Bytes(), nil
}

// ---- Compose config JSON decoding (key names only; values never retained) ----

type cliComposeDoc struct {
	Name     string                    `json:"name"`
	Services map[string]*cliServiceDoc `json:"services"`
}

type cliServiceDoc struct {
	ContainerName string         `json:"container_name"`
	WorkingDir    string         `json:"working_dir"`
	NetworkMode   string         `json:"network_mode"`
	Profiles      jsonStringList `json:"profiles"`
	Environment   envKeySet      `json:"environment"`
	EnvFile       envFileList    `json:"env_file"`
	Ports         []portWire     `json:"ports"`
	Volumes       []volumeWire   `json:"volumes"`
}

type jsonStringList []string

func (l *jsonStringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*l = nil
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*l = []string{s}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err != nil {
		return err
	}
	*l = list
	return nil
}

// envKeySet extracts environment key names and deliberately discards every
// value while streaming the JSON object, so secret values never land in a
// struct field.
type envKeySet []string

func (s *envKeySet) UnmarshalJSON(data []byte) error {
	*s = nil
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return errors.New("compose: environment must be an object or array")
	}
	seen := make(map[string]bool)
	add := func(k string) {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		*s = append(*s, k)
	}
	switch delim {
	case '{':
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("compose: environment key must be a string")
			}
			add(key)
			if err := skipJSONValue(dec, 0); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			str, ok := vt.(string)
			if !ok {
				if d, isDelim := vt.(json.Delim); isDelim {
					if err := skipJSONAfterDelim(dec, d, 0); err != nil {
						return err
					}
				}
				continue
			}
			key := str
			if idx := strings.IndexByte(key, '='); idx >= 0 {
				key = key[:idx]
			}
			add(key)
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	default:
		return errors.New("compose: unexpected environment delimiter")
	}
	sort.Strings(*s)
	return nil
}

func skipJSONAfterDelim(dec *json.Decoder, d json.Delim, depth int) error {
	if depth > 512 {
		return errors.New("compose: JSON nesting too deep")
	}
	switch d {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return err
			}
			if err := skipJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := skipJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	default:
		return errors.New("compose: unexpected JSON delimiter")
	}
}

func skipJSONValue(dec *json.Decoder, depth int) error {
	if depth > 512 {
		return errors.New("compose: JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); ok {
		return skipJSONAfterDelim(dec, d, depth+1)
	}
	return nil
}

type envFileSpecWire struct {
	Path     string
	Required bool
}

type envFileList []envFileSpecWire

func parseEnvFileEntry(raw []byte) (envFileSpecWire, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return envFileSpecWire{}, false
	}
	if trimmed[0] == '"' {
		var p string
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return envFileSpecWire{}, false
		}
		p = strings.TrimSpace(p)
		if p == "" {
			return envFileSpecWire{}, false
		}
		return envFileSpecWire{Path: p, Required: true}, true
	}
	if trimmed[0] == '{' {
		var obj struct {
			Path     string `json:"path"`
			Required *bool  `json:"required"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return envFileSpecWire{}, false
		}
		p := strings.TrimSpace(obj.Path)
		if p == "" {
			return envFileSpecWire{}, false
		}
		req := true
		if obj.Required != nil {
			req = *obj.Required
		}
		return envFileSpecWire{Path: p, Required: req}, true
	}
	return envFileSpecWire{}, false
}

func (l *envFileList) UnmarshalJSON(data []byte) error {
	*l = nil
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var raws []json.RawMessage
		if err := json.Unmarshal(trimmed, &raws); err != nil {
			return err
		}
		for _, raw := range raws {
			if spec, ok := parseEnvFileEntry(raw); ok {
				*l = append(*l, spec)
			}
		}
		return nil
	}
	if spec, ok := parseEnvFileEntry(trimmed); ok {
		*l = append(*l, spec)
		return nil
	}
	return errors.New("compose: invalid env_file entry")
}

type portWire struct {
	skip      bool
	isString  bool
	raw       string
	target    any
	published any
	hostIP    string
	protocol  string
}

func (p *portWire) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		p.skip = true
		return nil
	}
	switch trimmed[0] {
	case '"':
		p.isString = true
		return json.Unmarshal(trimmed, &p.raw)
	case '{':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var obj struct {
			Target    any    `json:"target"`
			Published any    `json:"published"`
			HostIP    string `json:"host_ip"`
			Protocol  string `json:"protocol"`
		}
		if err := dec.Decode(&obj); err != nil {
			return err
		}
		p.target = obj.Target
		p.published = obj.Published
		p.hostIP = obj.HostIP
		p.protocol = obj.Protocol
		return nil
	default:
		return errors.New("compose: invalid port entry")
	}
}

type volumeWire struct {
	skip     bool
	isString bool
	raw      string
	typ      string
	source   string
}

func (v *volumeWire) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		v.skip = true
		return nil
	}
	switch trimmed[0] {
	case '"':
		v.isString = true
		return json.Unmarshal(trimmed, &v.raw)
	case '{':
		var obj struct {
			Type   string `json:"type"`
			Source string `json:"source"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return err
		}
		v.typ = obj.Type
		v.source = obj.Source
		return nil
	default:
		return errors.New("compose: invalid volume entry")
	}
}

func wirePortTarget(v any) (uint16, error) {
	switch x := v.(type) {
	case string:
		return parsePortUint16(x)
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			f, err := x.Float64()
			if err != nil {
				return 0, fmt.Errorf("compose: invalid port target %q", s)
			}
			return wireFloatPort(f)
		}
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("compose: port target %q out of range 1..65535", s)
		}
		return uint16(n), nil
	case float64:
		return wireFloatPort(x)
	case int:
		if x < 1 || x > 65535 {
			return 0, fmt.Errorf("compose: port target %d out of range 1..65535", x)
		}
		return uint16(x), nil
	case nil:
		return 0, errors.New("compose: port entry missing target")
	default:
		return 0, fmt.Errorf("compose: unsupported port target type %T", v)
	}
}

func wireFloatPort(f float64) (uint16, error) {
	if f != f || f < 1 || f > 65535 || f != float64(int64(f)) {
		return 0, fmt.Errorf("compose: port %v out of range 1..65535", f)
	}
	return uint16(f), nil
}

func wirePortPublished(v any) (any, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		return x, nil
	case json.Number:
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			f, err := x.Float64()
			if err != nil {
				return nil, fmt.Errorf("compose: invalid published port %q", s)
			}
			return f, nil
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, nil
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return u, nil
		}
		return nil, fmt.Errorf("compose: invalid published port %q", s)
	case float64:
		return x, nil
	case bool:
		return nil, errors.New("compose: invalid published port")
	default:
		return nil, fmt.Errorf("compose: unsupported published port type %T", v)
	}
}

// ---- Surface A variable extraction from Compose JSON and --variables output ----

func mergeVarRefMap(dst map[string]VarRef, ref VarRef) {
	if ref.Name == "" {
		return
	}
	if ex, ok := dst[ref.Name]; ok {
		if ref.Required {
			ex.Required = true
			if ex.ErrMsg == "" && ref.ErrMsg != "" {
				ex.ErrMsg = ref.ErrMsg
			}
		}
		if ref.HasDefault && !ex.HasDefault {
			ex.HasDefault = true
			ex.Default = ref.Default
		}
		if ref.HasAlternate {
			ex.HasAlternate = true
		}
		dst[ref.Name] = ex
		return
	}
	dst[ref.Name] = ref
}

func scanJSONSurfaceAVars(data []byte) (map[string]VarRef, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return scanJSONValueRefs(dec, 0)
}

func scanJSONValueRefs(dec *json.Decoder, depth int) (map[string]VarRef, error) {
	if depth > 512 {
		return nil, errors.New("compose: JSON nesting too deep")
	}
	refs := make(map[string]VarRef)
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		if s, isStr := tok.(string); isStr {
			for _, t := range scanSurfaceAVars(s) {
				mergeVarRefMap(refs, t.ref)
			}
		}
		return refs, nil
	}
	switch delim {
	case '{':
		for dec.More() {
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			child, err := scanJSONValueRefs(dec, depth+1)
			if err != nil {
				return nil, err
			}
			for _, v := range child {
				mergeVarRefMap(refs, v)
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
	case '[':
		for dec.More() {
			child, err := scanJSONValueRefs(dec, depth+1)
			if err != nil {
				return nil, err
			}
			for _, v := range child {
				mergeVarRefMap(refs, v)
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("compose: unexpected JSON delimiter")
	}
	return refs, nil
}

func parseComposeVariables(data []byte) []VarRef {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	var out []VarRef
	headerIdx := -1
	colName, colReq, colDef, colAlt := -1, -1, -1, -1
	for i, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if colName < 0 {
			n := strings.Index(line, "NAME")
			r := strings.Index(line, "REQUIRED")
			d := strings.Index(line, "DEFAULT VALUE")
			a := strings.Index(line, "ALTERNATE VALUE")
			if n >= 0 && r > n && d > r && a > d {
				headerIdx = i
				colName, colReq, colDef, colAlt = n, r, d, a
				continue
			}
		}
		if headerIdx >= 0 && i <= headerIdx {
			continue
		}
		if headerIdx >= 0 {
			cell := func(start, end int) string {
				if start < 0 || start >= len(line) {
					return ""
				}
				if end < 0 || end > len(line) {
					end = len(line)
				}
				if end <= start {
					return ""
				}
				return strings.TrimSpace(line[start:end])
			}
			name := cell(colName, colReq)
			if name == "" {
				continue
			}
			reqStr := strings.ToLower(cell(colReq, colDef))
			def := cell(colDef, colAlt)
			alt := cell(colAlt, -1)
			ref := VarRef{Name: name}
			if reqStr == "true" || reqStr == "yes" || reqStr == "1" {
				ref.Required = true
			}
			if def != "" {
				ref.HasDefault = true
				ref.Default = def
			}
			if alt != "" {
				ref.HasAlternate = true
			}
			out = append(out, ref)
			for _, sub := range scanSurfaceAVars(def) {
				out = append(out, sub.ref)
			}
			for _, sub := range scanSurfaceAVars(alt) {
				out = append(out, sub.ref)
			}
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 || !isEnvVarName(fields[0]) {
			continue
		}
		ref := VarRef{Name: fields[0]}
		if len(fields) > 1 {
			switch strings.ToLower(fields[1]) {
			case "true", "yes", "1":
				ref.Required = true
			}
		}
		if len(fields) > 2 && fields[2] != "" {
			ref.HasDefault = true
			ref.Default = fields[2]
		}
		if len(fields) > 3 && fields[3] != "" {
			ref.HasAlternate = true
		}
		out = append(out, ref)
	}
	return out
}

func isEnvVarName(s string) bool {
	if s == "" || s == "NAME" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// ---- Model construction from decoded Compose JSON ----

func buildComposeModel(root *safefs.Root, opts LoadOptions, files []string, doc *cliComposeDoc, refs map[string]VarRef) (Model, error) {
	model := Model{
		ProjectName:   strings.TrimSpace(doc.Name),
		ConfigFiles:   append([]string{}, files...),
		Services:      make(map[string]ServiceSpec),
		UsedFallback:  false,
		HasCompose:    true,
		NestedCompose: FindNestedCompose(root, 2),
	}

	if refs != nil && len(refs) > 0 {
		names := make([]string, 0, len(refs))
		for name := range refs {
			names = append(names, name)
		}
		sort.Strings(names)
		model.SurfaceAVars = make([]VarRef, 0, len(names))
		for _, name := range names {
			model.SurfaceAVars = append(model.SurfaceAVars, refs[name])
		}
	}

	names := make([]string, 0, len(doc.Services))
	for name := range doc.Services {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		svc := doc.Services[name]
		if svc == nil {
			continue
		}
		spec, include, err := buildCLIServiceSpec(root, name, svc, opts)
		if err != nil {
			return Model{}, err
		}
		if !include {
			continue
		}
		model.Services[name] = spec
		for _, p := range spec.Ports {
			if p.UnresolvedVar != "" {
				model.UnresolvedPortVars = append(model.UnresolvedPortVars, p.UnresolvedVar)
			}
		}
	}
	model.UnresolvedPortVars = uniqueSorted(model.UnresolvedPortVars)
	return model, nil
}

func buildCLIServiceSpec(root *safefs.Root, name string, svc *cliServiceDoc, opts LoadOptions) (ServiceSpec, bool, error) {
	spec := ServiceSpec{
		Name:          name,
		ContainerName: svc.ContainerName,
		Profiles:      append([]string{}, svc.Profiles...),
		NetworkMode:   svc.NetworkMode,
		WorkingDir:    svc.WorkingDir,
	}
	if !profilesAllowed(spec.Profiles, opts.Profiles) {
		return spec, false, nil
	}

	spec.EnvKeys = append([]string{}, svc.Environment...)
	sort.Strings(spec.EnvKeys)

	envFiles, err := buildCLIEnvFiles(root, svc.EnvFile)
	if err != nil {
		return spec, false, err
	}
	spec.EnvFiles = envFiles

	if !strings.EqualFold(strings.TrimSpace(spec.NetworkMode), "host") {
		ports, err := buildCLIPorts(name, svc.Ports, opts)
		if err != nil {
			return spec, false, err
		}
		spec.Ports = ports
	}

	spec.BindMounts = buildCLIBindMounts(svc.Volumes)
	return spec, true, nil
}

func buildCLIEnvFiles(root *safefs.Root, items envFileList) ([]EnvFileSpec, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]EnvFileSpec, 0, len(items))
	for _, item := range items {
		path := strings.TrimSpace(item.Path)
		if path == "" {
			continue
		}
		spec := EnvFileSpec{Path: path, Required: item.Required}
		lexRes, err := envlex.LexFile(root, filepath.FromSlash(path))
		if err == nil {
			res := lexRes
			spec.Lex = &res
		} else if errors.Is(err, os.ErrNotExist) {
			spec.Missing = true
		} else if errors.Is(err, safefs.ErrSymlinkEscape) {
			spec.Escaped = true
		} else {
			return nil, err
		}
		out = append(out, spec)
	}
	return out, nil
}

func buildCLIPorts(service string, ports []portWire, opts LoadOptions) ([]PortSpec, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	var out []PortSpec
	for _, pw := range ports {
		if pw.skip {
			continue
		}
		if pw.isString {
			if strings.TrimSpace(pw.raw) == "" {
				continue
			}
			ps, err := ParsePortShort(service, pw.raw, opts.PortHints, opts.ShellPortEnv)
			if err != nil {
				return nil, err
			}
			out = append(out, ps...)
			continue
		}
		target, err := wirePortTarget(pw.target)
		if err != nil {
			return nil, err
		}
		published, err := wirePortPublished(pw.published)
		if err != nil {
			return nil, err
		}
		ps, err := ParsePortLong(service, pw.hostIP, published, target, pw.protocol, opts.PortHints, opts.ShellPortEnv)
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	return out, nil
}

func buildCLIBindMounts(volumes []volumeWire) []string {
	if len(volumes) == 0 {
		return nil
	}
	var out []string
	for _, v := range volumes {
		if v.skip {
			continue
		}
		if v.isString {
			parts := splitVolumeSpec(strings.TrimSpace(v.raw))
			if len(parts) >= 2 {
				src := strings.TrimSpace(parts[0])
				if looksLikeBindSource(src) {
					out = append(out, src)
				}
			}
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(v.typ))
		src := strings.TrimSpace(v.source)
		if src == "" {
			continue
		}
		if typ == "bind" || (typ == "" && looksLikeBindSource(src)) {
			out = append(out, src)
		}
	}
	return out
}
