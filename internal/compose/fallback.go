package compose

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
	"go.yaml.in/yaml/v3"
)

type EnvFileSpec struct {
	Path     string
	Required bool
	Missing  bool
	Escaped  bool
	Lex      *envlex.LexResult
}

type ServiceSpec struct {
	Name          string
	ContainerName string
	Profiles      []string
	NetworkMode   string
	EnvKeys       []string
	EnvFiles      []EnvFileSpec
	Ports         []PortSpec
	BindMounts    []string
	WorkingDir    string
}

type Model struct {
	ProjectName        string
	ConfigFiles        []string
	Services           map[string]ServiceSpec
	SurfaceAVars       []VarRef
	UsedFallback       bool
	FallbackReason     string
	NestedCompose      []string
	UnresolvedPortVars []string
	HasCompose         bool
	SymlinkEscapePath  string
}

type LoadOptions struct {
	Files        []string
	Profiles     []string
	PortHints    map[string]uint16
	ShellPortEnv func(string) (uint16, bool)
	ComposeBin   string
	DisableCLI   bool
}

// cfgNode is a small YAML value tree that preserves custom Compose tags
// (!override / !reset) and resolved aliases/merge keys while never outliving
// LoadStatic.
type cfgNode struct {
	kind    yaml.Kind
	tag     string
	custom  string
	scalar  string
	mapping map[string]*cfgNode
	seq     []*cfgNode
}

func customNodeTag(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if strings.HasPrefix(n.Tag, "!") && !strings.HasPrefix(n.Tag, "!!") && n.Tag != "!" {
		return n.Tag
	}
	return ""
}

func isMergeKeyNode(n *yaml.Node) bool {
	if n == nil || n.Kind != yaml.ScalarNode || n.Value != "<<" {
		return false
	}
	return n.Tag == "" || n.Tag == "!" || n.ShortTag() == "!!merge"
}

func convertYAMLNode(n *yaml.Node, seen map[*yaml.Node]bool, depth int) (*cfgNode, error) {
	if n == nil {
		return nil, nil
	}
	if depth > 512 {
		return nil, errors.New("compose: YAML nesting too deep")
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return &cfgNode{kind: yaml.ScalarNode, tag: "!!null"}, nil
		}
		return convertYAMLNode(n.Content[0], seen, depth+1)
	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, errors.New("compose: dangling YAML alias")
		}
		if seen[n.Alias] {
			return nil, errors.New("compose: cyclic YAML alias")
		}
		seen[n.Alias] = true
		v, err := convertYAMLNode(n.Alias, seen, depth+1)
		delete(seen, n.Alias)
		return v, err
	case yaml.MappingNode:
		out := &cfgNode{
			kind:    yaml.MappingNode,
			custom:  customNodeTag(n),
			mapping: make(map[string]*cfgNode),
		}
		var merges []*cfgNode
		for i := 0; i+1 < len(n.Content); i += 2 {
			kn := n.Content[i]
			vn := n.Content[i+1]
			if isMergeKeyNode(kn) {
				mv, err := convertYAMLNode(vn, seen, depth+1)
				if err != nil {
					return nil, err
				}
				if mv != nil {
					switch mv.kind {
					case yaml.MappingNode:
						merges = append(merges, mv)
					case yaml.SequenceNode:
						for _, item := range mv.seq {
							if item != nil && item.kind == yaml.MappingNode {
								merges = append(merges, item)
							}
						}
					}
				}
				continue
			}
			kv, err := convertYAMLNode(kn, seen, depth+1)
			if err != nil {
				return nil, err
			}
			if kv == nil || kv.kind != yaml.ScalarNode {
				continue
			}
			vv, err := convertYAMLNode(vn, seen, depth+1)
			if err != nil {
				return nil, err
			}
			out.mapping[kv.scalar] = vv
		}
		// YAML merge keys: explicit keys win; earlier merge sources win over
		// later ones.
		for _, src := range merges {
			for k, v := range src.mapping {
				if _, exists := out.mapping[k]; !exists {
					out.mapping[k] = cloneClean(v)
				}
			}
		}
		return out, nil
	case yaml.SequenceNode:
		out := &cfgNode{
			kind:   yaml.SequenceNode,
			custom: customNodeTag(n),
			seq:    make([]*cfgNode, 0, len(n.Content)),
		}
		for _, item := range n.Content {
			v, err := convertYAMLNode(item, seen, depth+1)
			if err != nil {
				return nil, err
			}
			out.seq = append(out.seq, v)
		}
		return out, nil
	case yaml.ScalarNode:
		out := &cfgNode{
			kind:   yaml.ScalarNode,
			custom: customNodeTag(n),
			scalar: n.Value,
		}
		if out.custom == "" {
			out.tag = n.ShortTag()
		}
		return out, nil
	default:
		return nil, nil
	}
}

// cloneClean deep-copies a node, discarding custom tags and applying !reset
// inside newly introduced subtrees.
func cloneClean(v *cfgNode) *cfgNode {
	if v == nil {
		return nil
	}
	switch v.kind {
	case yaml.MappingNode:
		out := &cfgNode{kind: yaml.MappingNode, mapping: make(map[string]*cfgNode)}
		for k, child := range v.mapping {
			if child != nil && child.custom == "!reset" {
				continue
			}
			out.mapping[k] = cloneClean(child)
		}
		return out
	case yaml.SequenceNode:
		out := &cfgNode{kind: yaml.SequenceNode, seq: make([]*cfgNode, 0, len(v.seq))}
		for _, child := range v.seq {
			out.seq = append(out.seq, cloneClean(child))
		}
		return out
	case yaml.ScalarNode:
		return &cfgNode{kind: yaml.ScalarNode, tag: v.tag, scalar: v.scalar}
	default:
		return &cfgNode{kind: v.kind, tag: v.tag, scalar: v.scalar}
	}
}

func mergeCfg(dst, src *cfgNode) *cfgNode {
	if src == nil {
		return dst
	}
	if src.custom == "!reset" {
		return &cfgNode{kind: yaml.MappingNode, mapping: make(map[string]*cfgNode)}
	}
	if src.custom == "!override" || dst == nil {
		return cloneClean(src)
	}
	if dst.kind == yaml.MappingNode && src.kind == yaml.MappingNode {
		if dst.mapping == nil {
			dst.mapping = make(map[string]*cfgNode)
		}
		for k, sv := range src.mapping {
			if sv != nil && sv.custom == "!reset" {
				delete(dst.mapping, k)
				continue
			}
			if sv != nil && sv.custom == "!override" {
				dst.mapping[k] = cloneClean(sv)
				continue
			}
			if dv, ok := dst.mapping[k]; ok {
				dst.mapping[k] = mergeCfg(dv, sv)
			} else {
				dst.mapping[k] = cloneClean(sv)
			}
		}
		return dst
	}
	if dst.kind == yaml.SequenceNode && src.kind == yaml.SequenceNode {
		for _, item := range src.seq {
			if item != nil && item.custom == "!reset" {
				continue
			}
			dst.seq = append(dst.seq, cloneClean(item))
		}
		return dst
	}
	return cloneClean(src)
}

func (v *cfgNode) get(key string) *cfgNode {
	if v == nil || v.kind != yaml.MappingNode {
		return nil
	}
	return v.mapping[key]
}

func (v *cfgNode) isNull() bool {
	if v == nil {
		return true
	}
	if v.kind != yaml.ScalarNode {
		return false
	}
	if v.custom == "!reset" {
		return true
	}
	return v.tag == "!!null" || (v.tag == "" && v.scalar == "")
}

func scalarValue(v *cfgNode) string {
	if v == nil || v.kind != yaml.ScalarNode || v.isNull() {
		return ""
	}
	return v.scalar
}

func scalarBool(v *cfgNode) (bool, bool) {
	if v == nil || v.kind != yaml.ScalarNode || v.isNull() {
		return false, false
	}
	s := strings.ToLower(strings.TrimSpace(v.scalar))
	switch s {
	case "true", "yes", "on":
		return true, true
	case "false", "no", "off":
		return false, true
	}
	if b, err := strconv.ParseBool(s); err == nil {
		return b, true
	}
	return false, false
}

func normalizeConfigRel(root *safefs.Root, p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", safefs.ErrSymlinkEscape
	}
	abs := filepath.IsAbs(p) || looksLikeDrivePath(p)
	if abs {
		rootDir := root.Dir()
		absPath := filepath.Clean(p)
		rel, err := filepath.Rel(rootDir, absPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", &os.PathError{Op: "open", Path: p, Err: safefs.ErrSymlinkEscape}
		}
		return filepath.ToSlash(rel), nil
	}
	clean := filepath.Clean(filepath.FromSlash(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", &os.PathError{Op: "open", Path: p, Err: safefs.ErrSymlinkEscape}
	}
	return filepath.ToSlash(clean), nil
}

func looksLikeDrivePath(p string) bool {
	return len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
		p[1] == ':' && (p[2] == '/' || p[2] == '\\')
}

func readYAMLNode(root *safefs.Root, rel string, out *Model) (*cfgNode, error) {
	native := filepath.FromSlash(rel)
	data, err := root.ReadFileLimited(native, safefs.MaxFileBytes)
	if err != nil {
		if errors.Is(err, safefs.ErrSymlinkEscape) {
			out.SymlinkEscapePath = rel
		}
		return nil, err
	}
	var doc yaml.Node
	perr := yaml.Unmarshal(data, &doc)
	clear(data)
	if perr != nil {
		return nil, fmt.Errorf("compose: parse %s: %w", rel, perr)
	}
	seen := make(map[*yaml.Node]bool)
	v, err := convertYAMLNode(&doc, seen, 0)
	if err != nil {
		return nil, fmt.Errorf("compose: %s: %w", rel, err)
	}
	if v == nil || v.isNull() {
		return &cfgNode{kind: yaml.MappingNode, mapping: make(map[string]*cfgNode)}, nil
	}
	if v.kind != yaml.MappingNode {
		return nil, fmt.Errorf("compose: %s: top-level YAML document must be a mapping", rel)
	}
	return v, nil
}

func statCandidate(root *safefs.Root, rel string) (bool, error) {
	_, err := root.StatRegular(filepath.FromSlash(rel))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func LoadStatic(root *safefs.Root, opts LoadOptions) (Model, error) {
	model := Model{
		Services:     make(map[string]ServiceSpec),
		UsedFallback: true,
	}
	if root == nil {
		return model, errors.New("compose: nil safefs root")
	}

	var files []string
	if len(opts.Files) > 0 {
		for _, f := range opts.Files {
			rel, err := normalizeConfigRel(root, f)
			if err != nil {
				if errors.Is(err, safefs.ErrSymlinkEscape) {
					model.SymlinkEscapePath = f
				}
				return model, err
			}
			files = append(files, rel)
		}
	} else {
		baseCandidates := []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
		var base string
		for _, c := range baseCandidates {
			ok, err := statCandidate(root, c)
			if err != nil {
				if errors.Is(err, safefs.ErrSymlinkEscape) {
					model.SymlinkEscapePath = c
				}
				return model, err
			}
			if ok {
				base = c
				break
			}
		}
		if base != "" {
			files = append(files, base)
			prefix := "compose.override"
			if strings.HasPrefix(base, "docker-compose") {
				prefix = "docker-compose.override"
			}
			for _, ext := range []string{".yaml", ".yml"} {
				c := prefix + ext
				ok, err := statCandidate(root, c)
				if err != nil {
					if errors.Is(err, safefs.ErrSymlinkEscape) {
						model.SymlinkEscapePath = c
					}
					return model, err
				}
				if ok {
					files = append(files, c)
				}
			}
		}
	}

	if len(files) == 0 {
		model.HasCompose = false
		model.UsedFallback = false
		model.NestedCompose = FindNestedCompose(root, 2)
		return model, nil
	}

	var merged *cfgNode
	loaded := make([]string, 0, len(files))
	for _, rel := range files {
		cv, err := readYAMLNode(root, rel, &model)
		if err != nil {
			return model, err
		}
		merged = mergeCfg(merged, cv)
		loaded = append(loaded, rel)
	}
	if merged == nil {
		merged = &cfgNode{kind: yaml.MappingNode, mapping: make(map[string]*cfgNode)}
	}

	model.HasCompose = true
	model.UsedFallback = true
	model.ConfigFiles = loaded
	model.ProjectName = strings.TrimSpace(scalarValue(merged.get("name")))
	model.SurfaceAVars = scanModelSurfaceA(merged)

	servicesNode := merged.get("services")
	if servicesNode != nil && servicesNode.kind == yaml.MappingNode {
		names := make([]string, 0, len(servicesNode.mapping))
		for name := range servicesNode.mapping {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			svcNode := servicesNode.mapping[name]
			if svcNode == nil || svcNode.kind != yaml.MappingNode {
				continue
			}
			spec, include, err := buildServiceSpec(root, name, svcNode, opts)
			if err != nil {
				return model, err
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
	}
	model.UnresolvedPortVars = uniqueSorted(model.UnresolvedPortVars)
	model.NestedCompose = FindNestedCompose(root, 2)
	return model, nil
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func scanModelSurfaceA(root *cfgNode) []VarRef {
	byName := make(map[string]VarRef)
	var walk func(v *cfgNode)
	walk = func(v *cfgNode) {
		if v == nil {
			return
		}
		switch v.kind {
		case yaml.MappingNode:
			for _, child := range v.mapping {
				walk(child)
			}
		case yaml.SequenceNode:
			for _, child := range v.seq {
				walk(child)
			}
		case yaml.ScalarNode:
			if v.isNull() || !strings.Contains(v.scalar, "$") {
				return
			}
			toks := scanSurfaceAVars(v.scalar)
			for _, tok := range toks {
				ref := tok.ref
				if existing, ok := byName[ref.Name]; ok {
					if !existing.Required && ref.Required {
						existing.Required = true
						existing.ErrMsg = ref.ErrMsg
					}
					if !existing.HasDefault && ref.HasDefault {
						existing.HasDefault = true
						existing.Default = ref.Default
					}
					if !existing.HasAlternate && ref.HasAlternate {
						existing.HasAlternate = true
					}
					byName[ref.Name] = existing
				} else {
					byName[ref.Name] = ref
				}
			}
		}
	}
	walk(root)
	if len(byName) == 0 {
		return nil
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]VarRef, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out
}

func profilesAllowed(svcProfiles, active []string) bool {
	if len(svcProfiles) == 0 {
		return true
	}
	if len(active) == 0 {
		return false
	}
	set := make(map[string]bool, len(active))
	for _, p := range active {
		p = strings.TrimSpace(p)
		if p == "*" {
			return true
		}
		if p != "" {
			set[p] = true
		}
	}
	for _, p := range svcProfiles {
		if set[strings.TrimSpace(p)] {
			return true
		}
	}
	return false
}

func collectStringList(v *cfgNode) []string {
	if v == nil {
		return nil
	}
	switch v.kind {
	case yaml.SequenceNode:
		out := make([]string, 0, len(v.seq))
		for _, item := range v.seq {
			if s := scalarValue(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case yaml.ScalarNode:
		if s := scalarValue(v); s != "" {
			return []string{s}
		}
	}
	return nil
}

func buildServiceSpec(root *safefs.Root, name string, svc *cfgNode, opts LoadOptions) (ServiceSpec, bool, error) {
	spec := ServiceSpec{Name: name}
	spec.Profiles = collectStringList(svc.get("profiles"))
	if !profilesAllowed(spec.Profiles, opts.Profiles) {
		return spec, false, nil
	}
	spec.ContainerName = scalarValue(svc.get("container_name"))
	spec.NetworkMode = scalarValue(svc.get("network_mode"))
	spec.WorkingDir = scalarValue(svc.get("working_dir"))

	spec.EnvKeys = extractEnvironmentKeys(svc.get("environment"))
	envFiles, err := extractEnvFiles(root, svc.get("env_file"))
	if err != nil {
		return spec, false, err
	}
	spec.EnvFiles = envFiles

	if !strings.EqualFold(strings.TrimSpace(spec.NetworkMode), "host") {
		ports, err := extractPorts(name, svc.get("ports"), opts)
		if err != nil {
			return spec, false, err
		}
		spec.Ports = ports
	}
	spec.BindMounts = extractBindMounts(svc.get("volumes"))
	return spec, true, nil
}

func extractEnvironmentKeys(v *cfgNode) []string {
	if v == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(k string) {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, k)
	}
	switch v.kind {
	case yaml.MappingNode:
		for k := range v.mapping {
			add(k)
		}
	case yaml.SequenceNode:
		for _, item := range v.seq {
			if item == nil || item.kind != yaml.ScalarNode || item.isNull() {
				continue
			}
			raw := item.scalar
			if idx := strings.IndexByte(raw, '='); idx >= 0 {
				raw = raw[:idx]
			}
			add(raw)
		}
	case yaml.ScalarNode:
		if !v.isNull() {
			raw := v.scalar
			if idx := strings.IndexByte(raw, '='); idx >= 0 {
				raw = raw[:idx]
			}
			add(raw)
		}
	}
	sort.Strings(out)
	return out
}

func extractEnvFiles(root *safefs.Root, v *cfgNode) ([]EnvFileSpec, error) {
	if v == nil || v.isNull() {
		return nil, nil
	}
	var items []*cfgNode
	switch v.kind {
	case yaml.ScalarNode:
		items = []*cfgNode{v}
	case yaml.SequenceNode:
		items = v.seq
	case yaml.MappingNode:
		items = []*cfgNode{v}
	default:
		return nil, nil
	}
	out := make([]EnvFileSpec, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		spec := EnvFileSpec{Required: true}
		switch item.kind {
		case yaml.ScalarNode:
			if item.isNull() {
				continue
			}
			spec.Path = strings.TrimSpace(item.scalar)
		case yaml.MappingNode:
			spec.Path = strings.TrimSpace(scalarValue(item.get("path")))
			if req := item.get("required"); req != nil {
				if b, ok := scalarBool(req); ok {
					spec.Required = b
				}
			}
		default:
			continue
		}
		if spec.Path == "" {
			continue
		}
		lexRes, err := envlex.LexFile(root, filepath.FromSlash(spec.Path))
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

func extractPorts(service string, v *cfgNode, opts LoadOptions) ([]PortSpec, error) {
	if v == nil || v.kind != yaml.SequenceNode {
		return nil, nil
	}
	var out []PortSpec
	for _, item := range v.seq {
		if item == nil || item.isNull() {
			continue
		}
		switch item.kind {
		case yaml.ScalarNode:
			ps, err := ParsePortShort(service, item.scalar, opts.PortHints, opts.ShellPortEnv)
			if err != nil {
				return nil, err
			}
			out = append(out, ps...)
		case yaml.MappingNode:
			targetNode := item.get("target")
			if targetNode == nil {
				return nil, fmt.Errorf("compose: service %s port entry missing target", service)
			}
			target, err := parsePortUint16(scalarValue(targetNode))
			if err != nil {
				return nil, err
			}
			hostIP := scalarValue(item.get("host_ip"))
			protocol := scalarValue(item.get("protocol"))

			pubNode := item.get("published")
			var published any
			if pubNode != nil && !pubNode.isNull() {
				switch pubNode.kind {
				case yaml.ScalarNode:
					if pubNode.tag == "!!int" {
						n, err := strconv.ParseInt(strings.TrimSpace(pubNode.scalar), 10, 64)
						if err != nil {
							return nil, fmt.Errorf("compose: invalid published port %q", pubNode.scalar)
						}
						published = n
					} else {
						published = pubNode.scalar
					}
				default:
					return nil, fmt.Errorf("compose: unsupported published port node for service %s", service)
				}
			}
			ps, err := ParsePortLong(service, hostIP, published, target, protocol, opts.PortHints, opts.ShellPortEnv)
			if err != nil {
				return nil, err
			}
			out = append(out, ps...)
		}
	}
	return out, nil
}

func looksLikeBindSource(src string) bool {
	if src == "" {
		return false
	}
	if strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../") ||
		strings.HasPrefix(src, "/") || strings.HasPrefix(src, "\\") ||
		strings.HasPrefix(src, "~/") || src == "~" || src == "." || src == ".." {
		return true
	}
	if strings.HasPrefix(src, `.\`) || strings.HasPrefix(src, `..\`) {
		return true
	}
	return looksLikeDrivePath(src)
}

func splitVolumeSpec(raw string) []string {
	parts := make([]string, 0, 3)
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] != ':' {
			continue
		}
		if i == 1 && len(raw) >= 3 && ((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) &&
			(raw[2] == '\\' || raw[2] == '/') {
			continue
		}
		parts = append(parts, raw[start:i])
		start = i + 1
	}
	parts = append(parts, raw[start:])
	return parts
}

func extractBindMounts(v *cfgNode) []string {
	if v == nil || v.kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	for _, item := range v.seq {
		if item == nil || item.isNull() {
			continue
		}
		switch item.kind {
		case yaml.ScalarNode:
			parts := splitVolumeSpec(strings.TrimSpace(item.scalar))
			if len(parts) >= 2 {
				src := strings.TrimSpace(parts[0])
				if looksLikeBindSource(src) {
					out = append(out, src)
				}
			}
		case yaml.MappingNode:
			typ := strings.ToLower(strings.TrimSpace(scalarValue(item.get("type"))))
			src := strings.TrimSpace(scalarValue(item.get("source")))
			if src == "" {
				continue
			}
			if typ == "bind" || (typ == "" && looksLikeBindSource(src)) {
				out = append(out, src)
			}
		}
	}
	return out
}
