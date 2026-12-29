package correlate

import (
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strings"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/compose"
	"github.com/vibhavs015-droid/topocheck/internal/dockerapi"
	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/ports"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
	"github.com/vibhavs015-droid/topocheck/internal/worktree"
)

type Finding struct {
	ID    string   `json:"id"`
	S     string   `json:"s"`
	Svc   string   `json:"svc,omitempty"`
	Loc   string   `json:"loc,omitempty"`
	Port  uint16   `json:"port,omitempty"`
	Owner string   `json:"owner,omitempty"`
	Keys  []string `json:"keys,omitempty"`
	Msg   string   `json:"msg,omitempty"`
	Fix   string   `json:"fix,omitempty"`
}

type Input struct {
	HostOS                string
	ActiveDir             string
	Worktree              worktree.Topology
	WorktreeEnv           *envlex.LexResult
	LocalOverlay          *envlex.LexResult
	MainEnv               *envlex.LexResult
	ExampleEnv            *envlex.LexResult
	Code                  codescan.Result
	NoCodeScan            bool
	ShellKeys             map[string]bool
	EnvSyntaxErrors       []Finding
	Compose               compose.Model
	SiblingContainerNames map[string][]string
	Docker                dockerapi.Snapshot
	NoDocker              bool
	Ports                 ports.Result
	NoPorts               bool
	ExtraCoverageGaps     []string
}

type Output struct {
	Findings []Finding
	Coverage string
	Engine   string
}

func Correlate(in Input) Output {
	hostOS := strings.ToLower(strings.TrimSpace(in.HostOS))
	if hostOS == "" {
		hostOS = runtime.GOOS
	}

	activePath := ""
	if in.Worktree.Active != nil {
		activePath = strings.TrimSpace(in.Worktree.Active.CanonPath)
		if activePath == "" {
			activePath = strings.TrimSpace(in.Worktree.Active.Path)
		}
	}
	if activePath == "" {
		activePath = strings.TrimSpace(in.ActiveDir)
	}

	var findings []Finding
	add := func(f Finding) {
		if len(f.Keys) > 0 {
			keys := append([]string(nil), f.Keys...)
			sort.Strings(keys)
			f.Keys = compactStrings(keys)
		}
		findings = append(findings, f)
	}

	activeEnv := envKeySet(in.WorktreeEnv, in.LocalOverlay)
	shellKeys := in.ShellKeys

	// Surface A/B + code parity (IDs 2, 3, 9, 10, 11, 12, 14).
	linked := isLinkedWorktree(in, activePath, hostOS)
	parity := envlex.CheckParity(envlex.ParityInput{
		WorktreeEnv:      in.WorktreeEnv,
		LocalOverlay:     in.LocalOverlay,
		MainEnv:          in.MainEnv,
		ExampleEnv:       in.ExampleEnv,
		CodeKeys:         in.Code.Keys,
		CodeOptionalKeys: in.Code.OptionalKeys,
		HasDynamicEnv:    in.Code.HasDynamicEnv || in.NoCodeScan,
		IsLinkedWorktree: linked,
		WorktreeInclude:  in.Worktree.WorktreeInclude,
		ShellKeys:        in.ShellKeys,
		AllowedCodeKeys:  in.Code.AllowedKeys,
	})
	for _, pf := range parity {
		add(Finding{
			ID:   pf.ID,
			S:    pf.Severity,
			Loc:  pf.Loc,
			Keys: append([]string(nil), pf.Keys...),
			Msg:  pf.Msg,
			Fix:  pf.Fix,
		})
	}

	for _, f := range in.EnvSyntaxErrors {
		if f.ID == "" {
			f.ID = "ENV_SYNTAX_ERROR"
		}
		if f.S == "" {
			f.S = "W"
		}
		add(f)
	}
	addLexSyntaxErrors := func(loc string, lr *envlex.LexResult) {
		if lr == nil {
			return
		}
		for _, se := range lr.SyntaxErrors {
			msg := se.Msg
			if msg == "" {
				msg = "malformed env syntax"
			}
			if se.Line > 0 {
				msg = fmt.Sprintf("line %d: %s", se.Line, msg)
			}
			add(Finding{
				ID:  "ENV_SYNTAX_ERROR",
				S:   "W",
				Loc: loc,
				Msg: msg,
				Fix: "fix the malformed env line without reusing secret values in the report",
			})
		}
	}
	addLexSyntaxErrors(".env", in.WorktreeEnv)
	addLexSyntaxErrors(".env.local", in.LocalOverlay)
	addLexSyntaxErrors(".env", in.MainEnv)
	addLexSyntaxErrors(".env.example", in.ExampleEnv)

	// Required Compose ${VAR:?} interpolation keys (ID 3).
	var requiredMissing []string
	for _, v := range in.Compose.SurfaceAVars {
		if v.Name == "" || !v.Required || v.HasDefault {
			continue
		}
		if activeEnv[v.Name] || shellKeys[v.Name] {
			continue
		}
		requiredMissing = append(requiredMissing, v.Name)
	}
	if len(requiredMissing) > 0 {
		requiredMissing = compactStrings(requiredMissing)
		merged := false
		for i := range findings {
			if findings[i].ID == "ENV_KEY_MISSING_IN_ENV" {
				findings[i].Keys = compactStrings(append(findings[i].Keys, requiredMissing...))
				merged = true
				break
			}
		}
		if !merged {
			add(Finding{
				ID:   "ENV_KEY_MISSING_IN_ENV",
				S:    "B",
				Loc:  ".env",
				Keys: requiredMissing,
				Msg:  "required Compose interpolation keys are missing from .env and shell",
				Fix:  "add the missing keys to .env or .env.local",
			})
		}
	}

	// Compose paths, env_files, and syntax errors (IDs 4, 5, 12).
	serviceNames := sortedServiceNames(in.Compose.Services)
	if p := strings.TrimSpace(in.Compose.SymlinkEscapePath); p != "" {
		add(Finding{
			ID:  "ENV_SYMLINK_ESCAPE",
			S:   "B",
			Loc: p,
			Msg: "compose path escapes repository root via symlink",
			Fix: "replace the symlink with a file inside the repository",
		})
	}
	for _, svcName := range serviceNames {
		spec := in.Compose.Services[svcName]
		for _, ef := range spec.EnvFiles {
			if ef.Escaped {
				add(Finding{
					ID:  "ENV_SYMLINK_ESCAPE",
					S:   "B",
					Svc: svcName,
					Loc: ef.Path,
					Msg: "env_file escapes repository root via symlink",
					Fix: "use an env_file inside the repository",
				})
			}
			if ef.Required && ef.Missing {
				add(Finding{
					ID:  "COMPOSE_ENV_FILE_MISSING",
					S:   "B",
					Svc: svcName,
					Loc: ef.Path,
					Msg: "required env_file is missing",
					Fix: "create the env_file or mark it required: false",
				})
			}
			addLexSyntaxErrors(ef.Path, ef.Lex)
		}
	}

	// Project-name collisions across active worktrees (ID 8).
	projectCollisions := collectProjectCollisions(in, hostOS)
	for _, name := range projectCollisions {
		add(Finding{
			ID:  "COMPOSE_PROJECT_COLLISION",
			S:   "W",
			Loc: ".env",
			Msg: "active worktrees share Compose project name " + name,
			Fix: "set a unique COMPOSE_PROJECT_NAME per worktree",
		})
	}

	// Surface A vs Surface B env_file gap (ID 9).
	for _, svcName := range serviceNames {
		spec := in.Compose.Services[svcName]
		if len(spec.EnvFiles) == 0 {
			continue
		}
		declared := make(map[string]bool)
		for _, ef := range spec.EnvFiles {
			mergeLexKeys(declared, ef.Lex)
		}
		var gapKeys []string
		for _, v := range in.Compose.SurfaceAVars {
			if v.Name == "" || v.HasDefault || v.HasAlternate {
				continue
			}
			if !declared[v.Name] || activeEnv[v.Name] || shellKeys[v.Name] {
				continue
			}
			gapKeys = append(gapKeys, v.Name)
		}
		if len(gapKeys) > 0 {
			add(Finding{
				ID:   "COMPOSE_ENV_VS_ENVFILE_GAP",
				S:    "W",
				Svc:  svcName,
				Keys: gapKeys,
				Msg:  "surface A variable absent from .env/shell is declared in env_file",
				Fix:  "move the variable from env_file to .env or give it a default",
			})
		}
	}

	// Static YAML fallback advisory (ID 15).
	if in.Compose.UsedFallback {
		add(Finding{
			ID:  "COMPOSE_STATIC_FALLBACK",
			S:   "I",
			Msg: "docker compose CLI unavailable; static YAML fallback used",
			Fix: "install Docker Compose v2 for authoritative parsing",
		})
	}

	projectNorm := worktree.NormalizeProjectName(in.Compose.ProjectName)
	refs := buildWorktreeRefs(in, activePath, hostOS)

	dockerAvailable := !in.NoDocker && in.Docker.Available
	selfOwned := make([]bool, len(in.Docker.Containers))
	if dockerAvailable {
		for i, c := range in.Docker.Containers {
			selfOwned[i] = ownedBySelf(c, in, projectNorm, activePath, hostOS, refs)
		}

		// Live container bind mounts / working_dir (ID 1).
		for _, c := range in.Docker.Containers {
			if !containerRelevant(c, in, projectNorm) {
				continue
			}
			if !containerWorktreeMismatch(c, activePath, refs, hostOS) {
				continue
			}
			add(Finding{
				ID:    "BIND_MOUNT_WORKTREE_MISMATCH",
				S:     "B",
				Svc:   c.Service,
				Owner: c.Name,
				Msg:   "container mounts or sets working_dir to another worktree",
				Fix:   "recreate the stack from the active worktree",
			})
		}
	}

	// container_name collisions: live B or sibling worktree static W (ID 7).
	for _, svcName := range serviceNames {
		spec := in.Compose.Services[svcName]
		cname := strings.TrimPrefix(strings.TrimSpace(spec.ContainerName), "/")
		if cname == "" {
			continue
		}
		liveConflict := ""
		if dockerAvailable {
			for i, c := range in.Docker.Containers {
				if selfOwned[i] {
					continue
				}
				if strings.TrimPrefix(strings.TrimSpace(c.Name), "/") != cname {
					continue
				}
				liveConflict = c.Name
				if liveConflict == "" {
					liveConflict = cname
				}
				break
			}
		}
		if liveConflict != "" {
			add(Finding{
				ID:    "CONTAINER_NAME_COLLISION",
				S:     "B",
				Svc:   svcName,
				Owner: liveConflict,
				Msg:   "container_name collides with a running container",
				Fix:   "remove container_name or use a unique name",
			})
			continue
		}
		var siblingPaths []string
		if in.SiblingContainerNames != nil {
			siblingPaths = in.SiblingContainerNames[cname]
			if len(siblingPaths) == 0 {
				siblingPaths = in.SiblingContainerNames["/"+cname]
			}
		}
		sib := ""
		for _, p := range siblingPaths {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if activePath != "" && safefs.PathsEqual(p, activePath, hostOS) {
				continue
			}
			sib = p
			break
		}
		if sib != "" {
			add(Finding{
				ID:    "CONTAINER_NAME_COLLISION",
				S:     "W",
				Svc:   svcName,
				Owner: sib,
				Msg:   "container_name is also declared by a sibling worktree",
				Fix:   "remove container_name or use a unique name",
			})
		}
	}

	// Port collisions: static duplicate bindings, live containers, host listeners (IDs 6, 13).
	desired := buildDesiredPorts(in.Compose, serviceNames)
	type portSvcKey struct {
		svc  string
		port uint16
	}
	selfOwnedPorts := make(map[portSvcKey]bool)
	if dockerAvailable {
		for i, c := range in.Docker.Containers {
			if !selfOwned[i] {
				continue
			}
			for _, cp := range c.Ports {
				if cp.PublicPort != 0 {
					selfOwnedPorts[portSvcKey{svc: c.Service, port: cp.PublicPort}] = true
				}
			}
		}
	}

	// Duplicate static stack bindings across Compose services.
	for i := 0; i < len(desired); i++ {
		for j := i + 1; j < len(desired); j++ {
			a, b := desired[i], desired[j]
			if a.proto != b.proto {
				continue
			}
			if a.start > b.end || b.start > a.end {
				continue
			}
			if a.svc == b.svc && a.ip.raw == b.ip.raw && a.start == b.start && a.end == b.end {
				continue
			}
			overlapPort := a.start
			if b.start > overlapPort {
				overlapPort = b.start
			}
			same, cross := ipOverlap(a.ip, b.ip)
			if same {
				owner := a.svc
				if owner == "" {
					owner = "compose"
				}
				add(Finding{
					ID:    "PORT_COLLISION",
					S:     "B",
					Svc:   b.svc,
					Port:  overlapPort,
					Owner: owner,
					Msg:   "duplicate host port binding in the Compose stack",
					Fix:   "publish the port from only one service",
				})
			} else if cross {
				owner := a.svc
				if owner == "" {
					owner = "compose"
				}
				add(Finding{
					ID:    "PORT_DUAL_STACK_UNCERTAIN",
					S:     "W",
					Svc:   b.svc,
					Port:  overlapPort,
					Owner: owner,
					Msg:   "cross-family IPv4/IPv6 binding overlap inside Compose",
					Fix:   "bind the intended address family explicitly",
				})
			}
		}
	}

	// Expand desired port specs into concrete ports for correlation.
	var concrete []desiredPort
	for _, dp := range desired {
		for p := uint32(dp.start); p <= uint32(dp.end) && p <= 65535; p++ {
			concrete = append(concrete, desiredPort{
				svc:   dp.svc,
				ip:    dp.ip,
				port:  uint16(p),
				proto: dp.proto,
			})
		}
	}

	for _, dp := range concrete {
		containerSame := make(map[string]bool)
		containerCross := make(map[string]bool)
		listenerSame := make(map[string]bool)
		listenerCross := make(map[string]bool)

		if dockerAvailable {
			for i, c := range in.Docker.Containers {
				if selfOwned[i] && c.Service == dp.svc {
					continue
				}
				owner := strings.TrimSpace(c.Name)
				if owner == "" {
					owner = strings.TrimSpace(c.ID)
				}
				if owner == "" {
					owner = "container"
				}
				for _, cp := range c.Ports {
					if cp.PublicPort == 0 || cp.PublicPort != dp.port {
						continue
					}
					cproto := normalizeProto(cp.Type)
					if cproto != dp.proto {
						continue
					}
					same, cross := ipOverlap(dp.ip, parseHostIP(cp.IP, 0))
					if same {
						containerSame[owner] = true
					} else if cross {
						containerCross[owner] = true
					}
				}
			}
		}

		if !in.NoPorts {
			for _, l := range in.Ports.Listeners {
				if l.Port != dp.port {
					continue
				}
				if selfOwnedPorts[portSvcKey{svc: dp.svc, port: l.Port}] {
					continue
				}
				owner := strings.TrimSpace(l.Process)
				if owner == "" {
					if l.PID != 0 {
						owner = fmt.Sprintf("pid:%d", l.PID)
					} else {
						owner = "listener"
					}
				}
				same, cross := ipOverlap(dp.ip, parseHostIP(l.IP, l.Family))
				if same {
					listenerSame[owner] = true
				} else if cross {
					listenerCross[owner] = true
				}
			}
		}

		sameOwner := firstSortedKey(containerSame)
		if sameOwner == "" {
			sameOwner = firstSortedKey(listenerSame)
		}
		if sameOwner != "" {
			add(Finding{
				ID:    "PORT_COLLISION",
				S:     "B",
				Svc:   dp.svc,
				Port:  dp.port,
				Owner: sameOwner,
				Msg:   "host port is already in use",
				Fix:   "stop the conflicting listener/container or change the published port",
			})
		}
		crossOwner := firstSortedKey(containerCross)
		if crossOwner == "" {
			crossOwner = firstSortedKey(listenerCross)
		}
		if crossOwner != "" {
			add(Finding{
				ID:    "PORT_DUAL_STACK_UNCERTAIN",
				S:     "W",
				Svc:   dp.svc,
				Port:  dp.port,
				Owner: crossOwner,
				Msg:   "cross-family IPv4/IPv6 wildcard/loopback overlap on port",
				Fix:   "bind the intended address family explicitly",
			})
		}
	}

	// DESKTOP_VM_SCOPE (ID 16).
	desktopVM := in.Docker.Info.IsDesktopVM || (!in.NoPorts && in.Ports.DesktopVMScope)
	if desktopVM {
		msg := strings.TrimSpace(in.Ports.ScopeNote)
		if msg == "" {
			msg = "Docker VM/hypervisor boundary hides host listeners"
		}
		add(Finding{
			ID:  "DESKTOP_VM_SCOPE",
			S:   "I",
			Msg: msg,
			Fix: "verify port ownership from the host or Docker VM",
		})
	}

	// COVERAGE_GAP (ID 17).
	seenGaps := make(map[string]bool)
	addGap := func(msg string) {
		msg = strings.TrimSpace(msg)
		if msg == "" || seenGaps[msg] {
			return
		}
		seenGaps[msg] = true
		add(Finding{
			ID:  "COVERAGE_GAP",
			S:   "I",
			Msg: msg,
			Fix: "run without the limitation or review this surface manually",
		})
	}
	if !in.NoCodeScan && in.Code.HasDynamicEnv {
		addGap("dynamic env access detected; static key coverage is incomplete")
	}
	if !in.Compose.HasCompose && len(in.Compose.NestedCompose) > 0 {
		var nestedFiles []string
		for _, nested := range in.Compose.NestedCompose {
			if nested = strings.TrimSpace(nested); nested != "" {
				nestedFiles = append(nestedFiles, nested)
			}
		}
		if len(nestedFiles) > 0 {
			addGap("nested compose files not correlated: " + strings.Join(nestedFiles, ", "))
		}
	}
	if len(in.Compose.UnresolvedPortVars) > 0 {
		vars := compactStrings(append([]string(nil), in.Compose.UnresolvedPortVars...))
		for _, v := range vars {
			addGap("unresolved port variable: " + v)
		}
	}
	if !in.NoDocker {
		remoteRecorded := false
		recordedGap := func(msg string) {
			lower := strings.ToLower(strings.TrimSpace(msg))
			if strings.Contains(lower, "remote docker") || strings.Contains(lower, "remote host") {
				remoteRecorded = true
			}
		}
		for _, g := range in.Docker.CoverageGaps {
			recordedGap(g)
		}
		for _, g := range in.ExtraCoverageGaps {
			recordedGap(g)
		}
		if k := strings.ToLower(strings.TrimSpace(in.Docker.Endpoint.Kind)); k != "" && k != "unix" && k != "npipe" {
			addGap("remote docker endpoint refused")
			remoteRecorded = true
		}
		for _, g := range in.Docker.CoverageGaps {
			addGap(g)
		}
		if !in.Docker.Available && !remoteRecorded &&
			(in.Compose.HasCompose || in.Docker.Endpoint.Kind != "" || in.Docker.Endpoint.Address != "" || len(in.Docker.CoverageGaps) > 0) {
			addGap("docker unavailable")
		}
		if in.Docker.Info.IsRootless {
			addGap("rootless Docker: rootless_uid_unverified bind-writability and host port ownership")
			hasLowPort := false
			for _, dp := range desired {
				if dp.start < 1024 {
					hasLowPort = true
					break
				}
			}
			if hasLowPort {
				addGap("rootless Docker low published port <1024 requires privileged uid mapping")
			}
		}
	}
	for _, g := range in.ExtraCoverageGaps {
		addGap(g)
	}

	findings = dedupeFindings(findings)
	sortFindings(findings)

	coverage := "full"
	switch {
	case in.NoDocker && in.NoPorts:
		coverage = "env_worktree_only"
	case desktopVM:
		coverage = "desktop_vm"
	case in.NoDocker || in.NoPorts || !in.Docker.Available && len(seenGaps) > 0:
		coverage = "partial"
	case len(seenGaps) > 0:
		coverage = "partial"
	}

	engine := strings.TrimSpace(in.Docker.Info.EngineLabel)
	if engine == "" && in.Docker.Available {
		engine = "docker"
	}

	return Output{
		Findings: findings,
		Coverage: coverage,
		Engine:   engine,
	}
}

type desiredPort struct {
	svc   string
	ip    hostIP
	start uint16
	end   uint16
	port  uint16
	proto string
}

func buildDesiredPorts(m compose.Model, serviceNames []string) []desiredPort {
	var out []desiredPort
	for _, name := range serviceNames {
		spec := m.Services[name]
		for _, p := range spec.Ports {
			if p.ContainerOnly || p.PublishedStart == 0 || p.UnresolvedVar != "" {
				continue
			}
			end := p.PublishedEnd
			if end < p.PublishedStart {
				end = p.PublishedStart
			}
			svc := p.Service
			if svc == "" {
				svc = name
			}
			out = append(out, desiredPort{
				svc:   svc,
				ip:    parseHostIP(p.HostIP, 0),
				start: p.PublishedStart,
				end:   end,
				proto: normalizeProto(p.Protocol),
			})
		}
	}
	return out
}

type hostIP struct {
	family   int
	raw      string
	wildcard bool
	loopback bool
}

func parseHostIP(raw string, familyHint int) hostIP {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) >= 2 {
		s = s[1 : len(s)-1]
	}
	if s == "" || s == "*" {
		fam := familyHint
		if fam != 4 && fam != 6 {
			fam = 4
		}
		return hostIP{family: fam, raw: "wildcard", wildcard: true}
	}
	if strings.EqualFold(s, "localhost") {
		return hostIP{family: 4, raw: "localhost", loopback: true}
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		fam := familyHint
		if fam != 4 && fam != 6 {
			fam = 4
		}
		return hostIP{family: fam, raw: strings.ToLower(s)}
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	fam := 6
	if addr.Is4() {
		fam = 4
	}
	return hostIP{
		family:   fam,
		raw:      addr.String(),
		wildcard: addr.IsUnspecified(),
		loopback: addr.IsLoopback(),
	}
}

func ipOverlap(a, b hostIP) (sameBase bool, crossFamily bool) {
	if a.family == b.family {
		if a.wildcard || b.wildcard {
			return true, false
		}
		if a.raw != "" && a.raw == b.raw {
			return true, false
		}
		return false, false
	}
	aSpecial := a.wildcard || a.loopback
	bSpecial := b.wildcard || b.loopback
	if aSpecial && bSpecial {
		return false, true
	}
	return false, false
}

func normalizeProto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return "tcp"
	}
	return p
}

func envKeySet(results ...*envlex.LexResult) map[string]bool {
	out := make(map[string]bool)
	for _, lr := range results {
		mergeLexKeys(out, lr)
	}
	return out
}

func mergeLexKeys(dst map[string]bool, lr *envlex.LexResult) {
	if lr == nil {
		return
	}
	for _, e := range lr.Entries {
		if e.Key != "" {
			dst[e.Key] = true
		}
	}
	for k := range lr.ByKey {
		if k != "" {
			dst[k] = true
		}
	}
}

func sortedServiceNames(services map[string]compose.ServiceSpec) []string {
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func isLinkedWorktree(in Input, activePath, hostOS string) bool {
	if in.Worktree.Active != nil {
		return !in.Worktree.Active.IsMain
	}
	if in.Worktree.Main != nil && activePath != "" {
		mainPath := in.Worktree.Main.CanonPath
		if mainPath == "" {
			mainPath = in.Worktree.Main.Path
		}
		if mainPath != "" && !safefs.PathsEqual(activePath, mainPath, hostOS) {
			return true
		}
	}
	return false
}

func collectProjectCollisions(in Input, hostOS string) []string {
	set := make(map[string]bool)
	for _, p := range in.Worktree.ProjectCollisions {
		if p = strings.TrimSpace(p); p != "" {
			set[p] = true
		}
	}

	type wtEntry struct {
		raw   string
		canon string
		name  string
	}
	var entries []wtEntry
	seen := make(map[string]bool)
	addW := func(w worktree.Worktree) {
		if w.Bare || w.Prunable {
			return
		}
		name := strings.TrimSpace(w.ProjectName)
		if name == "" {
			return
		}
		raw := w.CanonPath
		if raw == "" {
			raw = w.Path
		}
		if raw == "" {
			return
		}
		canon, distro := hostPathParts(raw, hostOS)
		key := distro + "\x00" + canon
		if seen[key] {
			return
		}
		seen[key] = true
		entries = append(entries, wtEntry{raw: raw, canon: canon, name: worktree.NormalizeProjectName(name)})
	}
	for _, w := range in.Worktree.All {
		addW(w)
	}
	if in.Worktree.Main != nil {
		addW(*in.Worktree.Main)
	}
	if in.Worktree.Active != nil {
		addW(*in.Worktree.Active)
	}
	counts := make(map[string]int)
	for _, e := range entries {
		if e.name != "" {
			counts[e.name]++
		}
	}
	for name, n := range counts {
		if n >= 2 {
			set[name] = true
		}
	}

	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

type hostRef struct {
	raw     string
	canon   string
	distro  string
	parts   []string
	active  bool
	display string
}

func hostPathParts(raw, hostOS string) (string, string) {
	canon, distro, _ := safefs.CanonHostPath(strings.TrimSpace(raw), hostOS)
	switch hostOS {
	case "darwin", "windows":
		canon = strings.ToLower(canon)
	}
	if canon == "." {
		canon = ""
	}
	return canon, distro
}

func buildWorktreeRefs(in Input, activePath, hostOS string) []hostRef {
	var refs []hostRef
	seen := make(map[string]bool)
	activeAdded := false
	addRef := func(w worktree.Worktree) {
		if w.Bare || w.Prunable {
			return
		}
		raw := strings.TrimSpace(w.CanonPath)
		if raw == "" {
			raw = strings.TrimSpace(w.Path)
		}
		if raw == "" {
			return
		}
		canon, distro := hostPathParts(raw, hostOS)
		if canon == "" {
			return
		}
		isActive := false
		if activePath != "" {
			ac, ad := hostPathParts(activePath, hostOS)
			if ac == canon && ad == distro {
				isActive = true
			}
		}
		key := fmt.Sprintf("%t\x00%s\x00%s", isActive, distro, canon)
		if seen[key] {
			if isActive {
				activeAdded = true
			}
			return
		}
		seen[key] = true
		refs = append(refs, hostRef{
			raw:     raw,
			canon:   canon,
			distro:  distro,
			parts:   splitHostPath(canon),
			active:  isActive,
			display: raw,
		})
		if isActive {
			activeAdded = true
		}
	}
	for _, w := range in.Worktree.All {
		addRef(w)
	}
	if in.Worktree.Main != nil {
		addRef(*in.Worktree.Main)
	}
	if in.Worktree.Active != nil {
		addRef(*in.Worktree.Active)
	}
	if activePath != "" && !activeAdded {
		canon, distro := hostPathParts(activePath, hostOS)
		if canon != "" {
			refs = append(refs, hostRef{
				raw:     activePath,
				canon:   canon,
				distro:  distro,
				parts:   splitHostPath(canon),
				active:  true,
				display: activePath,
			})
		}
	}
	return refs
}

func splitHostPath(canon string) []string {
	trimmed := strings.Trim(canon, "/")
	if trimmed == "" {
		if canon == "/" {
			return []string{"/"}
		}
		return nil
	}
	return strings.Split(trimmed, "/")
}

func refContains(ref hostRef, cand hostRef) bool {
	if ref.distro != "" && cand.distro != "" && ref.distro != cand.distro {
		return false
	}
	if ref.canon == cand.canon {
		return true
	}
	if len(ref.parts) == 0 || len(cand.parts) == 0 {
		return false
	}
	if len(ref.parts) == 1 && ref.parts[0] == "/" {
		return true
	}
	if len(cand.parts) <= len(ref.parts) {
		return false
	}
	for i := range ref.parts {
		if ref.parts[i] != cand.parts[i] {
			return false
		}
	}
	return true
}

func bestWorktreeRef(path string, refs []hostRef, hostOS string) int {
	canon, distro := hostPathParts(path, hostOS)
	if canon == "" {
		return -1
	}
	cand := hostRef{raw: path, canon: canon, distro: distro, parts: splitHostPath(canon)}
	best := -1
	bestLen := -1
	for i := range refs {
		if !refContains(refs[i], cand) {
			continue
		}
		if len(refs[i].canon) > bestLen {
			best = i
			bestLen = len(refs[i].canon)
		}
	}
	return best
}

func pathMatchesActive(path, activePath string, refs []hostRef, hostOS string) bool {
	if activePath == "" {
		return true
	}
	if idx := bestWorktreeRef(path, refs, hostOS); idx >= 0 {
		return refs[idx].active
	}
	ac, ad := hostPathParts(activePath, hostOS)
	cc, cd := hostPathParts(path, hostOS)
	if cc == "" || ac == "" {
		return false
	}
	cand := hostRef{canon: cc, distro: cd, parts: splitHostPath(cc)}
	act := hostRef{canon: ac, distro: ad, parts: splitHostPath(ac)}
	return refContains(act, cand)
}

func containerWorktreeMismatch(c dockerapi.Container, activePath string, refs []hostRef, hostOS string) bool {
	if activePath == "" {
		return false
	}
	if wd := strings.TrimSpace(c.WorkingDir); wd != "" {
		if !pathMatchesActive(wd, activePath, refs, hostOS) {
			return true
		}
	}
	for _, m := range c.Mounts {
		typ := strings.ToLower(strings.TrimSpace(m.Type))
		if typ != "" && typ != "bind" {
			continue
		}
		src := strings.TrimSpace(m.Source)
		if src == "" {
			continue
		}
		if idx := bestWorktreeRef(src, refs, hostOS); idx >= 0 && !refs[idx].active {
			return true
		}
	}
	return false
}

func containerRelevant(c dockerapi.Container, in Input, projectNorm string) bool {
	if strings.TrimSpace(c.Project) != "" {
		cp := worktree.NormalizeProjectName(c.Project)
		if projectNorm != "" && cp == projectNorm {
			return true
		}
		if in.Worktree.Active != nil {
			ap := worktree.NormalizeProjectName(in.Worktree.Active.ProjectName)
			if ap != "" && cp == ap {
				return true
			}
		}
		return false
	}
	if c.Service != "" {
		if _, ok := in.Compose.Services[c.Service]; ok {
			return true
		}
	}
	return false
}

func ownedBySelf(c dockerapi.Container, in Input, projectNorm, activePath, hostOS string, refs []hostRef) bool {
	cp := worktree.NormalizeProjectName(c.Project)
	if cp == "" {
		return false
	}
	match := false
	if projectNorm != "" && cp == projectNorm {
		match = true
	}
	if !match && in.Worktree.Active != nil {
		ap := worktree.NormalizeProjectName(in.Worktree.Active.ProjectName)
		if ap != "" && cp == ap {
			match = true
		}
	}
	if !match {
		return false
	}
	if containerWorktreeMismatch(c, activePath, refs, hostOS) {
		return false
	}
	if activePath == "" {
		return true
	}
	if wd := strings.TrimSpace(c.WorkingDir); wd != "" {
		return pathMatchesActive(wd, activePath, refs, hostOS)
	}
	for _, m := range c.Mounts {
		src := strings.TrimSpace(m.Source)
		if src == "" {
			continue
		}
		if pathMatchesActive(src, activePath, refs, hostOS) {
			return true
		}
	}
	if len(c.Mounts) > 0 {
		return false
	}
	return true
}

func compactStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	prev := ""
	for _, s := range in {
		if s == "" || (len(out) > 0 && s == prev) {
			continue
		}
		out = append(out, s)
		prev = s
	}
	if len(out) == 0 {
		return nil
	}
	return append([]string(nil), out...)
}

func firstSortedKey(m map[string]bool) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys[0]
}

func dedupeFindings(in []Finding) []Finding {
	if len(in) == 0 {
		return nil
	}
	out := make([]Finding, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, f := range in {
		key := strings.Join([]string{
			f.ID, f.S, f.Svc, f.Loc, fmt.Sprintf("%d", f.Port),
			f.Owner, strings.Join(f.Keys, "\x00"), f.Msg, f.Fix,
		}, "\x1f")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

func sortFindings(findings []Finding) {
	rank := func(s string) int {
		switch s {
		case "B":
			return 0
		case "W":
			return 1
		case "I":
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if ra, rb := rank(a.S), rank(b.S); ra != rb {
			return ra < rb
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Svc != b.Svc {
			return a.Svc < b.Svc
		}
		if a.Loc != b.Loc {
			return a.Loc < b.Loc
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if ka, kb := strings.Join(a.Keys, "\x00"), strings.Join(b.Keys, "\x00"); ka != kb {
			return ka < kb
		}
		if a.Owner != b.Owner {
			return a.Owner < b.Owner
		}
		if a.Msg != b.Msg {
			return a.Msg < b.Msg
		}
		return a.Fix < b.Fix
	})
}
