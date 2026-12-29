package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/codescan"
	"github.com/vibhavs015-droid/topocheck/internal/compose"
	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/dockerapi"
	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/ports"
	"github.com/vibhavs015-droid/topocheck/internal/render"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
	"github.com/vibhavs015-droid/topocheck/internal/worktree"
)

type checkOptions struct {
	jsonOut             bool
	brief               bool
	strict              bool
	requireFullCoverage bool
	dir                 string
	files               stringList
	profiles            stringList
	envFile             string
	exampleFile         string
	dockerHost          string
	noDocker            bool
	noPorts             bool
	noCodeScan          bool
	includeTests        bool
	timeout             time.Duration
}

type stringList []string

func (s *stringList) String() string {
	if s == nil {
		return ""
	}
	return strings.Join(*s, ",")
}

func (s *stringList) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.New("empty value")
	}
	*s = append(*s, v)
	return nil
}

type timeoutFlag struct {
	d time.Duration
}

func (t *timeoutFlag) String() string {
	if t == nil {
		return ""
	}
	return t.d.String()
}

func (t *timeoutFlag) Set(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("empty timeout")
	}
	if d, err := time.ParseDuration(s); err == nil {
		t.d = d
		return nil
	}
	// Accept a bare integer as seconds for convenience.
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		t.d = time.Duration(n) * time.Second
		return nil
	}
	return fmt.Errorf("invalid timeout %q", s)
}

func defaultCheckOptions() checkOptions {
	return checkOptions{dir: ".", brief: stdoutIsTTY(), timeout: 5 * time.Second}
}

func parseCheckArgs(args []string) (checkOptions, error) {
	opts, _, err := parseCheckArgsTracked(args)
	return opts, err
}

func parseCheckArgsTracked(args []string) (checkOptions, bool, error) {
	opts := defaultCheckOptions()
	fs := flag.NewFlagSet("topocheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&opts.jsonOut, "json", false, "")
	fs.BoolVar(&opts.brief, "brief", opts.brief, "")
	fs.BoolVar(&opts.strict, "strict", false, "")
	fs.BoolVar(&opts.requireFullCoverage, "require-full-coverage", false, "")
	fs.StringVar(&opts.dir, "dir", ".", "")
	fs.Var(&opts.files, "f", "")
	fs.Var(&opts.files, "file", "")
	fs.Var(&opts.profiles, "profile", "")
	fs.StringVar(&opts.envFile, "env-file", "", "")
	fs.StringVar(&opts.exampleFile, "example-file", "", "")
	fs.StringVar(&opts.dockerHost, "docker-host", "", "")
	fs.BoolVar(&opts.noDocker, "no-docker", false, "")
	fs.BoolVar(&opts.noPorts, "no-ports", false, "")
	fs.BoolVar(&opts.noCodeScan, "no-code-scan", false, "")
	fs.BoolVar(&opts.includeTests, "include-tests", false, "")
	tf := timeoutFlag{d: opts.timeout}
	fs.Var(&tf, "timeout", "")
	if err := fs.Parse(args); err != nil {
		return opts, false, err
	}
	if fs.NArg() > 0 {
		return opts, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	opts.timeout = tf.d
	if opts.timeout <= 0 {
		return opts, false, errors.New("timeout must be positive")
	}
	dirSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "dir" {
			dirSet = true
		}
	})
	return opts, dirSet, nil
}

func runCheck(args []string, envOnly bool) int {
	opts, err := parseCheckArgs(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if envOnly {
				fmt.Fprint(os.Stdout, envUsage)
			} else {
				fmt.Fprint(os.Stdout, topLevelUsage)
			}
			return 0
		}
		writeSafeErr("topocheck", err)
		return 2
	}

	rep, exit, err := executeCheck(context.Background(), opts, envOnly)
	if err != nil {
		writeSafeErr("topocheck", err)
		return 2
	}

	if opts.jsonOut || !opts.brief {
		data, err := render.EncodeJSON(rep)
		if err != nil {
			writeSafeErr("topocheck", err)
			return 2
		}
		if _, err := os.Stdout.Write(data); err != nil {
			return 2
		}
		return exit
	}

	text, err := render.RenderBrief(rep, stdoutIsTTY())
	if err != nil {
		writeSafeErr("topocheck", err)
		return 2
	}
	if _, err := io.WriteString(os.Stdout, text); err != nil {
		return 2
	}
	return exit
}

func executeCheck(parent context.Context, opts checkOptions, envOnly bool) (render.Report, int, error) {
	start := time.Now()
	if parent == nil {
		parent = context.Background()
	}
	if strings.TrimSpace(opts.dir) == "" {
		opts.dir = "."
	}
	if opts.timeout <= 0 {
		opts.timeout = 5 * time.Second
	}

	dir := opts.dir
	abs, err := filepath.Abs(dir)
	if err != nil {
		return render.Report{}, 2, err
	}
	fi, statErr := os.Stat(abs)
	if statErr != nil {
		return render.Report{}, 2, errors.New("target directory is not accessible")
	}
	if !fi.IsDir() {
		return render.Report{}, 2, errors.New("target path is not a directory")
	}
	canonDir := safefs.CanonPath(abs)

	ctx, cancel := context.WithTimeout(parent, opts.timeout)
	defer cancel()

	topo, err := worktree.Discover(ctx, abs)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return render.Report{}, 2, errors.New("timeout exceeded while discovering worktrees")
		}
		return render.Report{}, 2, errors.New("worktree discovery failed")
	}

	rootDir := canonDir
	if topo.InGitRepo && topo.Active != nil && !topo.Active.Bare && !topo.Active.Prunable && topo.Active.CanonPath != "" {
		rootDir = topo.Active.CanonPath
	}
	root, err := safefs.OpenRoot(rootDir)
	if err != nil {
		return render.Report{}, 2, errors.New("cannot open repository root safely")
	}
	defer root.Close()

	r := &checkRunner{
		opts:     opts,
		root:     root,
		topo:     &topo,
		canonDir: canonDir,
		envOnly:  envOnly,
	}
	if err := r.run(ctx); err != nil {
		return render.Report{}, 2, err
	}

	exit := computeExitCode(r.findings, r.fatal, opts.strict, opts.requireFullCoverage)

	rep := render.Report{
		V:  1,
		OK: exit == 0,
		MS: time.Since(start).Milliseconds(),
		Env: &render.EnvMeta{
			Engine: r.engine,
			OS:     runtime.GOOS,
			Cov:    r.coverage,
		},
		F: r.findings,
	}
	if topo.InGitRepo {
		wt := &render.WorktreeMeta{
			Cur:    canonDir,
			Linked: topo.Active != nil && !topo.Active.IsMain,
		}
		if topo.Active != nil {
			wt.Cur = topo.Active.CanonPath
			wt.Br = topo.Active.Branch
		}
		if topo.Main != nil {
			wt.Main = topo.Main.CanonPath
		}
		rep.WT = wt
	}
	return rep, exit, nil
}
func computeExitCode(findings []correlate.Finding, fatal bool, strict, requireFullCoverage bool) int {
	if fatal {
		return 2
	}
	hasB := false
	hasW := false
	hasGap := false
	for _, f := range findings {
		switch f.ID {
		case "ENV_SYMLINK_ESCAPE":
			return 2
		case "COVERAGE_GAP":
			hasGap = true
		}
		switch f.S {
		case "B":
			hasB = true
		case "W":
			hasW = true
		}
	}
	if requireFullCoverage && hasGap {
		return 2
	}
	if hasB {
		return 1
	}
	if strict && hasW {
		return 1
	}
	return 0
}

type checkRunner struct {
	opts     checkOptions
	root     *safefs.Root
	topo     *worktree.Topology
	canonDir string
	envOnly  bool
	findings []correlate.Finding
	fatal    bool
	coverage string
	engine   string
}

func (r *checkRunner) run(ctx context.Context) error {
	envRel, envDisplay, escaped := resolveEnvFileRel(r.root, r.opts.envFile)
	var (
		worktreeEnv *envlex.LexResult
		localEnv    *envlex.LexResult
		syntaxErrs  []correlate.Finding
	)
	addSyntax := func(loc, msg string) {
		syntaxErrs = append(syntaxErrs, correlate.Finding{
			ID:  "ENV_SYNTAX_ERROR",
			S:   "W",
			Loc: loc,
			Msg: msg,
			Fix: "replace the path with a readable regular env/compose file inside the repository",
		})
	}

	if escaped {
		r.fatal = true
		syntaxErrs = append(syntaxErrs, correlate.Finding{
			ID:  "ENV_SYMLINK_ESCAPE",
			S:   "B",
			Loc: envDisplay,
			Msg: "env file path escapes repository root",
			Fix: "pass a repo-relative env file path that stays inside the repository",
		})
		envRel = ""
	} else {
		var fatal bool
		worktreeEnv, fatal = r.readEnv(r.root, envRel, &syntaxErrs)
		if fatal {
			r.fatal = true
		}
		if envRel != ".env.local" {
			localEnv, fatal = r.readEnv(r.root, ".env.local", &syntaxErrs)
			if fatal {
				r.fatal = true
			}
		}
	}

	linked := r.topo.InGitRepo && r.topo.Active != nil && !r.topo.Active.IsMain
	var mainEnv *envlex.LexResult
	if linked && envRel != "" && r.topo.Main != nil && !r.topo.Main.Bare && r.topo.Main.CanonPath != "" {
		if mainRoot, err := safefs.OpenRoot(r.topo.Main.CanonPath); err == nil {
			var mainPrimary, mainLocal *envlex.LexResult
			var fatal bool
			mainPrimary, fatal = r.readEnv(mainRoot, envRel, &syntaxErrs)
			if fatal {
				r.fatal = true
			}
			if envRel != ".env.local" {
				mainLocal, fatal = r.readEnv(mainRoot, ".env.local", &syntaxErrs)
				if fatal {
					r.fatal = true
				}
			}
			mainEnv = mergeLexResults(mainPrimary, mainLocal)
			_ = mainRoot.Close()
		}
	}

	var exampleEnv *envlex.LexResult
	if envRel != "" || strings.TrimSpace(r.opts.exampleFile) != "" {
		exampleEnv, _ = r.readExampleEnv(&syntaxErrs)
	}

	var code codescan.Result
	if !r.opts.noCodeScan {
		res, err := codescan.ScanDir(ctx, r.root, codescan.Options{
			IncludeTests: r.opts.includeTests,
		})
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				return errors.New("timeout exceeded while scanning code")
			}
			return errors.New("code scan failed")
		}
		if ctx.Err() != nil {
			return errors.New("timeout exceeded while scanning code")
		}
		code = res
	}

	model := compose.Model{}
	var noDocker, noPorts bool
	var dockerSnap dockerapi.Snapshot
	var portRes ports.Result
	var extraGaps []string
	var siblingNames map[string][]string
	activePath := r.canonDir
	if r.topo.Active != nil && r.topo.Active.CanonPath != "" {
		activePath = r.topo.Active.CanonPath
	}

	if r.envOnly {
		noDocker = true
		noPorts = true
	} else {
		noDocker = r.opts.noDocker
		noPorts = r.opts.noPorts
		hints := portHintsFrom(worktreeEnv, localEnv)
		loaded, err := compose.Load(ctx, r.root, compose.LoadOptions{
			Files:        []string(r.opts.files),
			Profiles:     []string(r.opts.profiles),
			PortHints:    hints,
			ShellPortEnv: shellPortEnv,
		})
		model = loaded
		if err != nil {
			if errors.Is(err, safefs.ErrSymlinkEscape) {
				r.fatal = true
				if strings.TrimSpace(model.SymlinkEscapePath) == "" {
					model.SymlinkEscapePath = errorPath(err, "compose.yaml")
				}
			} else if errors.Is(err, safefs.ErrNonRegularFile) {
				r.fatal = true
				addSyntax(errorPath(err, "compose.yaml"), "compose path is not a regular file (FIFO/directory/device rejected)")
			} else if errors.Is(err, safefs.ErrFileTooLarge) {
				r.fatal = true
				addSyntax(errorPath(err, "compose.yaml"), "compose file exceeds the 1 MiB safety cap")
			} else {
				r.fatal = true
				addSyntax(errorPath(err, "compose.yaml"), "compose file could not be parsed")
			}
		}

		if !model.HasCompose && !r.fatal && strings.TrimSpace(r.opts.dockerHost) == "" {
			noDocker = true
			noPorts = true
		}

		siblingNames = collectSiblingContainerNames(r.topo, activePath, r.opts.profiles)

		if !noDocker {
			dockerSnap, extraGaps = collectDocker(ctx, r.opts.dockerHost, extraGaps)
		}
		if !noPorts {
			var perr error
			portRes, perr = ports.Collect(ctx)
			if perr != nil {
				extraGaps = append(extraGaps, "host port probe unavailable")
				portRes = ports.Result{}
			}
		}
	}

	out := correlate.Correlate(correlate.Input{
		HostOS:                runtime.GOOS,
		ActiveDir:             activePath,
		Worktree:              *r.topo,
		WorktreeEnv:           worktreeEnv,
		LocalOverlay:          localEnv,
		MainEnv:               mainEnv,
		ExampleEnv:            exampleEnv,
		Code:                  code,
		NoCodeScan:            r.opts.noCodeScan,
		ShellKeys:             shellEnvKeyNames(),
		EnvSyntaxErrors:       syntaxErrs,
		Compose:               model,
		SiblingContainerNames: siblingNames,
		Docker:                dockerSnap,
		NoDocker:              noDocker,
		Ports:                 portRes,
		NoPorts:               noPorts,
		ExtraCoverageGaps:     extraGaps,
	})
	r.findings = out.Findings
	r.coverage = out.Coverage
	r.engine = out.Engine
	return nil
}

func (r *checkRunner) readEnv(root *safefs.Root, rel string, syntaxErrs *[]correlate.Finding) (*envlex.LexResult, bool) {
	if root == nil || rel == "" {
		return nil, false
	}
	lr, err := envlex.LexFile(root, filepath.FromSlash(rel))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false
		}
		if errors.Is(err, safefs.ErrSymlinkEscape) {
			*syntaxErrs = append(*syntaxErrs, correlate.Finding{
				ID:  "ENV_SYMLINK_ESCAPE",
				S:   "B",
				Loc: rel,
				Msg: "env path escapes repository root via symlink",
				Fix: "replace the symlink with a regular env file inside the repository",
			})
			return nil, true
		}
		if errors.Is(err, safefs.ErrNonRegularFile) {
			*syntaxErrs = append(*syntaxErrs, correlate.Finding{
				ID:  "ENV_SYNTAX_ERROR",
				S:   "W",
				Loc: rel,
				Msg: "env path is not a regular file (FIFO/directory/device rejected)",
				Fix: "replace the path with a regular env file",
			})
			return nil, true
		}
		if errors.Is(err, safefs.ErrFileTooLarge) {
			*syntaxErrs = append(*syntaxErrs, correlate.Finding{
				ID:  "ENV_SYNTAX_ERROR",
				S:   "W",
				Loc: rel,
				Msg: "env file exceeds the 1 MiB safety cap",
				Fix: "keep the env file small and free of embedded secrets dumps",
			})
			return nil, true
		}
		*syntaxErrs = append(*syntaxErrs, correlate.Finding{
			ID:  "ENV_SYNTAX_ERROR",
			S:   "W",
			Loc: rel,
			Msg: "env file could not be read safely",
			Fix: "ensure the env file is a readable regular file inside the repository",
		})
		return nil, true
	}
	out := lr
	return &out, false
}

// readExampleEnv discovers the documented env template in priority order,
// or reads an explicitly overridden --example-file path.
func (r *checkRunner) readExampleEnv(syntaxErrs *[]correlate.Finding) (*envlex.LexResult, bool) {
	if strings.TrimSpace(r.opts.exampleFile) != "" {
		rel, display, escaped := resolveRepoRel(r.root, r.opts.exampleFile)
		if escaped {
			r.fatal = true
			*syntaxErrs = append(*syntaxErrs, correlate.Finding{
				ID:  "ENV_SYMLINK_ESCAPE",
				S:   "B",
				Loc: display,
				Msg: "example env file path escapes repository root",
				Fix: "pass a repo-relative example env path that stays inside the repository",
			})
			return nil, true
		}
		lr, fatal := r.readEnv(r.root, rel, syntaxErrs)
		if fatal {
			r.fatal = true
			return nil, true
		}
		return lr, false
	}
	for _, rel := range []string{".env.example", ".env.template", ".env.sample"} {
		lr, fatal := r.readEnv(r.root, rel, syntaxErrs)
		if fatal {
			r.fatal = true
			return nil, true
		}
		if lr != nil {
			return lr, false
		}
	}
	return nil, false
}

func mergeLexResults(results ...*envlex.LexResult) *envlex.LexResult {
	merged := make(map[string]envlex.EnvEntry)
	slug := ""
	any := false
	for _, lr := range results {
		if lr == nil {
			continue
		}
		any = true
		if lr.ProjectSlug != "" {
			slug = lr.ProjectSlug
		}
		for _, e := range lr.Entries {
			if e.Key != "" {
				merged[e.Key] = e
			}
		}
		for k, e := range lr.ByKey {
			if k == "" {
				continue
			}
			if e.Key == "" {
				e.Key = k
			}
			merged[k] = e
		}
	}
	if !any {
		return nil
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := &envlex.LexResult{
		ByKey:       make(map[string]envlex.EnvEntry, len(merged)),
		ProjectSlug: slug,
	}
	for _, k := range keys {
		e := merged[k]
		out.Entries = append(out.Entries, e)
		out.ByKey[k] = e
	}
	return out
}

func resolveEnvFileRel(root *safefs.Root, raw string) (rel string, display string, escaped bool) {
	if raw == "" {
		return ".env", "", false
	}
	return resolveRepoRel(root, raw)
}

func resolveRepoRel(root *safefs.Root, raw string) (rel string, display string, escaped bool) {
	display = raw
	slashRaw := strings.ReplaceAll(raw, `\`, "/")

	rootDir := safefs.CanonPath(root.Dir())
	if filepath.IsAbs(filepath.FromSlash(slashRaw)) || looksLikeDrivePath(slashRaw) {
		if looksLikeDrivePath(slashRaw) && !filepath.IsAbs(filepath.FromSlash(slashRaw)) {
			return "", display, true
		}
		absTarget := safefs.CanonPath(filepath.FromSlash(slashRaw))
		relOS, err := filepath.Rel(rootDir, absTarget)
		if err != nil {
			return "", display, true
		}
		relSlash := filepath.ToSlash(relOS)
		if relSlash == ".." || strings.HasPrefix(relSlash, "../") || strings.HasPrefix(relSlash, "/") {
			return "", display, true
		}
		if relSlash == "." || relSlash == "" {
			return "", display, true
		}
		return relSlash, display, false
	}

	for _, seg := range strings.Split(slashRaw, "/") {
		if seg == ".." {
			return "", display, true
		}
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(slashRaw)))
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", display, true
	}
	if clean == "." || clean == "" {
		return "", display, true
	}
	return clean, display, false
}

func looksLikeDrivePath(p string) bool {
	return len(p) >= 3 &&
		((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
		p[1] == ':' && (p[2] == '/' || p[2] == '\\')
}

func shellEnvKeyNames() map[string]bool {
	keys := make(map[string]bool)
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		keys[kv[:i]] = true
	}
	return keys
}

func portHintsFrom(results ...*envlex.LexResult) map[string]uint16 {
	out := make(map[string]uint16)
	for _, lr := range results {
		if lr == nil {
			continue
		}
		for _, e := range lr.Entries {
			if e.Key != "" && e.PortHint != 0 {
				out[e.Key] = e.PortHint
			}
		}
		for k, e := range lr.ByKey {
			if k != "" && e.PortHint != 0 {
				out[k] = e.PortHint
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func shellPortEnv(key string) (uint16, bool) {
	if !envlex.IsPortKey(key) {
		return 0, false
	}
	raw, ok := os.LookupEnv(key)
	if !ok {
		return 0, false
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n == 0 {
		return 0, false
	}
	return uint16(n), true
}

func collectDocker(ctx context.Context, dockerHost string, extraGaps []string) (dockerapi.Snapshot, []string) {
	ep, err := dockerapi.DiscoverEndpoint(dockerapi.DiscoverOptions{
		DockerHostFlag:   dockerHost,
		EnvDockerHost:    os.Getenv("DOCKER_HOST"),
		EnvDockerContext: os.Getenv("DOCKER_CONTEXT"),
		XDGRuntimeDir:    os.Getenv("XDG_RUNTIME_DIR"),
		HostOS:           runtime.GOOS,
	})
	if err != nil {
		if errors.Is(err, dockerapi.ErrRemoteDockerHost) {
			extraGaps = append(extraGaps, "remote docker endpoint refused")
		}
		return dockerapi.Snapshot{}, extraGaps
	}
	client, err := dockerapi.NewClient(ep, 1500*time.Millisecond)
	if err != nil {
		if errors.Is(err, dockerapi.ErrRemoteDockerHost) {
			extraGaps = append(extraGaps, "remote docker endpoint refused")
		}
		return dockerapi.Snapshot{Endpoint: ep}, extraGaps
	}
	snap, err := client.Collect(ctx, nil, nil)
	if err != nil {
		snap = dockerapi.Snapshot{Endpoint: ep}
	}
	return snap, extraGaps
}

func collectSiblingContainerNames(topo *worktree.Topology, activePath string, profiles []string) map[string][]string {
	if topo == nil || !topo.InGitRepo {
		return nil
	}
	out := make(map[string][]string)
	hostOS := runtime.GOOS
	for _, w := range topo.All {
		if w.Bare || w.Prunable {
			continue
		}
		path := w.CanonPath
		if path == "" {
			path = w.Path
		}
		if path == "" {
			continue
		}
		if activePath != "" && safefs.PathsEqual(path, activePath, hostOS) {
			continue
		}
		root, err := safefs.OpenRoot(path)
		if err != nil {
			continue
		}
		model, err := compose.LoadStatic(root, compose.LoadOptions{Profiles: profiles})
		_ = root.Close()
		if err != nil || !model.HasCompose {
			continue
		}
		for _, svc := range model.Services {
			name := strings.TrimPrefix(strings.TrimSpace(svc.ContainerName), "/")
			if name == "" {
				continue
			}
			out[name] = append(out[name], path)
		}
	}
	if len(out) == 0 {
		return nil
	}
	for name := range out {
		sort.Strings(out[name])
	}
	return out
}

func errorPath(err error, fallback string) string {
	var pe *os.PathError
	if errors.As(err, &pe) && strings.TrimSpace(pe.Path) != "" {
		return pe.Path
	}
	return fallback
}

func writeSafeErr(prefix string, err error) {
	msg := "operation failed"
	if err != nil {
		msg = render.SanitizeText(err.Error())
	}
	if msg == "" || render.CheckTripwire([]byte(msg)) != nil {
		msg = "operation failed"
	}
	if prefix == "" {
		prefix = "topocheck"
	}
	fmt.Fprintln(os.Stderr, prefix+": "+msg)
}

func stdoutIsTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
