package codescan

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

type Ref struct {
	Key      string
	File     string
	Line     int
	Optional bool
	Lang     string
}

type Options struct {
	IncludeTests bool
	MaxFileBytes int64
	Workers      int
}

type Result struct {
	Refs          []Ref
	Keys          map[string]bool
	AllowedKeys   map[string]bool
	OptionalKeys  map[string]bool
	HasDynamicEnv bool
	FilesScanned  int
}

// ambientExact is the built-in allowlist of ambient OS, CI, and toolchain keys
// that should not be treated as application environment variables.
var ambientExact = map[string]bool{
	"PATH":        true,
	"HOME":        true,
	"USER":        true,
	"SHELL":       true,
	"PWD":         true,
	"TMPDIR":      true,
	"TERM":        true,
	"LANG":        true,
	"CI":          true,
	"NODE_ENV":    true,
	"TZ":          true,
	"PORT":        true,
	"DEBUG":       true,
	"PYTHONPATH":  true,
	"VIRTUAL_ENV": true,
	"CGO_ENABLED": true,
	"NO_COLOR":    true,

	// Go toolchain variables (exact matches only so app keys like
	// GOOGLE_API_KEY are never accidentally allowlisted).
	"GOOS":         true,
	"GOARCH":       true,
	"GOPATH":       true,
	"GOROOT":       true,
	"GOCACHE":      true,
	"GOMODCACHE":   true,
	"GOPROXY":      true,
	"GOPRIVATE":    true,
	"GONOPROXY":    true,
	"GONOSUMDB":    true,
	"GOSUMDB":      true,
	"GOFLAGS":      true,
	"GOENV":        true,
	"GOWORK":       true,
	"GOTOOLCHAIN":  true,
	"GO111MODULE":  true,
	"GOARM":        true,
	"GOAMD64":      true,
	"GOEXPERIMENT": true,
	"GODEBUG":      true,
	"GOMEMLIMIT":   true,
	"GOMAXPROCS":   true,
	"GOTRACEBACK":  true,
}

var ambientPrefixes = [...]string{
	"LC_",
	"GITHUB_",
	"DOCKER_",
	"COMPOSE_",
	"XDG_",
}

func IsAmbientAllowed(key string) bool {
	if key == "" {
		return false
	}
	if ambientExact[key] {
		return true
	}
	for _, p := range ambientPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	".next":        true,
	".venv":        true,
	"__pycache__":  true,
	".tools":       true,
	".claude":      true,
	".worktrees":   true,
	".cache":       true,
}

func IsSkippedDir(name string) bool {
	return skippedDirs[name]
}

func IsTestFile(relPath string) bool {
	p := strings.ReplaceAll(relPath, `\`, "/")
	parts := strings.Split(p, "/")
	for _, seg := range parts {
		if seg == "__tests__" || seg == "tests" {
			return true
		}
	}
	base := parts[len(parts)-1]
	lower := strings.ToLower(base)

	if strings.HasSuffix(lower, "_test.go") {
		return true
	}
	if strings.HasSuffix(lower, ".py") {
		if strings.HasPrefix(lower, "test_") || strings.HasSuffix(lower, "_test.py") {
			return true
		}
	}
	if isJSTSFileName(lower) {
		if strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec.") {
			return true
		}
	}
	return false
}

func isGoFileName(name string) bool {
	return strings.HasSuffix(name, ".go")
}

func isJSTSFileName(name string) bool {
	switch filepath.Ext(name) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		return true
	}
	return false
}

func isPythonFileName(name string) bool {
	return strings.HasSuffix(name, ".py")
}

func isCodeFileName(name string) bool {
	return isGoFileName(name) || isJSTSFileName(name) || isPythonFileName(name)
}

func langForFile(name string) string {
	switch filepath.Ext(name) {
	case ".go":
		return "go"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "js"
	case ".ts", ".tsx", ".mts", ".cts":
		return "ts"
	case ".py":
		return "py"
	}
	return ""
}

func ScanDir(ctx context.Context, root *safefs.Root, opts Options) (Result, error) {
	if root == nil {
		return Result{}, errors.New("codescan: nil root")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = safefs.MaxFileBytes
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
		if opts.Workers > 8 {
			opts.Workers = 8
		}
		if opts.Workers < 1 {
			opts.Workers = 1
		}
	}

	res := Result{
		Keys:         make(map[string]bool),
		AllowedKeys:  make(map[string]bool),
		OptionalKeys: make(map[string]bool),
	}

	jobs := make(chan string)
	outcomes := make(chan scanOutcome)

	var workers sync.WaitGroup
	for i := 0; i < opts.Workers; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for rel := range jobs {
				if ctx.Err() != nil {
					continue
				}
				outcomes <- scanOne(root, rel, opts)
			}
		}()
	}

	go func() {
		workers.Wait()
		close(outcomes)
	}()

	walkErrCh := make(chan error, 1)
	go func() {
		walkErrCh <- walkFiles(ctx, root.Dir(), opts.IncludeTests, jobs)
		close(jobs)
	}()

	for o := range outcomes {
		if !o.scanned {
			continue
		}
		res.FilesScanned++
		res.HasDynamicEnv = res.HasDynamicEnv || o.dynamic
		for _, r := range o.refs {
			if r.Key == "" {
				continue
			}
			if r.Lang == "" {
				r.Lang = o.lang
			}
			res.Refs = append(res.Refs, r)
			if IsAmbientAllowed(r.Key) {
				res.AllowedKeys[r.Key] = true
			} else {
				res.Keys[r.Key] = true
			}
			if prev, ok := res.OptionalKeys[r.Key]; ok {
				if !r.Optional {
					res.OptionalKeys[r.Key] = false
				}
				_ = prev
			} else {
				res.OptionalKeys[r.Key] = r.Optional
			}
		}
	}

	walkErr := <-walkErrCh
	if walkErr != nil {
		return Result{}, walkErr
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	for k, optional := range res.OptionalKeys {
		if !optional {
			delete(res.OptionalKeys, k)
		}
	}

	sort.SliceStable(res.Refs, func(i, j int) bool {
		a, b := res.Refs[i], res.Refs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return !a.Optional && b.Optional
	})

	return res, nil
}

type scanOutcome struct {
	refs    []Ref
	dynamic bool
	scanned bool
	lang    string
}

func scanOne(root *safefs.Root, rel string, opts Options) scanOutcome {
	lang := langForFile(rel)
	if lang == "" {
		return scanOutcome{}
	}
	data, err := root.ReadFileLimited(filepath.FromSlash(rel), opts.MaxFileBytes)
	if err != nil {
		return scanOutcome{}
	}
	defer clear(data)

	var (
		refs    []Ref
		dynamic bool
	)
	switch lang {
	case "go":
		var scanErr error
		refs, dynamic, scanErr = ScanGo(rel, data)
		if scanErr != nil {
			return scanOutcome{}
		}
	case "js", "ts":
		refs, dynamic = ScanJSTS(rel, data)
	case "py":
		refs, dynamic = ScanPython(rel, data)
	default:
		return scanOutcome{}
	}

	for i := range refs {
		refs[i].File = rel
		if refs[i].Lang == "" {
			refs[i].Lang = lang
		}
	}
	return scanOutcome{refs: refs, dynamic: dynamic, scanned: true, lang: lang}
}

func walkFiles(ctx context.Context, dir string, includeTests bool, jobs chan<- string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if full == dir {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if IsSkippedDir(name) {
				return filepath.SkipDir
			}
			if !includeTests && (name == "__tests__" || name == "tests") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !isCodeFileName(name) {
			return nil
		}
		rel, err := filepath.Rel(dir, full)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !includeTests && IsTestFile(rel) {
			return nil
		}
		select {
		case jobs <- rel:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
}
