package worktree

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

type Worktree struct {
	Path           string
	CanonPath      string
	HEAD           string
	Branch         string
	Bare           bool
	Detached       bool
	Locked         bool
	LockedReason   string
	Prunable       bool
	PrunableReason string
	IsMain         bool
	ProjectName    string
}

type Topology struct {
	InGitRepo         bool
	Active            *Worktree
	Main              *Worktree
	All               []Worktree
	WorktreeInclude   []string
	ProjectCollisions []string
}

const gitTimeout = 2 * time.Second

func ParsePorcelainZ(data []byte) ([]Worktree, error) {
	var out []Worktree
	var cur *Worktree

	flush := func() error {
		if cur == nil {
			return nil
		}
		if err := finalizeWorktree(cur, &out); err != nil {
			return err
		}
		cur = nil
		return nil
	}

	for i := 0; i < len(data); {
		j := bytes.IndexByte(data[i:], 0)
		if j < 0 {
			rec := data[i:]
			if len(rec) > 0 {
				if cur == nil {
					cur = &Worktree{}
				}
				if err := applyPorcelainRecord(cur, string(rec)); err != nil {
					return nil, err
				}
			}
			break
		}
		rec := data[i : i+j]
		i += j + 1
		if len(rec) == 0 {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if cur == nil {
			cur = &Worktree{}
		}
		if err := applyPorcelainRecord(cur, string(rec)); err != nil {
			return nil, err
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func ParsePorcelain(data []byte) ([]Worktree, error) {
	var out []Worktree
	var cur *Worktree

	flush := func() error {
		if cur == nil {
			return nil
		}
		if err := finalizeWorktree(cur, &out); err != nil {
			return err
		}
		cur = nil
		return nil
	}

	lines := bytes.Split(data, []byte{'\n'})
	for _, raw := range lines {
		line := string(raw)
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if cur == nil {
			cur = &Worktree{}
		}
		if err := applyPorcelainRecord(cur, line); err != nil {
			return nil, err
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func applyPorcelainRecord(w *Worktree, rec string) error {
	switch {
	case strings.HasPrefix(rec, "worktree "):
		w.Path = rec[len("worktree "):]
	case strings.HasPrefix(rec, "HEAD "):
		w.HEAD = rec[len("HEAD "):]
	case strings.HasPrefix(rec, "branch "):
		b := rec[len("branch "):]
		w.Branch = strings.TrimPrefix(b, "refs/heads/")
	case rec == "bare":
		w.Bare = true
	case rec == "detached":
		w.Detached = true
	case rec == "locked":
		w.Locked = true
	case strings.HasPrefix(rec, "locked "):
		w.Locked = true
		w.LockedReason = rec[len("locked "):]
	case rec == "prunable":
		w.Prunable = true
	case strings.HasPrefix(rec, "prunable "):
		w.Prunable = true
		w.PrunableReason = rec[len("prunable "):]
	default:
		return fmt.Errorf("worktree: invalid porcelain record %q", rec)
	}
	return nil
}

func finalizeWorktree(w *Worktree, out *[]Worktree) error {
	if w.Path == "" {
		return errors.New("worktree: porcelain stanza missing worktree path")
	}
	w.CanonPath = safefs.CanonPath(w.Path)
	w.IsMain = len(*out) == 0
	*out = append(*out, *w)
	return nil
}

func NormalizeProjectName(raw string) string {
	s := strings.ToLower(raw)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	i := 0
	for i < len(out) {
		c := out[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			break
		}
		i++
	}
	return out[i:]
}

func ResolveProjectName(cliProject, envProject, composeName, composeDir string) string {
	switch {
	case strings.TrimSpace(cliProject) != "":
		return NormalizeProjectName(cliProject)
	case strings.TrimSpace(envProject) != "":
		return NormalizeProjectName(envProject)
	case strings.TrimSpace(composeName) != "":
		return NormalizeProjectName(composeName)
	case strings.TrimSpace(composeDir) != "":
		return NormalizeProjectName(filepath.Base(filepath.Clean(composeDir)))
	default:
		return ""
	}
}

func ReadWorktreeInclude(root *safefs.Root) ([]string, error) {
	if root == nil {
		return nil, nil
	}
	data, err := root.ReadFileLimited(".worktreeinclude", safefs.MaxFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer clear(data)

	out := make([]string, 0)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

func Discover(ctx context.Context, dir string) (Topology, error) {
	if dir == "" {
		dir = "."
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	canonDir := safefs.CanonPath(dir)

	timeoutCtx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()

	out, stderr, err := runGitWorktreeList(timeoutCtx, canonDir, true)
	var wts []Worktree
	if err == nil {
		var parseErr error
		wts, parseErr = ParsePorcelainZ(out)
		if parseErr != nil {
			return Topology{}, parseErr
		}
	} else {
		if timeoutCtx.Err() != nil {
			return Topology{}, timeoutCtx.Err()
		}
		out2, stderr2, err2 := runGitWorktreeList(timeoutCtx, canonDir, false)
		if err2 == nil {
			var parseErr error
			wts, parseErr = ParsePorcelain(out2)
			if parseErr != nil {
				return Topology{}, parseErr
			}
		} else {
			if timeoutCtx.Err() != nil {
				return Topology{}, timeoutCtx.Err()
			}
			if isNotGitRepo(stderr, stderr2) {
				return Topology{InGitRepo: false}, nil
			}
			msg := strings.TrimSpace(string(stderr2))
			if msg == "" {
				msg = strings.TrimSpace(string(stderr))
			}
			return Topology{}, fmt.Errorf("git worktree list: %w: %s", err2, msg)
		}
	}

	if len(wts) == 0 {
		return Topology{InGitRepo: false}, nil
	}

	topo := Topology{
		InGitRepo: true,
		All:       wts,
	}
	topo.Main = &topo.All[0]

	activeIdx := -1
	activeLen := -1
	for i := range topo.All {
		w := &topo.All[i]
		if pathWithin(canonDir, w.CanonPath) && len(w.CanonPath) > activeLen {
			activeIdx = i
			activeLen = len(w.CanonPath)
		}
	}
	if activeIdx >= 0 {
		topo.Active = &topo.All[activeIdx]
	}

	counts := make(map[string]int)
	for i := range topo.All {
		w := &topo.All[i]
		if w.Bare || w.Prunable {
			continue
		}
		root, err := safefs.OpenRoot(w.CanonPath)
		if err != nil {
			continue
		}
		envProject := ""
		if lex, lexErr := envlex.LexFile(root, ".env"); lexErr == nil {
			envProject = lex.ProjectSlug
		}
		composeName := readComposeProjectName(root)
		_ = root.Close()

		w.ProjectName = ResolveProjectName("", envProject, composeName, w.CanonPath)
		if w.ProjectName != "" {
			counts[w.ProjectName]++
		}
	}

	for name, n := range counts {
		if n >= 2 {
			topo.ProjectCollisions = append(topo.ProjectCollisions, name)
		}
	}
	sort.Strings(topo.ProjectCollisions)

	if inc := readIncludeFor(&topo, topo.Active); inc != nil {
		topo.WorktreeInclude = inc
	} else if topo.Main != nil && (topo.Active == nil || topo.Active.CanonPath != topo.Main.CanonPath) {
		if inc := readIncludeFor(&topo, topo.Main); inc != nil {
			topo.WorktreeInclude = inc
		}
	}

	return topo, nil
}

func readIncludeFor(topo *Topology, w *Worktree) []string {
	if w == nil || w.Bare || w.Prunable {
		return nil
	}
	root, err := safefs.OpenRoot(w.CanonPath)
	if err != nil {
		return nil
	}
	defer root.Close()
	inc, err := ReadWorktreeInclude(root)
	if err != nil {
		return nil
	}
	return inc
}

func runGitWorktreeList(ctx context.Context, dir string, nul bool) ([]byte, []byte, error) {
	args := []string{"worktree", "list", "--porcelain"}
	if nul {
		args = append(args, "-z")
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = withOptionalLocksDisabled(os.Environ())

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func withOptionalLocksDisabled(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_OPTIONAL_LOCKS=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "GIT_OPTIONAL_LOCKS=0")
}

func isNotGitRepo(stderrs ...[]byte) bool {
	for _, b := range stderrs {
		s := strings.ToLower(string(b))
		if strings.Contains(s, "not a git repository") {
			return true
		}
	}
	return false
}

func pathWithin(dir, root string) bool {
	if dir == "" || root == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		dir = strings.ToLower(dir)
		root = strings.ToLower(root)
	}
	if dir == root {
		return true
	}
	sep := string(filepath.Separator)
	if strings.HasSuffix(root, sep) {
		return strings.HasPrefix(dir, root)
	}
	return strings.HasPrefix(dir, root+sep)
}

func readComposeProjectName(root *safefs.Root) string {
	candidates := []string{
		"compose.yaml",
		"compose.yml",
		"docker-compose.yaml",
		"docker-compose.yml",
	}
	for _, rel := range candidates {
		data, err := root.ReadFileLimited(rel, safefs.MaxFileBytes)
		if err != nil {
			continue
		}
		name := parseComposeTopLevelName(data)
		clear(data)
		if name != "" {
			return name
		}
	}
	return ""
}

func parseComposeTopLevelName(data []byte) string {
	lines := strings.Split(string(data), "\n")
	for idx, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		if idx == 0 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		if key != "name" {
			continue
		}
		val := parseYAMLScalar(line[colon+1:])
		if val != "" {
			return val
		}
	}
	return ""
}

func parseYAMLScalar(raw string) string {
	raw = stripYAMLComment(raw)
	val := strings.TrimSpace(raw)
	if len(val) >= 2 {
		if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
			val = val[1 : len(val)-1]
		}
	}
	return strings.TrimSpace(val)
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}
