package safefs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const MaxFileBytes int64 = 1 << 20

var (
	ErrSymlinkEscape  = errors.New("symlink escapes repository root")
	ErrNonRegularFile = errors.New("path is not a regular file")
	ErrFileTooLarge   = errors.New("file exceeds 1 MiB safety cap")
)

type Root struct {
	root *os.Root
	dir  string
}

// OpenRoot opens dir as a confined filesystem root and records its canonical path.
func OpenRoot(dir string) (*Root, error) {
	if dir == "" {
		return nil, errors.New("safefs: empty root directory")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if canon, err := filepath.EvalSymlinks(abs); err == nil {
		abs = canon
	}
	r, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	return &Root{root: r, dir: abs}, nil
}

func (r *Root) Close() error {
	if r == nil || r.root == nil {
		return nil
	}
	return r.root.Close()
}

func (r *Root) Dir() string {
	if r == nil {
		return ""
	}
	return r.dir
}

// validateRel rejects absolute paths and any parent-directory traversal without
// consulting the filesystem. It preserves whether the original path ended in a
// separator so callers can enforce POSIX trailing-slash semantics explicitly.
func validateRel(rel string) (clean string, trailingSlash bool, err error) {
	if rel == "" {
		return "", false, fmtSymlinkEscape(rel)
	}
	if strings.IndexByte(rel, 0) >= 0 {
		return "", false, fmtSymlinkEscape(rel)
	}
	if filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", false, fmtSymlinkEscape(rel)
	}
	// Reject Windows-style absolute/UNC paths even when running on Unix.
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) || looksLikeDrivePath(rel) {
		return "", false, fmtSymlinkEscape(rel)
	}
	trailingSlash = strings.HasSuffix(rel, "/") || strings.HasSuffix(rel, `\`)
	// Check raw components so "a/../b" is rejected rather than cleaned away.
	for _, seg := range splitPathComponents(rel) {
		if seg == ".." {
			return "", false, fmtSymlinkEscape(rel)
		}
	}
	clean = filepath.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", false, fmtSymlinkEscape(rel)
	}
	return clean, trailingSlash, nil
}

func splitPathComponents(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
}

func looksLikeDrivePath(p string) bool {
	return len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '/' || p[2] == '\\')
}

func fmtSymlinkEscape(rel string) error {
	if rel == "" {
		return ErrSymlinkEscape
	}
	return &os.PathError{Op: "open", Path: rel, Err: ErrSymlinkEscape}
}

func fmtNonRegular(rel string) error {
	return &os.PathError{Op: "open", Path: rel, Err: ErrNonRegularFile}
}

// mapRootErr normalizes errors coming from *os.Root. Go's os.Root reports
// containment violations with an internal "path escapes from parent" error;
// surface those as ErrSymlinkEscape while preserving os.ErrNotExist for
// genuinely missing in-root paths.
func mapRootErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrSymlinkEscape) || errors.Is(err, ErrNonRegularFile) || errors.Is(err, ErrFileTooLarge) || errors.Is(err, os.ErrNotExist) {
		return err
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "escapes") || strings.Contains(msg, "outside root") || strings.Contains(msg, "too many links") {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return &os.PathError{Op: pe.Op, Path: pe.Path, Err: ErrSymlinkEscape}
		}
		return fmt.Errorf("%w", ErrSymlinkEscape)
	}
	return err
}

// StatRegular stats rel inside the confined root and requires a regular file.
func (r *Root) StatRegular(rel string) (os.FileInfo, error) {
	if r == nil || r.root == nil {
		return nil, os.ErrClosed
	}
	clean, trailing, err := validateRel(rel)
	if err != nil {
		return nil, err
	}
	fi, err := r.root.Stat(clean)
	if err != nil {
		return nil, mapRootErr(err)
	}
	if fi == nil || !fi.Mode().IsRegular() || trailing {
		return nil, fmtNonRegular(rel)
	}
	return fi, nil
}

// OpenRegular validates containment and regular-file type before opening, then
// re-checks the opened descriptor to close TOCTOU gaps. On Unix the open uses
// O_NONBLOCK so a FIFO can never block the process while being rejected.
func (r *Root) OpenRegular(rel string) (*os.File, error) {
	if r == nil || r.root == nil {
		return nil, os.ErrClosed
	}
	if _, err := r.StatRegular(rel); err != nil {
		return nil, err
	}
	clean, _, err := validateRel(rel)
	if err != nil {
		return nil, err
	}
	f, err := r.root.OpenFile(clean, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return nil, mapRootErr(err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if fi == nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmtNonRegular(rel)
	}
	return f, nil
}

// ReadFileLimited reads at most maxBytes from a regular in-root file.
func (r *Root) ReadFileLimited(rel string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, ErrFileTooLarge
	}
	f, err := r.OpenRegular(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, ErrFileTooLarge
	}
	return data, nil
}
