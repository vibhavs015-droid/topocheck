package safefs

import (
	"path"
	"path/filepath"
	"strings"
)

// CanonPath returns a cleaned path with symlinks resolved. When the leaf does
// not exist yet, the deepest existing ancestor prefix is resolved and the
// remaining components are appended unchanged.
func CanonPath(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return resolved
	}

	prefix := clean
	var suffix []string
	for {
		parent := filepath.Dir(prefix)
		if parent == prefix {
			break
		}
		suffix = append([]string{filepath.Base(prefix)}, suffix...)
		prefix = parent
		if resolved, err := filepath.EvalSymlinks(prefix); err == nil {
			parts := make([]string, 0, len(suffix)+1)
			parts = append(parts, resolved)
			parts = append(parts, suffix...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return clean
}

// CanonHostPath canonicalizes a path expressed from the perspective of
// hostOS. It understands WSL UNC paths, WSL/drive mount prefixes, macOS
// /host_mnt translations plus /private/* unification, and Windows drive paths.
func CanonHostPath(raw string, hostOS string) (canon string, distro string, uncertain bool) {
	if raw == "" {
		return "", "", false
	}

	if c, d, ok := normalizeWSLUNC(raw); ok {
		return c, d, false
	}

	osName := strings.ToLower(strings.TrimSpace(hostOS))
	s := raw

	if osName == "darwin" {
		s = path.Clean(s)
		if s == "/host_mnt" {
			s = "/"
		} else if strings.HasPrefix(s, "/host_mnt/") {
			s = path.Clean(s[len("/host_mnt"):])
		}
		s = unifyDarwinPrivate(s)
	}

	if c, ok := normalizeMountDrive(s); ok {
		return c, "", false
	}
	if c, ok := normalizeWindowsDrive(s); ok {
		return c, "", false
	}

	return path.Clean(s), "", false
}

// PathsEqual reports whether two host paths refer to the same location for the
// given host OS. Windows and macOS comparisons are case-insensitive; Linux is
// case-sensitive. Distinct WSL distributions never compare equal.
func PathsEqual(a, b, hostOS string) bool {
	ca, da, _ := CanonHostPath(a, hostOS)
	cb, db, _ := CanonHostPath(b, hostOS)
	if da != "" && db != "" && da != db {
		return false
	}
	if ca == cb {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(hostOS)) {
	case "darwin", "windows":
		return strings.EqualFold(ca, cb)
	default:
		return false
	}
}

func normalizeWSLUNC(raw string) (canon string, distro string, ok bool) {
	s := strings.ReplaceAll(raw, `\`, "/")
	lower := strings.ToLower(s)

	var rest string
	switch {
	case strings.HasPrefix(lower, "//wsl.localhost/"):
		rest = s[len("//wsl.localhost/"):]
	case strings.HasPrefix(lower, "//wsl$/"):
		rest = s[len("//wsl$/"):]
	default:
		return "", "", false
	}

	distroPart, pathPart, _ := strings.Cut(rest, "/")
	distro = strings.ToLower(distroPart)
	if pathPart == "" {
		return "/", distro, true
	}
	return path.Clean("/" + pathPart), distro, true
}

func unifyDarwinPrivate(s string) string {
	mappings := []struct {
		from string
		to   string
	}{
		{"/private/var", "/var"},
		{"/private/tmp", "/tmp"},
		{"/private/etc", "/etc"},
	}
	for _, m := range mappings {
		if s == m.from {
			return m.to
		}
		if strings.HasPrefix(s, m.from+"/") {
			return m.to + s[len(m.from):]
		}
	}
	return s
}

func normalizeMountDrive(raw string) (string, bool) {
	prefixes := []string{
		"/run/desktop/mnt/host/",
		"/host_mnt/",
		"/mnt/",
	}
	for _, prefix := range prefixes {
		if !strings.HasPrefix(raw, prefix) {
			continue
		}
		rest := raw[len(prefix):]
		if len(rest) == 0 || !isASCIILetter(rest[0]) {
			continue
		}
		if len(rest) > 1 && rest[1] != '/' {
			continue
		}
		drive := strings.ToLower(rest[:1])
		tail := rest[1:]
		if tail == "" {
			tail = "/"
		}
		return drive + ":" + path.Clean(tail), true
	}
	return "", false
}

func normalizeWindowsDrive(raw string) (string, bool) {
	if len(raw) < 3 || !isASCIILetter(raw[0]) || raw[1] != ':' {
		return "", false
	}
	if raw[2] != '\\' && raw[2] != '/' {
		return "", false
	}
	drive := strings.ToLower(raw[:1])
	tail := strings.ReplaceAll(raw[2:], `\`, "/")
	return drive + ":" + path.Clean(tail), true
}

func isASCIILetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}
