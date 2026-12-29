package safefs_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/safefs"
)

func TestCanonHostPath_CrossOS(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		hostOS    string
		wantCanon string
		wantDist  string
	}{
		{
			name:      "macOS host_mnt stripped",
			raw:       "/host_mnt/Users/Dev/repo",
			hostOS:    "darwin",
			wantCanon: "/Users/Dev/repo",
		},
		{
			name:      "macOS private var normalized",
			raw:       "/host_mnt/private/var/folders/xx/repo",
			hostOS:    "darwin",
			wantCanon: "/var/folders/xx/repo",
		},
		{
			name:      "macOS native Engine 29.6 path",
			raw:       "/Users/Dev/repo/",
			hostOS:    "darwin",
			wantCanon: "/Users/Dev/repo",
		},
		{
			name:      "WSL2 Docker Desktop Windows drive path",
			raw:       "/run/desktop/mnt/host/c/Users/Dev/repo",
			hostOS:    "windows",
			wantCanon: "c:/Users/Dev/repo",
		},
		{
			name:      "WSL2 mnt drive path",
			raw:       "/mnt/d/Work/topocheck",
			hostOS:    "windows",
			wantCanon: "d:/Work/topocheck",
		},
		{
			name:      "Windows backslash drive path",
			raw:       `C:\Users\Dev\repo`,
			hostOS:    "windows",
			wantCanon: "c:/Users/Dev/repo",
		},
		{
			name:      "WSL2 UNC wsl.localhost path",
			raw:       `\\wsl.localhost\Ubuntu\home\dev\repo`,
			hostOS:    "windows",
			wantCanon: "/home/dev/repo",
			wantDist:  "ubuntu",
		},
		{
			name:      "WSL2 UNC legacy wsl$ path",
			raw:       `\\wsl$\Ubuntu-24.04\home\dev\repo`,
			hostOS:    "windows",
			wantCanon: "/home/dev/repo",
			wantDist:  "ubuntu-24.04",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, dist, _ := safefs.CanonHostPath(tc.raw, tc.hostOS)
			if got != tc.wantCanon {
				t.Fatalf("CanonHostPath(%q, %q) canon = %q, want %q", tc.raw, tc.hostOS, got, tc.wantCanon)
			}
			if dist != tc.wantDist {
				t.Fatalf("CanonHostPath(%q, %q) distro = %q, want %q", tc.raw, tc.hostOS, dist, tc.wantDist)
			}
		})
	}
}

func TestPathsEqual_CrossOS(t *testing.T) {
	if !safefs.PathsEqual("/host_mnt/Users/Dev/Repo", "/Users/dev/repo", "darwin") {
		t.Fatal("expected macOS /host_mnt and APFS case-folded paths to match")
	}
	if !safefs.PathsEqual("/run/desktop/mnt/host/c/Users/Dev/Repo", `C:\Users\dev\repo`, "windows") {
		t.Fatal("expected WSL2 /run/desktop/mnt/host/c and Windows C:\\ paths to match")
	}
	if !safefs.PathsEqual(`\\wsl.localhost\Ubuntu\home\dev\repo`, "/home/dev/repo", "linux") {
		t.Fatal("expected WSL2 UNC and inner Linux path to match")
	}
	if safefs.PathsEqual(`\\wsl.localhost\Ubuntu\home\dev\repo`, `\\wsl.localhost\Debian\home\dev\repo`, "windows") {
		t.Fatal("distinct WSL distros must not match")
	}
	if safefs.PathsEqual("/home/Dev/repo", "/home/dev/repo", "linux") {
		t.Fatal("Linux paths must remain case-sensitive")
	}
}

func TestCanonPath_SymlinkResolution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink privileges vary on Windows")
	}
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	linkDir := filepath.Join(base, "link")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if safefs.CanonPath(linkDir) != safefs.CanonPath(realDir) {
		t.Fatalf("CanonPath(%q)=%q != CanonPath(%q)=%q", linkDir, safefs.CanonPath(linkDir), realDir, safefs.CanonPath(realDir))
	}
}
