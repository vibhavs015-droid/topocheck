package correlate_test

import (
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/compose"
	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/dockerapi"
	"github.com/vibhavs015-droid/topocheck/internal/envlex"
	"github.com/vibhavs015-droid/topocheck/internal/ports"
	"github.com/vibhavs015-droid/topocheck/internal/worktree"
)

func findID(fs []correlate.Finding, id string) (correlate.Finding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return correlate.Finding{}, false
}

// Fixtures 33, 38, 41, 46, 47, 48, 49: 4-surface join, OWNED_BY_SELF, cross-OS mounts, dual-stack, rootless
func TestCorrelate_MultiSurfaceAndSelfOwned_Fixtures33_38_41_46_47_48_49(t *testing.T) {
	envFileLex, _ := envlex.LexReader(strings.NewReader("REDIS_URL=redis://localhost:6379\n"))
	wtEnv, _ := envlex.LexReader(strings.NewReader("PORT=8080\n"))

	in := correlate.Input{
		HostOS:    "darwin",
		ActiveDir: "/Users/dev/repo/.claude/worktrees/fix-auth",
		Worktree: worktree.Topology{
			InGitRepo: true,
			Main:      &worktree.Worktree{CanonPath: "/Users/dev/repo", IsMain: true, ProjectName: "myapp"},
			Active:    &worktree.Worktree{CanonPath: "/Users/dev/repo/.claude/worktrees/fix-auth", Branch: "fix-auth", IsMain: false, ProjectName: "myapp"},
			All: []worktree.Worktree{
				{CanonPath: "/Users/dev/repo", IsMain: true, ProjectName: "myapp"},
				{CanonPath: "/Users/dev/repo/.claude/worktrees/fix-auth", Branch: "fix-auth", IsMain: false, ProjectName: "myapp"},
			},
			ProjectCollisions: []string{"myapp"},
		},
		WorktreeEnv: &wtEnv,
		Compose: compose.Model{
			HasCompose:   true,
			ProjectName:  "myapp",
			UsedFallback: true,
			SurfaceAVars: []compose.VarRef{{Name: "REDIS_URL"}},
			Services: map[string]compose.ServiceSpec{
				"api": {
					Name: "api",
					EnvFiles: []compose.EnvFileSpec{
						{Path: "service.env", Required: true, Lex: &envFileLex},
						{Path: "missing.env", Required: true, Missing: true},
					},
					Ports: []compose.PortSpec{
						{Service: "api", HostIP: "0.0.0.0", PublishedStart: 8080, PublishedEnd: 8080, Target: 8080, Protocol: "tcp"},
					},
				},
				"db": {
					Name:          "db",
					ContainerName: "shared-db",
					Ports: []compose.PortSpec{
						{Service: "db", HostIP: "0.0.0.0", PublishedStart: 5432, PublishedEnd: 5432, Target: 5432, Protocol: "tcp"},
					},
				},
				"web": {
					Name: "web",
					Ports: []compose.PortSpec{
						{Service: "web", HostIP: "0.0.0.0", PublishedStart: 443, PublishedEnd: 443, Target: 443, Protocol: "tcp"},
					},
				},
			},
		},
		SiblingContainerNames: map[string][]string{"shared-db": {"/Users/dev/repo"}},
		Docker: dockerapi.Snapshot{
			Available: true,
			Info:      dockerapi.EngineInfo{IsDesktopVM: true, IsRootless: true, EngineLabel: "docker-desktop"},
			Containers: []dockerapi.Container{
				// Fixture 41: mounts main instead of active worktree
				{
					ID:         "c1",
					Name:       "myapp-api-1",
					Project:    "myapp",
					Service:    "api",
					WorkingDir: "/host_mnt/Users/dev/repo",
					Mounts:     []dockerapi.ContainerMount{{Type: "bind", Source: "/host_mnt/Users/dev/repo", Destination: "/app"}},
					Ports:      []dockerapi.ContainerPort{{IP: "0.0.0.0", PublicPort: 8080, PrivatePort: 8080, Type: "tcp"}},
				},
				// Fixture 47 + 38: other project holding port 5432 and container_name shared-db
				{
					ID:         "c2",
					Name:       "shared-db",
					Project:    "otherproj",
					Service:    "db",
					WorkingDir: "/host_mnt/Users/dev/repo",
					Ports:      []dockerapi.ContainerPort{{IP: "0.0.0.0", PublicPort: 5432, PrivatePort: 5432, Type: "tcp"}},
				},
			},
		},
		Ports: ports.Result{
			DesktopVMScope: true,
			ScopeNote:      "root listeners hidden to unprivileged lsof",
			Listeners: []ports.Listener{
				{IP: "::1", Port: 443, Family: 6, PID: 999, Process: "caddy"},
			},
		},
	}

	out := correlate.Correlate(in)
	for _, wantID := range []string{
		"BIND_MOUNT_WORKTREE_MISMATCH",
		"COMPOSE_ENV_FILE_MISSING",
		"PORT_COLLISION",
		"CONTAINER_NAME_COLLISION",
		"COMPOSE_PROJECT_COLLISION",
		"COMPOSE_ENV_VS_ENVFILE_GAP",
		"PORT_DUAL_STACK_UNCERTAIN",
		"COMPOSE_STATIC_FALLBACK",
		"DESKTOP_VM_SCOPE",
		"COVERAGE_GAP",
	} {
		if _, ok := findID(out.Findings, wantID); !ok {
			t.Fatalf("missing expected finding %s in %+v", wantID, out.Findings)
		}
	}

	// Verify deterministic severity order: all B before W before I
	rank := map[string]int{"B": 0, "W": 1, "I": 2}
	for i := 1; i < len(out.Findings); i++ {
		if rank[out.Findings[i].S] < rank[out.Findings[i-1].S] {
			t.Fatalf("findings not sorted by severity: %+v", out.Findings)
		}
	}
}

// Fixtures 42, 43, 44, 46: Cross-OS benign matches (macOS /host_mnt & native, WSL2) and OWNED_BY_SELF -> 0 blockers
func TestCorrelate_CrossOSBenignAndSelfOwned_Fixtures42_43_44_46(t *testing.T) {
	cases := []struct {
		name      string
		hostOS    string
		activeDir string
		mountSrc  string
	}{
		{"macOS host_mnt + private/var (Fixture 42)", "darwin", "/var/folders/dev/repo", "/host_mnt/private/var/folders/dev/repo"},
		{"macOS Engine 29.6 native (Fixture 43)", "darwin", "/Users/Dev/Repo", "/Users/dev/repo"},
		{"WSL2 host mount (Fixture 44)", "windows", `C:\Users\Dev\repo`, "/run/desktop/mnt/host/c/Users/Dev/repo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := correlate.Correlate(correlate.Input{
				HostOS:    tc.hostOS,
				ActiveDir: tc.activeDir,
				Worktree: worktree.Topology{
					InGitRepo: true,
					Main:      &worktree.Worktree{CanonPath: tc.activeDir, IsMain: true, ProjectName: "app"},
					Active:    &worktree.Worktree{CanonPath: tc.activeDir, IsMain: true, ProjectName: "app"},
				},
				Compose: compose.Model{
					HasCompose:  true,
					ProjectName: "app",
					Services: map[string]compose.ServiceSpec{
						"api": {
							Name: "api",
							Ports: []compose.PortSpec{
								{Service: "api", HostIP: "0.0.0.0", PublishedStart: 8080, PublishedEnd: 8080, Target: 8080, Protocol: "tcp"},
							},
						},
					},
				},
				Docker: dockerapi.Snapshot{
					Available: true,
					Containers: []dockerapi.Container{
						{
							ID:         "self1",
							Name:       "app-api-1",
							Project:    "app",
							Service:    "api",
							WorkingDir: tc.mountSrc,
							Mounts:     []dockerapi.ContainerMount{{Type: "bind", Source: tc.mountSrc, Destination: "/app"}},
							Ports:      []dockerapi.ContainerPort{{IP: "0.0.0.0", PublicPort: 8080, PrivatePort: 8080, Type: "tcp"}},
						},
					},
				},
				Ports: ports.Result{
					Listeners: []ports.Listener{{IP: "0.0.0.0", Port: 8080, Family: 4, PID: 100, Process: "docker-proxy"}},
				},
			})
			for _, f := range out.Findings {
				if f.S == "B" {
					t.Fatalf("expected 0 blockers for benign self-owned %s, got %+v", tc.name, out.Findings)
				}
			}
		})
	}
}
