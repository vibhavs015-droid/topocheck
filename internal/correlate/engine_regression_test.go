package correlate_test

import (
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/compose"
	"github.com/vibhavs015-droid/topocheck/internal/correlate"
	"github.com/vibhavs015-droid/topocheck/internal/dockerapi"
	"github.com/vibhavs015-droid/topocheck/internal/ports"
	"github.com/vibhavs015-droid/topocheck/internal/worktree"
)

func TestCorrelate_Regressions_SubdirSelfOwnedAndServiceScoped(t *testing.T) {
	// (a) Container bind-mounting a subdir of active worktree is OWNED_BY_SELF for matching service.
	outSub := correlate.Correlate(correlate.Input{
		HostOS:    "darwin",
		ActiveDir: "/Users/dev/repo",
		Worktree: worktree.Topology{
			InGitRepo: true,
			Main:      &worktree.Worktree{CanonPath: "/Users/dev/repo", IsMain: true, ProjectName: "app"},
			Active:    &worktree.Worktree{CanonPath: "/Users/dev/repo", IsMain: true, ProjectName: "app"},
		},
		Compose: compose.Model{
			HasCompose:  true,
			ProjectName: "app",
			Services: map[string]compose.ServiceSpec{
				"api": {
					Name:  "api",
					Ports: []compose.PortSpec{{Service: "api", HostIP: "0.0.0.0", PublishedStart: 8080, PublishedEnd: 8080, Target: 8080, Protocol: "tcp"}},
				},
			},
		},
		Docker: dockerapi.Snapshot{
			Available: true,
			Containers: []dockerapi.Container{
				{
					ID:      "self-sub",
					Name:    "app-api-1",
					Project: "app",
					Service: "api",
					Mounts:  []dockerapi.ContainerMount{{Type: "bind", Source: "/Users/dev/repo/src", Destination: "/app/src"}},
					Ports:   []dockerapi.ContainerPort{{IP: "0.0.0.0", PublicPort: 8080, PrivatePort: 8080, Type: "tcp"}},
				},
			},
		},
		Ports: ports.Result{
			Listeners: []ports.Listener{{IP: "0.0.0.0", Port: 8080, Family: 4, PID: 100, Process: "docker-proxy"}},
		},
	})
	for _, f := range outSub.Findings {
		if f.S == "B" {
			t.Fatalf("subdir bind mount for matching service must be OWNED_BY_SELF (0 blockers), got %+v", outSub.Findings)
		}
	}

	// (b) Port self-ownership must be scoped to matching service (c.Service == dp.svc).
	outDiffSvc := correlate.Correlate(correlate.Input{
		HostOS:    "linux",
		ActiveDir: "/repo",
		Worktree: worktree.Topology{
			InGitRepo: true,
			Main:      &worktree.Worktree{CanonPath: "/repo", IsMain: true, ProjectName: "app"},
			Active:    &worktree.Worktree{CanonPath: "/repo", IsMain: true, ProjectName: "app"},
		},
		Compose: compose.Model{
			HasCompose:  true,
			ProjectName: "app",
			Services: map[string]compose.ServiceSpec{
				"web": {
					Name:  "web",
					Ports: []compose.PortSpec{{Service: "web", HostIP: "0.0.0.0", PublishedStart: 8080, PublishedEnd: 8080, Target: 8080, Protocol: "tcp"}},
				},
			},
		},
		Docker: dockerapi.Snapshot{
			Available: true,
			Containers: []dockerapi.Container{
				{
					ID:         "other-svc",
					Name:       "app-api-1",
					Project:    "app",
					Service:    "api",
					WorkingDir: "/repo",
					Ports:      []dockerapi.ContainerPort{{IP: "0.0.0.0", PublicPort: 8080, PrivatePort: 8080, Type: "tcp"}},
				},
			},
		},
	})
	pc, ok := findID(outDiffSvc.Findings, "PORT_COLLISION")
	if !ok || pc.Svc != "web" || pc.Owner != "app-api-1" {
		t.Fatalf("different service holding same port must trigger PORT_COLLISION, got %+v", outDiffSvc.Findings)
	}
}

func TestCorrelate_Regressions_MismatchNotSelfOwnedAndOwnerPriority(t *testing.T) {
	out := correlate.Correlate(correlate.Input{
		HostOS:    "darwin",
		ActiveDir: "/Users/dev/repo/.claude/worktrees/fix",
		Worktree: worktree.Topology{
			InGitRepo: true,
			Main:      &worktree.Worktree{CanonPath: "/Users/dev/repo", IsMain: true, ProjectName: "myapp"},
			Active:    &worktree.Worktree{CanonPath: "/Users/dev/repo/.claude/worktrees/fix", Branch: "fix", IsMain: false, ProjectName: "myapp"},
			All: []worktree.Worktree{
				{CanonPath: "/Users/dev/repo", IsMain: true, ProjectName: "myapp"},
				{CanonPath: "/Users/dev/repo/.claude/worktrees/fix", Branch: "fix", IsMain: false, ProjectName: "myapp"},
			},
		},
		Compose: compose.Model{
			HasCompose:  true,
			ProjectName: "myapp",
			Services: map[string]compose.ServiceSpec{
				"api": {
					Name:  "api",
					Ports: []compose.PortSpec{{Service: "api", HostIP: "0.0.0.0", PublishedStart: 8080, PublishedEnd: 8080, Target: 8080, Protocol: "tcp"}},
				},
			},
		},
		Docker: dockerapi.Snapshot{
			Available: true,
			Containers: []dockerapi.Container{
				{
					ID:         "c1",
					Name:       "myapp-api-1",
					Project:    "myapp",
					Service:    "api",
					WorkingDir: "/Users/dev/repo/.claude/worktrees/fix",
					Mounts:     []dockerapi.ContainerMount{{Type: "bind", Source: "/Users/dev/repo", Destination: "/app"}},
					Ports:      []dockerapi.ContainerPort{{IP: "0.0.0.0", PublicPort: 8080, PrivatePort: 8080, Type: "tcp"}},
				},
			},
		},
		Ports: ports.Result{
			Listeners: []ports.Listener{{IP: "0.0.0.0", Port: 8080, Family: 4, PID: 200, Process: "com.docker.backend"}},
		},
	})
	if _, ok := findID(out.Findings, "BIND_MOUNT_WORKTREE_MISMATCH"); !ok {
		t.Fatalf("expected BIND_MOUNT_WORKTREE_MISMATCH, got %+v", out.Findings)
	}
	pc, ok := findID(out.Findings, "PORT_COLLISION")
	if !ok {
		t.Fatalf("mismatched container must not be treated as OWNED_BY_SELF for ports: %+v", out.Findings)
	}
	if pc.Owner != "myapp-api-1" {
		t.Fatalf("expected Docker container owner myapp-api-1 over com.docker.backend, got %q", pc.Owner)
	}
}

func TestCorrelate_Regressions_NestedComposeRootlessAndUnavailableDocker(t *testing.T) {
	// NestedCompose must NOT emit COVERAGE_GAP when root Compose exists
	outRoot := correlate.Correlate(correlate.Input{
		HostOS:   "linux",
		NoDocker: true,
		NoPorts:  true,
		Compose: compose.Model{
			HasCompose:    true,
			NestedCompose: []string{"apps/web/compose.yaml"},
		},
	})
	if _, ok := findID(outRoot.Findings, "COVERAGE_GAP"); ok {
		t.Fatalf("NestedCompose must not emit COVERAGE_GAP when root Compose exists: %+v", outRoot.Findings)
	}

	// NestedCompose emits a SINGLE COVERAGE_GAP when !HasCompose
	outNested := correlate.Correlate(correlate.Input{
		HostOS:   "linux",
		NoDocker: true,
		NoPorts:  true,
		Compose: compose.Model{
			HasCompose:    false,
			NestedCompose: []string{"apps/web/compose.yaml", "services/api/compose.yaml"},
		},
	})
	gapCount := 0
	var gapMsg string
	for _, f := range outNested.Findings {
		if f.ID == "COVERAGE_GAP" {
			gapCount++
			gapMsg = f.Msg
		}
	}
	if gapCount != 1 || !strings.Contains(gapMsg, "apps/web/compose.yaml") || !strings.Contains(gapMsg, "services/api/compose.yaml") {
		t.Fatalf("expected single COVERAGE_GAP naming nested compose files, got count=%d findings=%+v", gapCount, outNested.Findings)
	}

	// Rootless emits explicit rootless_uid_unverified AND <1024 low-port COVERAGE_GAP
	outRootless := correlate.Correlate(correlate.Input{
		HostOS:  "linux",
		NoPorts: true,
		Compose: compose.Model{
			HasCompose: true,
			Services: map[string]compose.ServiceSpec{
				"web": {
					Name:  "web",
					Ports: []compose.PortSpec{{Service: "web", HostIP: "0.0.0.0", PublishedStart: 443, PublishedEnd: 443, Target: 443, Protocol: "tcp"}},
				},
			},
		},
		Docker: dockerapi.Snapshot{
			Available: true,
			Info:      dockerapi.EngineInfo{IsRootless: true, EngineLabel: "docker"},
		},
	})
	hasUIDGap := false
	hasLowPortGap := false
	for _, f := range outRootless.Findings {
		if f.ID != "COVERAGE_GAP" {
			continue
		}
		if strings.Contains(f.Msg, "rootless_uid_unverified") {
			hasUIDGap = true
		}
		if strings.Contains(f.Msg, "1024") {
			hasLowPortGap = true
		}
	}
	if !hasUIDGap || !hasLowPortGap {
		t.Fatalf("rootless Docker with port 443 must emit rootless_uid_unverified and <1024 COVERAGE_GAP, got %+v", outRootless.Findings)
	}

	// Unavailable Docker daemon on Compose repo must emit COVERAGE_GAP even with empty Endpoint
	outNoDaemon := correlate.Correlate(correlate.Input{
		HostOS:   "linux",
		NoDocker: false,
		NoPorts:  true,
		Compose:  compose.Model{HasCompose: true},
		Docker:   dockerapi.Snapshot{Available: false},
	})
	if _, ok := findID(outNoDaemon.Findings, "COVERAGE_GAP"); !ok {
		t.Fatalf("unavailable Docker on Compose repo must emit COVERAGE_GAP, got %+v", outNoDaemon.Findings)
	}
}
