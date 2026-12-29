package dockerapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	ErrRemoteDockerHost  = errors.New("remote docker host refused by zero-network policy")
	ErrDockerUnavailable = errors.New("no local docker socket available")
)

const maxDockerConfigBytes int64 = 1 << 20

type Endpoint struct {
	Kind    string
	Address string
	Source  string
}

type DiscoverOptions struct {
	DockerHostFlag   string
	EnvDockerHost    string
	EnvDockerContext string
	HomeDir          string
	XDGRuntimeDir    string
	HostOS           string
}

type dockerConfig struct {
	CurrentContext string `json:"currentContext"`
}

type dockerContextMeta struct {
	Endpoints map[string]struct {
		Host string `json:"Host"`
	} `json:"Endpoints"`
}

func DiscoverEndpoint(opts DiscoverOptions) (Endpoint, error) {
	hostOS := strings.ToLower(strings.TrimSpace(opts.HostOS))
	if hostOS == "" {
		hostOS = runtime.GOOS
	}
	home := strings.TrimSpace(opts.HomeDir)
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}

	// 1. Explicit --docker-host flag, then DOCKER_HOST. Remote schemes are
	// refused before any other lookup and never dialed.
	if v := strings.TrimSpace(opts.DockerHostFlag); v != "" {
		return endpointFromHost(v, "--docker-host")
	}
	if v := strings.TrimSpace(opts.EnvDockerHost); v != "" {
		return endpointFromHost(v, "DOCKER_HOST")
	}

	// 2. DOCKER_CONTEXT or ~/.docker/config.json currentContext.
	ctxName := strings.TrimSpace(opts.EnvDockerContext)
	ctxSource := "DOCKER_CONTEXT"
	if ctxName == "" && home != "" {
		var cfg dockerConfig
		if err := decodeJSONFile(filepath.Join(home, ".docker", "config.json"), &cfg); err == nil {
			ctxName = strings.TrimSpace(cfg.CurrentContext)
			ctxSource = ".docker/config.json"
		}
	}
	if ctxName != "" && ctxName != "default" {
		ep, err := endpointFromContext(ctxName, ctxSource, home)
		if err == nil {
			return ep, nil
		}
		if errors.Is(err, ErrRemoteDockerHost) {
			return Endpoint{}, err
		}
		if !errors.Is(err, ErrDockerUnavailable) {
			return Endpoint{}, err
		}
		// Missing context metadata falls through to platform local sockets.
	}

	// 3. Platform local sockets / named pipes.
	for _, ep := range platformEndpoints(hostOS, home, strings.TrimSpace(opts.XDGRuntimeDir)) {
		if ep.Kind == "npipe" {
			return ep, nil
		}
		if _, err := os.Stat(ep.Address); err == nil {
			return ep, nil
		}
	}
	return Endpoint{}, ErrDockerUnavailable
}

func endpointFromHost(raw, source string) (Endpoint, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return Endpoint{}, ErrDockerUnavailable
	}
	lower := strings.ToLower(v)
	switch {
	case strings.HasPrefix(lower, "unix://"):
		addr := v[len("unix://"):]
		if addr == "" {
			return Endpoint{}, ErrDockerUnavailable
		}
		return Endpoint{Kind: "unix", Address: addr, Source: source}, nil
	case strings.HasPrefix(lower, "npipe://"):
		addr := strings.TrimSpace(v[len("npipe://"):])
		addr = normalizeNpipe(addr)
		if addr == "" {
			return Endpoint{}, ErrDockerUnavailable
		}
		return Endpoint{Kind: "npipe", Address: addr, Source: source}, nil
	case strings.HasPrefix(lower, "tcp://"),
		strings.HasPrefix(lower, "ssh://"),
		strings.HasPrefix(lower, "http://"),
		strings.HasPrefix(lower, "https://"):
		return Endpoint{}, ErrRemoteDockerHost
	}
	if strings.Contains(v, "://") {
		// Any other network-style scheme is refused without dialing.
		return Endpoint{}, ErrRemoteDockerHost
	}
	if strings.HasPrefix(v, "/") {
		return Endpoint{Kind: "unix", Address: v, Source: source}, nil
	}
	if isNpipeAddress(v) {
		return Endpoint{Kind: "npipe", Address: normalizeNpipe(v), Source: source}, nil
	}
	return Endpoint{}, ErrDockerUnavailable
}

func isNpipeAddress(v string) bool {
	lower := strings.ToLower(v)
	return strings.HasPrefix(lower, `//./pipe/`) ||
		strings.HasPrefix(lower, `\\.\pipe\`) ||
		strings.HasPrefix(lower, `\\?\pipe\`)
}

func normalizeNpipe(addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, `./pipe/`) {
		return `//./pipe/` + strings.TrimPrefix(addr, `./pipe/`)
	}
	return addr
}

func endpointFromContext(name, source, home string) (Endpoint, error) {
	if home == "" {
		return Endpoint{}, ErrDockerUnavailable
	}
	sum := sha256.Sum256([]byte(name))
	metaPath := filepath.Join(home, ".docker", "contexts", "meta", hex.EncodeToString(sum[:]), "meta.json")
	var meta dockerContextMeta
	if err := decodeJSONFile(metaPath, &meta); err != nil {
		return Endpoint{}, ErrDockerUnavailable
	}
	def, ok := meta.Endpoints["docker"]
	if !ok {
		for k, candidate := range meta.Endpoints {
			if strings.EqualFold(k, "docker") {
				def, ok = candidate, true
				break
			}
		}
	}
	if !ok || strings.TrimSpace(def.Host) == "" {
		return Endpoint{}, ErrDockerUnavailable
	}
	ep, err := endpointFromHost(def.Host, source)
	if err != nil {
		return Endpoint{}, err
	}
	return ep, nil
}

func platformEndpoints(hostOS, home, xdgRuntimeDir string) []Endpoint {
	const src = "platform"
	var eps []Endpoint
	switch hostOS {
	case "windows":
		eps = append(eps,
			Endpoint{Kind: "npipe", Address: `//./pipe/docker_engine`, Source: src},
			Endpoint{Kind: "npipe", Address: `//./pipe/dockerDesktopLinuxEngine`, Source: src},
		)
	case "darwin":
		if home != "" {
			eps = append(eps,
				Endpoint{Kind: "unix", Address: filepath.Join(home, ".docker", "run", "docker.sock"), Source: src},
				Endpoint{Kind: "unix", Address: filepath.Join(home, ".orbstack", "run", "docker.sock"), Source: src},
				Endpoint{Kind: "unix", Address: filepath.Join(home, ".colima", "default", "docker.sock"), Source: src},
				Endpoint{Kind: "unix", Address: filepath.Join(home, ".kiri", "run", "docker.sock"), Source: src},
				Endpoint{Kind: "unix", Address: filepath.Join(home, ".rd", "docker.sock"), Source: src},
			)
		}
		eps = append(eps, Endpoint{Kind: "unix", Address: "/var/run/docker.sock", Source: src})
	default:
		if xdgRuntimeDir == "" {
			xdgRuntimeDir = os.Getenv("XDG_RUNTIME_DIR")
		}
		eps = append(eps, Endpoint{Kind: "unix", Address: "/var/run/docker.sock", Source: src})
		if xdgRuntimeDir != "" {
			eps = append(eps,
				Endpoint{Kind: "unix", Address: filepath.Join(xdgRuntimeDir, "docker.sock"), Source: src},
				Endpoint{Kind: "unix", Address: filepath.Join(xdgRuntimeDir, "podman", "podman.sock"), Source: src},
			)
		}
		eps = append(eps, Endpoint{Kind: "unix", Address: "/run/podman/podman.sock", Source: src})
	}
	return eps
}

func decodeJSONFile(path string, dst any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|openNonBlockFlag, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxDockerConfigBytes {
		return fmt.Errorf("non-regular or oversized config file")
	}
	dec := json.NewDecoder(io.LimitReader(f, maxDockerConfigBytes+1))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}
