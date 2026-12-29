package dockerapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	defaultClientTimeout = 1500 * time.Millisecond
	maxAPIResponseBytes  = 16 << 20
	inspectWorkers       = 4
)

type EnvKeyList []string

// UnmarshalJSON decodes a Docker environment array while keeping only the key
// name before the first '='. Value bytes are discarded while scanning and the
// reusable scratch buffer is explicitly wiped with clear.
func (e *EnvKeyList) UnmarshalJSON(b []byte) error {
	i := skipJSONSpace(b, 0)
	if i >= len(b) {
		return errors.New("empty env key list")
	}
	if b[i] == 'n' {
		if i+4 <= len(b) && string(b[i:i+4]) == "null" && skipJSONSpace(b, i+4) == len(b) {
			*e = nil
			return nil
		}
		return errors.New("invalid env key list")
	}
	if b[i] != '[' {
		return errors.New("env key list must be an array")
	}
	i = skipJSONSpace(b, i+1)

	keys := make(EnvKeyList, 0, 8)
	if i < len(b) && b[i] == ']' {
		if skipJSONSpace(b, i+1) != len(b) {
			return errors.New("trailing data after env key list")
		}
		*e = keys
		return nil
	}

	var scratch [256]byte
	defer clear(scratch[:])

	for {
		i = skipJSONSpace(b, i)
		if i >= len(b) || b[i] != '"' {
			return errors.New("env key list element must be a string")
		}
		i++
		keyLen := 0
		overflow := false
		clear(scratch[:])
		haveEq := false

		for {
			if i >= len(b) {
				return errors.New("unterminated env string")
			}
			c := b[i]
			if c == '"' {
				i++
				break
			}
			if c < 0x20 {
				return errors.New("control byte in env string")
			}
			if c == '\\' {
				i++
				if i >= len(b) {
					return errors.New("unterminated env escape")
				}
				esc := b[i]
				i++
				var r rune
				switch esc {
				case '"', '\\', '/':
					r = rune(esc)
				case 'b':
					r = '\b'
				case 'f':
					r = '\f'
				case 'n':
					r = '\n'
				case 'r':
					r = '\r'
				case 't':
					r = '\t'
				case 'u':
					if i+4 > len(b) {
						return errors.New("short unicode escape")
					}
					v, ok := parseHex4(b[i : i+4])
					if !ok {
						return errors.New("invalid unicode escape")
					}
					i += 4
					r = rune(v)
					if utf16.IsSurrogate(r) {
						if i+6 <= len(b) && b[i] == '\\' && b[i+1] == 'u' {
							if v2, ok := parseHex4(b[i+2 : i+6]); ok {
								r = utf16.DecodeRune(r, rune(v2))
								i += 6
							} else {
								r = utf8.RuneError
							}
						} else {
							r = utf8.RuneError
						}
					}
				default:
					return errors.New("invalid env escape")
				}
				if !haveEq {
					var tmp [utf8.UTFMax]byte
					n := utf8.EncodeRune(tmp[:], r)
					for _, rb := range tmp[:n] {
						if rb == '=' {
							haveEq = true
							break
						}
						if keyLen < len(scratch) {
							scratch[keyLen] = rb
						} else {
							overflow = true
						}
						keyLen++
					}
				}
				continue
			}
			i++
			if !haveEq {
				if c == '=' {
					haveEq = true
				} else {
					if keyLen < len(scratch) {
						scratch[keyLen] = c
					} else {
						overflow = true
					}
					keyLen++
				}
			}
		}

		if !overflow && keyLen > 0 && keyLen <= len(scratch) &&
			validEnvKeyBytes(scratch[:keyLen]) &&
			!containsEnvSecretMarker(scratch[:keyLen]) {
			keys = append(keys, string(scratch[:keyLen]))
		}
		clear(scratch[:])

		i = skipJSONSpace(b, i)
		if i >= len(b) {
			return errors.New("unterminated env key list")
		}
		if b[i] == ',' {
			i++
			continue
		}
		if b[i] == ']' {
			i++
			break
		}
		return errors.New("invalid separator in env key list")
	}
	if skipJSONSpace(b, i) != len(b) {
		return errors.New("trailing data after env key list")
	}
	*e = keys
	return nil
}

func validEnvKeyBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for i, c := range b {
		if i == 0 {
			if c != '_' && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') {
				return false
			}
			continue
		}
		if c != '_' && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func containsEnvSecretMarker(b []byte) bool {
	if hasByteSubstring(b, "ghp_") || hasByteSubstring(b, "github_pat_") || hasByteSubstring(b, "eyJ") {
		return true
	}
	return len(b) >= 16 && hasByteSubstring(b, "AKIA")
}

func hasByteSubstring(b []byte, s string) bool {
	if len(s) == 0 || len(b) < len(s) {
		return false
	}
	for i := 0; i+len(s) <= len(b); i++ {
		match := true
		for j := 0; j < len(s); j++ {
			if b[i+j] != s[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

type EngineInfo struct {
	OperatingSystem string
	OSType          string
	SecurityOptions []string
	Name            string
	ServerVersion   string
	IsDesktopVM     bool
	IsRootless      bool
	EngineLabel     string
}

type ContainerPort struct {
	IP          string
	PrivatePort uint16
	PublicPort  uint16
	Type        string
}

type ContainerMount struct {
	Type        string
	Source      string
	Destination string
}

type Container struct {
	ID          string
	Name        string
	Project     string
	Service     string
	WorkingDir  string
	ConfigFiles string
	Ports       []ContainerPort
	Mounts      []ContainerMount
	EnvKeys     EnvKeyList
}

type Snapshot struct {
	Available    bool
	Endpoint     Endpoint
	Info         EngineInfo
	Containers   []Container
	CoverageGaps []string
}

type Client struct {
	ep      Endpoint
	timeout time.Duration
	hc      *http.Client
}

func NewClient(ep Endpoint, timeout time.Duration) (*Client, error) {
	kind := strings.ToLower(strings.TrimSpace(ep.Kind))
	addr := strings.TrimSpace(ep.Address)
	if addr == "" {
		return nil, errors.New("empty docker endpoint address")
	}
	if kind != "unix" && kind != "npipe" {
		return nil, errors.New("unsupported docker endpoint kind")
	}
	lowerAddr := strings.ToLower(addr)
	for _, scheme := range []string{"tcp://", "ssh://", "http://", "https://"} {
		if strings.HasPrefix(lowerAddr, scheme) {
			return nil, ErrRemoteDockerHost
		}
	}
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	c := &Client{ep: ep, timeout: timeout}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return dialEndpoint(ctx, ep) },
		DisableCompression:  true,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   false,
		MaxIdleConnsPerHost: 4,
	}
	c.hc = &http.Client{Transport: tr, Timeout: timeout}
	return c, nil
}

type infoResponse struct {
	OperatingSystem string   `json:"OperatingSystem"`
	OSType          string   `json:"OSType"`
	Name            string   `json:"Name"`
	ServerVersion   string   `json:"ServerVersion"`
	SecurityOptions []string `json:"SecurityOptions"`
}

type versionResponse struct {
	Version  string `json:"Version"`
	Os       string `json:"Os"`
	Arch     string `json:"Arch"`
	Platform struct {
		Name string `json:"Name"`
	} `json:"Platform"`
	Components []struct {
		Name    string `json:"Name"`
		Version string `json:"Version"`
	} `json:"Components"`
}

type listContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Labels map[string]string `json:"Labels"`
	Ports  []ContainerPort   `json:"Ports"`
	Mounts []ContainerMount  `json:"Mounts"`
}

type inspectContainer struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Config struct {
		Env        EnvKeyList        `json:"Env"`
		Labels     map[string]string `json:"Labels"`
		WorkingDir string            `json:"WorkingDir"`
	} `json:"Config"`
	Mounts []ContainerMount `json:"Mounts"`
}

func (c *Client) Collect(ctx context.Context, filterProjects map[string]bool, filterPorts map[uint16]bool) (Snapshot, error) {
	if c == nil || c.hc == nil {
		return Snapshot{}, errors.New("nil docker client")
	}
	reqCtx := ctx
	cancel := func() {}
	if c.timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, c.timeout)
	}
	defer cancel()

	snap := Snapshot{Endpoint: c.ep}

	var info infoResponse
	var version versionResponse
	var list []listContainer
	var infoErr, listErr error
	var wg sync.WaitGroup

	wg.Add(3)
	go func() {
		defer wg.Done()
		infoErr = c.getJSON(reqCtx, "/info", &info)
	}()
	go func() {
		defer wg.Done()
		// Older/minimal engines may not expose /version on every proxy; treat
		// it as best-effort since /info also carries ServerVersion.
		_ = c.getJSON(reqCtx, "/version", &version)
	}()
	go func() {
		defer wg.Done()
		listErr = c.getJSON(reqCtx, "/containers/json?all=0", &list)
	}()
	wg.Wait()

	if infoErr != nil {
		return snap, fmt.Errorf("docker info: %w", infoErr)
	}
	if listErr != nil {
		return snap, fmt.Errorf("docker containers: %w", listErr)
	}

	snap.Available = true
	snap.Info = buildEngineInfo(info, version, c.ep)

	selected := make([]listContainer, 0, len(list))
	for _, lc := range list {
		if includeContainer(lc, filterProjects, filterPorts) {
			selected = append(selected, lc)
		}
	}

	type outcome struct {
		insp inspectContainer
		err  error
	}
	outcomes := make([]outcome, len(selected))
	if len(selected) > 0 {
		jobs := make(chan int)
		workers := inspectWorkers
		if workers > len(selected) {
			workers = len(selected)
		}
		var pool sync.WaitGroup
		for w := 0; w < workers; w++ {
			pool.Add(1)
			go func() {
				defer pool.Done()
				for idx := range jobs {
					id := strings.TrimSpace(selected[idx].ID)
					if id == "" {
						outcomes[idx].err = errors.New("empty container id")
						continue
					}
					var ir inspectContainer
					err := c.getJSON(reqCtx, "/containers/"+url.PathEscape(id)+"/json", &ir)
					outcomes[idx] = outcome{insp: ir, err: err}
				}
			}()
		}
		for i := range selected {
			jobs <- i
		}
		close(jobs)
		pool.Wait()
	}

	gapSet := map[string]bool{}
	containers := make([]Container, 0, len(selected))
	for i, lc := range selected {
		oc := outcomes[i]
		if oc.err != nil {
			gapSet["docker_inspect_failed"] = true
		}
		containers = append(containers, mergeContainer(lc, oc.insp))
	}
	for gap := range gapSet {
		snap.CoverageGaps = append(snap.CoverageGaps, gap)
	}
	sort.Strings(snap.CoverageGaps)
	snap.Containers = containers
	return snap, nil
}

func includeContainer(c listContainer, projects map[string]bool, ports map[uint16]bool) bool {
	if len(projects) == 0 && len(ports) == 0 {
		return true
	}
	if len(projects) > 0 {
		if p := labelValue(c.Labels, "com.docker.compose.project"); p != "" && projects[p] {
			return true
		}
	}
	if len(ports) > 0 {
		for _, p := range c.Ports {
			if p.PublicPort != 0 && ports[p.PublicPort] {
				return true
			}
		}
	}
	return false
}

func mergeContainer(lc listContainer, insp inspectContainer) Container {
	labels := lc.Labels
	if labels == nil {
		labels = insp.Config.Labels
	}
	ct := Container{
		ID:          strings.TrimSpace(lc.ID),
		Name:        firstName(lc.Names),
		Project:     labelValue(labels, "com.docker.compose.project"),
		Service:     labelValue(labels, "com.docker.compose.service"),
		WorkingDir:  labelValue(labels, "com.docker.compose.project.working_dir"),
		ConfigFiles: labelValue(labels, "com.docker.compose.project.config_files"),
		Ports:       append([]ContainerPort(nil), lc.Ports...),
		Mounts:      append([]ContainerMount(nil), lc.Mounts...),
	}
	if ct.ID == "" {
		ct.ID = strings.TrimSpace(insp.ID)
	}
	if ct.Name == "" {
		ct.Name = strings.TrimPrefix(strings.TrimSpace(insp.Name), "/")
	}
	if ct.Project == "" {
		ct.Project = labelValue(insp.Config.Labels, "com.docker.compose.project")
	}
	if ct.Service == "" {
		ct.Service = labelValue(insp.Config.Labels, "com.docker.compose.service")
	}
	if ct.WorkingDir == "" {
		ct.WorkingDir = labelValue(insp.Config.Labels, "com.docker.compose.project.working_dir")
	}
	if ct.ConfigFiles == "" {
		ct.ConfigFiles = labelValue(insp.Config.Labels, "com.docker.compose.project.config_files")
	}
	if len(ct.Mounts) == 0 && len(insp.Mounts) > 0 {
		ct.Mounts = append([]ContainerMount(nil), insp.Mounts...)
	}
	ct.EnvKeys = append(EnvKeyList(nil), insp.Config.Env...)
	return ct
}

func firstName(names []string) string {
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n != "" {
			return strings.TrimPrefix(n, "/")
		}
	}
	return ""
}

func labelValue(labels map[string]string, key string) string {
	if labels == nil {
		return ""
	}
	return strings.TrimSpace(labels[key])
}

func buildEngineInfo(info infoResponse, version versionResponse, ep Endpoint) EngineInfo {
	out := EngineInfo{
		OperatingSystem: info.OperatingSystem,
		OSType:          info.OSType,
		SecurityOptions: append([]string(nil), info.SecurityOptions...),
		Name:            info.Name,
		ServerVersion:   strings.TrimSpace(version.Version),
	}
	if out.ServerVersion == "" {
		out.ServerVersion = info.ServerVersion
	}
	for _, opt := range info.SecurityOptions {
		if strings.Contains(strings.ToLower(opt), "rootless") {
			out.IsRootless = true
			break
		}
	}

	var markers []string
	markers = append(markers, info.Name, info.OperatingSystem, info.OSType, version.Os, ep.Address)
	if version.Platform.Name != "" {
		markers = append(markers, version.Platform.Name)
	}
	for _, comp := range version.Components {
		markers = append(markers, comp.Name)
	}
	hay := strings.ToLower(strings.Join(markers, " "))
	addrLower := strings.ToLower(ep.Address)

	label := "docker"
	desktopVM := false
	switch {
	case strings.Contains(hay, "orbstack"):
		label = "orbstack"
		desktopVM = true
	case strings.Contains(hay, "colima"):
		label = "colima"
		desktopVM = true
	case strings.Contains(hay, "rancher") || strings.Contains(addrLower, "/.rd/"):
		label = "rancher-desktop"
		desktopVM = true
	case strings.Contains(hay, "docker-desktop") || strings.Contains(hay, "docker desktop"):
		label = "docker-desktop"
		desktopVM = true
	case strings.Contains(hay, "lima"):
		label = "lima"
		desktopVM = true
	case strings.Contains(hay, "podman"):
		label = "podman"
		if strings.Contains(hay, "machine") || strings.Contains(hay, "virtual") || strings.Contains(addrLower, "podman-machine") {
			desktopVM = true
		}
	}
	if ep.Kind == "npipe" && strings.EqualFold(info.OSType, "linux") {
		desktopVM = true
	}
	out.EngineLabel = label
	out.IsDesktopVM = desktopVM
	return out
}

func (c *Client) getJSON(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.CopyN(io.Discard, resp.Body, 1024)
		return fmt.Errorf("docker GET %s: status %s", path, strconv.Itoa(resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return err
	}
	defer clear(body)
	if len(body) > maxAPIResponseBytes {
		return errors.New("docker response too large")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra struct{}
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data in docker response")
	}
	return nil
}
