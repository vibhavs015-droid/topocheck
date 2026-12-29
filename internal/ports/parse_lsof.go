package ports

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ParseLsofOutput parses machine-format output from
// `lsof -iTCP -sTCP:LISTEN -n -P -F pcn`.
func ParseLsofOutput(r io.Reader) ([]Listener, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)

	var out []Listener
	var pending []Listener
	pid := 0
	process := ""

	flush := func() {
		if len(pending) == 0 {
			return
		}
		for i := range pending {
			pending[i].PID = pid
			pending[i].Process = process
		}
		out = append(out, pending...)
		pending = pending[:0]
	}

	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			continue
		}
		tag := line[0]
		val := line[1:]
		switch tag {
		case 'p':
			flush()
			p, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || p < 0 {
				return nil, fmt.Errorf("parse lsof line %d: invalid pid", lineNo)
			}
			pid = p
			process = ""
		case 'c':
			process = val
		case 'n':
			l, ok, err := parseLsofName(val)
			if err != nil {
				return nil, fmt.Errorf("parse lsof line %d: %w", lineNo, err)
			}
			if ok {
				pending = append(pending, l)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}

func parseLsofName(raw string) (Listener, bool, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return Listener{}, false, nil
	}
	// Defensive: established sockets may be rendered as local->remote.
	if idx := strings.Index(name, "->"); idx >= 0 {
		name = name[:idx]
	}

	var host, portStr string
	family := 4
	if strings.HasPrefix(name, "[") {
		end := strings.IndexByte(name, ']')
		if end < 0 || end+1 >= len(name) || name[end+1] != ':' {
			return Listener{}, false, fmt.Errorf("invalid IPv6 lsof address")
		}
		host = name[1:end]
		portStr = name[end+2:]
		family = 6
		if host == "" {
			return Listener{}, false, fmt.Errorf("missing lsof address host")
		}
	} else {
		idx := strings.LastIndexByte(name, ':')
		if idx < 0 {
			return Listener{}, false, fmt.Errorf("missing lsof address port")
		}
		host = name[:idx]
		portStr = name[idx+1:]
		if strings.Contains(host, ":") {
			return Listener{}, false, fmt.Errorf("unbracketed IPv6 lsof address")
		}
		if host == "" || host == "*" {
			host = "0.0.0.0"
		}
	}

	if portStr == "" {
		return Listener{}, false, fmt.Errorf("missing lsof address port")
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return Listener{}, false, fmt.Errorf("invalid lsof address port")
	}
	return Listener{
		IP:     host,
		Port:   uint16(port),
		Family: family,
	}, true, nil
}
