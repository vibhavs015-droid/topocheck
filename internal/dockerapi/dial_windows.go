//go:build windows

package dockerapi

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
)

const openNonBlockFlag = 0

func dialEndpoint(ctx context.Context, ep Endpoint) (net.Conn, error) {
	if ep.Kind != "npipe" {
		return nil, errors.New("unsupported local docker endpoint kind")
	}
	addr := strings.TrimSpace(ep.Address)
	lower := strings.ToLower(addr)
	if strings.HasPrefix(lower, "npipe://") {
		addr = addr[len("npipe://"):]
	}
	addr = normalizeWindowsPipe(addr)
	if addr == "" {
		return nil, errors.New("empty named pipe address")
	}
	return winio.DialPipeContext(ctx, addr)
}

func normalizeWindowsPipe(addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, `./pipe/`) {
		addr = `\\.\pipe\` + strings.TrimPrefix(addr, `./pipe/`)
	} else if strings.HasPrefix(addr, `//./pipe/`) {
		addr = `\\.\pipe\` + strings.TrimPrefix(addr, `//./pipe/`)
	} else if strings.HasPrefix(addr, `\\?\pipe\`) {
		addr = `\\.\pipe\` + strings.TrimPrefix(addr, `\\?\pipe\`)
	}
	if strings.HasPrefix(addr, `\\.\pipe\`) {
		return strings.ReplaceAll(addr, "/", `\`)
	}
	return addr
}
