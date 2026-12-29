//go:build unix

package dockerapi

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
)

const openNonBlockFlag = syscall.O_NONBLOCK

func dialEndpoint(ctx context.Context, ep Endpoint) (net.Conn, error) {
	if ep.Kind != "unix" {
		return nil, errors.New("unsupported local docker endpoint kind")
	}
	addr := strings.TrimSpace(ep.Address)
	if strings.HasPrefix(strings.ToLower(addr), "unix://") {
		addr = addr[len("unix://"):]
	}
	if addr == "" {
		return nil, errors.New("empty unix socket address")
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}
