//go:build darwin

package ports

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

const lsofTimeout = 1500 * time.Millisecond

func Collect(ctx context.Context) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	res := Result{}
	// Unprivileged lsof on macOS cannot see sockets owned by other users
	// (notably root/system daemons), so the listener list is partial.
	if os.Geteuid() != 0 {
		res.DesktopVMScope = true
		res.ScopeNote = "macOS unprivileged lsof may omit root-owned listeners"
	}

	runCtx, cancel := context.WithTimeout(ctx, lsofTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "/usr/sbin/lsof", "-iTCP", "-sTCP:LISTEN", "-n", "-P", "-F", "pcn")
	out, err := cmd.Output()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Result{}, ctxErr
		}
		if runCtx.Err() != nil {
			return Result{}, context.DeadlineExceeded
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			// lsof exits 1 when no matching open files are found.
			if len(bytes.TrimSpace(out)) == 0 {
				return res, nil
			}
			listeners, parseErr := ParseLsofOutput(bytes.NewReader(out))
			if parseErr != nil {
				return Result{}, parseErr
			}
			res.Listeners = listeners
			return res, nil
		}
		return Result{}, err
	}

	listeners, err := ParseLsofOutput(bytes.NewReader(out))
	if err != nil {
		return Result{}, err
	}
	res.Listeners = listeners
	return res, nil
}
