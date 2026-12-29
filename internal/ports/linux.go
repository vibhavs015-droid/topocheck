//go:build linux

package ports

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func Collect(ctx context.Context) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	var procListeners []ProcListener
	for _, spec := range []struct {
		path string
		isV6 bool
	}{
		{"/proc/net/tcp", false},
		{"/proc/net/tcp6", true},
	} {
		f, err := os.Open(spec.path)
		if err != nil {
			if spec.isV6 && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return Result{}, err
		}
		got, perr := ParseProcNetTCP(f, spec.isV6)
		closeErr := f.Close()
		if perr != nil {
			return Result{}, perr
		}
		if closeErr != nil {
			return Result{}, closeErr
		}
		procListeners = append(procListeners, got...)
	}
	if len(procListeners) == 0 {
		return Result{}, nil
	}

	inodeToPID, err := mapSocketInodesToPID(ctx, procListeners)
	if err != nil {
		return Result{}, err
	}

	procNames := make(map[int]string)
	listeners := make([]Listener, 0, len(procListeners))
	for _, pl := range procListeners {
		pid := inodeToPID[pl.Inode]
		proc := ""
		if pid > 0 {
			if name, ok := procNames[pid]; ok {
				proc = name
			} else {
				proc = readProcComm(pid)
				procNames[pid] = proc
			}
		}
		listeners = append(listeners, Listener{
			IP:      pl.IP,
			Port:    pl.Port,
			Family:  pl.Family,
			PID:     pid,
			Process: proc,
		})
	}

	return Result{Listeners: listeners}, nil
}

// mapSocketInodesToPID scans /proc/<pid>/fd once, caching inode -> PID for
// the listeners we observed. Unreadable processes are ignored.
func mapSocketInodesToPID(ctx context.Context, listeners []ProcListener) (map[string]int, error) {
	wanted := make(map[string]bool, len(listeners))
	for _, l := range listeners {
		if l.Inode != "" && l.Inode != "0" {
			wanted[l.Inode] = true
		}
	}
	result := make(map[string]int)
	if len(wanted) == 0 {
		return result, nil
	}

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	for i, ent := range procEntries {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", ent.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			inode, ok := socketInode(link)
			if !ok || !wanted[inode] {
				continue
			}
			if _, exists := result[inode]; !exists {
				result[inode] = pid
			}
		}
	}
	return result, nil
}

func socketInode(link string) (string, bool) {
	if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
		return "", false
	}
	inode := link[len("socket:[") : len(link)-1]
	if inode == "" {
		return "", false
	}
	return inode, true
}

func readProcComm(pid int) string {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
