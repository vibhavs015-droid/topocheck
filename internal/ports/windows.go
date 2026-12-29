//go:build windows

package ports

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiDLL             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapiDLL.NewProc("GetExtendedTcpTable")
)

func Collect(ctx context.Context) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	var listeners []Listener
	for _, spec := range []struct {
		af   uint32
		isV6 bool
	}{
		{af: AFInet, isV6: false},
		{af: AFInet6, isV6: true},
	} {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		buf, err := getExtendedTCPTable(spec.af)
		if err != nil {
			if spec.isV6 && (errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_NOT_SUPPORTED)) {
				continue
			}
			return Result{}, err
		}
		if len(buf) == 0 {
			continue
		}
		decoded, err := DecodeWindowsTCPTable(buf, spec.isV6)
		if err != nil {
			return Result{}, err
		}
		listeners = append(listeners, decoded...)
	}

	names := make(map[int]string)
	for i := range listeners {
		if i%64 == 0 {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
		}
		pid := listeners[i].PID
		name, ok := names[pid]
		if !ok {
			name = windowsProcessName(pid)
			names[pid] = name
		}
		listeners[i].Process = name
	}

	return Result{Listeners: listeners}, nil
}

func getExtendedTCPTable(af uint32) ([]byte, error) {
	var size uint32
	r0, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		uintptr(TCPTableOwnerPIDListener),
		0,
	)
	if r0 != 0 && uint32(r0) != uint32(windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, windows.Errno(r0)
	}
	if size == 0 {
		return nil, nil
	}

	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		r0, _, _ = procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(TCPTableOwnerPIDListener),
			0,
		)
		if r0 == 0 {
			return buf, nil
		}
		if uint32(r0) == uint32(windows.ERROR_INSUFFICIENT_BUFFER) && uint32(len(buf)) < size {
			continue
		}
		return nil, windows.Errno(r0)
	}
	return nil, errors.New("windows tcp table: size changed repeatedly")
}

func windowsProcessName(pid int) string {
	fallback := "pid:" + strconv.Itoa(pid)
	if pid <= 0 {
		return fallback
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return fallback
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return fallback
	}
	if size == 0 || int(size) > len(buf) {
		return fallback
	}
	name := windows.UTF16ToString(buf[:size])
	if name == "" {
		return fallback
	}
	return filepath.Base(name)
}
