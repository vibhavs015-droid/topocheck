//go:build !windows

package ports

import (
	"encoding/binary"
	"errors"
	"net"
)

const (
	MIBTCPStateListen        uint32 = 2
	TCPTableOwnerPIDListener uint32 = 3
	AFInet                   uint32 = 2
	AFInet6                  uint32 = 23
)

const (
	mibTCPRowOwnerPIDSize  = 24
	mibTCP6RowOwnerPIDSize = 56
)

// MIB_TCPROW_OWNER_PID (Win32 ABI, 24 bytes).
type MIBTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// MIB_TCP6ROW_OWNER_PID (Win32 ABI, 56 bytes).
type MIBTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

// DecodeWindowsTCPTable decodes the buffer returned by GetExtendedTcpTable
// for TCP_TABLE_OWNER_PID_LISTENER (IPv4 when isV6 is false, IPv6 otherwise).
func DecodeWindowsTCPTable(buf []byte, isV6 bool) ([]Listener, error) {
	if len(buf) < 4 {
		return nil, errors.New("windows tcp table: truncated header")
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := uint64(mibTCPRowOwnerPIDSize)
	if isV6 {
		rowSize = mibTCP6RowOwnerPIDSize
	}
	needed := uint64(4) + uint64(count)*rowSize
	if needed > uint64(len(buf)) {
		return nil, errors.New("windows tcp table: truncated rows")
	}

	out := make([]Listener, 0, int(count))
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*int(rowSize)
		row := buf[off : off+int(rowSize)]
		if !isV6 {
			state := binary.LittleEndian.Uint32(row[0:4])
			if state != MIBTCPStateListen {
				continue
			}
			port := binary.BigEndian.Uint16(row[8:10])
			pid := binary.LittleEndian.Uint32(row[20:24])
			out = append(out, Listener{
				IP:     net.IP(row[4:8]).String(),
				Port:   port,
				Family: 4,
				PID:    int(pid),
			})
			continue
		}

		state := binary.LittleEndian.Uint32(row[48:52])
		if state != MIBTCPStateListen {
			continue
		}
		port := binary.BigEndian.Uint16(row[20:22])
		pid := binary.LittleEndian.Uint32(row[52:56])
		out = append(out, Listener{
			IP:     net.IP(row[0:16]).String(),
			Port:   port,
			Family: 6,
			PID:    int(pid),
		})
	}
	return out, nil
}
