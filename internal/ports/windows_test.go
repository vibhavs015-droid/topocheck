package ports_test

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/vibhavs015-droid/topocheck/internal/ports"
)

func TestWindowsTCPRowABIAndDecode(t *testing.T) {
	if sz := unsafe.Sizeof(ports.MIBTCPRowOwnerPID{}); sz != 24 {
		t.Fatalf("MIBTCPRowOwnerPID size = %d, want 24", sz)
	}
	if sz := unsafe.Sizeof(ports.MIBTCP6RowOwnerPID{}); sz != 56 {
		t.Fatalf("MIBTCP6RowOwnerPID size = %d, want 56", sz)
	}

	// Build a synthetic IPv4 GetExtendedTcpTable buffer: 1 entry listening on 127.0.0.1:5432, PID 4242
	buf4 := make([]byte, 4+24)
	binary.LittleEndian.PutUint32(buf4[0:4], 1)
	binary.LittleEndian.PutUint32(buf4[4:8], ports.MIBTCPStateListen)
	// 127.0.0.1 in network byte order inside DWORD
	buf4[8], buf4[9], buf4[10], buf4[11] = 127, 0, 0, 1
	// Port 5432 (0x1538) in network byte order in low 16 bits: 0x3815 -> LE bytes 0x15, 0x38, 0, 0
	buf4[12], buf4[13] = 0x15, 0x38
	binary.LittleEndian.PutUint32(buf4[24:28], 4242)

	got4, err := ports.DecodeWindowsTCPTable(buf4, false)
	if err != nil {
		t.Fatalf("DecodeWindowsTCPTable v4: %v", err)
	}
	if len(got4) != 1 || got4[0].IP != "127.0.0.1" || got4[0].Port != 5432 || got4[0].PID != 4242 || got4[0].Family != 4 {
		t.Fatalf("unexpected v4 decoded row: %+v", got4)
	}

	// Build a synthetic IPv6 GetExtendedTcpTable buffer: 1 entry listening on ::1:8080, PID 9001
	buf6 := make([]byte, 4+56)
	binary.LittleEndian.PutUint32(buf6[0:4], 1)
	buf6[4+15] = 1 // ::1
	// LocalPort at offset 4 + 20 = 24; 8080 = 0x1F90 -> network bytes 0x1F, 0x90
	buf6[24], buf6[25] = 0x1F, 0x90
	binary.LittleEndian.PutUint32(buf6[4+48:4+52], ports.MIBTCPStateListen)
	binary.LittleEndian.PutUint32(buf6[4+52:4+56], 9001)

	got6, err := ports.DecodeWindowsTCPTable(buf6, true)
	if err != nil {
		t.Fatalf("DecodeWindowsTCPTable v6: %v", err)
	}
	if len(got6) != 1 || got6[0].IP != "::1" || got6[0].Port != 8080 || got6[0].PID != 9001 || got6[0].Family != 6 {
		t.Fatalf("unexpected v6 decoded row: %+v", got6)
	}
}
