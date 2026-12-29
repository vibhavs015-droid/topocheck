package ports_test

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"

	"github.com/vibhavs015-droid/topocheck/internal/ports"
)

// Fixture 45: Linux /proc/net/tcp{,6} hex decoding (st == 0A only)
func TestParseProcNetTCP_Fixture45(t *testing.T) {
	tcp4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 67890 1 0000 100 0 0 10 0
   2: 0100007F:9999 0100007F:1538 01 00000000:00000000 00:00000000 00000000  1000        0 99999 1 0000 100 0 0 10 0
`
	got4, err := ports.ParseProcNetTCP(strings.NewReader(tcp4), false)
	if err != nil {
		t.Fatalf("ParseProcNetTCP v4: %v", err)
	}
	if len(got4) != 2 {
		t.Fatalf("expected 2 LISTEN entries (ignoring st=01), got %+v", got4)
	}
	if got4[0].IP != "127.0.0.1" || got4[0].Port != 5432 || got4[0].Inode != "12345" || got4[0].Family != 4 {
		t.Fatalf("row 0 mismatch: %+v", got4[0])
	}
	if got4[1].IP != "0.0.0.0" || got4[1].Port != 8080 || got4[1].Inode != "67890" {
		t.Fatalf("row 1 mismatch: %+v", got4[1])
	}

	tcp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0000 100 0 0 10 0
`
	got6, err := ports.ParseProcNetTCP(strings.NewReader(tcp6), true)
	if err != nil {
		t.Fatalf("ParseProcNetTCP v6: %v", err)
	}
	if len(got6) != 1 || got6[0].IP != "::1" || got6[0].Port != 5432 || got6[0].Family != 6 {
		t.Fatalf("v6 row mismatch: %+v", got6)
	}
}

func TestLinuxCollect_LiveLoopbackListener_Fixture45(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("live /proc/net/tcp test runs on Linux")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	res, err := ports.Collect(context.Background())
	if err != nil {
		t.Fatalf("ports.Collect: %v", err)
	}
	found := false
	for _, l := range res.Listeners {
		if l.Port == port && l.IP == "127.0.0.1" && l.PID > 0 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected live loopback listener port %d with PID>0 in %+v", port, res.Listeners)
	}
}
