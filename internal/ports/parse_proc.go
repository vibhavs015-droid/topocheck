package ports

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

type ProcListener struct {
	IP     string
	Port   uint16
	Family int
	Inode  string
}

// ParseProcNetTCP parses /proc/net/tcp (isV6 false) or /proc/net/tcp6
// (isV6 true). Only rows in LISTEN state ("0A") are returned.
func ParseProcNetTCP(r io.Reader, isV6 bool) ([]ProcListener, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)

	var out []ProcListener
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "sl ") || line == "sl" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return nil, fmt.Errorf("parse proc net tcp line %d: too few fields", lineNo)
		}
		// Columns: sl local_address rem_address st ... inode(9)
		if fields[3] != "0A" {
			continue
		}
		if len(fields) < 10 {
			return nil, fmt.Errorf("parse proc net tcp line %d: missing inode column", lineNo)
		}

		ipHex, portHex, ok := strings.Cut(fields[1], ":")
		if !ok || ipHex == "" || portHex == "" {
			return nil, fmt.Errorf("parse proc net tcp line %d: invalid local address", lineNo)
		}
		portBits, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			return nil, fmt.Errorf("parse proc net tcp line %d: invalid port", lineNo)
		}
		ip, err := decodeProcIP(ipHex, isV6)
		if err != nil {
			return nil, fmt.Errorf("parse proc net tcp line %d: %w", lineNo, err)
		}

		family := 4
		if isV6 {
			family = 6
		}
		out = append(out, ProcListener{
			IP:     ip,
			Port:   uint16(portBits),
			Family: family,
			Inode:  fields[9],
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeProcIP(hexIP string, isV6 bool) (string, error) {
	raw, err := hex.DecodeString(hexIP)
	if err != nil {
		return "", fmt.Errorf("invalid hex address")
	}
	if !isV6 {
		if len(raw) != 4 {
			return "", fmt.Errorf("invalid IPv4 address length")
		}
		// /proc encodes IPv4 as a little-endian 32-bit word.
		rev := [4]byte{raw[3], raw[2], raw[1], raw[0]}
		return net.IP(rev[:]).String(), nil
	}
	if len(raw) != 16 {
		return "", fmt.Errorf("invalid IPv6 address length")
	}
	// /proc encodes IPv6 as four little-endian 32-bit words.
	var rev [16]byte
	for word := 0; word < 4; word++ {
		base := word * 4
		rev[base+0] = raw[base+3]
		rev[base+1] = raw[base+2]
		rev[base+2] = raw[base+1]
		rev[base+3] = raw[base+0]
	}
	return net.IP(rev[:]).String(), nil
}
