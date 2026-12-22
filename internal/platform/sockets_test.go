//go:build linux || darwin || windows

package platform

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
)

// TestListSocketsLive reads this test's own sockets from the running OS.
func TestListSocketsLive(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port, pid := l.Addr().(*net.TCPAddr).Port, int32(os.Getpid())

	snap := ProcessSnapshot{Processes: []Process{{PID: pid}}}
	listSockets(context.Background(), &snap)
	listening, connected := false, false
	for _, x := range snap.Listeners {
		listening = listening || x == Listener{PID: pid, Addr: "127.0.0.1", Port: port}
	}
	for _, x := range snap.Conns {
		connected = connected || x == Conn{PID: pid, RemoteAddr: "127.0.0.1", RemotePort: port}
	}
	if !listening || !connected {
		t.Fatalf("port %d: listening=%v connected=%v in %+v", port, listening, connected, snap)
	}
}

func socketFDInfo(state uint32, vflag byte, local, remote netip.AddrPort) []byte {
	b := make([]byte, sockFDInfoSize)
	binary.LittleEndian.PutUint32(b[offSoiKind:], sockInfoTCP)
	b[offVFlag] = vflag
	binary.LittleEndian.PutUint32(b[offTCPState:], state)
	put := func(addrOff, portOff int, a netip.AddrPort) {
		if a.Addr().Is4() {
			v := a.Addr().As4()
			copy(b[addrOff+12:], v[:])
		} else {
			v := a.Addr().As16()
			copy(b[addrOff:], v[:])
		}
		binary.BigEndian.PutUint16(b[portOff:], a.Port())
	}
	put(offLAddr, offLPort, local)
	put(offFAddr, offFPort, remote)
	return b
}

func TestDecodeSocketFDInfo(t *testing.T) {
	ap := netip.MustParseAddrPort
	var snap ProcessSnapshot
	for i, b := range [][]byte{
		socketFDInfo(tcpStateListen, iniIPv4, ap("127.0.0.1:11434"), ap("0.0.0.0:0")),
		socketFDInfo(tcpStateListen, iniIPv4|iniIPv6, ap("[::]:3000"), ap("[::]:0")),
		socketFDInfo(tcpStateEstablish, iniIPv4, ap("127.0.0.1:50000"), ap("127.0.0.1:11434")),
		socketFDInfo(tcpStateEstablish, iniIPv6, ap("[::1]:50001"), ap("[::1]:3000")),
		socketFDInfo(tcpStateEstablish, iniIPv6, ap("[::ffff:127.0.0.1]:50002"), ap("[::ffff:127.0.0.1]:3000")),
		socketFDInfo(tcpStateEstablish, iniIPv4, ap("10.0.0.2:50003"), ap("93.184.216.34:443")), // remote: not recorded
		socketFDInfo(5, iniIPv4, ap("127.0.0.1:50004"), ap("127.0.0.1:3000")),                   // closing: not recorded
	} {
		s, ok := decodeSocketFDInfo(b)
		if !ok {
			t.Fatalf("socket %d not decoded", i)
		}
		addTCPSocket(&snap, int32(i), s)
	}
	wantL := []Listener{{0, "127.0.0.1", 11434}, {1, "::", 3000}}
	wantC := []Conn{{2, "127.0.0.1", 11434}, {3, "::1", 3000}, {4, "127.0.0.1", 3000}}
	if len(snap.Listeners) != len(wantL) || len(snap.Conns) != len(wantC) {
		t.Fatalf("got %+v", snap)
	}
	for i := range wantL {
		if snap.Listeners[i] != wantL[i] {
			t.Errorf("listener %d: %+v", i, snap.Listeners[i])
		}
	}
	for i := range wantC {
		if snap.Conns[i] != wantC[i] {
			t.Errorf("conn %d: %+v", i, snap.Conns[i])
		}
	}
	udp := socketFDInfo(tcpStateListen, iniIPv4, ap("127.0.0.1:53"), ap("0.0.0.0:0"))
	udp[offSoiKind] = 1
	if _, ok := decodeSocketFDInfo(udp); ok {
		t.Error("a non-TCP socket was decoded as TCP")
	}
	if _, ok := decodeSocketFDInfo(udp[:100]); ok {
		t.Error("a short buffer was decoded")
	}
}
