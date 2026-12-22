package platform

import (
	"encoding/binary"
	"net/netip"
)

// The macOS kernel describes a socket as struct socket_fdinfo
// (<sys/proc_info.h>), the same on amd64 and arm64. The decoder has no build
// tag so that it is tested on every OS. Offsets are from the start of the
// struct: proc_fileinfo is 24 bytes, socket_info follows.
const (
	sockFDInfoSize = 792

	offSoiKind  = 24 + 232 // int: SOCKINFO_TCP for TCP
	offSoiProto = 24 + 240 // union; tcp_sockinfo for TCP
	offFPort    = offSoiProto + 0
	offLPort    = offSoiProto + 4
	offVFlag    = offSoiProto + 24 // INI_IPV4, INI_IPV6
	offFAddr    = offSoiProto + 32
	offLAddr    = offSoiProto + 48
	offTCPState = offSoiProto + 80

	sockInfoTCP       = 2
	iniIPv4           = 1
	iniIPv6           = 2
	tcpStateListen    = 1
	tcpStateEstablish = 4
)

type tcpSocket struct {
	state         uint32
	local, remote netip.AddrPort
}

// decodeSocketFDInfo returns the TCP socket b describes; ok is false for
// any other kind of socket and for a buffer that is too short.
func decodeSocketFDInfo(b []byte) (s tcpSocket, ok bool) {
	if len(b) < sockFDInfoSize || binary.LittleEndian.Uint32(b[offSoiKind:]) != sockInfoTCP {
		return s, false
	}
	vflag := b[offVFlag]
	addr := func(off int) netip.Addr {
		// An IPv4 address is in the last 4 of the 16 bytes. A dual-stack
		// listener has both flags and holds an IPv6 (wildcard) address.
		if vflag&iniIPv4 != 0 && vflag&iniIPv6 == 0 {
			return netip.AddrFrom4([4]byte(b[off+12 : off+16]))
		}
		return netip.AddrFrom16([16]byte(b[off : off+16])).Unmap()
	}
	// a port is an int holding 16 bits in network byte order
	port := func(off int) uint16 { return binary.BigEndian.Uint16(b[off:]) }
	s.state = binary.LittleEndian.Uint32(b[offTCPState:])
	s.local = netip.AddrPortFrom(addr(offLAddr), port(offLPort))
	s.remote = netip.AddrPortFrom(addr(offFAddr), port(offFPort))
	return s, true
}

// addTCPSocket records a socket of a process if it is a listener or an
// established connection to this machine.
func addTCPSocket(snap *ProcessSnapshot, pid int32, s tcpSocket) {
	switch s.state {
	case tcpStateListen:
		snap.Listeners = append(snap.Listeners, Listener{PID: pid, Addr: s.local.Addr().String(), Port: int(s.local.Port())})
	case tcpStateEstablish:
		if s.remote.Addr().IsLoopback() {
			snap.Conns = append(snap.Conns, Conn{PID: pid, RemoteAddr: s.remote.Addr().String(), RemotePort: int(s.remote.Port())})
		}
	}
}
