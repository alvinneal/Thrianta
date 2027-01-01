//go:build linux || windows

package platform

import (
	"context"
	"fmt"
	"net"

	gnet "github.com/shirou/gopsutil/v4/net"
)

// listSockets reads TCP sockets without executing anything: procfs on
// Linux, iphlpapi on Windows.
func listSockets(ctx context.Context, snap *ProcessSnapshot) {
	conns, err := gnet.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		snap.Gaps = append(snap.Gaps, "tcp sockets unavailable: "+err.Error())
	}
	noPID := 0
	for _, c := range conns {
		if c.Pid == 0 {
			noPID++
			continue
		}
		switch c.Status {
		case "LISTEN":
			snap.Listeners = append(snap.Listeners, Listener{PID: c.Pid, Addr: c.Laddr.IP, Port: int(c.Laddr.Port)})
		case "ESTABLISHED":
			if ip := net.ParseIP(c.Raddr.IP); ip != nil && ip.IsLoopback() {
				snap.Conns = append(snap.Conns, Conn{PID: c.Pid, RemoteAddr: c.Raddr.IP, RemotePort: int(c.Raddr.Port)})
			}
		}
	}
	if noPID > 0 {
		snap.Gaps = append(snap.Gaps, fmt.Sprintf("the owner of %d network connections cannot be identified without administrator rights", noPID))
	}
}
