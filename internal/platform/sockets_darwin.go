//go:build darwin

package platform

import "context"

// listSockets does not inspect sockets on macOS: the only source available
// without cgo (gopsutil) executes lsof, and discovery never executes
// software. Reported as a gap instead.
func listSockets(_ context.Context, snap *ProcessSnapshot) {
	snap.Gaps = append(snap.Gaps, "localhost TCP listeners and connections are not inspected on macOS (the available source executes lsof, which discovery does not do); HTTP MCP servers are not marked running")
}
