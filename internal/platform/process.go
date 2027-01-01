package platform

import "context"

// Process is one entry of the process table. Cmdline is already redacted by
// the lister; environments are never read.
type Process struct {
	PID      int32    `json:"pid"`
	PPID     int32    `json:"ppid"`
	Name     string   `json:"name"`
	Exe      string   `json:"exe,omitempty"`
	Cmdline  []string `json:"cmdline,omitempty"`
	Username string   `json:"username,omitempty"`
}

// Listener is a listening TCP socket.
type Listener struct {
	PID  int32  `json:"pid"`
	Addr string `json:"addr"`
	Port int    `json:"port"`
}

// Conn is an established TCP connection from a local process.
type Conn struct {
	PID        int32  `json:"pid"`
	RemoteAddr string `json:"raddr"`
	RemotePort int    `json:"rport"`
}

// ProcessSnapshot is what a ProcessLister returns. Gaps holds human-readable
// reasons for anything that could not be seen (e.g. other users' processes).
type ProcessSnapshot struct {
	Processes []Process  `json:"processes"`
	Listeners []Listener `json:"listeners"`
	Conns     []Conn     `json:"conns"`
	Gaps      []string   `json:"gaps,omitempty"`
}

// ProcessLister reads the process table without executing anything.
type ProcessLister interface {
	List(ctx context.Context) (ProcessSnapshot, error)
}

// StaticProcessLister returns a fixed snapshot (fixtures, tests).
type StaticProcessLister struct{ Snapshot ProcessSnapshot }

func (s StaticProcessLister) List(context.Context) (ProcessSnapshot, error) { return s.Snapshot, nil }
