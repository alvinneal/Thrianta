package platform

import (
	"context"
	"errors"
)

// The interfaces below belong to later phases. Phase 1 defines them with a
// no-op implementation only, so the core can be wired against them without
// any OS enforcement existing yet.

// ErrNotImplemented is returned by every no-op adapter.
var ErrNotImplemented = errors.New("not implemented in this phase")

// Isolator runs work inside an isolated workspace (gVisor; Phase 2).
type Isolator interface {
	Available(ctx context.Context) error
}

// HostSensor observes host agents (eBPF / Endpoint Security / ETW; Phase 3+).
type HostSensor interface {
	Start(ctx context.Context) error
	Stop() error
}

// HostEnforcer enforces decisions on host agents (BPF-LSM / ES / WFP).
type HostEnforcer interface {
	Enforce(ctx context.Context, action string) error
}

// ProcessIdentity attributes a process to an agent identity.
type ProcessIdentity interface {
	Identify(ctx context.Context, pid int32) (string, error)
}

type Noop struct{}

func (Noop) Available(context.Context) error                 { return ErrNotImplemented }
func (Noop) Start(context.Context) error                     { return ErrNotImplemented }
func (Noop) Stop() error                                     { return nil }
func (Noop) Enforce(context.Context, string) error           { return ErrNotImplemented }
func (Noop) Identify(context.Context, int32) (string, error) { return "", ErrNotImplemented }

var (
	_ Isolator        = Noop{}
	_ HostSensor      = Noop{}
	_ HostEnforcer    = Noop{}
	_ ProcessIdentity = Noop{}
)
