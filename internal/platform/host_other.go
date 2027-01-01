//go:build !linux && !darwin && !windows

package platform

import (
	"context"
	"runtime"
)

const HostOS = runtime.GOOS

type unsupportedLister struct{}

func (unsupportedLister) List(context.Context) (ProcessSnapshot, error) {
	return ProcessSnapshot{Gaps: []string{"process listing not supported on " + runtime.GOOS}}, nil
}

func HostProcessLister() ProcessLister { return unsupportedLister{} }
