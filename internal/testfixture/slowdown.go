package testfixture

import (
	"runtime/debug"
	"slices"
	"time"
)

// Slowdown is what a time limit in a test is multiplied with: "go test -race"
// needs up to 20 times as long.
func Slowdown() time.Duration {
	b, ok := debug.ReadBuildInfo()
	if ok && slices.Contains(b.Settings, debug.BuildSetting{Key: "-race", Value: "true"}) {
		return 20
	}
	return 1
}
