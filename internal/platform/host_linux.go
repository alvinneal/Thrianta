//go:build linux

package platform

// HostOS is the operating system this build targets.
const HostOS = "linux"

// HostProcessLister returns the live process lister for this OS.
func HostProcessLister() ProcessLister { return hostLister{} }
