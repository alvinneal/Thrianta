//go:build darwin

package platform

// HostOS is the operating system this build targets.
const HostOS = "darwin"

// HostProcessLister returns the live process lister for this OS.
func HostProcessLister() ProcessLister { return hostLister{} }
