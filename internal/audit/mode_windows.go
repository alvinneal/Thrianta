//go:build windows

package audit

// On Windows, POSIX modes do not apply; the file inherits the ACL of the
// per-user data directory (%LOCALAPPDATA%), which is private to the user.
func ensureMode(string) error { return nil }
