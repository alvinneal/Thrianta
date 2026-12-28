package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// sayDisk tells whether someone who has the computer, but not the password, can
// read what the agents remember and what Thrianta keeps.
func (a *App) sayDisk() {
	if a.disk == nil {
		return
	}
	switch on, known := a.disk(a.home()); {
	case on:
		fmt.Fprintln(a.Out, "The disk is encrypted, so a thief cannot read what your agents remember.")
	case known:
		fmt.Fprintln(a.Out, "THE DISK IS NOT ENCRYPTED: whoever takes this computer can read what your agents remember. Turn on FileVault (macOS) or LUKS (Linux).")
	default:
		fmt.Fprintln(a.Out, "Thrianta cannot tell whether the disk is encrypted. If not, whoever takes this computer can read what your agents remember.")
	}
}

// encryptedDisk looks in the kernel's list of disks for LUKS below the folder.
// Other ways, such as fscrypt or a disk that encrypts itself, are not known.
func encryptedDisk(root, dir string) (encrypted, known bool) {
	b, err := os.ReadFile(filepath.Join(root, "proc/self/mountinfo"))
	if err != nil {
		return false, false
	}
	best, source, number := "", "", ""
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		_, after, _ := strings.Cut(l, " - ")
		s := strings.Fields(after)
		if len(f) < 5 || len(s) < 2 {
			continue
		}
		at := strings.ReplaceAll(f[4], `\040`, " ")
		if (dir == at || strings.HasPrefix(dir, strings.TrimSuffix(at, "/")+"/")) && len(at) >= len(best) {
			best, number, source = at, f[2], s[1]
		}
	}
	disk := filepath.Join(root, "sys/dev/block", number)
	if strings.HasPrefix(number, "0:") { // btrfs has a number of its own
		to, err := filepath.EvalSymlinks(filepath.Join(root, source))
		if !strings.HasPrefix(source, "/dev/") || err != nil {
			return false, false
		}
		disk = filepath.Join(root, "sys/class/block", filepath.Base(to))
	}
	if _, err := os.Stat(disk); err != nil || number == "" {
		return false, false
	}
	return luks(disk, 0), true
}

// luks is true if all disks under this one are encrypted, or it is itself.
func luks(disk string, depth int) bool {
	if b, _ := os.ReadFile(filepath.Join(disk, "dm/uuid")); strings.HasPrefix(string(b), "CRYPT-") {
		return true
	}
	l, _ := filepath.Glob(filepath.Join(disk, "slaves/*"))
	for _, d := range l {
		if depth > 8 || !luks(d, depth+1) {
			return false
		}
	}
	return len(l) > 0
}
