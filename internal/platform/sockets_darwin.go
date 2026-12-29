//go:build darwin

package platform

import (
	"context"
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

// <sys/proc_info.h>
const (
	procPIDListFDs      = 1 // proc_pidinfo: array of struct proc_fdinfo
	procPIDFDSocketInfo = 3 // proc_pidfdinfo: struct socket_fdinfo
	fdTypeSocket        = 2
	fdInfoSize          = 8 // struct proc_fdinfo { int32 fd; uint32 type }
)

// listSockets reads the TCP sockets of the processes in snap through libproc,
// the kernel interface lsof itself uses. Nothing is executed (gopsutil's
// socket listing runs lsof, so it is not used). macOS shows a process's
// sockets only to its own user and to root.
func listSockets(ctx context.Context, snap *ProcessSnapshot) {
	pidInfo, pidFDInfo, err := loadLibproc()
	if err != nil {
		snap.Gaps = append(snap.Gaps, "tcp sockets unavailable: "+err.Error())
		return
	}
	denied := 0
	for _, p := range snap.Processes {
		if ctx.Err() != nil {
			snap.Gaps = append(snap.Gaps, "tcp sockets only partly read: "+ctx.Err().Error())
			return
		}
		fds, errno := listFDs(pidInfo, p.PID)
		if errno == syscall.EPERM {
			denied++
		}
		for i := 0; i+fdInfoSize <= len(fds); i += fdInfoSize {
			if binary.LittleEndian.Uint32(fds[i+4:]) != fdTypeSocket {
				continue
			}
			fd := binary.LittleEndian.Uint32(fds[i:])
			buf := make([]byte, sockFDInfoSize)
			n, _, _ := purego.SyscallN(pidFDInfo, uintptr(p.PID), uintptr(fd), procPIDFDSocketInfo, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if int32(n) != sockFDInfoSize {
				continue // closed meanwhile
			}
			if s, ok := decodeSocketFDInfo(buf); ok {
				addTCPSocket(snap, p.PID, s)
			}
		}
	}
	if denied > 0 {
		snap.Gaps = append(snap.Gaps, fmt.Sprintf("the network connections of %d processes that belong to other users or the system cannot be read without administrator rights", denied))
	}
}

func loadLibproc() (pidInfo, pidFDInfo uintptr, err error) {
	lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return 0, 0, err
	}
	if pidInfo, err = purego.Dlsym(lib, "proc_pidinfo"); err != nil {
		return 0, 0, err
	}
	pidFDInfo, err = purego.Dlsym(lib, "proc_pidfdinfo")
	return pidInfo, pidFDInfo, err
}

// listFDs returns the process's proc_fdinfo array.
func listFDs(pidInfo uintptr, pid int32) ([]byte, syscall.Errno) {
	size := 256 * fdInfoSize
	for {
		buf := make([]byte, size)
		r, _, errno := purego.SyscallN(pidInfo, uintptr(pid), procPIDListFDs, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		n := int(int32(r))
		if n <= 0 {
			// errno is a C int; the upper half of the register is undefined
			return nil, syscall.Errno(uint32(errno))
		}
		// a full buffer may have been cut short; the cap bounds memory
		if n < size || size >= 1<<20*fdInfoSize {
			return buf[:min(n, size)], 0
		}
		size *= 4
	}
}
