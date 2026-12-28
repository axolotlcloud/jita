//go:build linux

package upgrade

import (
	"os"

	"golang.org/x/sys/unix"
)

// fadviseDontNeedFile hints the kernel to drop clean page-cache pages for
// [offset, offset+length) of f (length == 0 drops through EOF). Callers must
// Sync first for written ranges, because Linux ignores FADV_DONTNEED on dirty
// pages. Errors are ignored because advisory hints are best-effort across
// filesystems.
func fadviseDontNeedFile(f *os.File, offset, length int64) {
	if f == nil || length < 0 {
		return
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.Fadvise(int(fd), offset, length, unix.FADV_DONTNEED) //nolint:gosec // fd comes from live *os.File via SyscallConn
	})
}
