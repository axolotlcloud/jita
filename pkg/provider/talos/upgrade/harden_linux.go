//go:build linux

package upgrade

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// HardenProcess makes the controller process non-dumpable and disables core
// files. The Talos provider holds machine config secrets and ephemeral
// os:admin keys in memory; a non-dumpable process can't be ptrace-attached or
// have its memory read through /proc by another process of the same user,
// and the kernel writes no core file for it. Privileged host access (root on
// the node, CAP_SYS_PTRACE, or the container runtime) is outside this
// guarantee.
func HardenProcess() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("disable core files: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("mark the process non-dumpable: %w", err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("check that the process is non-dumpable: %w", err)
	}
	if dumpable != 0 {
		return fmt.Errorf("the process is still dumpable (%d)", dumpable)
	}
	return nil
}
