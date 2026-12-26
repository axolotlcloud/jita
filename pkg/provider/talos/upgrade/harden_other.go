//go:build !linux

package upgrade

import "errors"

// HardenProcess fails outside Linux, where jita can't make the process
// non-dumpable.
func HardenProcess() error {
	return errors.New("the Talos provider runs only on Linux, where it can make itself non-dumpable")
}
