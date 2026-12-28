//go:build !linux

package upgrade

import "os"

func fadviseDontNeedFile(_ *os.File, _, _ int64) {}
