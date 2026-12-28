//go:build linux

package upgrade

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
)

// residentPages maps [offset, offset+length) of path read-only and returns how
// many of its pages are in the page cache and how many pages it spans. Mapping
// the file does not fault pages in, so the count reflects what earlier I/O
// left behind.
func residentPages(t *testing.T, path string, offset, length int64) (resident, total int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	data, err := unix.Mmap(int(f.Fd()), offset, int(length), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		t.Fatalf("mmap %s: %v", path, err)
	}
	defer func() { _ = unix.Munmap(data) }()
	pageSize := unix.Getpagesize()
	vec := make([]byte, (len(data)+pageSize-1)/pageSize)
	// x/sys/unix has no mincore wrapper on Linux.
	if _, _, errno := unix.Syscall(unix.SYS_MINCORE,
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&vec[0]))); errno != 0 {
		t.Fatalf("mincore %s: %v", path, errno)
	}
	for _, v := range vec {
		if v&1 != 0 {
			resident++
		}
	}
	return resident, len(vec)
}

// TestWriteEtcdSnapshotLeavesWrittenPagesOutOfCache checks the effect the
// cache-dropping writer exists for: while a snapshot is being written, the
// ranges already flushed are not in the page cache, and once
// WriteEtcdSnapshot returns, none of the file is.
func TestWriteEtcdSnapshotLeavesWrittenPagesOutOfCache(t *testing.T) {
	const mib = int64(1 << 20)
	dir := t.TempDir()
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	if st.Type == unix.TMPFS_MAGIC || st.Type == unix.RAMFS_MAGIC {
		t.Skipf("%s is on a memory-backed filesystem, whose pages can't leave the cache; set TMPDIR to a disk-backed directory", dir)
	}

	now := time.Date(2026, 12, 12, 12, 34, 56, 0, time.UTC)
	node, uid := "cp-1", types.UID("uid-mincore")
	tmpPath := filepath.Join(dir, fmt.Sprintf(".etcd-snapshot-%s-%s-%s.db.tmp", node, uid, now.Format("20060102T150405Z")))
	chunk := bytes.Repeat([]byte{0x5a}, int(mib))
	const chunks = 40 // flushes at 16 and 32 MiB, leaving an 8 MiB tail

	res, err := WriteEtcdSnapshot(dir, node, uid, now, chunks*mib,
		func(dst io.Writer) (int64, error) {
			var n int64
			for range chunks {
				w, err := dst.Write(chunk)
				n += int64(w)
				if err != nil {
					return n, err
				}
			}

			// The unflushed tail was just written, so it is in the cache. If it
			// isn't, this filesystem doesn't cache writes and the check below
			// would pass for the wrong reason.
			if tail, total := residentPages(t, tmpPath, 32*mib, 8*mib); tail == 0 {
				t.Skipf("none of the %d pages just written are cached; this filesystem doesn't show the effect", total)
			}
			if flushed, total := residentPages(t, tmpPath, 0, 32*mib); flushed != 0 {
				t.Errorf("%d of %d pages in the flushed first 32 MiB are still cached mid-write", flushed, total)
			}
			return n, nil
		})
	if err != nil {
		t.Fatalf("WriteEtcdSnapshot: %v", err)
	}
	if resident, total := residentPages(t, filepath.Join(dir, res.FileName), 0, res.SizeBytes); resident != 0 {
		t.Fatalf("%d of %d pages of the committed snapshot are still cached", resident, total)
	}
}
