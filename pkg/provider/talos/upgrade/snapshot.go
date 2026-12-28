// Package upgrade implements the Tier 2 in-cluster Talos controller that
// executes bounded UpgradeOS, UpgradeK8s, Reboot, and EtcdSnapshot operations
// after a jita AccessRequest approval.
package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/axolotlcloud/jita/internal/redact"
)

// ErrSnapshotStorage marks internal filesystem/storage errors while persisting
// an etcd snapshot. Callers must log the full wrapped error internally and
// persist only SafeSnapshotError(err) in TalosUpgrade.status so host paths and
// filesystem details are never exposed to requesters.
var ErrSnapshotStorage = errors.New("etcd snapshot storage error")

// SafeSnapshotError returns a requester-safe message for snapshot errors,
// redacting internal filesystem paths and os.PathError details.
func SafeSnapshotError(err error) string {
	if err == nil {
		return ""
	}
	var pathErr *os.PathError
	var linkErr *os.LinkError
	if errors.Is(err, ErrSnapshotStorage) || errors.As(err, &pathErr) || errors.As(err, &linkErr) {
		return "etcd snapshot storage failed (see controller logs)"
	}
	return redact.Message("etcd snapshot", "", err)
}

// EtcdSnapshotResult contains safe metadata for an etcd snapshot stored inside
// the controller's configured snapshot directory. Raw snapshot bytes and full
// filesystem paths are never exposed to requesters.
type EtcdSnapshotResult struct {
	Node      string
	SizeBytes int64
	SHA256    string
	FileName  string
}

// WriteEtcdSnapshot streams an etcd snapshot into a controller-generated file
// inside dir using os.OpenRoot (preventing path traversal and symlink escapes).
// Files are written to a 0600 temporary file, hashed with SHA-256 while
// enforcing maxBytes, fsynced, and atomically renamed into place. Every
// snapshotCacheFlushInterval bytes, and once more before close, the written
// range is fsynced and dropped from the page cache so a large snapshot does not
// fill the controller's cgroup memory with dirty and cached pages.
func WriteEtcdSnapshot(
	dir string,
	node string,
	reqUID types.UID,
	now time.Time,
	maxBytes int64,
	fetch func(dst io.Writer) (int64, error),
) (EtcdSnapshotResult, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return EtcdSnapshotResult{}, fmt.Errorf("%w: etcd snapshot directory %q must be an absolute path", ErrSnapshotStorage, dir)
	}
	if maxBytes <= 0 {
		return EtcdSnapshotResult{}, errors.New("maxBytes must be positive")
	}
	if fetch == nil {
		return EtcdSnapshotResult{}, errors.New("snapshot fetch function is nil")
	}

	safeNode := sanitizeFilenameToken(node)
	safeUID := sanitizeFilenameToken(string(reqUID))
	if safeNode == "" || safeUID == "" {
		return EtcdSnapshotResult{}, errors.New("invalid node name or request UID for snapshot filename")
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return EtcdSnapshotResult{}, fmt.Errorf("%w: open etcd snapshot directory %q: %w", ErrSnapshotStorage, dir, err)
	}
	defer func() { _ = root.Close() }()

	ts := now.UTC().Format("20060102T150405Z")
	finalName := fmt.Sprintf("etcd-snapshot-%s-%s-%s.db", safeNode, safeUID, ts)
	tmpName := "." + finalName + ".tmp"

	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return EtcdSnapshotResult{}, fmt.Errorf("%w: create temp snapshot file %q: %w", ErrSnapshotStorage, tmpName, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = f.Close()
			_ = root.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	lw := &limitedWriter{
		w:   io.MultiWriter(newCacheDroppingWriter(f), hasher),
		max: maxBytes,
	}

	written, err := fetch(lw)
	if err != nil {
		return EtcdSnapshotResult{}, err
	}
	if lw.overflowed || written > maxBytes {
		return EtcdSnapshotResult{}, fmt.Errorf("etcd snapshot exceeded maximum allowed size of %d bytes", maxBytes)
	}
	if lw.written == 0 {
		return EtcdSnapshotResult{}, errors.New("etcd snapshot stream returned 0 bytes")
	}
	if err := f.Sync(); err != nil {
		return EtcdSnapshotResult{}, fmt.Errorf("%w: sync snapshot file: %w", ErrSnapshotStorage, err)
	}
	fadviseDontNeed(f, 0, 0)
	if err := f.Close(); err != nil {
		return EtcdSnapshotResult{}, fmt.Errorf("%w: close snapshot file: %w", ErrSnapshotStorage, err)
	}
	if err := root.Rename(tmpName, finalName); err != nil {
		return EtcdSnapshotResult{}, fmt.Errorf("%w: commit snapshot file %q: %w", ErrSnapshotStorage, finalName, err)
	}
	cleanupTmp = false

	return EtcdSnapshotResult{
		Node:      node,
		SizeBytes: lw.written,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		FileName:  finalName,
	}, nil
}

type limitedWriter struct {
	w          io.Writer
	max        int64
	written    int64
	overflowed bool
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.written+int64(len(p)) > l.max {
		l.overflowed = true
		return 0, fmt.Errorf("snapshot size exceeds limit of %d bytes", l.max)
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

func sanitizeFilenameToken(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == '.':
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// snapshotCacheFlushInterval bounds how much dirty and cached page cache a
// snapshot write accumulates before it calls Sync and FADV_DONTNEED. Dirty
// pages count against the container's cgroup memory until writeback finishes,
// and writeback to network block storage (such as Ceph RBD) is slow, so an
// unbounded write of a 100+ MiB snapshot can OOM-kill the controller. 16 MiB
// keeps that bounded without an fsync per small write.
const snapshotCacheFlushInterval int64 = 16 << 20

// fadviseDontNeed is fadviseDontNeedFile, kept in a variable so tests can
// record the ranges a snapshot write drops. Tests that replace it must not run
// in parallel.
var fadviseDontNeed = fadviseDontNeedFile

// cacheDroppingWriter writes sequentially to f from offset 0. Every
// snapshotCacheFlushInterval bytes it fsyncs f and drops the range written
// since the last flush from the page cache. It must wrap a fresh file opened
// for writing at offset 0; callers still Sync and drop the tail before close.
type cacheDroppingWriter struct {
	f       *os.File
	written int64
	flushed int64
}

func newCacheDroppingWriter(f *os.File) *cacheDroppingWriter {
	return &cacheDroppingWriter{f: f}
}

// Write writes p to f. If the periodic Sync fails, Write returns the number of
// bytes that reached the file together with the Sync error, so the stream
// stops.
func (w *cacheDroppingWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	w.written += int64(n)
	if err != nil {
		return n, err
	}
	if pending := w.written - w.flushed; pending >= snapshotCacheFlushInterval {
		if syncErr := w.f.Sync(); syncErr != nil {
			return n, syncErr
		}
		fadviseDontNeed(w.f, w.flushed, pending)
		w.flushed = w.written
	}
	return n, nil
}
