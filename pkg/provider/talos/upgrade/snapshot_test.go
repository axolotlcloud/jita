package upgrade

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

func TestWriteEtcdSnapshotAtomicAndBounded(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("fake-etcd-snapshot-bytes-0123456789")
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])
	now := time.Date(2026, 12, 12, 12, 34, 56, 0, time.UTC)

	res, err := WriteEtcdSnapshot(
		dir,
		"cp-1",
		types.UID("uid-abc-123"),
		now,
		1024,
		func(dst io.Writer) (int64, error) {
			return io.Copy(dst, bytes.NewReader(payload))
		},
	)
	if err != nil {
		t.Fatalf("WriteEtcdSnapshot: %v", err)
	}
	if res.Node != "cp-1" || res.SizeBytes != int64(len(payload)) || res.SHA256 != wantHex {
		t.Fatalf("unexpected snapshot metadata: %+v", res)
	}
	if strings.Contains(res.FileName, "/") || strings.Contains(res.FileName, "..") {
		t.Fatalf("snapshot fileName must be a safe basename, got %q", res.FileName)
	}

	fullPath := filepath.Join(dir, res.FileName)
	info, err := os.Stat(fullPath)
	if err != nil {
		t.Fatalf("stat snapshot file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %#o", info.Mode().Perm())
	}
	gotBytes, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("snapshot contents mismatch")
	}

	// No temp files left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected exactly 1 file in snapshot dir, got %d", len(entries))
	}
}

func TestWriteEtcdSnapshotRejectsInvalidDirAndSizeOverflow(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	t.Run("relative directory rejected", func(t *testing.T) {
		_, err := WriteEtcdSnapshot("relative/dir", "cp-1", types.UID("uid-1"), now, 1024,
			func(dst io.Writer) (int64, error) {
				n, wErr := io.WriteString(dst, "data")
				return int64(n), wErr
			})
		if err == nil || !strings.Contains(err.Error(), "absolute path") {
			t.Fatalf("expected absolute path error, got %v", err)
		}
	})

	t.Run("exceeding maxBytes removes temp file and fails", func(t *testing.T) {
		dir := t.TempDir()
		_, err := WriteEtcdSnapshot(dir, "cp-1", types.UID("uid-2"), now, 8,
			func(dst io.Writer) (int64, error) {
				n, wErr := dst.Write([]byte("0123456789abcdef"))
				return int64(n), wErr
			})
		if err == nil || !strings.Contains(err.Error(), "exceeds limit") {
			t.Fatalf("expected size limit error, got %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected failed snapshot to leave 0 files, got %d", len(entries))
		}
	})

	t.Run("empty snapshot rejected and cleaned up", func(t *testing.T) {
		dir := t.TempDir()
		_, err := WriteEtcdSnapshot(dir, "cp-1", types.UID("uid-3"), now, 1024,
			func(_ io.Writer) (int64, error) {
				return 0, nil
			})
		if err == nil || !strings.Contains(err.Error(), "0 bytes") {
			t.Fatalf("expected empty snapshot error, got %v", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected empty snapshot to leave 0 files, got %d", len(entries))
		}
	})

	t.Run("symlink escape blocked by OpenRoot", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		targetName := "etcd-cp-1-uid-4-20261212T120000Z.snapshot"
		if err := os.Symlink(filepath.Join(outside, "escaped"), filepath.Join(dir, targetName)); err != nil {
			t.Fatal(err)
		}
		// WriteEtcdSnapshot writes to a temp file and atomically renames over
		// or refuses symlink traversal; even if renamed, outside dir MUST stay empty.
		_, _ = WriteEtcdSnapshot(dir, "cp-1", types.UID("uid-4"), now, 1024,
			func(dst io.Writer) (int64, error) {
				n, wErr := dst.Write([]byte("snap"))
				return int64(n), wErr
			})
		outEntries, err := os.ReadDir(outside)
		if err != nil {
			t.Fatal(err)
		}
		if len(outEntries) != 0 {
			t.Fatalf("expected zero files written outside snapshot root, got %d", len(outEntries))
		}
	})

	t.Run("SafeSnapshotError redacts filesystem paths", func(t *testing.T) {
		_, err := WriteEtcdSnapshot("/nonexistent/secret/host/path/snapshots", "cp-1", types.UID("uid-5"), now, 1024,
			func(_ io.Writer) (int64, error) { return 0, nil })
		if err == nil {
			t.Fatal("expected error for nonexistent snapshot dir")
		}
		safe := SafeSnapshotError(err)
		if strings.Contains(safe, "/nonexistent") || strings.Contains(safe, "secret/host/path") {
			t.Fatalf("SafeSnapshotError leaked host path: %q", safe)
		}
		if !strings.Contains(safe, "storage failed") {
			t.Fatalf("expected generic storage failure message, got %q", safe)
		}
	})
}
