package upgrade

import (
	"bytes"
	"io"
	"os"
	"reflect"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

type droppedRange struct {
	offset, length int64
}

// recordFadvise replaces fadviseDontNeed for the rest of the test and returns
// the ranges passed to it. The real hint still runs, so the file is unchanged.
func recordFadvise(t *testing.T) *[]droppedRange {
	t.Helper()
	var got []droppedRange
	orig := fadviseDontNeed
	fadviseDontNeed = func(f *os.File, offset, length int64) {
		got = append(got, droppedRange{offset: offset, length: length})
		orig(f, offset, length)
	}
	t.Cleanup(func() { fadviseDontNeed = orig })
	return &got
}

func TestWriteEtcdSnapshotDropsWrittenRangesFromPageCache(t *testing.T) {
	const mib = int64(1 << 20)
	now := time.Date(2026, 12, 12, 12, 34, 56, 0, time.UTC)

	tests := []struct {
		name      string
		chunkSize int64
		chunks    int
		want      []droppedRange
	}{
		{
			name:      "small snapshot drops only the whole file before close",
			chunkSize: 1024,
			chunks:    1,
			want:      []droppedRange{{0, 0}},
		},
		{
			name:      "aligned writes drop each 16 MiB range, then the tail",
			chunkSize: mib,
			chunks:    40,
			want:      []droppedRange{{0, 16 * mib}, {16 * mib, 16 * mib}, {0, 0}},
		},
		{
			name:      "unaligned writes drop exactly what was written since the last flush",
			chunkSize: 3 * mib,
			chunks:    13,
			want:      []droppedRange{{0, 18 * mib}, {18 * mib, 18 * mib}, {0, 0}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := recordFadvise(t)
			chunk := bytes.Repeat([]byte{0xa5}, int(tt.chunkSize))
			total := tt.chunkSize * int64(tt.chunks)

			res, err := WriteEtcdSnapshot(t.TempDir(), "cp-1", types.UID("uid-cache"), now, total,
				func(dst io.Writer) (int64, error) {
					var n int64
					for range tt.chunks {
						w, err := dst.Write(chunk)
						n += int64(w)
						if err != nil {
							return n, err
						}
					}
					return n, nil
				})
			if err != nil {
				t.Fatalf("WriteEtcdSnapshot: %v", err)
			}
			if res.SizeBytes != total {
				t.Fatalf("SizeBytes = %d, want %d", res.SizeBytes, total)
			}
			if !reflect.DeepEqual(*got, tt.want) {
				t.Fatalf("dropped ranges = %v, want %v", *got, tt.want)
			}
		})
	}
}

func TestWriteEtcdSnapshotDoesNotDropCacheOnFailure(t *testing.T) {
	got := recordFadvise(t)
	now := time.Date(2026, 12, 12, 12, 34, 56, 0, time.UTC)
	_, err := WriteEtcdSnapshot(t.TempDir(), "cp-1", types.UID("uid-cache-fail"), now, 8,
		func(dst io.Writer) (int64, error) {
			n, err := dst.Write([]byte("0123456789abcdef"))
			return int64(n), err
		})
	if err == nil {
		t.Fatal("expected size limit error")
	}
	if len(*got) != 0 {
		t.Fatalf("dropped ranges = %v, want none for a write that failed before reaching the file", *got)
	}
}
