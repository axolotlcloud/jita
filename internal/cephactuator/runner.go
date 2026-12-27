// Package cephactuator implements jita-ceph-actuator: a read-only service
// that observes Ceph through a CephX user with read-only command caps and
// serves the result to jita's Talos provider over authenticated TLS.
package cephactuator

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"
)

// observeSource is the observer program. It is passed to Python with -c, so
// the program that runs is always the one built into this binary.
//
//go:embed observe.py
var observeSource string

// Runner runs the observer as a child process with bounded time and output.
type Runner struct {
	// Python is the interpreter with the Ceph v19.2.3 rados binding.
	Python string
	// User is the CephX user without the "client." prefix.
	User string
	// Keyring is the path of the kubelet-mounted keyring file.
	Keyring string
	// CommandTimeout bounds connecting and each command.
	CommandTimeout time.Duration
	// OKToStopTimeout bounds the per-host osd ok-to-stop loop; remaining
	// hosts are marked errored instead of failing the whole cycle. Zero uses
	// observe.py's default (2 * CommandTimeout).
	OKToStopTimeout time.Duration
	// CycleTimeout bounds the whole observer process.
	CycleTimeout time.Duration
	// MaxOutputBytes bounds the observer's stdout.
	MaxOutputBytes int64
}

// maxStderrBytes bounds what is kept of the observer's stderr for logs.
const maxStderrBytes = 8 << 10

type observerInput struct {
	User            string `json:"user"`
	Keyring         string `json:"keyring"`
	MonHost         string `json:"mon_host"`
	Timeout         int64  `json:"timeout"`
	OKToStopTimeout int64  `json:"ok_to_stop_timeout,omitempty"`
}

// Observe runs the fixed command list against monHost and returns the
// decoded envelope. stderr holds at most a few KiB of the observer's stderr.
func (r *Runner) Observe(ctx context.Context, monHost string) (env *envelope, stderr string, err error) {
	in, err := json.Marshal(observerInput{
		User:            r.User,
		Keyring:         r.Keyring,
		MonHost:         monHost,
		Timeout:         int64(r.CommandTimeout / time.Second),
		OKToStopTimeout: int64(r.OKToStopTimeout / time.Second),
	})
	if err != nil {
		return nil, "", err
	}
	out, stderr, err := r.run(ctx, observeSource, in)
	if err != nil {
		return nil, stderr, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var e envelope
	if err := dec.Decode(&e); err != nil {
		return nil, stderr, fmt.Errorf("decode observer output: %w", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, stderr, errors.New("trailing data after the observer output")
	}
	return &e, stderr, nil
}

// run executes a Python program with input on stdin, in isolated mode
// (-I: no PYTHON* variables, no user site, no script directory on the path)
// and with a minimal environment.
func (r *Runner) run(ctx context.Context, program string, input []byte) ([]byte, string, error) {
	if r.CommandTimeout < time.Second || r.CycleTimeout <= r.CommandTimeout || r.MaxOutputBytes <= 0 {
		return nil, "", errors.New("runner limits are not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, r.CycleTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Python, "-I", "-c", program) // #nosec G204 -- fixed interpreter flag and embedded program
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(input)
	stdout := &limitedBuffer{max: r.MaxOutputBytes}
	stderr := &limitedBuffer{max: maxStderrBytes, discard: true}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	switch {
	case stdout.overflow:
		return nil, stderr.String(), fmt.Errorf("observer output larger than %d bytes", r.MaxOutputBytes)
	case ctx.Err() != nil:
		return nil, stderr.String(), fmt.Errorf("observer did not finish within %s", r.CycleTimeout)
	case err != nil:
		return nil, stderr.String(), fmt.Errorf("observer failed: %w", err)
	}
	return stdout.Bytes(), stderr.String(), nil
}

// limitedBuffer keeps at most max bytes. Past that it either fails the write
// (stdout: a cut document is no evidence) or drops the rest (stderr). It
// deliberately has no ReadFrom, so io.Copy can't bypass the limit.
type limitedBuffer struct {
	buf      bytes.Buffer
	max      int64
	discard  bool
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := b.max - int64(b.buf.Len())
	if int64(len(p)) <= room {
		return b.buf.Write(p)
	}
	b.overflow = true
	if b.discard {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return 0, errors.New("output limit exceeded")
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }
