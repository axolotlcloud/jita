package redact

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/go-logr/logr"
	"k8s.io/klog/v2"
)

// Logger returns l with every error it logs replaced by Err: the err argument
// of Error and any error-typed key/value, including values added with
// WithValues. Messages and other values are logged as they are, so callers
// must not format error text into them.
func Logger(l logr.Logger) logr.Logger {
	s := l.GetSink()
	if s == nil {
		return l
	}
	if _, ok := s.(*sink); ok {
		return l
	}
	return logr.New(&sink{inner: s})
}

type sink struct {
	inner logr.LogSink
}

var (
	_ logr.LogSink          = (*sink)(nil)
	_ logr.CallDepthLogSink = (*sink)(nil)
)

func (s *sink) Init(info logr.RuntimeInfo) {
	info.CallDepth++
	s.inner.Init(info)
}

// maxLogVerbosity caps Info verbosity below client-go's V(6..9) request
// URL, header, and body tracing, which can log Secret bodies as plain strings.
const maxLogVerbosity = 6

func (s *sink) Enabled(level int) bool {
	if level >= maxLogVerbosity {
		return false
	}
	return s.inner.Enabled(level)
}

func (s *sink) Info(level int, msg string, kv ...any) {
	if level >= maxLogVerbosity {
		return
	}
	s.inner.Info(level, msg, redactValues(kv)...)
}

func (s *sink) Error(err error, msg string, kv ...any) {
	s.inner.Error(Err(err), msg, redactValues(kv)...)
}

func (s *sink) WithValues(kv ...any) logr.LogSink {
	return &sink{inner: s.inner.WithValues(redactValues(kv)...)}
}

func (s *sink) WithName(name string) logr.LogSink {
	return &sink{inner: s.inner.WithName(name)}
}

func (s *sink) WithCallDepth(depth int) logr.LogSink {
	if cd, ok := s.inner.(logr.CallDepthLogSink); ok {
		return &sink{inner: cd.WithCallDepth(depth)}
	}
	return s
}

// PanicValue returns a safe log value for a recovered panic: Err(err) when v
// is an error, and a redacted error carrying Withheld otherwise. Returning a
// redacted error makes it idempotent when logged through ReplaceAttr or
// redact.Logger.
func PanicValue(v any) error {
	if e, ok := v.(error); ok {
		return Err(e)
	}
	return redactedError{reason: Withheld}
}

func isPanicKey(key string) bool {
	return key == "panic" || key == "panicGoValue"
}

func redactValues(kv []any) []any {
	var out []any
	for i := 0; i+1 < len(kv); i += 2 {
		key, _ := kv[i].(string)
		v := kv[i+1]
		var repl any
		var changed bool
		if isPanicKey(key) {
			repl = PanicValue(v)
			changed = true
		} else if e, ok := v.(error); ok {
			repl = Err(e)
			changed = true
		}
		if !changed {
			continue
		}
		if out == nil {
			out = append([]any(nil), kv...)
		}
		out[i+1] = repl
	}
	if out == nil {
		return kv
	}
	return out
}

// ReplaceAttr is a slog.HandlerOptions.ReplaceAttr that logs every
// error-typed attribute as Reason and withholds preformatted panic
// attributes. It also covers logr.FromSlogHandler, which passes logr's err
// argument as an error attribute.
func ReplaceAttr(_ []string, a slog.Attr) slog.Attr {
	if isPanicKey(a.Key) {
		return slog.String(a.Key, PanicValue(a.Value.Any()).Error())
	}
	if a.Value.Kind() != slog.KindAny {
		return a
	}
	if e, ok := a.Value.Any().(error); ok {
		return slog.String(a.Key, Reason(e))
	}
	return a
}

// DependencyLogger returns a logger for unstructured third-party sinks such as
// klog (used by client-go, including exec credential refresh errors logged via
// klog.Errorf at default verbosity). Every message and key/value from the
// dependency is replaced with a fixed message and byte count, while any
// error-typed argument is reduced to Err.
func DependencyLogger(l logr.Logger) logr.Logger {
	s := l.GetSink()
	if s == nil {
		return l
	}
	if _, ok := s.(*depSink); ok {
		return l
	}
	return logr.New(&depSink{inner: s})
}

type depSink struct {
	inner logr.LogSink
}

var (
	_ logr.LogSink          = (*depSink)(nil)
	_ logr.CallDepthLogSink = (*depSink)(nil)
)

func (s *depSink) Init(info logr.RuntimeInfo) {
	info.CallDepth++
	s.inner.Init(info)
}

func (s *depSink) Enabled(level int) bool {
	if level >= maxLogVerbosity {
		return false
	}
	return s.inner.Enabled(level)
}

func (s *depSink) Info(level int, msg string, _ ...any) {
	if level >= maxLogVerbosity {
		return
	}
	s.inner.Info(level, "dependency log line withheld", "bytes", len(msg))
}

func (s *depSink) Error(err error, msg string, _ ...any) {
	s.inner.Error(Err(err), "dependency error log withheld", "bytes", len(msg))
}

func (s *depSink) WithValues(_ ...any) logr.LogSink {
	return s
}

func (s *depSink) WithName(name string) logr.LogSink {
	return &depSink{inner: s.inner.WithName(name)}
}

func (s *depSink) WithCallDepth(depth int) logr.LogSink {
	if cd, ok := s.inner.(logr.CallDepthLogSink); ok {
		return &depSink{inner: cd.WithCallDepth(depth)}
	}
	return s
}

// WarningHandler logs Kubernetes API Warning headers without their text,
// which admission webhooks and policies may fill with request content. Each
// warning code is logged once per process.
type WarningHandler struct {
	Logger logr.Logger
}

var seenWarningCodes sync.Map

// HandleWarningHeader implements rest.WarningHandler.
func (h WarningHandler) HandleWarningHeader(code int, agent string, message string) {
	h.HandleWarningHeaderWithContext(context.Background(), code, agent, message)
}

// HandleWarningHeaderWithContext implements rest.WarningHandlerWithContext.
func (h WarningHandler) HandleWarningHeaderWithContext(ctx context.Context, code int, _ string, message string) {
	if message == "" {
		return
	}
	if _, seen := seenWarningCodes.LoadOrStore(code, struct{}{}); seen {
		return
	}
	logger := h.Logger
	if logger.GetSink() == nil {
		logger = klog.FromContext(ctx)
	}
	logger.Info("Kubernetes API returned a warning; its text is withheld", "code", code)
}

// StdlibWriter returns an io.Writer for log.SetOutput that replaces each
// line a dependency writes through the standard library logger with a fixed
// message, since those lines are free text, such as go-retry's
// "retrying error: <err>".
func StdlibWriter(l logr.Logger) io.Writer {
	return stdlibWriter{l: l}
}

type stdlibWriter struct{ l logr.Logger }

func (w stdlibWriter) Write(p []byte) (int, error) {
	w.l.V(1).Info("dependency log line withheld", "bytes", len(p))
	return len(p), nil
}

// Sprintf formats like fmt.Sprintf with every error argument replaced by
// Reason, for printf-style sinks such as progress logs that reach status.
func Sprintf(format string, args ...any) string {
	return fmt.Sprintf(format, redactArgs(args)...)
}

func redactArgs(args []any) []any {
	var out []any
	for i, a := range args {
		e, ok := a.(error)
		if !ok {
			continue
		}
		if out == nil {
			out = append([]any(nil), args...)
		}
		out[i] = Reason(e)
	}
	if out == nil {
		return args
	}
	return out
}
