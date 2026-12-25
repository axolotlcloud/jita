package redact

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/klog/v2"
)

const canary = "CANARY-7f3c-secret-text"

var errTestSentinel = errors.New("test sentinel with fixed text")

func init() { Register(errTestSentinel) }

func forbidden() error {
	return apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "talosconfig",
		errors.New("admission webhook denied the request: data.key="+canary))
}

func TestReasonKeepsCodesAndDropsText(t *testing.T) {
	webhookReason := &apierrors.StatusError{ErrStatus: metav1.Status{
		Status: metav1.StatusFailure, Code: 422, Reason: metav1.StatusReason("custom " + canary), Message: canary,
	}}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"plain text", errors.New(canary), Withheld},
		{"formatted", fmt.Errorf("read config %s: %w", canary, errors.New(canary)), Withheld},
		{"grpc", status.Error(codes.InvalidArgument, "config diff:\n"+canary), "grpc InvalidArgument"},
		{"wrapped grpc", fmt.Errorf("apply on node: %w", status.Error(codes.Unavailable, canary)), "grpc Unavailable"},
		{"kubernetes", fmt.Errorf("create Secret: %w", forbidden()), "kubernetes Forbidden (403)"},
		{"custom webhook reason", webhookReason, "kubernetes status 422"},
		{"context", fmt.Errorf("wait %s: %w", canary, context.DeadlineExceeded), "context deadline exceeded"},
		{"eof", fmt.Errorf("recv %s: %w", canary, io.ErrUnexpectedEOF), "unexpected EOF"},
		{"tls", fmt.Errorf("dial: %w", x509.UnknownAuthorityError{}), "TLS certificate error"},
		{"network", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(canary)}, "network error"},
		{"file", &fs.PathError{Op: "open", Path: "/var/" + canary, Err: fs.ErrPermission}, "file system error"},
		{"sentinel", fmt.Errorf("%w: node %s", errTestSentinel, canary), "test sentinel with fixed text"},
		{"sentinel and code", fmt.Errorf("%w: %w", errTestSentinel, status.Error(codes.Unavailable, canary)),
			"test sentinel with fixed text; grpc Unavailable"},
		{"joined", errors.Join(errors.New(canary), forbidden()), "kubernetes Forbidden (403)"},
		{"already redacted", Err(status.Error(codes.Internal, canary)), "grpc Internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Reason(tc.err)
			if got != tc.want {
				t.Fatalf("Reason = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, canary) {
				t.Fatalf("Reason %q contains the canary", got)
			}
		})
	}
}

func TestDescribeKeepsJitaTextAroundOpaqueParts(t *testing.T) {
	recorded := errors.New("talos reply " + canary)
	opaque := func(e error) bool { return e == recorded } //nolint:errorlint // identity, as the callers record
	for _, tc := range []struct {
		name      string
		err       error
		opaque    func(error) bool
		want      string
		wantWhole bool
	}{
		{"local leaf", errors.New("other kubernetes node \"wk-1\" is not Ready"), nil,
			"other kubernetes node \"wk-1\" is not Ready", false},
		{"wrapped external", fmt.Errorf("required ValidatingAdmissionPolicy %q is unavailable: %w", "jita", forbidden()), nil,
			"required ValidatingAdmissionPolicy \"jita\" is unavailable: kubernetes Forbidden (403)", false},
		{"sentinel prefix", fmt.Errorf("%w: %w", errTestSentinel, status.Error(codes.Canceled, canary)), nil,
			"test sentinel with fixed text: grpc Canceled", false},
		{"recorded inside", fmt.Errorf("etcd health check failed: %w", recorded), opaque,
			"etcd health check failed: " + Withheld, false},
		{"recorded whole", recorded, opaque, Withheld, true},
		{"external whole", status.Error(codes.Unavailable, canary), nil, "grpc Unavailable", true},
		{"child text not found", wrapper{inner: errors.New(canary)}, nil, Withheld, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, whole := Describe(tc.err, tc.opaque)
			if got != tc.want || whole != tc.wantWhole {
				t.Fatalf("Describe = %q, %v; want %q, %v", got, whole, tc.want, tc.wantWhole)
			}
		})
	}
}

// wrapper unwraps to inner but prints text that does not contain inner's,
// so Describe cannot tell its own text from inner's.
type wrapper struct{ inner error }

func (w wrapper) Error() string { return "wrapped: " + strings.ToUpper(w.inner.Error()) }
func (w wrapper) Unwrap() error { return w.inner }

func TestTextMessageAndPolicy(t *testing.T) {
	err := status.Error(codes.Unavailable, canary)
	if got := Text("read Talos version", "node cp-1", err, nil); got != "read Talos version (node cp-1): grpc Unavailable" {
		t.Fatalf("Text = %q", got)
	}
	if got := Message("", "", err); got != "grpc Unavailable" {
		t.Fatalf("Message without labels = %q", got)
	}
	if got := Message("grant", "talos<script>", nil); got != "grant (talos?script?)" {
		t.Fatalf("Message with nil err = %q", got)
	}
	local := fmt.Errorf("%w: grant %q requires a target namespace", errTestSentinel, "pod-exec")
	if got := Policy("provider validation", "kubernetes", local); got != local.Error() {
		t.Fatalf("Policy changed local policy text: %q", got)
	}
	if got := Policy("grant", "talos", fmt.Errorf("permanent: create Secret: %w", forbidden())); got != "permanent: create Secret: kubernetes Forbidden (403)" {
		t.Fatalf("Policy kept external text: %q", got)
	}
}

func TestRedactionNeverChangesTheError(t *testing.T) {
	inner := apierrors.NewInternalError(errors.New(canary))
	err := fmt.Errorf("re-GET %s before write: %w", "configmaps kube-system/coredns", inner)
	before := err.Error()
	_ = Reason(err)
	_, _ = Describe(err, func(error) bool { return true })
	_ = Policy("op", "target", err)
	_ = Err(err)
	if err.Error() != before {
		t.Fatalf("error text changed: %q -> %q", before, err.Error())
	}
	if !apierrors.IsInternalError(err) || !errors.Is(err, inner) {
		t.Fatalf("classification changed for %v", err)
	}
	var st apierrors.APIStatus
	if !errors.As(err, &st) || st.Status().Message == "" {
		t.Fatalf("errors.As lost the API status")
	}
}

func TestLoggerRedactsErrorsInEveryPosition(t *testing.T) {
	var out bytes.Buffer
	base := funcr.New(func(prefix, args string) { out.WriteString(prefix + " " + args + "\n") }, funcr.Options{Verbosity: 1})
	l := Logger(base)
	if Logger(l).GetSink() != l.GetSink() {
		t.Fatalf("Logger wrapped an already redacting logger twice")
	}
	err := fmt.Errorf("reconcile: %w", status.Error(codes.Unavailable, canary))
	l.Error(err, "Reconciler error", "cause", errors.New(canary), "name", "tu-1")
	l.WithValues("err", errors.New(canary)).WithName("talos").Info("retrying", "lastErr", err)
	l.V(1).Info("debug", "err", forbidden())
	logged := out.String()
	if strings.Contains(logged, canary) {
		t.Fatalf("log output contains the canary:\n%s", logged)
	}
	for _, want := range []string{"grpc Unavailable", Withheld, "kubernetes Forbidden (403)", "tu-1"} {
		if !strings.Contains(logged, want) {
			t.Fatalf("log output lacks %q:\n%s", want, logged)
		}
	}
}

func TestReplaceAttrRedactsSlogAndLogrErrors(t *testing.T) {
	var out bytes.Buffer
	h := slog.NewJSONHandler(&out, &slog.HandlerOptions{ReplaceAttr: ReplaceAttr})
	slog.New(h).Error("read AccessCatalog", "error", forbidden(), "plain", "kept")
	logr.FromSlogHandler(h).Error(status.Error(codes.Internal, canary), "client-go")
	logged := out.String()
	if strings.Contains(logged, canary) {
		t.Fatalf("slog output contains the canary:\n%s", logged)
	}
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid JSON log line %q: %v", line, err)
		}
	}
	if !strings.Contains(logged, "kubernetes Forbidden (403)") || !strings.Contains(logged, "grpc Internal") || !strings.Contains(logged, "kept") {
		t.Fatalf("slog output lacks reasons or plain values:\n%s", logged)
	}
}

func TestWarningHandlerLogsCodeOnly(t *testing.T) {
	var out bytes.Buffer
	l := funcr.New(func(prefix, args string) { out.WriteString(prefix + " " + args + "\n") }, funcr.Options{})
	ctx := klog.NewContext(context.Background(), l)
	h := WarningHandler{}
	h.HandleWarningHeaderWithContext(ctx, 299, "agent", "spec.data.token: "+canary)
	h.HandleWarningHeaderWithContext(ctx, 299, "agent", "second "+canary)
	if strings.Contains(out.String(), canary) {
		t.Fatalf("warning log contains the canary: %s", out.String())
	}
	if strings.Count(out.String(), "warning") != 1 {
		t.Fatalf("expected one logged warning per code, got:\n%s", out.String())
	}
}

func TestStdlibWriterAndSprintf(t *testing.T) {
	var out bytes.Buffer
	l := funcr.New(func(prefix, args string) { out.WriteString(prefix + " " + args + "\n") }, funcr.Options{Verbosity: 1})
	if _, err := StdlibWriter(l).Write([]byte("retrying error: " + canary + "\n")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), canary) || !strings.Contains(out.String(), "withheld") {
		t.Fatalf("stdlib line not withheld: %s", out.String())
	}
	got := Sprintf("kubernetes endpoint watch error: %s (%d)", status.Error(codes.Unavailable, canary), 3)
	if got != "kubernetes endpoint watch error: grpc Unavailable (3)" {
		t.Fatalf("Sprintf = %q", got)
	}
}

func TestNameAndScrub(t *testing.T) {
	for _, s := range []string{"cp-1", "boot-id:3f2a-11", "cp-2(id=2)", "4c4c4544-0042"} {
		if !Name(s) {
			t.Fatalf("Name(%q) = false", s)
		}
	}
	for _, s := range []string{"", "has space", `quote"d`, "line\nbreak", strings.Repeat("a", 254)} {
		if Name(s) {
			t.Fatalf("Name(%q) = true", s)
		}
	}
	tainted := []string{"dial " + canary, "x\"" + canary, "ab"}
	got := Scrub(`peer: dial `+canary+`; version "x\"`+canary+`"; ab stays`, tainted)
	if strings.Contains(got, canary) || !strings.Contains(got, "ab stays") {
		t.Fatalf("Scrub = %q", got)
	}
}

func TestDescribeRejectsExternalDecodersAndDuplicatedOrReformattedChildren(t *testing.T) {
	recorded := errors.New("secret " + canary)
	opaque := func(e error) bool { return e == recorded } //nolint:errorlint // identity, as callers record
	var jsonErr error
	var dst map[string]any
	if err := json.Unmarshal([]byte("{bad:"+canary), &dst); err != nil {
		jsonErr = err
	}
	_, numErr := strconv.Atoi(canary)

	for _, tc := range []struct {
		name      string
		err       error
		opaque    func(error) bool
		want      string
		wantWhole bool
	}{
		{"json syntax error wrapped", fmt.Errorf("parse lineage: %w", jsonErr), nil,
			"parse lineage: " + Withheld, false},
		{"strconv error wrapped", fmt.Errorf("parse port: %w", numErr), nil,
			"parse port: " + Withheld, false},
		{"duplicated opaque child", fmt.Errorf("first %s second %w", recorded.Error(), recorded), opaque,
			Withheld, true},
		{"quoted opaque child", fmt.Errorf("quoted %q: %w", recorded.Error(), recorded), opaque,
			Withheld, true},
		{"case-folded opaque child", fmt.Errorf("upper %s: %w", strings.ToUpper(recorded.Error()), recorded), opaque,
			Withheld, true},
		{"multi-level outer quotes inner opaque", fmt.Errorf("outer %q: %w", recorded.Error(), fmt.Errorf("mid: %w", recorded)), opaque,
			Withheld, true},
		{"empty child text", fmt.Errorf("empty: %w", errors.New("")), nil,
			Withheld, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, whole := Describe(tc.err, tc.opaque)
			if got != tc.want || whole != tc.wantWhole {
				t.Fatalf("Describe = %q, %v; want %q, %v", got, whole, tc.want, tc.wantWhole)
			}
			if strings.Contains(got, canary) || strings.Contains(strings.ToLower(got), strings.ToLower(canary)) {
				t.Fatalf("Describe leaked canary: %q", got)
			}
		})
	}
}

func TestLoggerRedactsPanicAttributesAndCapsVerbosity(t *testing.T) {
	var out bytes.Buffer
	base := funcr.New(func(prefix, args string) { out.WriteString(prefix + " " + args + "\n") }, funcr.Options{Verbosity: 10})
	l := Logger(base)

	l.Error(nil, "Observed a panic",
		"panic", "boom "+canary,
		"panicGoValue", fmt.Sprintf("%#v", "boom "+canary),
	)
	l.Error(nil, "Observed an error panic",
		"panic", status.Error(codes.Internal, canary),
	)
	if l.V(6).Enabled() || l.V(8).Enabled() {
		t.Fatalf("expected V(6+) to be disabled to suppress client-go body tracing")
	}
	l.V(8).Info("Response Body: " + canary)

	logged := out.String()
	if strings.Contains(logged, canary) {
		t.Fatalf("logr output leaked canary:\n%s", logged)
	}
	if !strings.Contains(logged, Withheld) || !strings.Contains(logged, "grpc Internal") {
		t.Fatalf("logr output lacks expected panic redaction:\n%s", logged)
	}

	var slogOut bytes.Buffer
	h := slog.NewJSONHandler(&slogOut, &slog.HandlerOptions{ReplaceAttr: ReplaceAttr})
	slog.New(h).Error("Observed a panic", "panic", "boom "+canary, "panicGoValue", canary)
	if strings.Contains(slogOut.String(), canary) || !strings.Contains(slogOut.String(), Withheld) {
		t.Fatalf("slog output did not redact panic attributes:\n%s", slogOut.String())
	}
}

func TestDependencyLoggerWithholdsKlogErrorfAtDefaultVerbosity(t *testing.T) {
	var out bytes.Buffer
	base := funcr.New(func(prefix, args string) { out.WriteString(prefix + " " + args + "\n") }, funcr.Options{Verbosity: 10})
	t.Cleanup(klog.ClearLogger)
	klog.SetLogger(DependencyLogger(base).WithName("client-go"))

	// Simulate client-go exec credential refresh calling klog.Errorf at V(0)
	// with a decoder error quoting an invalid expiration timestamp from stdout.
	refreshErr := fmt.Errorf("decoding stdout: parsing time %q as RFC3339: cannot parse %q", canary, canary)
	klog.Errorf("refreshing credentials failed: %v", refreshErr)
	klog.Infof("exec plugin returned %s", canary)
	klog.ErrorS(status.Error(codes.Unauthenticated, canary), "exec failed: "+canary, "detail", canary)

	logged := out.String()
	if strings.Contains(logged, canary) {
		t.Fatalf("DependencyLogger leaked canary through klog:\n%s", logged)
	}
	if !strings.Contains(logged, "dependency error log withheld") || !strings.Contains(logged, "dependency log line withheld") {
		t.Fatalf("DependencyLogger output lacks fixed messages:\n%s", logged)
	}
	if !strings.Contains(logged, "grpc Unauthenticated") {
		t.Fatalf("DependencyLogger should still emit redacted error reason:\n%s", logged)
	}
}

func TestIsSafeReason(t *testing.T) {
	for _, safe := range []string{
		Withheld,
		"kubernetes Forbidden (403)",
		"kubernetes InternalError",
		"kubernetes status 500",
		"kubernetes error",
		"grpc Unavailable",
		"context deadline exceeded",
		"test sentinel with fixed text; kubernetes Forbidden (403)",
	} {
		if !IsSafeReason(safe) {
			t.Errorf("IsSafeReason(%q) = false, want true", safe)
		}
	}
	for _, unsafe := range []string{
		"",
		"kubelet failed",
		"kubernetes Forbidden (403): " + canary,
		"kubernetes CustomReason (403)",
		"grpc NotACode",
		"dial tcp 10.0.0.1:50000: " + canary,
	} {
		if IsSafeReason(unsafe) {
			t.Errorf("IsSafeReason(%q) = true, want false", unsafe)
		}
	}
}
