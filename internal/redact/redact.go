// Package redact turns errors into text that is safe to publish outside the
// process: status messages, Kubernetes Events, logs, and web responses.
//
// Errors themselves are never changed. Callers keep their wrap chains,
// errors.Is/As checks, retry classification, and parsing exactly as they are,
// and call this package only where text leaves the process. The text it
// produces keeps a fixed operation label, a target label the caller chose,
// and what can be read from the chain without its free text:
//
//   - registered jita sentinel errors, whose text is fixed (see Register);
//   - the gRPC status code;
//   - the Kubernetes API status reason (only a standard metav1.StatusReason)
//     and HTTP code;
//   - fixed local categories: context cancellation and deadline, EOF,
//     network, TLS certificate, and file-system errors.
//
// Everything else, including gRPC and Kubernetes status messages, Talos reply
// metadata, admission denials, and any text formatted into an error, is
// dropped. That is Reason and Message.
//
// Some sinks publish jita's own diagnostics, such as "other kubernetes node
// is not Ready", which operators need. For those, Describe walks the chain
// and keeps the text jita wrote while replacing each external error, and
// each error the caller marks opaque, with its Reason. Callers mark as
// opaque every error a data source returned (a Talos client, a Kubernetes
// reader, Prometheus), recorded by identity as it entered jita, so text a
// source formatted into an untyped error is dropped too. Remote values that
// jita formats into its own errors, such as a version tag that failed to
// parse, are removed with Scrub. Policy is Describe with no opaque errors,
// for jita's own policy decisions.
//
// Logger, ReplaceAttr, WarningHandler, and StdlibWriter apply Reason to the
// controller's and web server's logs.
package redact

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Withheld is the reason given when nothing in an error can be published.
const Withheld = "details withheld"

// maxTargetLen bounds a caller-supplied target label.
const maxTargetLen = 128

var (
	sentinelsMu sync.RWMutex
	sentinels   []error
)

// Register marks errs as sentinels whose Error() text is fixed and safe to
// publish. Register only errors created once, at package level, from constant
// text (errors.New, or fmt.Errorf with constant text and %w of other
// sentinels). Reason names the registered sentinels that errors.Is finds in a
// chain, in registration order. Register is safe for concurrent use and is
// meant for init.
func Register(errs ...error) {
	sentinelsMu.Lock()
	defer sentinelsMu.Unlock()
	for _, e := range errs {
		if e != nil && !slices.Contains(sentinels, e) {
			sentinels = append(sentinels, e)
		}
	}
}

// maxSentinelLabels bounds how many sentinels Reason names.
const maxSentinelLabels = 3

func sentinelLabels(err error) []string {
	sentinelsMu.RLock()
	registered := sentinels
	sentinelsMu.RUnlock()
	var labels []string
	for _, s := range registered {
		if len(labels) == maxSentinelLabels {
			break
		}
		if !errors.Is(err, s) {
			continue
		}
		text := s.Error()
		dup := false
		for i, l := range labels {
			if strings.Contains(l, text) {
				dup = true
				break
			}
			if strings.Contains(text, l) {
				labels[i] = text
				dup = true
				break
			}
		}
		if !dup {
			labels = append(labels, text)
		}
	}
	return labels
}

var standardReasons = map[metav1.StatusReason]struct{}{
	metav1.StatusReasonUnauthorized:          {},
	metav1.StatusReasonForbidden:             {},
	metav1.StatusReasonNotFound:              {},
	metav1.StatusReasonAlreadyExists:         {},
	metav1.StatusReasonConflict:              {},
	metav1.StatusReasonGone:                  {},
	metav1.StatusReasonInvalid:               {},
	metav1.StatusReasonServerTimeout:         {},
	metav1.StatusReasonStoreReadError:        {},
	metav1.StatusReasonTimeout:               {},
	metav1.StatusReasonTooManyRequests:       {},
	metav1.StatusReasonBadRequest:            {},
	metav1.StatusReasonMethodNotAllowed:      {},
	metav1.StatusReasonNotAcceptable:         {},
	metav1.StatusReasonRequestEntityTooLarge: {},
	metav1.StatusReasonUnsupportedMediaType:  {},
	metav1.StatusReasonInternalError:         {},
	metav1.StatusReasonExpired:               {},
	metav1.StatusReasonServiceUnavailable:    {},
}

func kubernetesLabel(err error) (string, bool) {
	var st apierrors.APIStatus
	if !errors.As(err, &st) {
		return "", false
	}
	s := st.Status()
	reason := s.Reason
	if _, ok := standardReasons[reason]; !ok {
		reason = ""
	}
	switch {
	case reason != "" && s.Code != 0:
		return fmt.Sprintf("kubernetes %s (%d)", reason, s.Code), true
	case reason != "":
		return "kubernetes " + string(reason), true
	case s.Code != 0:
		return fmt.Sprintf("kubernetes status %d", s.Code), true
	default:
		return "kubernetes error", true
	}
}

func grpcLabel(err error) (string, bool) {
	type grpcStatus interface{ GRPCStatus() *status.Status }
	var gs grpcStatus
	if !errors.As(err, &gs) {
		return "", false
	}
	code := codes.Unknown
	if s := gs.GRPCStatus(); s != nil {
		code = s.Code()
	}
	return "grpc " + code.String(), true
}

// localLabel returns a fixed category for well-known local error types.
func localLabel(err error) (string, bool) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "context deadline exceeded", true
	case errors.Is(err, context.Canceled):
		return "context canceled", true
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected EOF", true
	case errors.Is(err, io.EOF):
		return "EOF", true
	}
	var (
		unknownAuthority x509.UnknownAuthorityError
		invalidCert      x509.CertificateInvalidError
		hostname         x509.HostnameError
		verify           *tls.CertificateVerificationError
		recordHeader     tls.RecordHeaderError
	)
	if errors.As(err, &unknownAuthority) || errors.As(err, &invalidCert) ||
		errors.As(err, &hostname) || errors.As(err, &verify) || errors.As(err, &recordHeader) {
		return "TLS certificate error", true
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return "file system error", true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "network timeout", true
		}
		return "network error", true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "request error", true
	}
	return "", false
}

// Reason describes err using only fixed text: registered sentinels, the gRPC
// code, the Kubernetes reason and code, and local categories. It returns
// Withheld when none applies and "" for a nil error.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	if r, ok := err.(redactedError); ok { //nolint:errorlint // only an error Err returned, never one wrapping it
		return r.reason
	}
	parts := sentinelLabels(err)
	if l, ok := grpcLabel(err); ok {
		parts = append(parts, l)
	}
	if l, ok := kubernetesLabel(err); ok {
		parts = append(parts, l)
	}
	if l, ok := localLabel(err); ok {
		parts = append(parts, l)
	}
	if len(parts) == 0 {
		return Withheld
	}
	return strings.Join(parts, "; ")
}

var fixedLocalLabels = map[string]struct{}{
	Withheld:                    {},
	"context deadline exceeded": {},
	"context canceled":          {},
	"unexpected EOF":            {},
	"EOF":                       {},
	"TLS certificate error":     {},
	"file system error":         {},
	"network timeout":           {},
	"network error":             {},
	"request error":             {},
}

var standardGRPCCodes = func() map[string]struct{} {
	m := make(map[string]struct{}, 17)
	for c := codes.OK; c <= codes.Unauthenticated; c++ {
		m[c.String()] = struct{}{}
	}
	return m
}()

// IsSafeReason reports whether s matches the strict fixed-label grammar
// produced by Reason ("; "-separated registered sentinels, gRPC codes,
// standard Kubernetes reasons/HTTP codes, local categories, or Withheld).
// Read-side UI sinks use it to recognize safe redacted reasons without
// redisclosing pre-redaction stored error text.
func IsSafeReason(s string) bool {
	if s == "" {
		return false
	}
	parts := strings.Split(s, "; ")
	if len(parts) > maxSentinelLabels+3 {
		return false
	}
	for _, p := range parts {
		if !isSafeReasonPart(p) {
			return false
		}
	}
	return true
}

func isSafeReasonPart(p string) bool {
	if _, ok := fixedLocalLabels[p]; ok {
		return true
	}
	if isSafeKubernetesLabel(p) || isSafeGRPCLabel(p) || isRegisteredSentinelLabel(p) {
		return true
	}
	return false
}

func isSafeKubernetesLabel(p string) bool {
	if p == "kubernetes error" {
		return true
	}
	if rest, ok := strings.CutPrefix(p, "kubernetes status "); ok {
		return isHTTPStatusCode(rest)
	}
	rest, ok := strings.CutPrefix(p, "kubernetes ")
	if !ok {
		return false
	}
	if reason, codePart, hasParen := strings.Cut(rest, " ("); hasParen {
		if !strings.HasSuffix(codePart, ")") {
			return false
		}
		if _, ok := standardReasons[metav1.StatusReason(reason)]; !ok {
			return false
		}
		return isHTTPStatusCode(strings.TrimSuffix(codePart, ")"))
	}
	_, ok = standardReasons[metav1.StatusReason(rest)]
	return ok
}

func isHTTPStatusCode(s string) bool {
	if len(s) != 3 {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 100 && n <= 599
}

func isSafeGRPCLabel(p string) bool {
	rest, ok := strings.CutPrefix(p, "grpc ")
	if !ok {
		return false
	}
	_, ok = standardGRPCCodes[rest]
	return ok
}

func isRegisteredSentinelLabel(p string) bool {
	sentinelsMu.RLock()
	defer sentinelsMu.RUnlock()
	for _, s := range sentinels {
		if s.Error() == p {
			return true
		}
	}
	return false
}

// External reports whether err's chain holds an error from outside the
// process that carries its own text: a gRPC status, a Kubernetes API status,
// or a network, URL, TLS, or file-system error.
func External(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := grpcLabel(err); ok {
		return true
	}
	if _, ok := kubernetesLabel(err); ok {
		return true
	}
	if l, ok := localLabel(err); ok {
		switch l {
		case "context deadline exceeded", "context canceled", "EOF", "unexpected EOF":
			return false
		}
		return true
	}
	return false
}

// isRegisteredSentinel reports whether e itself is one of the registered
// sentinel values.
func isRegisteredSentinel(e error) bool {
	if e == nil || !reflect.TypeOf(e).Comparable() {
		return false
	}
	sentinelsMu.RLock()
	defer sentinelsMu.RUnlock()
	for _, s := range sentinels {
		if reflect.TypeOf(s).Comparable() && s == e { //nolint:errorlint // identity: checks this node, not its chain
			return true
		}
	}
	return false
}

// plainLocalNode reports whether e itself, not its chain, is a plain Go
// error produced by errors.New, errors.Join, or fmt.Errorf, or a registered
// sentinel. Every other concrete error type — gRPC, Kubernetes, network,
// TLS, file-system, JSON/YAML/strconv/time decoders, or custom wrappers — is
// opaque so its free text is replaced by Reason(e).
func plainLocalNode(e error) bool {
	if isRegisteredSentinel(e) {
		return true
	}
	t := reflect.TypeOf(e)
	if t == nil {
		return false
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.PkgPath() {
	case "errors":
		return t.Name() == "errorString" || t.Name() == "joinError"
	case "fmt":
		return t.Name() == "wrapError" || t.Name() == "wrapErrors"
	default:
		return false
	}
}

// maxDescribeDepth bounds Describe's recursion.
const maxDescribeDepth = 32

// Describe returns err's text with every opaque part replaced by its Reason.
// A part is opaque when it is not a plain Go error (errors.New, errors.Join,
// fmt.Errorf, or a registered sentinel), when opaque (which may be nil)
// reports it, or when its text does not contain each child's text cleanly
// without duplicating or reformatting a redacted child. The text jita wrote
// around those parts, such as "etcd health check failed: " in
// fmt.Errorf("etcd health check failed: %w", err), is kept. whole reports
// that err itself was opaque, so nothing of its text remains.
func Describe(err error, opaque func(error) bool) (text string, whole bool) {
	text, whole, _ = describe(err, opaque, 0)
	return text, whole
}

func describe(err error, opaque func(error) bool, depth int) (text string, whole bool, redacted []string) {
	if err == nil {
		return "", false, nil
	}
	if r, ok := err.(redactedError); ok { //nolint:errorlint // only an error Err returned, never one wrapping it
		return r.reason, true, nil
	}
	if depth >= maxDescribeDepth || !plainLocalNode(err) || (opaque != nil && opaque(err)) {
		return Reason(err), true, []string{err.Error()}
	}
	var children []error
	switch u := err.(type) { //nolint:errorlint // reads this node's own children; Describe walks the rest
	case interface{ Unwrap() []error }:
		children = u.Unwrap()
	case interface{ Unwrap() error }:
		if c := u.Unwrap(); c != nil {
			children = []error{c}
		}
	}
	text = err.Error()
	if len(children) == 0 {
		return text, false, nil
	}
	var (
		b        strings.Builder
		segments []string
		allRed   []string
	)
	rest := text
	for _, c := range children {
		if c == nil {
			continue
		}
		ct := c.Error()
		if ct == "" {
			return Reason(err), true, []string{text}
		}
		i := strings.Index(rest, ct)
		if i < 0 {
			return Reason(err), true, []string{text}
		}
		seg := rest[:i]
		segments = append(segments, seg)
		b.WriteString(seg)
		d, cWhole, cRed := describe(c, opaque, depth+1)
		b.WriteString(d)
		if cWhole || d != ct {
			allRed = append(allRed, ct)
		}
		allRed = append(allRed, cRed...)
		rest = rest[i+len(ct):]
	}
	segments = append(segments, rest)
	b.WriteString(rest)
	if leaksRedacted(segments, allRed) {
		return Reason(err), true, []string{text}
	}
	return b.String(), false, allRed
}

// leaksRedacted reports whether any kept wrapper segment still contains a
// redacted child's text, its %q-escaped form, or its case-folded form.
func leaksRedacted(segments, redacted []string) bool {
	for _, r := range redacted {
		if len(r) < minScrubLen {
			continue
		}
		q := strconv.Quote(r)
		inner := q[1 : len(q)-1]
		lower := strings.ToLower(r)
		for _, seg := range segments {
			if seg == "" {
				continue
			}
			if strings.Contains(seg, r) || (inner != r && strings.Contains(seg, inner)) || strings.Contains(strings.ToLower(seg), lower) {
				return true
			}
		}
	}
	return false
}

// Text is the publishable form of err for a sink: Describe's text when some
// of err's own text remains, or Message(op, target, err) when err itself is
// opaque, so the sink still names what failed.
func Text(op, target string, err error, opaque func(error) bool) string {
	if err == nil {
		return ""
	}
	text, whole := Describe(err, opaque)
	if whole {
		return Message(op, target, err)
	}
	return text
}

// Target returns label limited to characters that cannot form markup or
// break a log line, truncated to a fixed length.
func Target(label string) string {
	var b strings.Builder
	for _, r := range label {
		if b.Len() >= maxTargetLen {
			b.WriteString("...")
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case strings.ContainsRune(" ._:/-@[]", r):
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// maxNameLen bounds a remote value that Name accepts.
const maxNameLen = 253

// Name reports whether a value read from a remote system is a plain name or
// identifier, such as a hostname, a UUID or "boot-id:<uuid>", that may be
// published as it is: at most 253 bytes of letters, digits, and "._:=()-".
// Anything else is remote free text, which callers record as tainted and
// remove from published text with Scrub.
func Name(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("._:=()-", r):
		default:
			return false
		}
	}
	return true
}

// minScrubLen is the shortest tainted value Scrub removes. Shorter values
// carry too little to matter, and removing them would garble jita's text.
const minScrubLen = 3

// Scrub returns text with each value in tainted, raw or as %q escapes it,
// replaced by Withheld. Callers use it for remote values that jita formats
// into its own error text, such as a version string that failed to parse,
// where the error itself is jita's and so is kept by Describe.
func Scrub(text string, tainted []string) string {
	if len(tainted) == 0 || text == "" {
		return text
	}
	var forms []string
	for _, v := range tainted {
		if len(v) < minScrubLen {
			continue
		}
		forms = append(forms, v)
		if q := strconv.Quote(v); q[1:len(q)-1] != v {
			forms = append(forms, q[1:len(q)-1])
		}
	}
	// Longest first, so a value that contains another goes whole.
	slices.SortStableFunc(forms, func(a, b string) int { return len(b) - len(a) })
	for _, f := range forms {
		text = strings.ReplaceAll(text, f, Withheld)
	}
	return text
}

// Message returns "<op> (<target>): <reason>", the publishable form of err
// with none of its text. op must be fixed text; target is a jita-chosen label
// such as "node cp-1" or "TalosUpgrade ns/name" and may be empty, which drops
// the parentheses. With op and target both empty it returns Reason(err).
func Message(op, target string, err error) string {
	if op == "" && target == "" {
		return Reason(err)
	}
	var b strings.Builder
	b.WriteString(op)
	if target != "" {
		if op != "" {
			b.WriteString(" ")
		}
		b.WriteString("(")
		b.WriteString(Target(target))
		b.WriteString(")")
	}
	if r := Reason(err); r != "" {
		b.WriteString(": ")
		b.WriteString(r)
	}
	return b.String()
}

// Policy is for sinks that report jita's own decisions, such as a provider
// rejecting a request or a catalog grant failing validation, whose text the
// requester needs. It is Text with only external error types opaque: jita's
// wording is kept, and any Kubernetes, gRPC, network, TLS, or file-system
// error inside it is reduced to its Reason.
func Policy(op, target string, err error) string {
	return Text(op, target, err, nil)
}

// redactedError is the log form of an error: its text is Reason and it does
// not unwrap, so no log encoder can reach the original chain.
type redactedError struct{ reason string }

func (e redactedError) Error() string { return e.reason }

// Err returns an error whose text is Reason(err), for loggers that take an
// error value. It returns nil for nil and leaves an already redacted error
// as it is.
func Err(err error) error {
	if err == nil {
		return nil
	}
	if r, ok := err.(redactedError); ok { //nolint:errorlint // only an error Err returned, never one wrapping it
		return r
	}
	return redactedError{reason: Reason(err)}
}
