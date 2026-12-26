package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const sinkCanary = "CANARY-SINK-5e1d"

// statusJSON is every published field of u's status, so a test can check
// that no canary reached any of them.
func statusJSON(t *testing.T, u *v1alpha1.TalosUpgrade) string {
	t.Helper()
	b, err := json.Marshal(u.Status)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// captureLogger returns a redacting logger, as the controller installs, that
// writes to buf.
func captureLogger(buf *bytes.Buffer) logr.Logger {
	return redact.Logger(funcr.New(func(prefix, args string) {
		buf.WriteString(prefix + " " + args + "\n")
	}, funcr.Options{Verbosity: 10}))
}

func TestTalosUpgradeStatusAndLogsWithholdTalosErrorText(t *testing.T) {
	rebootCfg := map[string]any{
		"mode":            "controller",
		"operation":       "Reboot",
		"endpoints":       map[string]string{"cp-1": "10.0.0.1:50000"},
		"allowPowercycle": true,
	}
	upgradeCfg := map[string]any{
		"mode":                "controller",
		"operation":           "UpgradeOS",
		"endpoints":           map[string]string{"cp-1": "10.0.0.1:50000"},
		"allowedImagePattern": `^factory\.talos\.dev/installer/abc:v1\.[0-9]+\.[0-9]+$`,
		"maxMinorStep":        1,
		"maxVersion":          "v1.12.9",
	}
	for _, tc := range []struct {
		name    string
		opts    fixtureOpts
		breakIt func(*fakeTalosCluster)
		want    []string
	}{
		{
			name: "gRPC error from the Reboot RPC keeps its code",
			opts: fixtureOpts{
				operation: v1alpha1.TalosOperationReboot, nodes: []string{"cp-1"},
				reboot: &v1alpha1.TalosRebootSpec{Mode: v1alpha1.TalosRebootModePowercycle}, grantCfg: rebootCfg,
			},
			breakIt: func(c *fakeTalosCluster) {
				c.rebootHook = func(context.Context, string, v1alpha1.TalosRebootMode) error {
					return status.Error(codes.Unavailable, "machine config:\n  token: "+sinkCanary)
				}
			},
			want: []string{"Reboot RPC (node cp-1): grpc Unavailable"},
		},
		{
			name: "plain error text from a version read is withheld",
			opts: fixtureOpts{
				operation: v1alpha1.TalosOperationUpgradeOS, nodes: []string{"cp-1"},
				upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"}, grantCfg: upgradeCfg,
			},
			breakIt: func(c *fakeTalosCluster) {
				c.nodeVersionHook = func(context.Context, string) (string, error) {
					return "", errors.New("read version: " + sinkCanary)
				}
			},
			want: []string{"read Talos version (node cp-1): " + redact.Withheld},
		},
		{
			name: "UpgradeK8s error text is withheld whole, even jita's",
			opts: fixtureOpts{
				operation: v1alpha1.TalosOperationUpgradeK8s, nodes: []string{"cp-1"},
				upgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0", DryRun: true},
				grantCfg: map[string]any{
					"mode": "controller", "operation": "UpgradeK8s",
					"endpoints":    map[string]string{"cp-1": "10.0.0.1:50000"},
					"maxMinorStep": 1, "maxVersion": "v1.34.5",
				},
			},
			breakIt: func(c *fakeTalosCluster) {
				c.k8sHook = func(context.Context, UpgradeK8sRequest) (string, string, error) {
					// UpgradeK8s formats manifest diffs and decoded COSI
					// values into its own errors.
					return "v1.33.0", "", markNotDispatched(fmt.Errorf("ApplyConfiguration diff:\n  data.token: %s", sinkCanary))
				}
			},
			want: []string{"operation not dispatched"},
		},
		{
			name: "unparseable version tag is scrubbed from jita's parse error",
			opts: fixtureOpts{
				operation: v1alpha1.TalosOperationUpgradeOS, nodes: []string{"cp-1"},
				upgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"}, grantCfg: upgradeCfg,
			},
			breakIt: func(c *fakeTalosCluster) {
				c.nodeVersionHook = func(context.Context, string) (string, error) {
					return "v1.11.0-" + sinkCanary, nil
				}
			},
			want: []string{"version \"" + redact.Withheld + "\" must contain only decimal release numbers"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc, tu, _, _, _, cluster, rec, _ := setupFixture(t, tc.opts)
			tc.breakIt(cluster)
			var logs bytes.Buffer
			ctx := log.IntoContext(context.Background(), captureLogger(&logs))
			_, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)})
			if err != nil {
				// controller-runtime logs a returned error this way.
				log.FromContext(ctx).Error(err, "Reconciler error")
			}
			var got v1alpha1.TalosUpgrade
			if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
				t.Fatal(err)
			}
			if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
				t.Fatalf("expected Failed, got %s (%q)", got.Status.Phase, got.Status.Message)
			}
			published := statusJSON(t, &got)
			if strings.Contains(published, sinkCanary) {
				t.Fatalf("status publishes the canary: %s", published)
			}
			if strings.Contains(logs.String(), sinkCanary) {
				t.Fatalf("logs publish the canary:\n%s", logs.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(got.Status.Message, w) {
					t.Fatalf("status message %q lacks %q", got.Status.Message, w)
				}
			}
		})
	}
}

func TestFailureTextKeepsJitaTextAndScrubsRemoteValues(t *testing.T) {
	r := &Reconciler{}
	ctx := r.withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	rec.taintEtcdHealth(EtcdHealth{
		Errors:         []string{"10.0.0.2:2379: dial " + sinkCanary, "CANARY_SINGLE_TOKEN"},
		EndpointStatus: map[string]string{"10.0.0.2:2379": "unhealthy: status " + sinkCanary, "10.0.0.3:2379": "healthy (leader, id=3)"},
		MemberDetails:  []string{"cp-2(id=2)"},
	})
	rec.taintAlways("v1.11.0-" + sinkCanary)

	jitaErr := fmt.Errorf("other etcd members unhealthy: %s", "10.0.0.2:2379: dial "+sinkCanary)
	if got := failureText(ctx, "rollback precondition check", "cp-1", jitaErr); got != "other etcd members unhealthy: "+redact.Withheld {
		t.Fatalf("failureText = %q", got)
	}
	singleTok := fmt.Errorf("other etcd members unhealthy: %s", "CANARY_SINGLE_TOKEN")
	if got := failureText(ctx, "rollback precondition check", "cp-1", singleTok); strings.Contains(got, "CANARY_SINGLE_TOKEN") {
		t.Fatalf("failureText did not scrub single-token etcd error: %q", got)
	}
	st := fmt.Errorf("peer etcd endpoint %s is %s", "10.0.0.2:2379", "unhealthy: status "+sinkCanary)
	if got := failureText(ctx, "op", "", st); strings.Contains(got, sinkCanary) || !strings.Contains(got, "peer etcd endpoint 10.0.0.2:2379 is unhealthy: ") {
		t.Fatalf("failureText = %q", got)
	}
	quoted := fmt.Errorf("version %q must contain only decimal release numbers", "v1.11.0-"+sinkCanary)
	if got := failureText(ctx, "parse current Talos version", "cp-1", quoted); strings.Contains(got, sinkCanary) {
		t.Fatalf("failureText kept the quoted tainted value: %q", got)
	}
	plain := errors.New("other kubernetes node \"wk-1\" is not Ready")
	if got := failureText(ctx, "pre-flight cluster health check", "cp-1", plain); !strings.HasSuffix(got, plain.Error()) {
		t.Fatalf("failureText dropped jita's own text: %q", got)
	}
	if got := failureText(ctx, "op", "", errors.New("cp-2(id=2) answered")); !strings.Contains(got, "cp-2(id=2)") {
		t.Fatalf("failureText scrubbed a plain member name: %q", got)
	}
}

type nonComparableErr []string

func (e nonComparableErr) Error() string { return strings.Join(e, ",") }

func TestSourceErrorRecordFailsClosed(t *testing.T) {
	jita := errors.New("jita text")
	if !sourceErrorsFrom(context.Background()).opaque(jita) {
		t.Fatalf("no record must treat every error as opaque")
	}
	if got := failureText(context.Background(), "op", "", jita); got != "op: "+redact.Withheld {
		t.Fatalf("failureText without a record = %q", got)
	}
	r := &Reconciler{}
	ctx := r.withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	if rec.opaque(jita) {
		t.Fatalf("unrecorded error reported opaque")
	}
	if !rec.opaque(nonComparableErr{"x"}) {
		t.Fatalf("non-comparable error must be opaque")
	}
	for i := 0; i <= maxSourceErrors; i++ {
		_ = rec.record(fmt.Errorf("e%d", i))
	}
	if !rec.opaque(jita) {
		t.Fatalf("an overflowed record must treat every error as opaque")
	}
}

// TestSourceErrorRecordKeepsRetriesOnce: a retry loop returns a new error
// with the same text every time. The record keeps it once and still treats
// every copy as a client error, so a long wait can't overflow it. Tainting
// goes on after the error record overflows, and scrub fails closed only when
// the tainted values themselves overflow.
func TestSourceErrorRecordKeepsRetriesOnce(t *testing.T) {
	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	for range 3 * maxSourceErrors {
		_ = rec.record(fmt.Errorf("throttled by budget"))
	}
	if rec.overflow {
		t.Fatalf("identical retry errors overflowed the record")
	}
	if !rec.opaque(fmt.Errorf("throttled by budget")) {
		t.Fatalf("an unrecorded copy of a recorded error's text must be opaque")
	}
	if got := failureText(ctx, "op", "", fmt.Errorf("evict a/b: %w", fmt.Errorf("throttled by budget"))); strings.Contains(got, "throttled") || !strings.Contains(got, "evict a/b") {
		t.Fatalf("failureText of a wrapped copy = %q", got)
	}
	if rec.opaque(errors.New("jita text")) {
		t.Fatalf("jita's own error reported opaque")
	}
	for range 3 * maxSourceErrors {
		rec.taintAlways("remote value")
	}
	if rec.taintOverflow || len(rec.taintedValues()) != 1 {
		t.Fatalf("repeated taints: overflow=%v values=%d", rec.taintOverflow, len(rec.taintedValues()))
	}

	for i := 0; i <= maxSourceErrors; i++ {
		_ = rec.record(fmt.Errorf("e%d", i))
	}
	if !rec.overflow || !rec.opaque(errors.New("jita text")) {
		t.Fatalf("distinct errors past the bound must overflow and fail closed")
	}
	rec.taintAlways("late value")
	if got, ok := rec.scrub("marker late value and remote value"); !ok || strings.Contains(got, "late value") || strings.Contains(got, "remote value") {
		t.Fatalf("scrub after the error record overflowed = %q, %v", got, ok)
	}

	for i := 0; i <= maxSourceErrors; i++ {
		rec.taintAlways(fmt.Sprintf("v%d", i))
	}
	if got, ok := rec.scrub("v1 and v2"); ok || got != "" {
		t.Fatalf("scrub past the tainted bound = %q, %v; want withheld", got, ok)
	}
	if _, ok := sourceErrorsFrom(context.Background()).scrub("x"); ok {
		t.Fatalf("scrub without a record must fail closed")
	}
}

// TestSourceErrorTaintOverflowAloneFailsClosed: past the bound on tainted
// values alone, with the error record intact, every error is opaque and
// failureText keeps only the fixed operation, target, and reason.
func TestSourceErrorTaintOverflowAloneFailsClosed(t *testing.T) {
	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	rec.taintAlways("remote v1")
	jita := fmt.Errorf("node reported %q", "remote v1")
	if rec.opaque(jita) {
		t.Fatalf("jita's own error reported opaque before any overflow")
	}
	for i := 0; i <= maxSourceErrors; i++ {
		rec.taintAlways(fmt.Sprintf("v%d", i))
	}
	if !rec.taintOverflow || rec.overflow {
		t.Fatalf("taintOverflow=%v overflow=%v", rec.taintOverflow, rec.overflow)
	}
	if !rec.opaque(jita) {
		t.Fatalf("past the tainted bound every error must be opaque")
	}
	got := failureText(ctx, "op", "cp-1", jita)
	if want := redact.Message("op", nodeTarget("cp-1"), jita); got != want || strings.Contains(got, "remote v1") {
		t.Fatalf("failureText = %q, want %q", got, want)
	}
}

// TestSourceErrorRecordConcurrent runs every record operation at once, for
// -race, and checks that scrub never returns a value tainted before it was
// called, even while the tainted values overflow.
func TestSourceErrorRecordConcurrent(t *testing.T) {
	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	var done atomic.Int64 // values "secret-0" up to done-1 are tainted
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i <= maxSourceErrors+256; i++ {
			rec.taintAlways(fmt.Sprintf("secret-%d", i))
			done.Store(int64(i + 1))
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i <= maxSourceErrors+256; i++ {
			err := rec.record(fmt.Errorf("source %d", i%(maxSourceErrors/2)))
			_ = rec.opaque(err)
		}
	}()
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 2000 {
				k := done.Load() - 1
				if k < 0 {
					continue
				}
				v := fmt.Sprintf("secret-%d", k)
				if got, ok := rec.scrub("note " + v + " end"); ok && strings.Contains(got, v) {
					errs <- fmt.Errorf("scrub kept %q: %q", v, got)
					return
				}
				msg := failureText(ctx, "op", "", fmt.Errorf("quoting %s", v))
				if strings.Contains(msg, v) {
					errs <- fmt.Errorf("failureText kept %q: %q", v, msg)
					return
				}
				_ = rec.wasPublished(msg)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// stubClient returns err from every method and fixed values.
type stubClient struct {
	err     error
	version string
	k8s     func(ctx context.Context, req UpgradeK8sRequest) (string, string, error)
}

func (s stubClient) NodeVersion(context.Context, string) (string, error) { return s.version, s.err }
func (s stubClient) NodeBootProof(context.Context, string) (NodeBootProof, error) {
	return NodeBootProof{BootID: "boot-id:1", Identity: "cp-1"}, s.err
}
func (s stubClient) EtcdHealth(context.Context, []string) (EtcdHealth, error) {
	return EtcdHealth{Members: 3, HealthyMembers: 3}, s.err
}
func (s stubClient) EtcdAlarms(context.Context, []string) ([]string, error) {
	return []string{"a"}, s.err
}
func (s stubClient) ServicesHealthy(context.Context, string) error { return s.err }
func (s stubClient) UpgradeOS(context.Context, string, string, v1alpha1.TalosRebootMode) error {
	return s.err
}
func (s stubClient) Rollback(context.Context, string) error { return s.err }
func (s stubClient) UpgradeK8s(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
	if s.k8s != nil {
		return s.k8s(ctx, req)
	}
	return "v1.33.0", "", s.err
}
func (s stubClient) Reboot(context.Context, string, v1alpha1.TalosRebootMode) error { return s.err }
func (s stubClient) EtcdSnapshot(context.Context, string, io.Writer, int64) (int64, error) {
	return 7, s.err
}
func (s stubClient) ReadConfigPatchEvidence(context.Context, string, func(context.Context) error) (ConfigPatchEvidence, error) {
	return ConfigPatchEvidence{}, s.err
}
func (s stubClient) Close() error { return nil }

// TestRecordingLeavesErrorsAndClassificationUnchanged proves the sink-side
// design changes no error value: the recording client returns the inner
// client's exact error and values, and every classifier jita uses to decide
// retry, cancellation, and dispatch answers as it does on the raw error.
func TestRecordingLeavesErrorsAndClassificationUnchanged(t *testing.T) {
	raw := []error{
		status.Error(codes.Unavailable, sinkCanary),
		apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "coredns", errors.New(sinkCanary)),
		apierrors.NewInternalError(errors.New(sinkCanary)),
		fmt.Errorf("watch: %w", io.ErrUnexpectedEOF),
		fmt.Errorf("wait: %w", context.DeadlineExceeded),
		context.Canceled,
		markNotDispatched(errors.New(sinkCanary)),
		errors.New(sinkCanary),
	}
	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	u := &v1alpha1.TalosUpgrade{}
	r := &Reconciler{}
	expires := time.Now().Add(-time.Minute)
	wantRetry := make([]bool, len(raw))
	for i, err := range raw {
		wantRetry[i] = talosk8sclient.IsRetryableError(err)
	}
	for i, err := range raw {
		before := err.Error()
		c := recordingClient{inner: stubClient{err: err, version: "v1.12.0"}, rec: rec}
		v, gotErr := c.NodeVersion(ctx, "ep")
		if gotErr != err || v != "v1.12.0" { //nolint:errorlint // the very same error value
			t.Fatalf("NodeVersion changed its result: %v, %q", gotErr, v)
		}
		for _, got := range []error{
			c.ServicesHealthy(ctx, "ep"), c.Reboot(ctx, "ep", ""), c.UpgradeOS(ctx, "ep", "img", ""), c.Rollback(ctx, "ep"),
		} {
			if got != err { //nolint:errorlint // the very same error value
				t.Fatalf("recording client returned %v, want the inner error %v", got, err)
			}
		}
		if _, _, got := c.UpgradeK8s(ctx, UpgradeK8sRequest{}); got != err { //nolint:errorlint // the very same error value
			t.Fatalf("UpgradeK8s returned %v, want %v", got, err)
		}
		if n, got := c.EtcdSnapshot(ctx, "ep", io.Discard, 1); got != err || n != 7 { //nolint:errorlint // the very same error value
			t.Fatalf("EtcdSnapshot changed its result")
		}
		if !rec.opaque(err) {
			t.Fatalf("client error %v was not recorded", err)
		}
		// Redacting it for a sink leaves the error and its classification.
		_ = failureText(ctx, "op", "cp-1", err)
		_ = redact.Reason(err)
		if err.Error() != before {
			t.Fatalf("error text changed: %q -> %q", before, err.Error())
		}
		if got := talosk8sclient.IsRetryableError(err); got != wantRetry[i] {
			t.Fatalf("IsRetryableError(%v) = %v after redaction, want %v", err, got, wantRetry[i])
		}
		classified := r.classifyDeadlineErr(u, expires, err)
		wantCancelled := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if errors.Is(classified, errRequestCancelled) != wantCancelled {
			t.Fatalf("classifyDeadlineErr(%v) cancelled = %v, want %v", err, !wantCancelled, wantCancelled)
		}
		if !errors.Is(classified, err) {
			t.Fatalf("classifyDeadlineErr lost the client error")
		}
	}
	if !talosk8sclient.IsRetryableError(raw[2]) || !talosk8sclient.IsRetryableError(raw[3]) {
		t.Fatalf("internal and EOF errors must stay retryable")
	}
	if !apierrors.IsConflict(raw[1]) || status.Code(raw[0]) != codes.Unavailable || !errors.Is(raw[6], errNotDispatched) {
		t.Fatalf("classification of the raw errors changed")
	}
}

func TestRecordingKeepsVersionParsingUnchanged(t *testing.T) {
	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	for _, raw := range []string{"v1.12.0", "1.12.3", "v1.12.0-beta.1", "v1.11.0-" + sinkCanary, ""} {
		c := recordingClient{inner: stubClient{version: raw}, rec: rec}
		got, err := c.NodeVersion(ctx, "ep")
		if err != nil || got != raw {
			t.Fatalf("NodeVersion(%q) = %q, %v", raw, got, err)
		}
		want, wantErr := talos.ParseSemver(raw)
		parsed, parseErr := talos.ParseSemver(got)
		if parsed != want || (parseErr == nil) != (wantErr == nil) {
			t.Fatalf("ParseSemver changed for %q", raw)
		}
	}
}

func TestUpgradeK8sCallbackErrorsStayJitaText(t *testing.T) {
	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	refusal := errors.New("AccessRequest jita/ar-1 is no longer Granted")
	c := recordingClient{rec: rec, inner: stubClient{k8s: func(ctx context.Context, req UpgradeK8sRequest) (string, string, error) {
		if _, err := req.MintManifestSyncConfig(ctx); err != nil {
			return "", "", err
		}
		return "", "", req.AuthorizeMutation(ctx)
	}}}
	_, _, err := c.UpgradeK8s(ctx, UpgradeK8sRequest{
		AuthorizeMutation:      func(context.Context) error { return refusal },
		MintManifestSyncConfig: func(context.Context) (*rest.Config, error) { return &rest.Config{}, nil },
	})
	if err != refusal { //nolint:errorlint // the very same error value
		t.Fatalf("UpgradeK8s returned %v, want the callback's error", err)
	}
	if rec.opaque(refusal) {
		t.Fatalf("a callback's own error was recorded as a client error")
	}
	if got := failureText(ctx, "UpgradeK8s", "cp-1", err); got != refusal.Error() {
		t.Fatalf("failureText = %q", got)
	}
}

func setupRollbackRedactFixture(t *testing.T, corruptLineage bool) (client.Client, *v1alpha1.TalosUpgrade, *fakeTalosCluster, *Reconciler) {
	t.Helper()
	scheme := newTestScheme(t)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	dispatched := metav1.NewTime(now.Add(-5 * time.Minute))
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrader", Namespace: "agents", UID: "sa-uid-1"},
	}
	rbCfgBytes, err := json.Marshal(map[string]any{
		"mode":              "controller",
		"operation":         "Rollback",
		"requireFullQuorum": false,
		"endpoints": map[string]string{
			"cp-1": "10.0.0.1:50000",
			"cp-2": "10.0.0.2:50000",
			"cp-3": "10.0.0.3:50000",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "cat-uid-1", Generation: 1},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{{
				Name:   "upgrader-sub",
				Source: "kubernetes",
				When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:upgrader"}}},
				Grants: []string{"*"},
			}},
			Approvers: []v1alpha1.Approver{{
				Name:     "alice",
				Source:   "kubernetes",
				When:     []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"alice"}}},
				Grants:   []string{"*"},
				Subjects: []string{"*"},
			}},
			Grants: []v1alpha1.CatalogGrant{{
				Name:     "talos-rollback",
				Provider: talos.ProviderName,
				Target:   v1alpha1.TargetRequired,
				Config:   &apiextensionsv1.JSON{Raw: rbCfgBytes},
			}},
		},
	}
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: talos.ProviderName},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "talos-rollback",
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: ac.Generation,
					Reason:             "Accepted",
				}},
			}},
		},
	}
	targetUpg := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upg-cp-1", Namespace: "jita", UID: "tu-uid-upg-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(sa.UID),
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase:         v1alpha1.TalosUpgradePhaseSucceeded,
			TargetVersion: "v1.11.0",
			Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseSucceeded,
				FromVersion:  "v1.10.9",
				ToVersion:    "v1.11.0",
				NodeIdentity: "node-10.0.0.1",
				HardwareUUID: "uuid-10.0.0.1",
				DispatchedAt: &dispatched,
			}},
		},
	}
	rbTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rb-cp-1", Namespace: "jita", UID: "tu-uid-rb-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(sa.UID),
			Operation:    v1alpha1.TalosOperationRollback,
			Nodes:        []string{"cp-1"},
			Rollback: &v1alpha1.TalosRollbackSpec{
				TargetUpgrade: targetUpg.Name,
				ToVersion:     "v1.10.9",
				Reason:        "regression",
			},
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ar-rb-1", Namespace: "jita", UID: "ar-uid-rb-1", CreationTimestamp: metav1.NewTime(now)},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        "talos-rollback",
			Target:       talos.FormatControllerTarget(rbTU.Name, rbTU.UID),
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"},
			RequesterUID: string(sa.UID),
			Subject: v1alpha1.SubjectDetails{
				Entry:  "upgrader-sub",
				Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:upgrader"}},
			},
		},
		Status: v1alpha1.AccessRequestStatus{
			Phase:    v1alpha1.PhasePending,
			Provider: talos.ProviderName,
		},
	}
	lineageKey := talos.BootLineageKey()
	lineageCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: lineageKey.Name, Namespace: lineageKey.Namespace, Labels: talos.BootLineageLabels()},
		Data:       map[string]string{},
	}
	if corruptLineage {
		lineageCM.Data[talos.BootLineageDataKey("uuid-10.0.0.1")] = "{corrupt:" + sinkCanary
	} else {
		if err := talos.SetBootLineageEntry(lineageCM, talos.BootLineageEntry{
			HardwareUUID:    "uuid-10.0.0.1",
			NodeIdentity:    "node-10.0.0.1",
			TalosUpgradeUID: targetUpg.UID,
			Operation:       v1alpha1.TalosOperationUpgradeOS,
			DispatchedAt:    dispatched.Time,
		}); err != nil {
			t.Fatal(err)
		}
	}
	fc := buildEvidenceTestClient(t, fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(
			sa, ac, ap, targetUpg, rbTU, ar, lineageCM,
			readyNodeWithIP("cp-1", "10.0.0.1"),
			readyNodeWithIP("cp-2", "10.0.0.2"),
			readyNodeWithIP("cp-3", "10.0.0.3"),
		).
		WithStatusSubresource(&v1alpha1.TalosUpgrade{}, &v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}), ac, now)
	cluster := &fakeTalosCluster{
		versions: map[string]string{
			"10.0.0.1:50000": "v1.11.0",
			"10.0.0.2:50000": "v1.10.9",
			"10.0.0.3:50000": "v1.10.9",
		},
		bootIDs: map[string]string{
			"10.0.0.1:50000": "boot-1",
			"10.0.0.2:50000": "boot-2",
			"10.0.0.3:50000": "boot-3",
		},
	}
	rec := &Reconciler{
		Client:           fc,
		APIReader:        fc,
		UpgradeNamespace: "jita",
		ClientFactory:    cluster,
		Clock:            func() time.Time { return now },
	}
	return fc, rbTU, cluster, rec
}

// TestRollbackPartialQuorumEvidenceWithholdsPeerEtcdError covers Finding 2:
// with requireFullQuorum=false, an unhealthy peer's raw EtcdStatus error
// must not be copied into Rollback evidence OtherNodes[].EtcdHealth.
func TestRollbackPartialQuorumEvidenceWithholdsPeerEtcdError(t *testing.T) {
	fc, rbTU, cluster, rec := setupRollbackRedactFixture(t, false)
	cluster.etcdHealthHook = func(_ context.Context, _ []string) (EtcdHealth, error) {
		return EtcdHealth{
			Members:        3,
			HealthyMembers: 2,
			EndpointStatus: map[string]string{
				"10.0.0.2:50000": "healthy (leader, id=2)",
				"10.0.0.3:50000": "unhealthy: dial " + sinkCanary,
			},
		}, nil
	}
	var logs bytes.Buffer
	ctx := log.IntoContext(context.Background(), captureLogger(&logs))
	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Rollback == nil {
		t.Fatalf("expected Rollback evidence, got nil (phase=%s msg=%q)", got.Status.Phase, got.Status.Message)
	}
	var sawHealthy, sawWithheld bool
	for _, peer := range got.Status.Rollback.OtherNodes {
		switch peer.Name {
		case "cp-2":
			sawHealthy = peer.EtcdHealth == "healthy (leader, id=2)"
		case "cp-3":
			sawWithheld = peer.EtcdHealth == "unhealthy (details withheld)"
		}
	}
	if !sawHealthy || !sawWithheld {
		t.Fatalf("unexpected peer EtcdHealth values: %+v", got.Status.Rollback.OtherNodes)
	}
	if pub := statusJSON(t, &got); strings.Contains(pub, sinkCanary) {
		t.Fatalf("Rollback evidence leaked etcd error: %s", pub)
	}
	if strings.Contains(logs.String(), sinkCanary) {
		t.Fatalf("logs leaked etcd error:\n%s", logs.String())
	}
}

// TestRollbackBootLineageDecodeErrorWithheld covers Finding 3/5: a corrupt
// boot lineage ConfigMap's JSON decode error is redacted in status and logs.
func TestRollbackBootLineageDecodeErrorWithheld(t *testing.T) {
	fc, rbTU, _, rec := setupRollbackRedactFixture(t, true)
	var logs bytes.Buffer
	ctx := log.IntoContext(context.Background(), captureLogger(&logs))
	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got.Status.Message, "rollback precondition not met: ") {
		t.Fatalf("unexpected status message: %q", got.Status.Message)
	}
	if pub := statusJSON(t, &got); strings.Contains(pub, sinkCanary) {
		t.Fatalf("status leaked ConfigMap decode text: %s", pub)
	}
	if strings.Contains(logs.String(), sinkCanary) {
		t.Fatalf("logs leaked ConfigMap decode text:\n%s", logs.String())
	}
}

// TestRollbackBootLineageInvalidOperationWithheld covers R2 Blocker 1: a
// structurally valid boot lineage entry with an invalid operation quotes that
// value in a plain Go validation error, which must be withheld at status and
// condition sinks.
func TestRollbackBootLineageInvalidOperationWithheld(t *testing.T) {
	fc, rbTU, _, rec := setupRollbackRedactFixture(t, false)
	var cm corev1.ConfigMap
	if err := fc.Get(context.Background(), talos.BootLineageKey(), &cm); err != nil {
		t.Fatal(err)
	}
	cm.Data[talos.BootLineageDataKey("uuid-10.0.0.1")] = fmt.Sprintf(
		`{"hardwareUUID":"uuid-10.0.0.1","nodeIdentity":"node-10.0.0.1","talosUpgradeUID":"tu-uid-upg-1","operation":%q,"dispatchedAt":"2026-04-01T11:00:00Z"}`,
		"bad-op-"+sinkCanary,
	)
	if err := fc.Update(context.Background(), &cm); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	ctx := log.IntoContext(context.Background(), captureLogger(&logs))
	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rbTU)}); err != nil {
		t.Fatal(err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(rbTU), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Message != "rollback precondition not met: check Rollback boot lineage: "+redact.Withheld {
		t.Fatalf("status message = %q, want strict redacted lineage message", got.Status.Message)
	}
	if pub := statusJSON(t, &got); strings.Contains(pub, sinkCanary) {
		t.Fatalf("status leaked invalid lineage operation: %s", pub)
	}
	if strings.Contains(logs.String(), sinkCanary) {
		t.Fatalf("logs leaked invalid lineage operation:\n%s", logs.String())
	}
}

// TestTerminalFailureDoesNotRepublishLegacyFailedNodeMessage covers R3 Blocker 2:
// if a TalosUpgrade already carries a legacy unsanitized Failed node message
// from a prior attempt and a subsequent dry-run fails cluster-health preflight,
// terminalization renders the current attempt's error and never copies the
// stored node message into status.message or the completion condition.
func TestTerminalFailureDoesNotRepublishLegacyFailedNodeMessage(t *testing.T) {
	legacyCanary := "LEGACY-NODE-" + sinkCanary
	r := &Reconciler{}
	ctx := r.withSourceErrors(context.Background())
	u := &v1alpha1.TalosUpgrade{
		Spec: v1alpha1.TalosUpgradeSpec{
			Operation: v1alpha1.TalosOperationUpgradeK8s,
			UpgradeK8s: &v1alpha1.TalosUpgradeK8sSpec{
				ToVersion: "v1.33.1",
				DryRun:    true,
			},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase: v1alpha1.TalosUpgradePhaseRunning,
			Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
				Name:    "cp-1",
				Phase:   v1alpha1.TalosNodePhaseFailed,
				Message: "raw UpgradeK8s failure: " + legacyCanary,
			}},
		},
	}
	preflightErr := fmt.Errorf("etcd health check failed: %w", status.Error(codes.Unavailable, "dial "+sinkCanary))
	msg := terminalFailureText(ctx, u, preflightErr)
	if strings.Contains(msg, legacyCanary) {
		t.Fatalf("terminalFailureText republished legacy node message: %q", msg)
	}
	if strings.Contains(msg, sinkCanary) {
		t.Fatalf("terminalFailureText leaked current error detail: %q", msg)
	}
	if msg != "etcd health check failed: grpc Unavailable" {
		t.Fatalf("terminalFailureText = %q, want %q", msg, "etcd health check failed: grpc Unavailable")
	}
}

type errNodeListReader struct {
	client.Reader
	err error
}

func (e errNodeListReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return e.err
}

// TestKubernetesReadErrorsRecordedAtPreflightSinks covers R3 Blocker 3: a plain
// Go decode error returned by client.Reader.List (such as apimachinery's
// invalid apiVersion error) is recorded by r.reader() and replaced with
// redact.Withheld at both ordinary and Rollback preflight status sinks without
// altering the returned error.
func TestKubernetesReadErrorsRecordedAtPreflightSinks(t *testing.T) {
	decodeErr := fmt.Errorf("unexpected GroupVersion string: %q", "v1/bad/"+sinkCanary)
	rec := &Reconciler{
		APIReader: errNodeListReader{err: decodeErr},
	}
	ctx := rec.withSourceErrors(context.Background())

	err := rec.checkK8sNodesReady(ctx, nil, map[string]string{"cp-1": "10.0.0.1:50000"})
	if err == nil || !strings.Contains(err.Error(), sinkCanary) {
		t.Fatalf("checkK8sNodesReady error = %v, want original decode error preserved", err)
	}
	pub := failureText(ctx, "pre-flight cluster health check", "", err)
	if strings.Contains(pub, sinkCanary) {
		t.Fatalf("ordinary preflight status leaked reader decode error: %q", pub)
	}
	if pub != "list Kubernetes nodes for health check: "+redact.Withheld {
		t.Fatalf("ordinary preflight status = %q", pub)
	}

	_, _, rbErr := rec.checkRollbackK8sNodesReady(ctx, "cp-1", "10.0.0.1:50000", "10.0.0.1:50000", map[string]string{"cp-2": "10.0.0.2:50000"})
	if rbErr == nil || !strings.Contains(rbErr.Error(), sinkCanary) {
		t.Fatalf("checkRollbackK8sNodesReady error = %v, want original decode error preserved", rbErr)
	}
	rbPub := failureText(ctx, "rollback pre-flight check", "cp-1", rbErr)
	if strings.Contains(rbPub, sinkCanary) {
		t.Fatalf("rollback preflight status leaked reader decode error: %q", rbPub)
	}
	if rbPub != "list Kubernetes nodes for rollback health check: "+redact.Withheld {
		t.Fatalf("rollback preflight status = %q", rbPub)
	}
}

type errGetReader struct {
	client.Reader
	err error
}

func (e errGetReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if e.Reader != nil {
		if _, ok := obj.(*admissionv1.ValidatingAdmissionPolicy); !ok {
			return e.Reader.Get(ctx, key, obj, opts...)
		}
	}
	return e.err
}

// TestControllerStoppingLogRedactsExecutionError checks #57's shutdown log path:
// when ctx ends during execution, execErr's free text must not be logged raw.
func TestControllerStoppingLogRedactsExecutionError(t *testing.T) {
	_, tu, _, cluster, rec := rebootFixture(t)
	ctx, stop := context.WithCancel(context.Background())
	var logBuf bytes.Buffer
	ctx = log.IntoContext(ctx, captureLogger(&logBuf))

	cluster.bootProofHook = func(context.Context, string) (NodeBootProof, error) {
		stop()
		return NodeBootProof{}, fmt.Errorf("%w: %w", context.Canceled, status.Error(codes.Canceled, "raw talos detail: "+sinkCanary))
	}

	if _, err := rec.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile returned unexpected error on shutdown: %v", err)
	}
	logged := logBuf.String()
	if strings.Contains(logged, sinkCanary) {
		t.Fatalf("shutdown log leaked execution error text: %s", logged)
	}
	if !strings.Contains(logged, "controller stopping; leaving TalosUpgrade for the next leader") {
		t.Fatalf("expected shutdown log line, got: %s", logged)
	}
	if !strings.Contains(logged, "grpc Canceled") {
		t.Fatalf("expected redacted gRPC code in shutdown log, got: %s", logged)
	}
}

// TestNodeMaintenanceAdmissionDecodeErrorWithheld checks that a plain decode
// error from checkNodeMaintenanceAdmission, which an authorized run checks
// before its finalizer, is recorded and withheld in status.
func TestNodeMaintenanceAdmissionDecodeErrorWithheld(t *testing.T) {
	fc, tu, _, _, _, _, rec, _ := setupFixture(t, fixtureOpts{
		operation:       v1alpha1.TalosOperationNodeMaintenance,
		nodes:           []string{"cp-1"},
		nodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{Action: v1alpha1.TalosNodeMaintenanceReboot},
		grantCfg:        nmRunGrantCfg(),
	})

	decodeErr := fmt.Errorf("unexpected GroupVersion string: %q", "admission/bad/"+sinkCanary)
	rec.NodeMaintenance = true
	rec.APIReader = errGetReader{Reader: rec.APIReader, err: decodeErr}

	if _, err := rec.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tu)}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	var got v1alpha1.TalosUpgrade
	if err := fc.Get(context.Background(), client.ObjectKeyFromObject(tu), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
		t.Fatalf("phase = %s, want Failed", got.Status.Phase)
	}
	if strings.Contains(statusJSON(t, &got), sinkCanary) {
		t.Fatalf("NodeMaintenance refusal status leaked decode error: %s", statusJSON(t, &got))
	}
	want := `node maintenance refused: required ValidatingAdmissionPolicy "jita-talosupgrade" is unavailable: ` + redact.Withheld
	if got.Status.Message != want {
		t.Fatalf("status.message = %q, want %q", got.Status.Message, want)
	}
}

// TestNodeDrainReaderAndSelfSubjectReviewRedaction checks #56's drain client
// data-source boundaries and sentinel registrations.
func TestNodeDrainReaderAndSelfSubjectReviewRedaction(t *testing.T) {
	if got := redact.Reason(errControllerStopping); got != errControllerStopping.Error() {
		t.Fatalf("Reason(errControllerStopping) = %q", got)
	}
	if got := redact.Reason(errDrainWriterExpired); got != errDrainWriterExpired.Error() {
		t.Fatalf("Reason(errDrainWriterExpired) = %q", got)
	}

	decodeErr := fmt.Errorf("unexpected GroupVersion string: %q", "v1/bad/"+sinkCanary)
	rec := &Reconciler{APIReader: errGetReader{err: decodeErr}}
	ctx := rec.withSourceErrors(context.Background())
	w := &nodeDrainWriter{
		r:        rec,
		run:      client.ObjectKey{Namespace: "jita-system", Name: "nm-1"},
		node:     "wk-1",
		kubeNode: "wk-1",
	}

	_, _, err := w.liveRun(ctx)
	if err == nil || !strings.Contains(err.Error(), sinkCanary) {
		t.Fatalf("liveRun error = %v, want original decode error preserved", err)
	}
	if pub := failureText(ctx, "NodeMaintenance", "wk-1", err); strings.Contains(pub, sinkCanary) || pub != "read live node-drain run jita-system/nm-1: "+redact.Withheld {
		t.Fatalf("liveRun published text = %q", pub)
	}

	_, err = w.readNode(ctx)
	if err == nil || !strings.Contains(err.Error(), sinkCanary) {
		t.Fatalf("readNode error = %v, want original decode error preserved", err)
	}
	if pub := failureText(ctx, "NodeMaintenance", "wk-1", err); strings.Contains(pub, sinkCanary) || pub != "read node-drain Node wk-1: "+redact.Withheld {
		t.Fatalf("readNode published text = %q", pub)
	}

	taintedUser := "bad user " + sinkCanary
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(&authenticationv1.SelfSubjectReview{
			TypeMeta: metav1.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "SelfSubjectReview"},
			Status: authenticationv1.SelfSubjectReviewStatus{
				UserInfo: authenticationv1.UserInfo{Username: taintedUser},
			},
		})
	}))
	defer srv.Close()

	ssrErr := verifyPodBoundCredential(ctx, &rest.Config{Host: srv.URL}, "jita-system", "pod-1", "uid-1")
	if ssrErr == nil || !strings.Contains(ssrErr.Error(), sinkCanary) {
		t.Fatalf("verifyPodBoundCredential error = %v, want original error preserved", ssrErr)
	}
	if pub := failureText(ctx, "NodeMaintenance", "wk-1", ssrErr); strings.Contains(pub, sinkCanary) || !strings.Contains(pub, redact.Withheld) {
		t.Fatalf("verifyPodBoundCredential published text = %q", pub)
	}
}

// TestResumeDeadlineFailureRedactsLastErrAndTaintedIdentity checks #58's
// resumeDeadlineFailedMessage sink and sentinel registrations.
func TestResumeDeadlineFailureRedactsLastErrAndTaintedIdentity(t *testing.T) {
	if got := redact.Reason(&grantExpiredError{msg: "raw " + sinkCanary}); strings.Contains(got, sinkCanary) || !strings.Contains(got, errGrantExpired.Error()) {
		t.Fatalf("Reason(grantExpiredError) = %q", got)
	}
	if got := redact.Reason(errNodeIdentityMismatch); got != errNodeIdentityMismatch.Error() {
		t.Fatalf("Reason(errNodeIdentityMismatch) = %q", got)
	}

	t.Run("raw Talos gRPC error withheld after wait deadline", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(20 * time.Second)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		cluster.bootProofHook = func(context.Context, string) (NodeBootProof, error) {
			clk.Advance(15 * time.Second)
			return NodeBootProof{}, status.Error(codes.Unavailable, "secret dial error: "+sinkCanary)
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("phase = %s, want Failed (%s)", got.Status.Phase, got.Status.Message)
		}
		if strings.Contains(statusJSON(t, &got), sinkCanary) {
			t.Fatalf("resume deadline failure leaked Talos RPC error: %s", statusJSON(t, &got))
		}
		if !strings.Contains(got.Status.Message, "not verified by 2026-12-12T12:00:20Z") || !strings.Contains(got.Status.Message, "grpc Unavailable") {
			t.Fatalf("status.message = %q", got.Status.Message)
		}
	})

	t.Run("tainted node identity scrubbed on mismatch", func(t *testing.T) {
		fc, tu, _, cluster, rec, clk := rebootResumeFixture(t)
		start := clk.Now()
		deadline := start.Add(10 * time.Minute)
		seedDispatched(t, fc, tu, v1alpha1.TalosNodePhaseRebooting, start, &deadline)

		cluster.bootProofHook = func(context.Context, string) (NodeBootProof, error) {
			return NodeBootProof{BootID: "boot-x", Identity: "bad identity " + sinkCanary, HardwareUUID: "uuid-10.0.0.1"}, nil
		}

		got := reconcileAndGet(t, fc, rec, tu)
		if got.Status.Phase != v1alpha1.TalosUpgradePhaseFailed {
			t.Fatalf("phase = %s, want Failed (%s)", got.Status.Phase, got.Status.Message)
		}
		if strings.Contains(statusJSON(t, &got), sinkCanary) {
			t.Fatalf("resume identity mismatch leaked tainted node identity: %s", statusJSON(t, &got))
		}
		if !strings.Contains(got.Status.Message, "now identifies as") || !strings.Contains(got.Status.Message, redact.Withheld) {
			t.Fatalf("status.message = %q", got.Status.Message)
		}
	})
}

func TestConfigPatchPreviewSinkRedaction(t *testing.T) {
	for _, s := range []error{talos.ErrConfigPatchPreviewOnly, errConfigPatchAuthCheck, errSessionChanged, errTransportLost} {
		if got := redact.Reason(s); got != s.Error() {
			t.Fatalf("Reason(%v) = %q, want %q", s, got, s.Error())
		}
	}

	ctx := (&Reconciler{}).withSourceErrors(context.Background())
	rec := sourceErrorsFrom(ctx)
	c := recordingClient{
		inner: &fakePreviewClient{
			ev: ConfigPatchEvidence{
				TalosVersion: "v1.14.8-" + sinkCanary,
				Before:       NodeBootProof{BootID: "boot-" + sinkCanary, Identity: "id-" + sinkCanary, HardwareUUID: "hw-" + sinkCanary},
				After:        NodeBootProof{BootID: "boot-" + sinkCanary, Identity: "id-" + sinkCanary, HardwareUUID: "hw-" + sinkCanary},
			},
		},
		rec: rec,
	}
	if _, err := c.ReadConfigPatchEvidence(ctx, "10.0.0.1:50000", nil); err != nil {
		t.Fatal(err)
	}
	leaked := fmt.Errorf("version %q id %q hw %q boot %q", "v1.14.8-"+sinkCanary, "id-"+sinkCanary, "hw-"+sinkCanary, "boot-"+sinkCanary)
	if pub := failureText(ctx, "ConfigPatch preview", "cp-1", leaked); strings.Contains(pub, sinkCanary) || !strings.Contains(pub, redact.Withheld) {
		t.Fatalf("failureText did not scrub node-reported ConfigPatch evidence strings: %q", pub)
	}

	rawErr := fmt.Errorf("node %q: %w", "cp-1", status.Error(codes.Unavailable, "raw preview detail "+sinkCanary))
	if pub := failureText(ctx, "ConfigPatch preview", "", rawErr); strings.Contains(pub, sinkCanary) || pub != `node "cp-1": grpc Unavailable` {
		t.Fatalf("failureText on raw gRPC preview error = %q", pub)
	}

	// The preview sink names the node outside failureText, but still
	// redacts the error it wraps.
	if pub := configPatchFailureText(ctx, &errConfigPatchNode{"cp-1", leaked}); strings.Contains(pub, sinkCanary) || !strings.HasPrefix(pub, `node "cp-1": `) || !strings.Contains(pub, redact.Withheld) {
		t.Fatalf("configPatchFailureText did not scrub node-reported ConfigPatch evidence strings: %q", pub)
	}
	rawNodeErr := &errConfigPatchNode{"cp-1", status.Error(codes.Unavailable, "raw preview detail "+sinkCanary)}
	if pub := configPatchFailureText(ctx, rawNodeErr); pub != `node "cp-1": grpc Unavailable` {
		t.Fatalf("configPatchFailureText on raw gRPC preview error = %q", pub)
	}
	// Anywhere else, the unwrapped type is opaque.
	if text, whole := redact.Describe(&errConfigPatchNode{"cp-1", errors.New("secret " + sinkCanary)}, nil); !whole || strings.Contains(text, sinkCanary) || strings.Contains(text, "secret") {
		t.Fatalf("Describe(errConfigPatchNode) = %q, whole = %v; want it withheld", text, whole)
	}
}

// TestConfigPatchPreviewKeepsStepMessages: recordingClient passes the live
// preview client's errors through unrecorded, so a failed read publishes
// #44's fixed step and code, or the lost-connection sentinel, word for word,
// even after an earlier read tainted the node's values.
func TestConfigPatchPreviewKeepsStepMessages(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"step and gRPC code": {
			err:  configPatchStepError("reading the Talos version", status.Error(codes.Unavailable, "raw detail "+sinkCanary)),
			want: `node "cp-1": reading the Talos version failed: Unavailable`,
		},
		"lost connection": {
			err:  fmt.Errorf("%s failed: %w", "reading the node identity again", errTransportLost),
			want: `node "cp-1": reading the node identity again failed: ` + errTransportLost.Error(),
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := (&Reconciler{}).withSourceErrors(context.Background())
			rec := sourceErrorsFrom(ctx)
			proof := NodeBootProof{BootID: "boot-1", Identity: "cp-1", HardwareUUID: "hw-1"}
			ok := recordingClient{inner: &fakePreviewClient{ev: ConfigPatchEvidence{TalosVersion: "v1.11.6", Before: proof, After: proof}}, rec: rec}
			if _, err := ok.ReadConfigPatchEvidence(ctx, "10.0.0.1:50000", nil); err != nil {
				t.Fatal(err)
			}
			c := recordingClient{inner: &fakePreviewClient{err: tc.err}, rec: rec}
			_, err := c.ReadConfigPatchEvidence(ctx, "10.0.0.1:50000", nil)
			if err != tc.err { //nolint:errorlint // the wrap must return the inner error itself
				t.Fatalf("recordingClient returned %v, want the inner error", err)
			}
			if got := configPatchFailureText(ctx, &errConfigPatchNode{"cp-1", err}); got != tc.want {
				t.Fatalf("published %q, want %q", got, tc.want)
			}
		})
	}
}

type fakePreviewClient struct {
	stubClient
	ev  ConfigPatchEvidence
	err error
}

func (f *fakePreviewClient) ReadConfigPatchEvidence(context.Context, string, func(context.Context) error) (ConfigPatchEvidence, error) {
	if f.err != nil {
		return ConfigPatchEvidence{}, f.err
	}
	return f.ev, nil
}
