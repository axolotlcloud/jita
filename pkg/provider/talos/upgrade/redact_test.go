package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	talosk8sclient "github.com/siderolabs/talos/pkg/kubernetes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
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
		Errors:         []string{"10.0.0.2:2379: dial " + sinkCanary},
		EndpointStatus: map[string]string{"10.0.0.2:2379": "unhealthy: status " + sinkCanary, "10.0.0.3:2379": "healthy (leader, id=3)"},
		MemberDetails:  []string{"cp-2(id=2)"},
	})
	rec.taintAlways("v1.11.0-" + sinkCanary)

	jitaErr := fmt.Errorf("other etcd members unhealthy: %s", "10.0.0.2:2379: dial "+sinkCanary)
	if got := failureText(ctx, "rollback precondition check", "cp-1", jitaErr); got != "other etcd members unhealthy: "+redact.Withheld {
		t.Fatalf("failureText = %q", got)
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
