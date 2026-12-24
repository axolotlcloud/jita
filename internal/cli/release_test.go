package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

func releaseTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add v1alpha1 to scheme: %v", err)
	}
	return scheme
}

func releaseTestRequest(name string) *v1alpha1.AccessRequest {
	return &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita"},
	}
}

func TestReleaseRetriesTransientFailures(t *testing.T) {
	scheme := releaseTestScheme(t)
	const name = "pod-exec-retry"
	ar := releaseTestRequest(name)
	resource := schema.GroupResource{Group: "jita.axolotl.cloud", Resource: "accessrequests"}

	failures := []error{
		apierrors.NewServiceUnavailable("apiserver restarting"),
		apierrors.NewForbidden(resource, name, errors.New("failed to configure policy: failed to find resource referenced by paramKind jita.axolotl.cloud/v1alpha1, Kind=AccessCatalog")),
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
		apierrors.NewConflict(resource, name, errors.New("conflict")),
		apierrors.NewInternalError(errors.New("internal error")),
	}
	var calls int
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ar).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				calls++
				if calls <= len(failures) {
					return failures[calls-1]
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}).
		Build()

	app := &App{
		Namespace:             "jita",
		releaseRetryTimeout:   2 * time.Second,
		releaseRetryBaseDelay: time.Millisecond,
	}
	already, err := app.releaseRequest(context.Background(), c, name, true)
	if err != nil {
		t.Fatalf("releaseRequest() error = %v, want success after transient failures", err)
	}
	if already {
		t.Fatalf("releaseRequest() alreadyReleased = true, want false")
	}
	if calls != len(failures)+1 {
		t.Fatalf("patch calls = %d, want %d", calls, len(failures)+1)
	}

	var got v1alpha1.AccessRequest
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ar), &got); err != nil {
		t.Fatalf("get released request: %v", err)
	}
	if !got.Spec.Released {
		t.Fatalf("spec.released = false, want true")
	}
}

func TestReleasePermanentFailureDoesNotRetry(t *testing.T) {
	scheme := releaseTestScheme(t)
	const name = "pod-exec-permanent"
	ar := releaseTestRequest(name)
	resource := schema.GroupResource{Group: "jita.axolotl.cloud", Resource: "accessrequests"}

	var calls int
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ar).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				calls++
				return apierrors.NewForbidden(resource, name, errors.New("requester does not match"))
			},
		}).
		Build()

	app := &App{
		Namespace:             "jita",
		releaseRetryTimeout:   2 * time.Second,
		releaseRetryBaseDelay: time.Millisecond,
	}
	_, err := app.releaseRequest(context.Background(), c, name, true)
	if !apierrors.IsForbidden(err) {
		t.Fatalf("releaseRequest() error = %v, want Forbidden", err)
	}
	if calls != 1 {
		t.Fatalf("patch calls = %d, want 1 (no retry for permanent failure)", calls)
	}
}

func TestReleaseRetryGivesUpAfterTransientTimeout(t *testing.T) {
	scheme := releaseTestScheme(t)
	const name = "pod-exec-exhausted"
	ar := releaseTestRequest(name)

	var calls int
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ar).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				calls++
				return apierrors.NewServiceUnavailable("still unavailable")
			},
		}).
		Build()

	app := &App{
		Namespace:             "jita",
		releaseRetryTimeout:   25 * time.Millisecond,
		releaseRetryBaseDelay: time.Millisecond,
	}
	start := time.Now()
	_, err := app.releaseRequest(context.Background(), c, name, true)
	if !apierrors.IsServiceUnavailable(err) {
		t.Fatalf("releaseRequest() error = %v, want ServiceUnavailable", err)
	}
	if calls < 2 {
		t.Fatalf("patch calls = %d, want multiple attempts", calls)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("releaseRequest() took %s, want retry budget honored", elapsed)
	}
}

func TestReleaseDoesNotRetryNotFound(t *testing.T) {
	scheme := releaseTestScheme(t)

	t.Run("missing request on get", func(t *testing.T) {
		var gets, patches int
		c := fake.NewClientBuilder().
			WithScheme(scheme).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					gets++
					return c.Get(ctx, key, obj, opts...)
				},
				Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
					patches++
					return nil
				},
			}).
			Build()

		app := &App{
			Namespace:             "jita",
			releaseRetryTimeout:   2 * time.Second,
			releaseRetryBaseDelay: time.Millisecond,
		}
		_, err := app.releaseRequest(context.Background(), c, "pod-exec-missing", true)
		if !apierrors.IsNotFound(err) {
			t.Fatalf("releaseRequest() error = %v, want NotFound", err)
		}
		if gets != 1 {
			t.Fatalf("get calls = %d, want 1", gets)
		}
		if patches != 0 {
			t.Fatalf("patch calls = %d, want 0", patches)
		}
	})

	t.Run("request disappears on patch", func(t *testing.T) {
		const name = "pod-exec-gone"
		scheme := releaseTestScheme(t)
		var patches int
		c := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(releaseTestRequest(name)).
			WithInterceptorFuncs(interceptor.Funcs{
				Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
					patches++
					return apierrors.NewNotFound(schema.GroupResource{Group: "jita.axolotl.cloud", Resource: "accessrequests"}, name)
				},
			}).
			Build()

		app := &App{
			Namespace:             "jita",
			releaseRetryTimeout:   2 * time.Second,
			releaseRetryBaseDelay: time.Millisecond,
		}
		_, err := app.releaseRequest(context.Background(), c, name, true)
		if !apierrors.IsNotFound(err) {
			t.Fatalf("releaseRequest() error = %v, want NotFound", err)
		}
		if patches != 1 {
			t.Fatalf("patch calls = %d, want 1", patches)
		}
	})
}

func TestReleaseSkipsAlreadyReleasedAndTerminal(t *testing.T) {
	scheme := releaseTestScheme(t)
	tests := []struct {
		name           string
		skipIfTerminal bool
		mutate         func(*v1alpha1.AccessRequest)
	}{
		{
			name:           "already released",
			skipIfTerminal: true,
			mutate:         func(ar *v1alpha1.AccessRequest) { ar.Spec.Released = true },
		},
		{
			name:           "terminal",
			skipIfTerminal: true,
			mutate: func(ar *v1alpha1.AccessRequest) {
				ar.Status.Phase = v1alpha1.PhaseExpired
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ar := releaseTestRequest("pod-exec-skip")
			tc.mutate(ar)
			var patches int
			c := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(ar).
				WithInterceptorFuncs(interceptor.Funcs{
					Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
						patches++
						return nil
					},
				}).
				Build()

			app := &App{
				Namespace:             "jita",
				releaseRetryTimeout:   2 * time.Second,
				releaseRetryBaseDelay: time.Millisecond,
			}
			already, err := app.releaseRequest(context.Background(), c, ar.Name, tc.skipIfTerminal)
			if err != nil {
				t.Fatalf("releaseRequest() error = %v", err)
			}
			if !already {
				t.Fatalf("releaseRequest() alreadyReleased = false, want true")
			}
			if patches != 0 {
				t.Fatalf("patch calls = %d, want 0", patches)
			}
		})
	}
}

func TestReleaseStopsWhenContextCancelledDuringAttempt(t *testing.T) {
	scheme := releaseTestScheme(t)
	const name = "pod-exec-cancel"
	ar := releaseTestRequest(name)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls int
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ar).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				calls++
				cancel()
				return apierrors.NewServiceUnavailable("restarting")
			},
		}).
		Build()

	app := &App{
		Namespace:             "jita",
		releaseRetryTimeout:   5 * time.Second,
		releaseRetryBaseDelay: time.Second,
	}
	start := time.Now()
	_, err := app.releaseRequest(ctx, c, name, true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("releaseRequest() error = %v, want context.Canceled", err)
	}
	if calls != 1 {
		t.Fatalf("patch calls = %d, want 1", calls)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("releaseRequest() took %s after cancellation", elapsed)
	}
}

func TestReleaseStopsWhenContextCancelledDuringBackoff(t *testing.T) {
	scheme := releaseTestScheme(t)
	const name = "pod-exec-cancel-backoff"
	ar := releaseTestRequest(name)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls int
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ar).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				calls++
				time.AfterFunc(50*time.Millisecond, cancel)
				return apierrors.NewServiceUnavailable("restarting")
			},
		}).
		Build()

	app := &App{
		Namespace:             "jita",
		releaseRetryTimeout:   5 * time.Second,
		releaseRetryBaseDelay: 2 * time.Second,
	}
	start := time.Now()
	_, err := app.releaseRequest(ctx, c, name, true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("releaseRequest() error = %v, want context.Canceled", err)
	}
	if calls != 1 {
		t.Fatalf("patch calls = %d, want 1", calls)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("releaseRequest() took %s during backoff cancellation", elapsed)
	}
}

func TestReleaseRetryObservesAlreadyReleased(t *testing.T) {
	scheme := releaseTestScheme(t)
	const name = "pod-exec-lost-response"
	ar := releaseTestRequest(name)

	var gets, patches int
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ar).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				gets++
				return c.Get(ctx, key, obj, opts...)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				patches++
				if patches > 1 {
					return errors.New("unexpected second patch after request was already released")
				}
				if err := c.Patch(ctx, obj, patch, opts...); err != nil {
					return err
				}
				return io.ErrUnexpectedEOF
			},
		}).
		Build()

	app := &App{
		Namespace:             "jita",
		releaseRetryTimeout:   2 * time.Second,
		releaseRetryBaseDelay: time.Millisecond,
	}
	already, err := app.releaseRequest(context.Background(), c, name, true)
	if err != nil {
		t.Fatalf("releaseRequest() error = %v, want success after observing release", err)
	}
	if !already {
		t.Fatalf("releaseRequest() alreadyReleased = false, want true")
	}
	if gets != 2 {
		t.Fatalf("get calls = %d, want 2", gets)
	}
	if patches != 1 {
		t.Fatalf("patch calls = %d, want 1", patches)
	}
}

func TestReleaseRetriesAfterPerAttemptTimeout(t *testing.T) {
	scheme := releaseTestScheme(t)
	const name = "pod-exec-attempt-timeout"
	ar := releaseTestRequest(name)

	var calls int
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ar).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				calls++
				if calls == 1 {
					<-ctx.Done()
					return ctx.Err()
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}).
		Build()

	app := &App{
		Namespace:             "jita",
		releaseRetryTimeout:   time.Second,
		releaseRetryBaseDelay: time.Millisecond,
		releaseAttemptTimeout: 20 * time.Millisecond,
	}
	already, err := app.releaseRequest(context.Background(), c, name, true)
	if err != nil {
		t.Fatalf("releaseRequest() error = %v, want success after attempt timeout", err)
	}
	if already {
		t.Fatalf("releaseRequest() alreadyReleased = true, want false")
	}
	if calls != 2 {
		t.Fatalf("patch calls = %d, want 2", calls)
	}
}

func TestIsTransientReleaseError(t *testing.T) {
	resource := schema.GroupResource{Group: "jita.axolotl.cloud", Resource: "accessrequests"}
	policyErr := "failed to configure policy: failed to find resource referenced by paramKind jita.axolotl.cloud/v1alpha1, Kind=AccessCatalog"
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "not found", err: apierrors.NewNotFound(resource, "pod-exec"), want: false},
		{name: "rbac forbidden", err: apierrors.NewForbidden(resource, "pod-exec", errors.New("requester does not match")), want: false},
		{name: "policy compile forbidden", err: apierrors.NewForbidden(resource, "pod-exec", errors.New("failed to configure policy: CEL compilation failed")), want: false},
		{name: "policy phrase non-forbidden", err: errors.New(policyErr), want: false},
		{name: "policy paramKind forbidden", err: apierrors.NewForbidden(resource, "pod-exec", errors.New(policyErr)), want: true},
		{name: "service unavailable", err: apierrors.NewServiceUnavailable("restarting"), want: true},
		{name: "internal error", err: apierrors.NewInternalError(errors.New("internal")), want: true},
		{name: "timeout", err: apierrors.NewTimeoutError("timeout", 1), want: true},
		{name: "server timeout", err: apierrors.NewServerTimeout(resource, "patch", 1), want: true},
		{name: "conflict", err: apierrors.NewConflict(resource, "pod-exec", errors.New("conflict")), want: true},
		{name: "too many requests", err: apierrors.NewTooManyRequests("busy", 1), want: true},
		{name: "eof", err: io.EOF, want: true},
		{name: "unexpected eof", err: io.ErrUnexpectedEOF, want: true},
		{name: "connection refused", err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, want: true},
		{name: "connection reset", err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, want: true},
		{name: "dns timeout", err: &net.DNSError{Err: "timeout", Name: "example.invalid", IsTimeout: true}, want: true},
		{name: "context deadline", err: context.DeadlineExceeded, want: true},
		{name: "context canceled", err: context.Canceled, want: false},
		{name: "url canceled", err: &url.Error{Op: "Patch", URL: "https://example.invalid", Err: context.Canceled}, want: false},
		{name: "x509 unknown authority", err: x509.UnknownAuthorityError{}, want: false},
		{name: "url x509 unknown authority", err: &url.Error{Op: "Patch", URL: "https://example.invalid", Err: x509.UnknownAuthorityError{}}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientReleaseError(tc.err); got != tc.want {
				t.Fatalf("isTransientReleaseError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestReleaseWarningNamesRequestAndCommand(t *testing.T) {
	got := releaseWarning("pod-exec-abc", errors.New("boom"))
	for _, want := range []string{"pod-exec-abc", "boom", "jita release pod-exec-abc"} {
		if !strings.Contains(got, want) {
			t.Fatalf("releaseWarning() = %q, want %q", got, want)
		}
	}
}
