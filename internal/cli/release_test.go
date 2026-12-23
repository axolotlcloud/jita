package cli

import (
	"context"
	"errors"
	"net"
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
		var patches int
		c := fake.NewClientBuilder().
			WithScheme(scheme).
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
		_, err := app.releaseRequest(context.Background(), c, "pod-exec-missing", true)
		if !apierrors.IsNotFound(err) {
			t.Fatalf("releaseRequest() error = %v, want NotFound", err)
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

func TestReleaseStopsWhenContextCancelled(t *testing.T) {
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

func TestReleaseWarningNamesRequestAndCommand(t *testing.T) {
	got := releaseWarning("pod-exec-abc", errors.New("boom"))
	for _, want := range []string{"pod-exec-abc", "boom", "jita release pod-exec-abc"} {
		if !strings.Contains(got, want) {
			t.Fatalf("releaseWarning() = %q, want %q", got, want)
		}
	}
}
