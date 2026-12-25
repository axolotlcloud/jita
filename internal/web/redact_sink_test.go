package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/redact"
)

const webCanary = "CANARY-WEB-91c2"

// failingReader fails every read with err.
type failingReader struct {
	client.Reader
	err error
}

func (f failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return f.err
}

func (f failingReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return f.err
}

func canaryReadError() error {
	return fmt.Errorf("list: %w", apierrors.NewInternalError(errors.New("etcd says: "+webCanary)))
}

// TestWebResponsesAndLogsWithholdReadErrors covers the web sinks: an API
// read that fails with text in its error leaves the response and the log
// with the Kubernetes reason and code only.
func TestWebResponsesAndLogsWithholdReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(e *testEnv) int
	}{
		{"list page", func(e *testEnv) int {
			e.srv.store.Cache = failingReader{Reader: e.c, err: canaryReadError()}
			return e.get("/", e.session("sub-erin", time.Minute)).Code
		}},
		{"approve action", func(e *testEnv) int {
			e.srv.store.API = failingReader{Reader: e.c, err: canaryReadError()}
			erin := e.session("sub-erin", time.Minute)
			return e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin)).Code
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			var logs bytes.Buffer
			e.srv.log = slog.New(slog.NewJSONHandler(&logs, nil))
			body := failedBody(t, e, tc.do)
			if strings.Contains(body, webCanary) {
				t.Fatalf("response publishes the read error:\n%s", body)
			}
			if strings.Contains(logs.String(), webCanary) {
				t.Fatalf("log publishes the read error:\n%s", logs.String())
			}
			if !strings.Contains(logs.String(), "kubernetes InternalError (500)") {
				t.Fatalf("log lacks the Kubernetes reason:\n%s", logs.String())
			}
		})
	}
}

// failedBody runs do against e, checks that it answered 503, and returns
// the response body.
func failedBody(t *testing.T, e *testEnv, do func(e *testEnv) int) string {
	t.Helper()
	var body bytes.Buffer
	inner := e.h
	e.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(teeWriter{ResponseWriter: w, body: &body}, r)
	})
	code := do(e)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", code, http.StatusServiceUnavailable)
	}
	return body.String()
}

type teeWriter struct {
	http.ResponseWriter
	body *bytes.Buffer
}

func (w teeWriter) Write(b []byte) (int, error) {
	w.body.Write(b)
	return w.ResponseWriter.Write(b)
}

// TestApproverPageShowsGrantFailureReasonOnly renders the message the
// controller publishes for a credential Secret admission denial (see
// pkg/controller's TestCredentialSecretAdmissionDenialIsWithheldFromStatusAndLogs)
// and checks the approver sees its reason and code.
func TestApproverPageShowsGrantFailureReasonOnly(t *testing.T) {
	ar := testRequest("pod-exec-f1", "pod-exec", "app", v1alpha1.PhaseDenied, "x")
	ar.Status.Conditions = []metav1.Condition{{
		Type:               v1alpha1.ConditionGranted,
		Status:             metav1.ConditionFalse,
		Reason:             "GrantFailed",
		Message:            "grant (kubernetes): permanent grant error; kubernetes Forbidden (403)",
		LastTransitionTime: metav1.NewTime(testNow),
	}}
	e := newTestEnv(t, testCatalog(), testAccessProvider(), ar)
	body := e.get("/requests/pod-exec-f1", e.session("sub-erin", time.Minute)).Body.String()
	if !strings.Contains(body, "permanent grant error; kubernetes Forbidden (403)") {
		t.Fatalf("detail page lacks the grant failure reason:\n%s", body)
	}
}

type failingStatusWriter struct {
	client.SubResourceWriter
	err error
}

func (f failingStatusWriter) Update(context.Context, client.Object, ...client.SubResourceUpdateOption) error {
	return f.err
}

type failingStatusClient struct {
	client.Client
	err error
}

func (f failingStatusClient) Status() client.SubResourceWriter {
	return failingStatusWriter{err: f.err}
}

// TestWebDecisionForbiddenAndInvalidWithholdAdmissionText covers Finding 1:
// Forbidden and Invalid status-write denials from admission webhooks return
// HTTP 403 with only the allowlisted Kubernetes reason/code, never the
// admission message text.
func TestWebDecisionForbiddenAndInvalidWithholdAdmissionText(t *testing.T) {
	gr := schema.GroupResource{Group: "jita.axolotl.cloud", Resource: "accessrequests"}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{
			name: "Forbidden",
			err:  apierrors.NewForbidden(gr, "pod-exec-a1", errors.New(`admission webhook "decisions.policy.example" denied: `+webCanary)),
			want: "kubernetes Forbidden (403)",
		},
		{
			name: "Invalid",
			err:  apierrors.NewInvalid(schema.GroupKind{Group: "jita.axolotl.cloud", Kind: "AccessRequest"}, "pod-exec-a1", nil),
			want: "kubernetes Invalid (422)",
		},
	} {
		if tc.name == "Invalid" {
			tc.err = &apierrors.StatusError{ErrStatus: metav1.Status{
				Status:  metav1.StatusFailure,
				Code:    http.StatusUnprocessableEntity,
				Reason:  metav1.StatusReasonInvalid,
				Message: `admission webhook "decisions.policy.example" rejected: ` + webCanary,
			}}
		}
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			var logs bytes.Buffer
			e.srv.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{ReplaceAttr: redact.ReplaceAttr}))
			e.srv.store.Writer = failingStatusClient{Client: e.c, err: tc.err}
			erin := e.session("sub-erin", time.Minute)
			rec := e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			body := rec.Body.String()
			if strings.Contains(body, webCanary) || strings.Contains(body, "decisions.policy.example") {
				t.Fatalf("403 response publishes admission text:\n%s", body)
			}
			if !strings.Contains(body, tc.want) {
				t.Fatalf("403 response lacks %q:\n%s", tc.want, body)
			}
			if strings.Contains(logs.String(), webCanary) {
				t.Fatalf("logs publish admission text:\n%s", logs.String())
			}
		})
	}
}

// TestWebRecovererWithholdsPanicValue covers Finding 6: recovered panic
// values are logged as redact.PanicValue rather than fmt.Sprint.
func TestWebRecovererWithholdsPanicValue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		panic any
		want  string
	}{
		{"string panic", "secret payload " + webCanary, redact.Withheld},
		{"error panic", apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "s", errors.New(webCanary)), "kubernetes Forbidden (403)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			var logs bytes.Buffer
			e.srv.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{ReplaceAttr: redact.ReplaceAttr}))
			h := e.srv.recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic(tc.panic)
			}))
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "/boom", nil)
			if err != nil {
				t.Fatal(err)
			}
			var body bytes.Buffer
			rw := &statusCaptureWriter{body: &body}
			h.ServeHTTP(rw, req)
			if rw.code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", rw.code)
			}
			if strings.Contains(body.String(), webCanary) {
				t.Fatalf("response leaks panic value: %s", body.String())
			}
			if strings.Contains(logs.String(), webCanary) {
				t.Fatalf("logs leak panic value:\n%s", logs.String())
			}
			if !strings.Contains(logs.String(), tc.want) {
				t.Fatalf("logs lack %q:\n%s", tc.want, logs.String())
			}
		})
	}
}

type statusCaptureWriter struct {
	header http.Header
	code   int
	body   *bytes.Buffer
}

func (w *statusCaptureWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *statusCaptureWriter) WriteHeader(code int) { w.code = code }

func (w *statusCaptureWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.body.Write(b)
}

// TestApproverUIWithholdsStoredErrorsAndGrantConditions covers R2 Blocker 2:
// pre-redaction errors persisted in AccessRequest Granted conditions,
// Rollback precondition status, ClearFence/Rollback evidence, and stored
// AccessProvider StaleValidation/NotValidated conditions are sanitized at
// render time without rewriting cluster records.
func TestApproverUIWithholdsStoredErrorsAndGrantConditions(t *testing.T) {
	t.Run("stored AccessRequest Granted condition", func(t *testing.T) {
		ar := testRequest("old-err-1", "pod-exec", "app", v1alpha1.PhaseDenied, "x")
		ar.Status.Conditions = []metav1.Condition{{
			Type:               v1alpha1.ConditionGranted,
			Status:             metav1.ConditionFalse,
			Reason:             "GrantFailed",
			Message:            `grant failed: secrets "s" is forbidden: admission webhook denied: ` + webCanary,
			LastTransitionTime: metav1.NewTime(testNow),
		}}
		e := newTestEnv(t, testCatalog(), testAccessProvider(), ar)
		body := e.get("/requests/old-err-1", e.session("sub-erin", time.Minute)).Body.String()
		if strings.Contains(body, webCanary) {
			t.Fatalf("detail page redisclosed stored GrantFailed error:\n%s", body)
		}
		if !strings.Contains(body, "Grant failed (details withheld).") {
			t.Fatalf("detail page lacks fixed GrantFailed summary:\n%s", body)
		}
	})

	t.Run("stored AccessProvider StaleValidation and NotValidated messages", func(t *testing.T) {
		for _, reason := range []string{"StaleValidation", "NotValidated"} {
			t.Run(reason, func(t *testing.T) {
				ap := testAccessProvider()
				ap.Status.Grants = []v1alpha1.GrantValidationStatus{{
					Name:               "pod-exec",
					ObservedCatalogUID: "cat-uid-1",
					Conditions: []metav1.Condition{{
						Type:               v1alpha1.ConditionAccepted,
						Status:             metav1.ConditionFalse,
						ObservedGeneration: 1,
						Reason:             reason,
						Message:            "stored provider error " + webCanary,
					}},
				}}
				ar := testRequest("stored-ap-1", "pod-exec", "app", v1alpha1.PhasePending, "x")
				e := newTestEnv(t, testCatalog(), ap, ar)
				body := e.get("/requests/stored-ap-1", e.session("sub-erin", time.Minute)).Body.String()
				if strings.Contains(body, webCanary) {
					t.Fatalf("detail page redisclosed stored %s message:\n%s", reason, body)
				}
			})
		}
	})

	t.Run("stored Rollback precondition and evidence errors", func(t *testing.T) {
		if got := displayEvidenceField("error: dial tcp 10.0.0.1:50000: " + webCanary); strings.Contains(got, webCanary) || got != "error: "+redact.Withheld {
			t.Fatalf("displayEvidenceField(raw) = %q", got)
		}
		if got := displayEvidenceField("error: grpc Unavailable"); got != "error: grpc Unavailable" {
			t.Fatalf("displayEvidenceField(safe) = %q", got)
		}
		if got := displayServiceHealth("unhealthy: kubelet crash " + webCanary); strings.Contains(got, webCanary) || got != "unhealthy (details withheld)" {
			t.Fatalf("displayServiceHealth(raw) = %q", got)
		}
		if got := displayServiceHealth("unhealthy: grpc Unavailable"); got != "unhealthy: grpc Unavailable" {
			t.Fatalf("displayServiceHealth(safe) = %q", got)
		}
		if got := displayEtcdHealth("2/3 healthy; errors: 10.0.0.1:50000: " + webCanary); strings.Contains(got, webCanary) || got != "2/3 healthy; errors: "+redact.Withheld {
			t.Fatalf("displayEtcdHealth(cluster raw) = %q", got)
		}
		if got := displayEtcdHealth("rpc error: code = Unavailable desc = " + webCanary); strings.Contains(got, webCanary) || got != "unhealthy (details withheld)" {
			t.Fatalf("displayEtcdHealth(peer raw) = %q", got)
		}
		if got := displayEtcdHealth("not an etcd endpoint; cluster: error: " + webCanary); strings.Contains(got, webCanary) || got != "not an etcd endpoint; cluster: error: "+redact.Withheld {
			t.Fatalf("displayEtcdHealth(non-etcd raw) = %q", got)
		}
		if got := displayEtcdHealth("2/3 healthy; errors: 1 endpoint error(s), details withheld"); got != "2/3 healthy; errors: 1 endpoint error(s), details withheld" {
			t.Fatalf("displayEtcdHealth(safe count) = %q", got)
		}
	})
}

// TestOIDCCallbackWithholdsUnrecognizedProviderError covers R3 Low 6: with
// valid login state, an unrecognized OIDC callback error parameter is never
// echoed into the HTTP 400 error page; a fixed message is rendered instead.
func TestOIDCCallbackWithholdsUnrecognizedProviderError(t *testing.T) {
	e := newTestEnv(t)
	rr := e.get("/login?source="+testSource, nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("login status = %d, want 302", rr.Code)
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/callback/"+testSource+"?error="+url.QueryEscape("unrecognized_"+webCanary)+"&state="+url.QueryEscape(state),
		nil,
	)
	for _, c := range rr.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRes := e.do(cbReq)
	if cbRes.Code != http.StatusBadRequest {
		t.Fatalf("callback status = %d, want 400: %s", cbRes.Code, cbRes.Body.String())
	}
	body := cbRes.Body.String()
	if strings.Contains(body, webCanary) {
		t.Fatalf("callback error page echoed unrecognized provider error:\n%s", body)
	}
	if !strings.Contains(body, "The identity provider returned an error. Start again.") {
		t.Fatalf("callback error page lacks fixed message:\n%s", body)
	}
}
