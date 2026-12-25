package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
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
