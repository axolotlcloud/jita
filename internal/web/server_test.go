package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"golang.org/x/time/rate"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/internal/notify"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

const (
	testSource  = "sso"
	testIssuer  = "https://idp.example.com"
	testBaseURL = "https://jita.example.com"
	hostile     = "<script>alert(1)</script> **@everyone** [x](javascript:alert(1)) \u202Eevil"
)

var testNow = time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)

type fakeAuth struct {
	mu            sync.Mutex
	claims        idClaims
	nonce         string
	verifier      string
	stepUp        bool
	issSupported  bool
	exchangeCalls int
}

func (f *fakeAuth) Ready() bool                { return true }
func (f *fakeAuth) IssuerParamSupported() bool { return f.issSupported }

func (f *fakeAuth) AuthCodeURL(state, nonce, verifier string, stepUp bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nonce, f.verifier, f.stepUp = nonce, verifier, stepUp
	return "https://idp.example.com/authorize?state=" + url.QueryEscape(state), nil
}

func (f *fakeAuth) Exchange(_ context.Context, code, verifier string) (*idClaims, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exchangeCalls++
	c := f.claims
	if c.Nonce == "" {
		c.Nonce = f.nonce
	}
	if verifier != f.verifier || code != "good-code" {
		return nil, io.ErrUnexpectedEOF
	}
	return &c, nil
}

type recorder struct {
	mu     sync.Mutex
	events []notify.Event
}

func (r *recorder) Name() string { return "recorder" }
func (r *recorder) Notify(_ context.Context, ev notify.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return nil
}

type testEnv struct {
	srv  *Server
	h    http.Handler
	c    client.Client
	auth *fakeAuth
	rec  *recorder
	disp *notify.Dispatcher
}

func testCatalog() *v1alpha1.AccessCatalog {
	all := []string{v1alpha1.WildcardAll}
	return &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec: v1alpha1.AccessCatalogSpec{
			Subjects: []v1alpha1.Subject{
				{
					Name:   "build-agent",
					Source: catalog.KubernetesSource,
					When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:build-agent"}}},
					Grants: all,
				},
				{
					Name:   "ops-agent",
					Source: catalog.KubernetesSource,
					When:   []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:ops-agent"}}},
					Grants: all,
				},
			},
			Approvers: []v1alpha1.Approver{
				{Name: "sso-erin", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-erin"}}}, Grants: all, Subjects: all},
				{Name: "sso-approvers", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"approvers"}}}, Grants: all, Subjects: all},
				{Name: "sso-pod-leads", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"pod-leads"}}}, Grants: []string{"pod-exec"}, Subjects: all},
				{Name: "sso-ops-leads", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"ops-leads"}}}, Grants: all, Subjects: []string{"ops-agent"}},
			},
			Grants: []v1alpha1.CatalogGrant{
				{Name: "pod-exec", Provider: "kubernetes", Target: v1alpha1.TargetRequired, DefaultDuration: metav1.Duration{Duration: 30 * time.Minute}, MaxDuration: metav1.Duration{Duration: time.Hour}},
				{Name: "cluster-admin", Provider: "kubernetes", Target: v1alpha1.TargetNone, DefaultDuration: metav1.Duration{Duration: 15 * time.Minute}, MaxDuration: metav1.Duration{Duration: time.Hour}},
				{Name: "namespace-admin", Provider: "kubernetes", Target: v1alpha1.TargetRequired, DefaultDuration: metav1.Duration{Duration: 30 * time.Minute}, MaxDuration: metav1.Duration{Duration: time.Hour}},
			},
		},
	}
}

func testAccessProvider(grants ...string) *v1alpha1.AccessProvider {
	if len(grants) == 0 {
		grants = []string{"pod-exec", "cluster-admin", "namespace-admin"}
	}
	statuses := make([]v1alpha1.GrantValidationStatus, 0, len(grants))
	for _, g := range grants {
		statuses = append(statuses, v1alpha1.GrantValidationStatus{
			Name: g,
			Conditions: []metav1.Condition{{
				Type:   v1alpha1.ConditionAccepted,
				Status: metav1.ConditionTrue,
				Reason: "Accepted",
			}},
		})
	}
	return &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-controller"},
			Target: v1alpha1.AccessProviderTarget{
				Modes:       []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone},
				DisplayName: "Namespace",
			},
		},
		Status: v1alpha1.AccessProviderStatus{Grants: statuses},
	}
}

func testRequest(name, grant, target string, phase v1alpha1.Phase, reason string) *v1alpha1.AccessRequest {
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "jita", CreationTimestamp: metav1.NewTime(testNow.Add(-5 * time.Minute))},
		Spec: v1alpha1.AccessRequestSpec{
			Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			Subject: v1alpha1.SubjectDetails{
				Entry:  "build-agent",
				Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:build-agent"}},
			},
			Grant:  grant,
			Target: target,
			Reason: reason,
		},
		Status: v1alpha1.AccessRequestStatus{Phase: phase},
	}
	if phase == v1alpha1.PhaseGranted {
		approved := metav1.NewTime(testNow.Add(-10 * time.Minute))
		expires := metav1.NewTime(testNow.Add(20 * time.Minute))
		ar.Status.Approvals = []v1alpha1.Approval{{
			By:     "kubernetes:alice",
			At:     approved,
			Entry:  "k8s-alice",
			Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
		}}
		ar.Status.ExpiresAt = &expires
	}
	return ar
}

func newTestEnv(t *testing.T, objs ...client.Object) *testEnv {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if objs == nil {
		objs = []client.Object{
			testCatalog(),
			testAccessProvider(),
			testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug the failing pod"),
			testRequest("cluster-admin-b2", "cluster-admin", "", v1alpha1.PhasePending, hostile),
			testRequest("pod-exec-c3", "pod-exec", "web", v1alpha1.PhaseGranted, "rotate a secret"),
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}, &v1alpha1.TalosUpgrade{}).Build()
	cfg := &Config{
		BaseURL: testBaseURL,
		Sources: []SourceConfig{{
			Name:        testSource,
			DisplayName: "Example",
			OIDC:        &OIDCConfig{Issuer: testIssuer, ClientID: "jita"},
		}},
		Session:       SessionConfig{KeyFile: "unused"},
		Notifications: nil,
	}
	if err := cfg.setDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	disp := notify.NewDispatcher(slog.New(slog.DiscardHandler), nil, rec)
	auth := &fakeAuth{}
	srv, err := New(Options{
		Config:         cfg,
		Store:          Store{Cache: c, API: c, Writer: c},
		Authenticators: map[string]Authenticator{testSource: auth},
		Notifier:       disp,
		SessionKeys:    []byte("0123456789abcdef0123456789abcdef-test-key"),
		WriterUsername: "system:serviceaccount:jita-system:jita-web",
		Now:            func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, cancelWorker := context.WithCancel(context.Background())
	srv.StartNotifications(workerCtx)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.StopNotifications(ctx)
		cancelWorker()
		disp.Close(ctx)
	})
	return &testEnv{srv: srv, h: srv.Handler(), c: c, auth: auth, rec: rec, disp: disp}
}

func (e *testEnv) session(sub string, authAge time.Duration) *session {
	fp := ""
	if s, ok := e.srv.cfg.Source(testSource); ok && s.OIDC != nil {
		fp = s.OIDC.fingerprint()
	}
	return &session{
		Version:           sessionFormatVersion,
		Source:            testSource,
		ConfigFingerprint: fp,
		Issuer:            testIssuer,
		Subject:           sub,
		Name:              "Erin Example",
		Email:             "erin@example.com",
		Claims:            map[string]catalog.ClaimData{"groups": {Complete: true}},
		ID:                "session-" + sub,
		AuthTime:          testNow.Add(-authAge).Unix(),
		CreatedAt:         testNow.Add(-time.Minute).Unix(),
		ExpiresAt:         testNow.Add(time.Hour).Unix(),
		CSRF:              "csrf-" + sub,
	}
}

func (e *testEnv) cookie(sess *session) *http.Cookie {
	data, _ := json.Marshal(sess)
	return &http.Cookie{Name: sessionCookie, Value: e.srv.sessions.seal(sessionCookie, data)}
}

func (e *testEnv) do(req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, req)
	return rr
}

func (e *testEnv) get(path string, sess *session) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if sess != nil {
		req.AddCookie(e.cookie(sess))
	}
	return e.do(req)
}

func (e *testEnv) post(path string, sess *session, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", testBaseURL)
	if sess != nil {
		req.AddCookie(e.cookie(sess))
	}
	return e.do(req)
}

func (e *testEnv) request(t *testing.T, name string) *v1alpha1.AccessRequest {
	t.Helper()
	var ar v1alpha1.AccessRequest
	if err := e.c.Get(context.Background(), types.NamespacedName{Namespace: "jita", Name: name}, &ar); err != nil {
		t.Fatal(err)
	}
	return &ar
}

func confirmed(sess *session, extra ...string) url.Values {
	v := url.Values{"csrf": {sess.CSRF}, "confirm": {"1"}}
	for i := 0; i+1 < len(extra); i += 2 {
		v.Set(extra[i], extra[i+1])
	}
	return v
}

func TestAuthRequired(t *testing.T) {
	e := newTestEnv(t)
	for path, want := range map[string]string{
		"/":                     "/signin",
		"/active":               "/signin?next=%2Factive",
		"/requests/pod-exec-a1": "/signin?next=%2Frequests%2Fpod-exec-a1",
	} {
		rr := e.get(path, nil)
		if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != want {
			t.Errorf("GET %s = %d %q, want redirect to %s", path, rr.Code, rr.Header().Get("Location"), want)
		}
	}
	if rr := e.get("/events", nil); rr.Code != http.StatusUnauthorized {
		t.Errorf("GET /events = %d, want 401", rr.Code)
	}
	rr := e.post("/requests/pod-exec-a1/approve", nil, url.Values{"confirm": {"1"}})
	if rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
		t.Errorf("POST without a session = %d %q, want redirect to sign in", rr.Code, rr.Header().Get("Location"))
	}
	expired := e.session("sub-erin", time.Minute)
	expired.ExpiresAt = testNow.Add(-time.Second).Unix()
	if rr := e.get("/", expired); rr.Code != http.StatusSeeOther {
		t.Errorf("expired session = %d, want redirect", rr.Code)
	}
	tampered := e.cookie(e.session("sub-erin", time.Minute))
	tampered.Value = tampered.Value[:len(tampered.Value)-4] + "AAAA"
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(tampered)
	if rr := e.do(req); rr.Code != http.StatusSeeOther {
		t.Errorf("tampered session = %d, want redirect", rr.Code)
	}
	if rr := e.get("/signin", nil); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Sign in with Example") {
		t.Errorf("sign-in page = %d", rr.Code)
	}
	if got := e.request(t, "pod-exec-a1").Status.Phase; got != v1alpha1.PhasePending {
		t.Fatalf("phase = %s, want Pending", got)
	}
}

func TestSessionEnds(t *testing.T) {
	e := newTestEnv(t)

	// A session cookie stops working once its session signs out.
	erin := e.session("sub-erin", time.Minute)
	if rr := e.post("/logout", erin, url.Values{"csrf": {erin.CSRF}}); rr.Code != http.StatusSeeOther {
		t.Fatalf("logout = %d", rr.Code)
	}
	if rr := e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin)); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
		t.Fatalf("approve with a signed-out session = %d %q, want a redirect to sign in", rr.Code, rr.Header().Get("Location"))
	}
	if got := e.request(t, "pod-exec-a1").Status.Phase; got != v1alpha1.PhasePending {
		t.Fatalf("a signed-out session approved a request (phase %s)", got)
	}
	// Other sessions of the same person are unaffected.
	other := e.session("sub-erin", time.Minute)
	other.ID = "another-session"
	if rr := e.get("/", other); rr.Code != http.StatusOK {
		t.Fatalf("another session = %d, want 200", rr.Code)
	}

	// Group membership is read at sign-in, so a session can't outlive maxAge
	// even if its cookie claims a later expiry.
	bob := e.session("sub-bob", time.Hour)
	bob.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"approvers"}, Complete: true}}
	bob.CreatedAt = testNow.Add(-time.Hour).Unix()
	if rr := e.post("/requests/pod-exec-a1/approve", bob, confirmed(bob)); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
		t.Fatalf("approve with a session older than maxAge = %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if got := e.request(t, "pod-exec-a1").Status.Phase; got != v1alpha1.PhasePending {
		t.Fatalf("a session older than maxAge approved a request (phase %s)", got)
	}
}

func TestNonApproverForbidden(t *testing.T) {
	e := newTestEnv(t)
	mallory := e.session("sub-mallory", time.Minute)
	rr := e.get("/", mallory)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "You aren't an approver") {
		t.Fatalf("GET / as a non-approver = %d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "sso:sub-mallory") {
		t.Error("forbidden page should show the identity to add")
	}
	if got := approverSnippet(&session{Source: "sso", Subject: "a\"b: c\n#d"}); !strings.Contains(got, `source: "sso"`) || !strings.Contains(got, "claim: sub") || !strings.Contains(got, `- "a\"b: c\n#d"`) {
		t.Errorf("approverSnippet doesn't quote its values: %s", got)
	}
	if strings.Contains(rr.Body.String(), "debug the failing pod") {
		t.Error("forbidden page leaks request data")
	}
	rr = e.post("/requests/pod-exec-a1/approve", mallory, confirmed(mallory))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("approve as a non-approver = %d, want 403", rr.Code)
	}
	if got := e.request(t, "pod-exec-a1").Status.Phase; got != v1alpha1.PhasePending {
		t.Fatalf("phase = %s, want Pending", got)
	}
	if rr := e.get("/events", mallory); rr.Code != http.StatusForbidden {
		t.Errorf("GET /events as a non-approver = %d, want 403", rr.Code)
	}

	overage := e.session("sub-mallory", time.Minute)
	overage.GroupsOverage = true
	overage.Claims = map[string]catalog.ClaimData{"groups": {Unknown: catalog.ClaimUnknownOverage}}
	if body := e.get("/", overage).Body.String(); !strings.Contains(body, "left your groups out") {
		t.Error("the not-an-approver page doesn't explain a groups overage")
	}

	// Group membership makes an approver.
	grouped := e.session("sub-frank", time.Minute)
	grouped.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"approvers"}, Complete: true}}
	if rr := e.get("/", grouped); rr.Code != http.StatusOK {
		t.Fatalf("GET / as a group approver = %d", rr.Code)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	e := newTestEnv(t)
	erin := e.session("sub-erin", time.Minute)
	cases := []struct {
		name   string
		form   url.Values
		header map[string]string
	}{
		{name: "missing token", form: url.Values{"confirm": {"1"}}},
		{name: "wrong token", form: url.Values{"confirm": {"1"}, "csrf": {"csrf-someone-else"}}},
		{name: "cross-origin", form: confirmed(erin), header: map[string]string{"Origin": "https://evil.example.com"}},
		{name: "null origin", form: confirmed(erin), header: map[string]string{"Origin": "null"}},
		{name: "no origin or referer", form: confirmed(erin), header: map[string]string{"Origin": ""}},
		{name: "cross-site referer", form: confirmed(erin), header: map[string]string{"Origin": "", "Referer": "https://evil.example.com/x"}},
		{name: "cross-site fetch metadata", form: confirmed(erin), header: map[string]string{"Sec-Fetch-Site": "cross-site"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/requests/pod-exec-a1/approve", strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", testBaseURL)
			for k, v := range tc.header {
				if v == "" {
					req.Header.Del(k)
				} else {
					req.Header.Set(k, v)
				}
			}
			req.AddCookie(e.cookie(erin))
			if rr := e.do(req); rr.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rr.Code)
			}
			if got := e.request(t, "pod-exec-a1").Status.Phase; got != v1alpha1.PhasePending {
				t.Fatalf("phase = %s, want Pending", got)
			}
		})
	}
	// A same-origin Referer without Origin is accepted.
	req := httptest.NewRequest(http.MethodPost, "/requests/pod-exec-a1/approve", strings.NewReader(confirmed(erin).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", testBaseURL+"/")
	req.AddCookie(e.cookie(erin))
	if rr := e.do(req); rr.Code != http.StatusSeeOther {
		t.Fatalf("same-origin referer = %d, want 303", rr.Code)
	}
}

func TestPostBodySizeCap(t *testing.T) {
	e := newTestEnv(t)
	erin := e.session("sub-erin", time.Minute)
	form := confirmed(erin)
	const maxBody = 16 << 10
	padLen := maxBody - len(form.Encode()) - len("&pad=")
	if padLen <= 0 {
		t.Fatalf("form already uses %d bytes, no room to pad to %d", len(form.Encode()), maxBody)
	}
	encode := func(n int) string {
		f := url.Values{}
		for k, vs := range form {
			f[k] = append([]string(nil), vs...)
		}
		f.Set("pad", strings.Repeat("x", n))
		return f.Encode()
	}
	if got := len(encode(padLen)); got != maxBody {
		t.Fatalf("exact-limit body length = %d, want %d", got, maxBody)
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/requests/pod-exec-a1/approve", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", testBaseURL)
		req.AddCookie(e.cookie(erin))
		return e.do(req)
	}

	// One byte over the 16 KiB cap is rejected before the handler runs.
	rr := post(encode(padLen + 1))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("POST one byte over cap = %d, want 403", rr.Code)
	}
	if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
		t.Fatalf("oversized POST recorded approvals: %+v", got)
	}

	// A body exactly at the 16 KiB cap is accepted.
	rr = post(encode(padLen))
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/?done=approve&r=pod-exec-a1" {
		t.Fatalf("POST at cap = %d %q, want 303 to approval confirmation", rr.Code, rr.Header().Get("Location"))
	}
	if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 1 {
		t.Fatalf("POST at cap recorded %d approvals, want 1", len(got))
	}
}

func TestApproveDenyRevoke(t *testing.T) {
	e := newTestEnv(t)
	erin := e.session("sub-erin", time.Hour)

	rr := e.post("/requests/pod-exec-a1/approve", erin, url.Values{"csrf": {erin.CSRF}})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Approve pod-exec?") || !strings.Contains(rr.Body.String(), "sub=sub-erin") {
		t.Fatalf("approve without confirm = %d, want confirmation page showing matched claims", rr.Code)
	}
	if got := e.request(t, "pod-exec-a1").Status.Phase; got != v1alpha1.PhasePending {
		t.Fatalf("unconfirmed approve changed the phase to %s", got)
	}

	rr = e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin))
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/?done=approve&r=pod-exec-a1" {
		t.Fatalf("approve = %d %q", rr.Code, rr.Header().Get("Location"))
	}
	ar := e.request(t, "pod-exec-a1")
	if ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 1 ||
		ar.Status.Approvals[0].By != "sso:sub-erin" || ar.Status.Approvals[0].Entry != "sso-erin" ||
		ar.Status.Approvals[0].DisplayName != "Erin Example" ||
		ar.Status.Approvals[0].Claims["sub"].Matched != "sub-erin" || ar.Status.Approvals[0].At.IsZero() {
		t.Fatalf("status after approve = %+v", ar.Status)
	}
	if body := e.get("/?done=approve&r=pod-exec-a1", erin).Body.String(); !strings.Contains(body, "Approved pod-exec for agents/build-agent.") {
		t.Error("missing confirmation message after approving")
	}
	if rr := e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approving twice = %d, want 409", rr.Code)
	}

	// Simulate controller moving pod-exec-a1 to Approved so it can be revoked below.
	ar.Status.Phase = v1alpha1.PhaseApproved
	if err := e.c.Status().Update(context.Background(), ar); err != nil {
		t.Fatal(err)
	}

	rr = e.post("/requests/cluster-admin-b2/deny", erin, confirmed(erin, "note", "not now", "return", "detail"))
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/requests/cluster-admin-b2?done=deny&r=cluster-admin-b2" {
		t.Fatalf("deny = %d %q", rr.Code, rr.Header().Get("Location"))
	}
	ar = e.request(t, "cluster-admin-b2")
	if ar.Status.Phase != v1alpha1.PhaseDenied || ar.Status.Decision == nil || ar.Status.Decision.By != "sso:sub-erin" ||
		ar.Status.Decision.Reason != "not now" || len(ar.Status.Approvals) != 0 {
		t.Fatalf("status after deny = %+v", ar.Status)
	}

	if rr := e.post("/requests/pod-exec-c3/revoke", erin, confirmed(erin, "return", "active")); rr.Code != http.StatusSeeOther {
		t.Fatalf("revoke = %d", rr.Code)
	}
	if ar := e.request(t, "pod-exec-c3"); ar.Status.Phase != v1alpha1.PhaseRevoked || ar.Status.Decision == nil || ar.Status.Decision.By == "" || len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].By != "kubernetes:alice" {
		t.Fatalf("status after revoke = %+v", ar.Status)
	}
	if rr := e.post("/requests/pod-exec-a1/revoke", erin, confirmed(erin, "note", "changed my mind")); rr.Code != http.StatusSeeOther {
		t.Fatalf("revoke an Approved request = %d", rr.Code)
	}
	if ar := e.request(t, "pod-exec-a1"); ar.Status.Phase != v1alpha1.PhaseRevoked {
		t.Fatalf("phase after revoking an Approved request = %s", ar.Status.Phase)
	}
	if rr := e.post("/requests/pod-exec-c3/delete", erin, confirmed(erin)); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown action = %d, want 404", rr.Code)
	}
}

func TestScopedPreviewRequiresVerifiedIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		when []v1alpha1.ClaimCondition
		want int
	}{
		{
			name: "unmatched identity claim",
			when: []v1alpha1.ClaimCondition{
				{Claim: "amr", Values: []string{"pwd"}},
				{Claim: "department", Values: []string{"operations"}},
			},
			want: http.StatusNotFound,
		},
		{
			name: "auth context alone",
			when: []v1alpha1.ClaimCondition{{Claim: "amr", Values: []string{"mfa"}}},
			want: http.StatusNotFound,
		},
		{
			name: "identity match awaiting step-up",
			when: []v1alpha1.ClaimCondition{
				{Claim: "sub", Values: []string{"sub-viewer"}},
				{Claim: "amr", Values: []string{"mfa"}},
			},
			want: http.StatusOK,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac := testCatalog()
			ac.Spec.Approvers = []v1alpha1.Approver{
				{Name: "other-grant", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-viewer"}}}, Grants: []string{"pod-exec"}, Subjects: []string{"*"}},
				{Name: "scoped", Source: testSource, When: tc.when, Grants: []string{"cluster-admin"}, Subjects: []string{"*"}},
			}
			e := newTestEnv(t, ac, testAccessProvider(), testRequest("scoped-request", "cluster-admin", "", v1alpha1.PhasePending, "test"))
			sess := e.session("sub-viewer", 0)
			sess.Claims = map[string]catalog.ClaimData{
				"amr":        {Values: []string{"pwd"}, Complete: true},
				"department": {Values: []string{"engineering"}, Complete: true},
			}
			if rr := e.get("/requests/scoped-request", sess); rr.Code != tc.want {
				t.Errorf("request detail = %d, want %d", rr.Code, tc.want)
			}
		})
	}
}

func TestMissingCustomClaimStepUpRequiresMatchedIdentityCondition(t *testing.T) {
	ac := testCatalog()
	all := []string{v1alpha1.WildcardAll}
	ac.Spec.Approvers = []v1alpha1.Approver{
		{
			Name:   "sso-upn-approvers",
			Source: testSource,
			When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"approvers"}},
				{Claim: "upn", Values: []string{"erin@example.com"}},
			},
			Grants: []string{"pod-exec"}, Subjects: all,
		},
		{
			Name:   "sso-namespace-admins",
			Source: testSource,
			When:   []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"approvers"}}},
			Grants: []string{"namespace-admin"}, Subjects: all,
		},
	}
	req := testRequest("pod-exec-upn", "pod-exec", "app", v1alpha1.PhasePending, "needs upn")
	e := newTestEnv(t, ac, testAccessProvider(), req)
	sess := e.session("sub-erin", time.Minute)
	sess.Claims = map[string]catalog.ClaimData{
		"groups": {Values: []string{"approvers"}, Complete: true},
		"upn":    {Complete: true},
	}
	_, failure, ok := catalog.MatchSourceApprover(ac, testSource, sess.claimData(ac), "pod-exec", req.Spec.Subject.Entry, testNow)
	if ok || failure == nil {
		t.Fatalf("expected request to fail on missing upn claim, got ok=%v failure=%+v", ok, failure)
	}
	if failure.CanFixWithFreshSignIn() {
		t.Fatalf("missing custom claim upn must not be step-up-fixable when only groups matched")
	}

	for _, path := range []string{"/", "/history", "/requests/" + req.Name} {
		rr := e.get(path, sess)
		wantCode := http.StatusOK
		if path == "/requests/"+req.Name {
			wantCode = http.StatusNotFound
		}
		if rr.Code != wantCode {
			t.Fatalf("GET %s = %d, want %d", path, rr.Code, wantCode)
		}
		body := rr.Body.String()
		if strings.Contains(body, req.Name) || strings.Contains(body, "needs upn") {
			t.Fatalf("GET %s showed a request that requires a missing upn claim", path)
		}
		if link := stepUpLink(body); link != "" || strings.Contains(body, "stepup=1") {
			t.Fatalf("GET %s offered step-up link %q for a non-fixable missing claim", path, link)
		}
	}

	rr := e.post("/requests/"+req.Name+"/approve", sess, confirmed(sess))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("POST approve = %d, want 403", rr.Code)
	}
	if link := stepUpLink(rr.Body.String()); link != "" || strings.Contains(rr.Body.String(), "stepup=1") {
		t.Fatalf("POST approve offered step-up link %q for a non-fixable missing claim", link)
	}
	if got := e.request(t, req.Name); len(got.Status.Approvals) != 0 {
		t.Fatalf("missing custom claim recorded approvals %+v", got.Status.Approvals)
	}
}

func TestStepUp(t *testing.T) {
	fiveMin := &metav1.Duration{Duration: 5 * time.Minute}
	ac := testCatalog()
	ac.Spec.Approvers = []v1alpha1.Approver{
		{
			Name:     "sso-pod",
			Source:   testSource,
			When:     []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"approvers"}}},
			Grants:   []string{"pod-exec"},
			Subjects: []string{v1alpha1.WildcardAll},
		},
		{
			Name:   "sso-admin-fresh",
			Source: testSource,
			When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"approvers"}},
				{Claim: "amr", Values: []string{"mfa"}},
				{Claim: "auth_time", MaxAge: fiveMin},
			},
			Grants:   []string{"cluster-admin", "namespace-admin"},
			Subjects: []string{v1alpha1.WildcardAll},
		},
		{
			Name:     "sso-breakglass",
			Source:   testSource,
			When:     []v1alpha1.ClaimCondition{{Claim: "sub", Values: []string{"sub-breakglass"}}},
			Grants:   []string{"cluster-admin"},
			Subjects: []string{v1alpha1.WildcardAll},
		},
	}
	e := newTestEnv(t,
		ac,
		testAccessProvider(),
		testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"),
		testRequest("cluster-admin-b2", "cluster-admin", "", v1alpha1.PhasePending, "emergency"),
		testRequest("namespace-admin-d4", "namespace-admin", "app", v1alpha1.PhasePending, "ops"),
	)

	makeApprover := func(sub string, age time.Duration, amr []string) *session {
		s := e.session(sub, age)
		s.Claims = map[string]catalog.ClaimData{
			"groups": {Values: []string{"approvers"}, Complete: true},
			"amr":    {Values: amr, Complete: true},
		}
		return s
	}

	// Targetless grant still asks for explicit ack, even when the session
	// satisfies an entry without maxAge (breakglass).
	bg := makeApprover("sub-breakglass", time.Hour, nil)
	if rr := e.post("/requests/cluster-admin-b2/approve", bg, confirmed(bg)); rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "Check the box") {
		t.Fatalf("targetless approve without ack = %d", rr.Code)
	}
	// When several entries cover a grant, the session uses one it satisfies
	// (sso-breakglass) without prompting step-up even though sso-admin-fresh is stale.
	if rr := e.post("/requests/cluster-admin-b2/approve", bg, confirmed(bg, "ack", "1")); rr.Code != http.StatusSeeOther {
		t.Fatalf("multi-entry satisfiable approve = %d, want 303: %s", rr.Code, rr.Body.String())
	}
	if ar := e.request(t, "cluster-admin-b2"); ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].Entry != "sso-breakglass" {
		t.Fatalf("multi-entry approval = %+v, want sso-breakglass", ar.Status)
	}

	// Stale auth_time on sso-admin-fresh returns 403 explaining the requirement
	// and offering a fresh sign-in on the same source.
	stale := makeApprover("sub-erin", time.Hour, []string{"mfa"})
	rr := e.post("/requests/namespace-admin-d4/approve", stale, confirmed(stale))
	loc := stepUpLink(rr.Body.String())
	if rr.Code != http.StatusForbidden || !strings.HasPrefix(loc, "/login?source="+testSource+"&stepup=1&next=") ||
		!strings.Contains(rr.Body.String(), "auth_time") || !strings.Contains(rr.Body.String(), "5m") {
		t.Fatalf("stale maxAge approve = %d, link %q, body: %s", rr.Code, loc, rr.Body.String())
	}
	u, _ := url.Parse(loc)
	if next := u.Query().Get("next"); next != "/requests/namespace-admin-d4?reauth=1" {
		t.Fatalf("step-up next = %q", next)
	}
	if got := e.request(t, "namespace-admin-d4").Status.Phase; got != v1alpha1.PhasePending {
		t.Fatalf("stale approve changed phase to %s", got)
	}

	// Missing amr=mfa with fresh auth_time explains the missing claim and offers
	// a fresh sign-in on the same source.
	noMFA := makeApprover("sub-erin", time.Minute, []string{"pwd"})
	rr = e.post("/requests/namespace-admin-d4/approve", noMFA, confirmed(noMFA))
	if rr.Code != http.StatusForbidden || !strings.HasPrefix(stepUpLink(rr.Body.String()), "/login?source="+testSource+"&stepup=1&next=") ||
		!strings.Contains(rr.Body.String(), "amr") || !strings.Contains(rr.Body.String(), "mfa") {
		t.Fatalf("missing amr approve = %d, body: %s", rr.Code, rr.Body.String())
	}

	// Ordinary grant covered by sso-pod succeeds with a stale session.
	if rr := e.post("/requests/pod-exec-a1/approve", stale, confirmed(stale)); rr.Code != http.StatusSeeOther {
		t.Fatalf("ordinary approve = %d %q", rr.Code, rr.Header().Get("Location"))
	}

	// The step-up sign-in redirect asks the source to authenticate again.
	rr = e.get("/login?source="+testSource+"&stepup=1&next=%2Frequests%2Fnamespace-admin-d4%3Freauth%3D1", nil)
	if rr.Code != http.StatusFound || !e.auth.stepUp {
		t.Fatalf("step-up login = %d, stepUp = %v", rr.Code, e.auth.stepUp)
	}

	// Fresh session with mfa satisfies sso-admin-fresh and records RFC 3339 auth_time.
	fresh := makeApprover("sub-erin", time.Minute, []string{"mfa"})
	rr = e.post("/requests/namespace-admin-d4/approve", fresh, confirmed(fresh))
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("fresh approve = %d: %s", rr.Code, rr.Body.String())
	}
	ar := e.request(t, "namespace-admin-d4")
	wantAuthTime := testNow.Add(-time.Minute).UTC().Format(time.RFC3339)
	if ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].Entry != "sso-admin-fresh" ||
		ar.Status.Approvals[0].Claims["auth_time"].Matched != wantAuthTime || ar.Status.Approvals[0].Claims["amr"].Matched != "mfa" {
		t.Fatalf("fresh approval status = %+v, want auth_time=%s amr=mfa", ar.Status, wantAuthTime)
	}
}

// stepUpLink returns the sign-in link on a step-up page.
func stepUpLink(body string) string {
	const marker = `<a class="btn btn-primary" href="`
	i := strings.Index(body, marker)
	if i < 0 {
		return ""
	}
	rest := body[i+len(marker):]
	return html.UnescapeString(rest[:strings.Index(rest, `"`)])
}

func TestSignInCallback(t *testing.T) {
	e := newTestEnv(t)
	login := func(query string) (*http.Cookie, string) {
		rr := e.get("/login"+query, nil)
		if rr.Code != http.StatusFound {
			t.Fatalf("login = %d", rr.Code)
		}
		u, _ := url.Parse(rr.Header().Get("Location"))
		for _, c := range rr.Result().Cookies() {
			if c.Name == loginCookie {
				if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
					t.Fatalf("login cookie attributes: %+v", c)
				}
				return c, u.Query().Get("state")
			}
		}
		t.Fatal("no login cookie")
		return nil, ""
	}
	callback := func(c *http.Cookie, query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+query, nil)
		if c != nil {
			req.AddCookie(c)
		}
		return e.do(req)
	}

	e.auth.claims = idClaims{
		Issuer:  testIssuer,
		Subject: "sub-frank",
		Name:    "Frank",
		Claims: map[string]catalog.ClaimData{
			"sub":    {Values: []string{"sub-frank"}, Complete: true},
			"groups": {Values: []string{"approvers", "unrelated"}, Complete: true},
			"unused": {Values: []string{"x"}, Complete: true},
		},
		AuthTime: testNow.Unix(),
	}
	c, state := login("?next=%2Factive")
	rr := callback(c, "?code=good-code&state="+url.QueryEscape(state))
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/active" {
		t.Fatalf("callback = %d %q", rr.Code, rr.Header().Get("Location"))
	}
	var sc *http.Cookie
	for _, ck := range rr.Result().Cookies() {
		if ck.Name == sessionCookie {
			sc = ck
		}
	}
	if sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode || sc.MaxAge != int(time.Hour.Seconds()) {
		t.Fatalf("session cookie = %+v", sc)
	}
	req := httptest.NewRequest(http.MethodGet, "/active", nil)
	req.AddCookie(sc)
	if rr := e.do(req); rr.Code != http.StatusOK {
		t.Fatalf("GET /active with the new session = %d", rr.Code)
	}
	var sess session
	if !readCookie(req, e.srv.sessions, sessionCookie, &sess) || sess.Source != testSource || sess.Issuer != testIssuer ||
		len(sess.Claims["groups"].Values) != 1 || sess.Claims["groups"].Values[0] != "approvers" ||
		len(sess.Claims["groups"].Checked) != 3 || len(sess.Claims["unused"].Values) != 0 {
		t.Fatalf("session = %+v, want source %q issuer %q, only catalog-referenced present values, and checked values recorded", sess, testSource, testIssuer)
	}

	c, state = login("")
	if rr := callback(c, "?code=good-code&state=wrong"); rr.Code != http.StatusBadRequest {
		t.Errorf("bad state = %d, want 400", rr.Code)
	}
	if rr := callback(nil, "?code=good-code&state="+url.QueryEscape(state)); rr.Code != http.StatusBadRequest {
		t.Errorf("missing login cookie = %d, want 400", rr.Code)
	}
	c, state = login("")
	e.auth.claims.Nonce = "replayed"
	if rr := callback(c, "?code=good-code&state="+url.QueryEscape(state)); rr.Code != http.StatusBadRequest {
		t.Errorf("bad nonce = %d, want 400", rr.Code)
	}
	e.auth.claims.Nonce = ""

	// An open redirect in next falls back to /.
	c, state = login("?next=%2F%2Fevil.example.com")
	if rr := callback(c, "?code=good-code&state="+url.QueryEscape(state)); rr.Header().Get("Location") != "/" {
		t.Errorf("open redirect: Location = %q", rr.Header().Get("Location"))
	}

	// Logout clears the session.
	erin := e.session("sub-erin", time.Minute)
	rr = e.post("/logout", erin, url.Values{"csrf": {erin.CSRF}})
	if rr.Code != http.StatusSeeOther || !strings.Contains(rr.Header().Get("Set-Cookie"), sessionCookie+"=;") {
		t.Fatalf("logout = %d %q", rr.Code, rr.Header().Get("Set-Cookie"))
	}
}

func TestConfigFingerprintBinding(t *testing.T) {
	// Sessions are bound to the source's security-relevant OIDC config fingerprint.
	f := false
	for name, mutate := range map[string]func(*OIDCConfig){
		"issuer":               func(o *OIDCConfig) { o.Issuer = "https://other.example.com" },
		"clientID":             func(o *OIDCConfig) { o.ClientID = "jita-v2" },
		"displayNameClaim":     func(o *OIDCConfig) { o.DisplayNameClaim = "nickname" },
		"requireVerifiedEmail": func(o *OIDCConfig) { o.RequireVerifiedEmail = &f },
		"acrValues":            func(o *OIDCConfig) { o.ACRValues = []string{"phr"} },
		"scopes":               func(o *OIDCConfig) { o.Scopes = []string{"openid", "profile", "email", "groups"} },
	} {
		t.Run("session/"+name, func(t *testing.T) {
			e := newTestEnv(t)
			erin := e.session("sub-erin", time.Minute)
			if rr := e.get("/", erin); rr.Code != http.StatusOK {
				t.Fatalf("before config change GET / = %d, want 200", rr.Code)
			}
			mutate(e.srv.cfg.Sources[0].OIDC)
			if rr := e.get("/", erin); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
				t.Fatalf("after mutating %s GET / = %d %q, want redirect to /signin", name, rr.Code, rr.Header().Get("Location"))
			}
			if rr := e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin)); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
				t.Fatalf("after mutating %s POST approve = %d %q, want redirect to /signin", name, rr.Code, rr.Header().Get("Location"))
			}
		})
	}

	// Login state is bound to the same fingerprint and rejected before exchanging
	// the authorization code with a repointed provider.
	for name, mutate := range map[string]func(*OIDCConfig){
		"issuer":               func(o *OIDCConfig) { o.Issuer = "https://new-idp.example.com" },
		"clientID":             func(o *OIDCConfig) { o.ClientID = "jita-new" },
		"requireVerifiedEmail": func(o *OIDCConfig) { o.RequireVerifiedEmail = &f },
		"acrValues":            func(o *OIDCConfig) { o.ACRValues = []string{"phr"} },
	} {
		t.Run("login-state/"+name, func(t *testing.T) {
			e := newTestEnv(t)
			e.auth.claims = idClaims{Issuer: testIssuer, Subject: "sub-erin", AuthTime: testNow.Unix()}
			rr := e.get("/login", nil)
			if rr.Code != http.StatusFound {
				t.Fatalf("login = %d", rr.Code)
			}
			u, _ := url.Parse(rr.Header().Get("Location"))
			var loginCk *http.Cookie
			for _, ck := range rr.Result().Cookies() {
				if ck.Name == loginCookie {
					loginCk = ck
				}
			}
			if loginCk == nil {
				t.Fatal("missing login cookie")
			}

			// Mutate source config before callback arrives.
			mutate(e.srv.cfg.Sources[0].OIDC)
			cbReq := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
			cbReq.AddCookie(loginCk)
			cbRR := e.do(cbReq)
			if cbRR.Code != http.StatusBadRequest {
				t.Fatalf("callback after mutating %s = %d, want 400", name, cbRR.Code)
			}
			if e.auth.exchangeCalls != 0 {
				t.Fatalf("callback called Exchange %d times after %s changed, want 0", e.auth.exchangeCalls, name)
			}
		})
	}
}

func TestEscapesRequesterText(t *testing.T) {
	e := newTestEnv(t)
	erin := e.session("sub-erin", time.Minute)
	for _, path := range []string{"/", "/requests/cluster-admin-b2", "/history?q=everyone"} {
		body := e.get(path, erin).Body.String()
		if strings.Contains(body, "<script>alert") {
			t.Fatalf("%s renders the reason as markup", path)
		}
		if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Fatalf("%s doesn't show the reason as text", path)
		}
		if strings.Contains(body, "javascript:") && strings.Contains(body, `href="javascript`) {
			t.Fatalf("%s renders a link from the reason", path)
		}
		if strings.ContainsRune(body, '\u202E') {
			t.Fatalf("%s keeps a bidirectional override", path)
		}
	}
	long := strings.Repeat("a", 1000)
	if err := e.c.Create(context.Background(), testRequest("pod-exec-long", "pod-exec", "app", v1alpha1.PhasePending, long)); err != nil {
		t.Fatal(err)
	}
	if body := e.get("/", erin).Body.String(); strings.Contains(body, strings.Repeat("a", cardReasonRunes+1)) {
		t.Fatal("pending card doesn't cap the reason")
	}
}

func TestApproverIdentityShownFirst(t *testing.T) {
	ar := testRequest("pod-exec-d5", "pod-exec", "app", v1alpha1.PhaseGranted, "x")
	ar.Status.Approvals = []v1alpha1.Approval{{
		By:          "sso:sub-frank",
		At:          metav1.NewTime(testNow.Add(-10 * time.Minute)),
		Entry:       "sso-frank",
		DisplayName: "Erin Example (Security)",
	}}
	e := newTestEnv(t, testCatalog(), testAccessProvider(), ar)
	body := e.get("/requests/pod-exec-d5", e.session("sub-erin", time.Minute)).Body.String()
	want := `<span class="mono">sso:sub-frank</span> <span class="muted">(Erin Example (Security))</span>`
	if !strings.Contains(body, want) {
		t.Fatalf("detail page doesn't show the approval identity before the display name")
	}

	// Without displayName, the UI falls back to approval.by alone.
	arNoName := testRequest("pod-exec-d6", "pod-exec", "app", v1alpha1.PhaseGranted, "x")
	arNoName.Status.Approvals = []v1alpha1.Approval{{
		By:     "kubernetes:alice",
		At:     metav1.NewTime(testNow.Add(-10 * time.Minute)),
		Entry:  "k8s-alice",
		Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "alice"}},
	}}
	e2 := newTestEnv(t, testCatalog(), testAccessProvider(), arNoName)
	body2 := e2.get("/requests/pod-exec-d6", e2.session("sub-erin", time.Minute)).Body.String()
	if !strings.Contains(body2, `<span class="mono">kubernetes:alice</span>`) || strings.Contains(body2, `<span class="mono">kubernetes:alice</span> <span class="muted">(`) {
		t.Fatalf("detail page should show approval.by alone when displayName is empty")
	}
}

func TestPagesAndHeaders(t *testing.T) {
	e := newTestEnv(t)
	erin := e.session("sub-erin", time.Minute)
	for path, want := range map[string]string{
		"/":                          "cluster-admin",
		"/active":                    "pod-exec",
		"/history":                   "3 requests",
		"/history?phase=Granted":     "1 request",
		"/history?q=nothing-matches": "No matching requests",
		"/requests/pod-exec-a1":      "debug the failing pod",
	} {
		rr := e.get(path, erin)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), want) {
			t.Errorf("GET %s = %d, want %q in the body", path, rr.Code, want)
		}
	}
	if rr := e.get("/requests/missing", erin); rr.Code != http.StatusNotFound {
		t.Errorf("missing request = %d", rr.Code)
	}
	if rr := e.get("/nope", erin); rr.Code != http.StatusNotFound {
		t.Errorf("unknown path = %d", rr.Code)
	}
	if body := e.get("/", erin).Body.String(); !strings.Contains(body, "Grant without a target") {
		t.Error("targetless request isn't marked")
	}

	rr := e.get("/", erin)
	h := rr.Header()
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if !strings.HasSuffix(csp, "form-action 'self'") {
		t.Errorf("CSP %q allows forms to post elsewhere", csp)
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Error("CSP allows inline code")
	}
	for k, v := range map[string]string{
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "same-origin",
		"X-Frame-Options":           "DENY",
		"Cache-Control":             "no-store",
	} {
		if h.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, h.Get(k), v)
		}
	}
	body := rr.Body.String()
	if strings.Contains(body, "<script>") || strings.Contains(body, " style=") || strings.Contains(body, "<style") || strings.Contains(body, " onclick") {
		t.Error("page has inline script or style")
	}
	if strings.Contains(body, "http://") || strings.Contains(body, "https://cdn") {
		t.Error("page references an external resource")
	}

	if rr := e.get("/static/app.css", nil); rr.Code != http.StatusOK || !strings.Contains(rr.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("static asset = %d %q", rr.Code, rr.Header().Get("Cache-Control"))
	}
	if rr := e.get("/healthz", nil); rr.Code != http.StatusOK {
		t.Errorf("healthz = %d", rr.Code)
	}
	if rr := e.get("/readyz", nil); rr.Code != http.StatusOK {
		t.Errorf("readyz = %d", rr.Code)
	}
}

func TestRateLimits(t *testing.T) {
	e := newTestEnv(t)

	// Starting a sign-in is never limited, even from one shared proxy address.
	for range 50 {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = "10.42.0.7:51000"
		if rr := e.do(req); rr.Code != http.StatusFound {
			t.Fatalf("GET /login = %d, want 302", rr.Code)
		}
	}

	// Failed code exchanges are limited per client.
	callback := func(addr, code string) int {
		rr := e.get("/login", nil)
		u, _ := url.Parse(rr.Header().Get("Location"))
		req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code="+code+"&state="+url.QueryEscape(u.Query().Get("state")), nil)
		req.RemoteAddr = addr
		for _, c := range rr.Result().Cookies() {
			req.AddCookie(c)
		}
		return e.do(req).Code
	}
	limited := false
	for range 40 {
		if callback("203.0.113.9:4000", "bad-code") == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("failed sign-ins aren't rate limited")
	}
	e.auth.claims = idClaims{Issuer: testIssuer, Subject: "sub-erin", AuthTime: testNow.Unix()}
	if code := callback("198.51.100.4:4000", "good-code"); code != http.StatusSeeOther {
		t.Fatalf("another client's sign-in = %d, want 303", code)
	}

	erin := e.session("sub-erin", time.Minute)
	limited = false
	for range 20 {
		if e.post("/requests/pod-exec-a1/deny", erin, url.Values{"csrf": {erin.CSRF}}).Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("actions aren't rate limited")
	}
}

func TestClientKey(t *testing.T) {
	e := newTestEnv(t)
	e.srv.cfg.ClientIPHeader = "X-Forwarded-For"
	e.srv.cfg.TrustedProxies = []string{"10.0.0.0/8"}
	if err := e.srv.cfg.setDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ remote, xff, want string }{
		{"10.42.0.7:1", "198.51.100.4", "198.51.100.4"},
		{"10.42.0.7:1", "1.2.3.4, 198.51.100.4, 10.1.1.1", "198.51.100.4"},
		{"203.0.113.9:1", "198.51.100.4", "203.0.113.9"},
		{"10.42.0.7:1", "", "10.42.0.7"},
		{"10.42.0.7:1", "garbage", "10.42.0.7"},
		{"[2001:db8:1:2:3:4:5:6]:1", "", "2001:db8:1:2::/64"},
		{"10.42.0.7:1", "2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"},
		{"[::ffff:198.51.100.4]:1", "", "198.51.100.4"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remote
		if tc.xff != "" {
			req.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := e.srv.clientKey(req); got != tc.want {
			t.Errorf("clientKey(%s, %q) = %q, want %q", tc.remote, tc.xff, got, tc.want)
		}
	}

	cfg := *e.srv.cfg
	cfg.TrustedProxies = nil
	if err := cfg.setDefaultsAndValidate(); err == nil || !strings.Contains(err.Error(), "trustedProxies") {
		t.Fatalf("clientIPHeader without trustedProxies: err = %v", err)
	}
}

func TestApprovalRecordedByAndWholeSecondTimestamp(t *testing.T) {
	ac := testCatalog()
	ac.Status.Sources = map[string]string{testSource: "system:serviceaccount:jita-system:jita-web"}
	ac.Spec.Approvers = []v1alpha1.Approver{{
		Name:   "sso-fresh",
		Source: testSource,
		When: []v1alpha1.ClaimCondition{
			{Claim: "sub", Values: []string{"sub-erin"}},
			{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: 5 * time.Minute}},
		},
		Grants:   []string{v1alpha1.WildcardAll},
		Subjects: []string{v1alpha1.WildcardAll},
	}}
	ar := testRequest("pod-exec-ts", "pod-exec", "app", v1alpha1.PhasePending, "check timestamp")
	e := newTestEnv(t, ac, testAccessProvider(), ar)
	// Sub-second time right on the 5-minute boundary: 12:05:00.750Z with auth_time 12:00:00Z.
	// Truncating once to whole seconds (12:05:00Z) must govern both matching and Approval.At.
	e.srv.now = func() time.Time { return testNow.Add(5*time.Minute + 750*time.Millisecond) }
	sess := e.session("sub-erin", 0)
	sess.AuthTime = testNow.Unix()

	rr := e.post("/requests/pod-exec-ts/approve", sess, confirmed(sess))
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("POST approve = %d, want 303 (body=%s)", rr.Code, rr.Body.String())
	}
	var got v1alpha1.AccessRequest
	if err := e.c.Get(context.Background(), types.NamespacedName{Namespace: "jita", Name: "pod-exec-ts"}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Approvals) != 1 {
		t.Fatalf("approvals = %+v, want 1", got.Status.Approvals)
	}
	ap := got.Status.Approvals[0]
	if ap.RecordedBy != "system:serviceaccount:jita-system:jita-web" {
		t.Fatalf("recordedBy = %q, want writer SA", ap.RecordedBy)
	}
	wantAt := testNow.Add(5 * time.Minute)
	if !ap.At.Time.Equal(wantAt) {
		t.Fatalf("approval.at = %s, want whole-second %s", ap.At.Format(time.RFC3339Nano), wantAt.Format(time.RFC3339Nano))
	}
	if !catalog.IsApprover(ac, "pod-exec", "build-agent", ap) {
		t.Fatalf("controller IsApprover rejected approval written by jita-web: %+v", ap)
	}
}

func TestMaxAgeOnlyClaimEvidenceDoesNotSatisfyNewNotValues(t *testing.T) {
	ac := testCatalog()
	ac.Spec.Approvers = []v1alpha1.Approver{{
		Name:   "sso-ts-only",
		Source: testSource,
		When: []v1alpha1.ClaimCondition{
			{Claim: "sub", Values: []string{"sub-erin"}},
			{Claim: "login_ts", MaxAge: &metav1.Duration{Duration: 10 * time.Minute}},
		},
		Grants:   []string{v1alpha1.WildcardAll},
		Subjects: []string{v1alpha1.WildcardAll},
	}}
	ar := testRequest("pod-exec-recency", "pod-exec", "app", v1alpha1.PhasePending, "check recency separation")
	e := newTestEnv(t, ac, testAccessProvider(), ar)
	staleTS := testNow.Add(-20 * time.Minute).Format(time.RFC3339)
	recentTS := testNow.Add(-time.Minute).Format(time.RFC3339)
	e.auth.claims = idClaims{
		Issuer:   testIssuer,
		Subject:  "sub-erin",
		AuthTime: testNow.Add(-time.Minute).Unix(),
		Claims: map[string]catalog.ClaimData{
			"sub":      {Values: []string{"sub-erin"}, Complete: true},
			"login_ts": {Values: []string{staleTS, recentTS}, Complete: true},
		},
	}

	// Sign in while login_ts is only tracked for maxAge.
	rr := e.get("/login", nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("GET /login = %d", rr.Code)
	}
	u, _ := url.Parse(rr.Header().Get("Location"))
	cbReq := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	for _, ck := range rr.Result().Cookies() {
		cbReq.AddCookie(ck)
	}
	cbRR := e.do(cbReq)
	if cbRR.Code != http.StatusSeeOther {
		t.Fatalf("callback = %d", cbRR.Code)
	}
	var sc *http.Cookie
	for _, ck := range cbRR.Result().Cookies() {
		if ck.Name == sessionCookie {
			sc = ck
		}
	}
	if sc == nil {
		t.Fatal("missing session cookie")
	}
	probe := httptest.NewRequest(http.MethodGet, "/", nil)
	probe.AddCookie(sc)
	var sess session
	if !readCookie(probe, e.srv.sessions, sessionCookie, &sess) {
		t.Fatal("could not read session cookie")
	}
	if sess.Version != sessionFormatVersion {
		t.Fatalf("session version = %d, want %d", sess.Version, sessionFormatVersion)
	}
	cd := sess.Claims["login_ts"]
	if len(cd.Timestamps) != 2 || cd.Timestamps[0] != staleTS || cd.Timestamps[1] != recentTS || cd.Complete || len(cd.Values) != 0 || len(cd.Checked) != 0 || cd.Unknown != catalog.ClaimUnknownStale {
		t.Fatalf("recency-only claim stored in session = %+v, want Timestamps=[%q %q] with Complete=false and Unknown=stale", cd, staleTS, recentTS)
	}

	// Approving under maxAge considers every recorded timestamp and matches recentTS.
	if rr := e.post("/requests/pod-exec-recency/approve", &sess, confirmed(&sess)); rr.Code != http.StatusSeeOther {
		t.Fatalf("POST approve with multi-valued maxAge claim = %d, want 303: %s", rr.Code, rr.Body.String())
	}
	arRec := e.request(t, "pod-exec-recency")
	if len(arRec.Status.Approvals) != 1 || arRec.Status.Approvals[0].Claims["login_ts"].Matched != recentTS {
		t.Fatalf("approval claims = %+v, want login_ts.matched=%q", arRec.Status.Approvals, recentTS)
	}
	arRec.Status.Approvals = nil
	if err := e.c.Status().Update(context.Background(), arRec); err != nil {
		t.Fatal(err)
	}

	// Now switch login_ts to a notValues condition in the catalog (a new
	// exclusion on a claim that was previously only kept for maxAge).
	var liveAC v1alpha1.AccessCatalog
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: "default"}, &liveAC); err != nil {
		t.Fatal(err)
	}
	liveAC.Spec.Approvers[0].When[1] = v1alpha1.ClaimCondition{
		Claim:     "login_ts",
		NotValues: []string{"blocked-ts"},
	}
	if err := e.c.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}

	// Attempting to approve with the old recency-only session must refuse and
	// require a fresh sign-in rather than treating Timestamps as complete evidence.
	approveRR := e.post("/requests/pod-exec-recency/approve", &sess, confirmed(&sess))
	if approveRR.Code != http.StatusForbidden {
		t.Fatalf("POST approve with recency-only session after new notValues = %d, want 403", approveRR.Code)
	}
	if !strings.Contains(approveRR.Body.String(), "Sign in again") && !strings.Contains(approveRR.Body.String(), "fresh") {
		t.Fatalf("expected fresh sign-in guidance in 403 body, got: %s", approveRR.Body.String())
	}
}

func TestSessionCookieVersionRejected(t *testing.T) {
	e := newTestEnv(t)
	for _, tc := range []struct {
		name    string
		version int
	}{
		{name: "legacy unversioned cookie (v=0)", version: 0},
		{name: "older format version (v=1)", version: 1},
		{name: "unknown newer format version", version: sessionFormatVersion + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldSess := e.session("sub-erin", time.Minute)
			oldSess.Version = tc.version
			if rr := e.get("/", oldSess); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
				t.Fatalf("GET / with %s = %d %q, want redirect to /signin", tc.name, rr.Code, rr.Header().Get("Location"))
			}
			if rr := e.post("/requests/pod-exec-a1/approve", oldSess, confirmed(oldSess)); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
				t.Fatalf("POST approve with %s = %d %q, want redirect to /signin", tc.name, rr.Code, rr.Header().Get("Location"))
			}
			if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
				t.Fatalf("%s modified approvals: %+v", tc.name, got)
			}
		})
	}
}

func TestLimiterEvictsOldestKey(t *testing.T) {
	l := newLimiter(rate.Every(time.Hour), 1)
	l.maxKeys = 3
	if !l.allow("a") || l.allow("a") {
		t.Fatal("a should get exactly one token")
	}
	for _, k := range []string{"b", "c", "d"} {
		if !l.allow(k) {
			t.Fatalf("new key %s was refused", k)
		}
	}
	if len(l.entries) != 3 {
		t.Fatalf("limiter holds %d keys, want 3", len(l.entries))
	}
	if !l.allow("a") {
		t.Fatal("an evicted key should start with a fresh bucket")
	}
}

func TestEventStream(t *testing.T) {
	e := newTestEnv(t)
	ts := httptest.NewServer(e.h)
	defer ts.Close()
	erin := e.session("sub-erin", time.Minute)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/events", nil)
	req.AddCookie(e.cookie(erin))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("events = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	r := bufio.NewReader(resp.Body)
	line, _ := r.ReadString('\n')
	if !strings.HasPrefix(line, "retry:") {
		t.Fatalf("first line = %q", line)
	}
	_, _ = r.ReadString('\n')
	for e.srv.hub.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	e.srv.OnRequestEvent(nil, testRequest("new-x", "pod-exec", "app", v1alpha1.PhasePending, hostile), false)
	line, _ = r.ReadString('\n')
	if line != "event: change\n" {
		t.Fatalf("event line = %q", line)
	}
	data, _ := r.ReadString('\n')
	if strings.Contains(data, "script") || strings.Contains(data, "new-x") {
		t.Fatalf("event stream carries request data: %q", data)
	}
}

func TestNotificationsFromEvents(t *testing.T) {
	e := newTestEnv(t)
	pending := testRequest("pod-exec-new", "pod-exec", "app", v1alpha1.PhasePending, hostile)
	e.srv.OnRequestEvent(nil, pending, true) // initial list: no notification
	e.srv.OnRequestEvent(nil, pending, false)
	approved := pending.DeepCopy()
	approved.Status.Phase = v1alpha1.PhaseApproved
	approved.Status.Approvals = []v1alpha1.Approval{{
		By:          "sso:sub-erin",
		At:          metav1.NewTime(testNow),
		Entry:       "sso-erin",
		DisplayName: "Erin",
	}}
	e.srv.OnRequestEvent(pending, approved, false)
	granted := approved.DeepCopy()
	granted.Status.Phase = v1alpha1.PhaseGranted
	e.srv.OnRequestEvent(approved, granted, false) // not a decision
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.srv.StopNotifications(ctx)
	e.disp.Close(ctx)

	e.rec.mu.Lock()
	defer e.rec.mu.Unlock()
	if len(e.rec.events) != 2 {
		t.Fatalf("got %d notifications, want 2: %+v", len(e.rec.events), e.rec.events)
	}
	created, decided := e.rec.events[0], e.rec.events[1]
	if created.Kind != notify.EventCreated || created.URL != testBaseURL+"/requests/pod-exec-new" ||
		created.Requester != "agents/build-agent" || created.Duration != 30*time.Minute || created.HighImpact {
		t.Fatalf("created event = %+v", created)
	}
	if decided.Kind != notify.EventDecided || decided.Outcome != "Approved" || decided.DecidedBy != "sso:sub-erin" || decided.DecidedByName != "Erin" {
		t.Fatalf("decided event = %+v", decided)
	}
}

func TestTalosBreakGlassConfirmationAndNotifications(t *testing.T) {
	ac := testCatalog()
	grant := v1alpha1.CatalogGrant{
		Name: "talos-break-glass", Provider: talos.ProviderName,
		DefaultDuration: metav1.Duration{Duration: 10 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config:          &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.1:50000"}}`)},
	}
	ac.Spec.Grants = append(ac.Spec.Grants, grant)
	ac.Spec.Approvers = append(ac.Spec.Approvers, v1alpha1.Approver{
		Name: "sso-emergency", Source: testSource, Grants: []string{grant.Name}, Subjects: []string{"build-agent"},
		When: []v1alpha1.ClaimCondition{
			{Claim: "sub", Values: []string{"sub-erin"}},
			{Claim: "auth_time", MaxAge: &metav1.Duration{Duration: 5 * time.Minute}},
		},
	})
	ap := testAccessProvider(grant.Name)
	ap.Name = talos.ProviderName
	ap.Spec.Target.Modes = []v1alpha1.TargetMode{v1alpha1.TargetRequired}
	ar := testRequest("talos-emergency", grant.Name, "cp-1", v1alpha1.PhasePending, "recover incident node")
	effective := grant
	effective.Target = v1alpha1.TargetRequired
	plan, err := talos.ResolveBreakGlass(ar, effective)
	if err != nil {
		t.Fatal(err)
	}
	ar.Status.BreakGlassNodes = plan.Endpoints
	invalid := testRequest("talos-invalid", grant.Name, "unknown-node", v1alpha1.PhasePending, "recover incident node")
	e := newTestEnv(t, ac, ap, ar, invalid)
	detailURL := "/requests/" + ar.Name
	fresh := e.session("sub-erin", time.Minute)
	detail := e.get(detailURL, fresh).Body.String()
	for _, want := range []string{"BREAK-GLASS", "os:admin", "10.0.0.1:50000", `name="ack"`, plan.Digest} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail is missing %q:\n%s", want, detail)
		}
	}
	form := url.Values{"confirm": {"1"}, "planDigest": {plan.Digest}, "csrf": {fresh.CSRF}}
	if rr := e.post(detailURL+"/approve", fresh, form); rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("approval with no acknowledgement: %d %s", rr.Code, rr.Body.String())
	}
	form.Set("ack", "1")
	if rr := e.post(detailURL+"/approve", e.session("sub-erin", 6*time.Minute), form); rr.Code != http.StatusForbidden {
		t.Fatalf("approval with stale sign-in: %d %s", rr.Code, rr.Body.String())
	}
	if rr := e.post(detailURL+"/approve", fresh, form); rr.Code != http.StatusSeeOther {
		t.Fatalf("fresh approval: %d %s", rr.Code, rr.Body.String())
	}
	invalidURL := "/requests/" + invalid.Name
	if detail := e.get(invalidURL, fresh).Body.String(); !strings.Contains(detail, "BREAK-GLASS") || !strings.Contains(detail, "unknown-node") {
		t.Fatalf("unresolved plan lost its warning: %s", detail)
	}
	if rr := e.post(invalidURL+"/approve", e.session("sub-erin", 6*time.Minute), form); rr.Code != http.StatusForbidden ||
		!strings.Contains(rr.Body.String(), "BREAK-GLASS") {
		t.Fatalf("unresolved plan did not require fresh sign-in: %d %s", rr.Code, rr.Body.String())
	}
	if rr := e.post(invalidURL+"/approve", fresh, form); rr.Code != http.StatusConflict ||
		!strings.Contains(rr.Body.String(), "BREAK-GLASS") || len(e.request(t, invalid.Name).Status.Approvals) != 0 {
		t.Fatalf("unresolved plan was not blocked: %d %s", rr.Code, rr.Body.String())
	}

	created := ar.DeepCopy()
	created.Status.BreakGlassNodes = nil
	e.srv.OnRequestEvent(nil, created, false)
	approved := e.request(t, ar.Name)
	if approvals := approved.Status.Approvals; len(approvals) != 1 || approvals[0].PlanDigest != plan.Digest ||
		approvals[0].Claims["auth_time"].Matched == "" {
		t.Fatalf("approval is not bound to plan and fresh sign-in: %+v", approvals)
	}
	approved.Status.Phase = v1alpha1.PhaseApproved
	e.srv.OnRequestEvent(ar, approved, false)
	staged := approved.DeepCopy()
	staged.Status.Phase = v1alpha1.PhaseGranted
	expires := metav1.NewTime(testNow.Add(plan.Duration))
	staged.Status.ExpiresAt = &expires
	e.srv.OnRequestEvent(approved, staged, false) // not yet issued
	issued := staged.DeepCopy()
	issued.Status.Conditions = []metav1.Condition{{Type: v1alpha1.ConditionCredentialPublished, Status: metav1.ConditionTrue}}
	e.srv.OnRequestEvent(staged, issued, false)
	e.srv.OnRequestEvent(issued, issued.DeepCopy(), false)
	for _, phase := range []v1alpha1.Phase{v1alpha1.PhaseReleased, v1alpha1.PhaseExpired} {
		ended := issued.DeepCopy()
		ended.Status.Phase = phase
		e.srv.OnRequestEvent(issued, ended, false)
	}
	e.srv.OnRequestEvent(nil, invalid, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.srv.StopNotifications(ctx)
	e.disp.Close(ctx)
	want := []notify.EventKind{notify.EventCreated, notify.EventDecided, notify.EventIssued, notify.EventReleased, notify.EventExpired, notify.EventCreated}
	if len(e.rec.events) != len(want) {
		t.Fatalf("got events %+v, want %v", e.rec.events, want)
	}
	for i, ev := range e.rec.events {
		discord, discordErr := notify.DiscordPayload(ev)
		body, webhookErr := notify.WebhookBody(ev)
		var payload notify.WebhookPayload
		if discordErr != nil || webhookErr != nil || json.Unmarshal(body, &payload) != nil ||
			ev.Kind != want[i] || !strings.Contains(string(discord), "BREAK-GLASS: ") ||
			payload.Event != want[i] || !payload.Request.BreakGlass {
			t.Fatalf("unexpected %s notification: discord=%s webhook=%s", want[i], discord, body)
		}
		if ev.Name == invalid.Name {
			if len(payload.Request.Nodes) != 0 {
				t.Fatalf("invalid plan reported resolved endpoints: %s", body)
			}
			continue
		}
		if len(payload.Request.Nodes) != 1 || payload.Request.Nodes[0] != "10.0.0.1:50000" {
			t.Fatalf("notification omitted resolved endpoint: %s", body)
		}
		if i >= 2 && (payload.Request.Approver != "sso:sub-erin" ||
			payload.Request.ExpiresAt == nil || !payload.Request.ExpiresAt.Equal(expires.Time)) {
			t.Fatalf("missing issuance details in %s", body)
		}
	}
}

func TestSealerRotationAndBinding(t *testing.T) {
	old, err := newSealer([]byte("old-key-0123456789abcdef0123456789"), "session")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := newSealer([]byte("new-key-0123456789abcdef0123456789\nold-key-0123456789abcdef0123456789"), "session")
	if err != nil {
		t.Fatal(err)
	}
	v := old.seal(sessionCookie, []byte("hello"))
	if got, err := rotated.open(sessionCookie, v); err != nil || string(got) != "hello" {
		t.Fatalf("rotated sealer can't open an old cookie: %v", err)
	}
	if _, err := rotated.open(loginCookie, v); err == nil {
		t.Fatal("a cookie value opened under another name")
	}
	login, _ := newSealer([]byte("old-key-0123456789abcdef0123456789"), "login")
	if _, err := login.open(sessionCookie, v); err == nil {
		t.Fatal("a cookie opened with another purpose's key")
	}
	if _, err := newSealer([]byte("short"), "session"); err == nil {
		t.Fatal("accepted a short key")
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/active":                  "/active",
		"/requests/a?reauth=1":     "/requests/a?reauth=1",
		"//evil.example.com":       "/",
		"/\\evil.example.com":      "/",
		"https://evil.example.com": "/",
		"javascript:alert(1)":      "/",
		"":                         "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMultiSourceAndMixUpDefense(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ac := testCatalog()
	ac.Spec.Approvers = append(ac.Spec.Approvers, v1alpha1.Approver{
		Name:     "google-bob",
		Source:   "google",
		When:     []v1alpha1.ClaimCondition{{Claim: "email", Values: []string{"bob@example.com"}}},
		Grants:   []string{v1alpha1.WildcardAll},
		Subjects: []string{v1alpha1.WildcardAll},
	})
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		ac,
		testAccessProvider(),
		testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"),
		testRequest("cluster-admin-b2", "cluster-admin", "", v1alpha1.PhasePending, "admin"),
	).WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).Build()

	cfg := &Config{
		BaseURL: testBaseURL,
		Sources: []SourceConfig{
			{Name: "entra", DisplayName: "Microsoft", OIDC: &OIDCConfig{Issuer: "https://entra.example.com", ClientID: "c1"}},
			{Name: "google", DisplayName: "Google", OIDC: &OIDCConfig{Issuer: "https://accounts.google.com", ClientID: "c2"}},
		},
		Session: SessionConfig{KeyFile: "unused"},
	}
	if err := cfg.setDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	entraAuth := &fakeAuth{claims: idClaims{Issuer: "https://entra.example.com", Subject: "sub-1", Claims: map[string]catalog.ClaimData{"sub": {Values: []string{"sub-1"}, Complete: true}}, AuthTime: testNow.Unix()}}
	googleAuth := &fakeAuth{claims: idClaims{Issuer: "https://accounts.google.com", Subject: "sub-2", Email: "bob@example.com", Claims: map[string]catalog.ClaimData{"sub": {Values: []string{"sub-2"}, Complete: true}, "email": {Values: []string{"bob@example.com"}, Complete: true}}, AuthTime: testNow.Unix()}}
	srv, err := New(Options{
		Config:         cfg,
		Store:          Store{Cache: c, API: c, Writer: c},
		Authenticators: map[string]Authenticator{"entra": entraAuth, "google": googleAuth},
		SessionKeys:    []byte("0123456789abcdef0123456789abcdef-test-key"),
		Now:            func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{srv: srv, h: srv.Handler(), c: c}

	// Sign-in page lists both configured sources.
	body := e.get("/signin", nil).Body.String()
	if !strings.Contains(body, "Sign in with Microsoft") || !strings.Contains(body, "Sign in with Google") {
		t.Fatalf("signin page missing sources:\n%s", body)
	}
	// /login without a source fails when multiple sources are configured.
	if rr := e.get("/login", nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("GET /login without source = %d, want 400", rr.Code)
	}

	// Start sign-in with google, then try to deliver the callback to /callback/entra (mix-up attack).
	rr := e.get("/login?source=google", nil)
	if rr.Code != http.StatusFound {
		t.Fatalf("login google = %d", rr.Code)
	}
	u, _ := url.Parse(rr.Header().Get("Location"))
	state := u.Query().Get("state")
	var loginCk *http.Cookie
	for _, ck := range rr.Result().Cookies() {
		if ck.Name == loginCookie {
			loginCk = ck
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/callback/entra?code=good-code&state="+url.QueryEscape(state), nil)
	req.AddCookie(loginCk)
	if rr := e.do(req); rr.Code != http.StatusBadRequest {
		t.Fatalf("callback with mismatched source path = %d, want 400", rr.Code)
	}

	// RFC 9207: mismatched iss query parameter is rejected.
	rr = e.get("/login?source=google", nil)
	u, _ = url.Parse(rr.Header().Get("Location"))
	state = u.Query().Get("state")
	req = httptest.NewRequest(http.MethodGet, "/callback/google?code=good-code&state="+url.QueryEscape(state)+"&iss="+url.QueryEscape("https://evil.example.com"), nil)
	for _, ck := range rr.Result().Cookies() {
		req.AddCookie(ck)
	}
	if rr := e.do(req); rr.Code != http.StatusBadRequest {
		t.Fatalf("callback with mismatched iss param = %d, want 400", rr.Code)
	}

	// Valid google callback succeeds and records source + issuer in session.
	rr = e.get("/login?source=google", nil)
	u, _ = url.Parse(rr.Header().Get("Location"))
	state = u.Query().Get("state")
	req = httptest.NewRequest(http.MethodGet, "/callback/google?code=good-code&state="+url.QueryEscape(state)+"&iss="+url.QueryEscape("https://accounts.google.com"), nil)
	for _, ck := range rr.Result().Cookies() {
		req.AddCookie(ck)
	}
	rr = e.do(req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("valid google callback = %d: %s", rr.Code, rr.Body.String())
	}
	var sessCk *http.Cookie
	for _, ck := range rr.Result().Cookies() {
		if ck.Name == sessionCookie {
			sessCk = ck
		}
	}
	// Session works while source and issuer match.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessCk)
	if rr := e.do(req); rr.Code != http.StatusOK {
		t.Fatalf("GET / with google session = %d, want 200", rr.Code)
	}

	// Re-pointing the source name to a different issuer invalidates existing sessions.
	cfg.Sources[1].OIDC.Issuer = "https://other-issuer.example.com"
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessCk)
	if rr := e.do(req); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
		t.Fatalf("session after issuer change = %d %q, want redirect to /signin", rr.Code, rr.Header().Get("Location"))
	}

	// Removing the source invalidates existing sessions.
	cfg.Sources = cfg.Sources[:1]
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sessCk)
	if rr := e.do(req); rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/signin") {
		t.Fatalf("session after source removal = %d %q, want redirect to /signin", rr.Code, rr.Header().Get("Location"))
	}
}

func TestGrantScopedApproverInWeb(t *testing.T) {
	e := newTestEnv(t)

	// A user in pod-leads (grants: [pod-exec]) can sign in, only sees pod-exec
	// requests, and cannot view or act on cluster-admin.
	podLead := e.session("sub-lead", time.Minute)
	podLead.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"pod-leads"}, Complete: true}}

	if rr := e.get("/", podLead); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "pod-exec-a1") || strings.Contains(rr.Body.String(), "cluster-admin-b2") {
		t.Fatalf("GET / as pod-lead = %d, should show pod-exec-a1 and hide cluster-admin-b2", rr.Code)
	}
	if rr := e.get("/history", podLead); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "2 requests") || strings.Contains(rr.Body.String(), "cluster-admin-b2") {
		t.Fatalf("GET /history as pod-lead = %d, should show only 2 covered requests", rr.Code)
	}
	// Detail page for out-of-scope cluster-admin returns 404.
	if rr := e.get("/requests/cluster-admin-b2", podLead); rr.Code != http.StatusNotFound {
		t.Fatalf("GET /requests/cluster-admin-b2 as pod-lead = %d, want 404", rr.Code)
	}
	// POST to approve or deny cluster-admin returns 403.
	if rr := e.post("/requests/cluster-admin-b2/approve", podLead, confirmed(podLead, "ack", "1")); rr.Code != http.StatusForbidden {
		t.Fatalf("approve out-of-scope grant = %d, want 403", rr.Code)
	}
	if rr := e.post("/requests/cluster-admin-b2/deny", podLead, confirmed(podLead)); rr.Code != http.StatusForbidden {
		t.Fatalf("deny out-of-scope grant = %d, want 403", rr.Code)
	}
	// Approving pod-exec succeeds and records groups: [pod-leads].
	if rr := e.post("/requests/pod-exec-a1/approve", podLead, confirmed(podLead)); rr.Code != http.StatusSeeOther {
		t.Fatalf("approve in-scope grant = %d, want 303", rr.Code)
	}
	ar := e.request(t, "pod-exec-a1")
	if ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].Entry != "sso-pod-leads" || ar.Status.Approvals[0].Claims["groups"].Matched != "pod-leads" {
		t.Fatalf("pod-exec approval = %+v, want entry=sso-pod-leads claims groups={matched:pod-leads}", ar.Status)
	}

	// A user in both pod-leads and approvers (all grants) records groups={matched:approvers} when approving cluster-admin.
	dual := e.session("sub-dual", time.Minute)
	dual.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"pod-leads", "approvers"}, Complete: true}}
	if rr := e.post("/requests/cluster-admin-b2/approve", dual, confirmed(dual, "ack", "1")); rr.Code != http.StatusSeeOther {
		t.Fatalf("approve cluster-admin as dual-group approver = %d, want 303", rr.Code)
	}
	ar2 := e.request(t, "cluster-admin-b2")
	if ar2.Status.Phase != v1alpha1.PhasePending || len(ar2.Status.Approvals) != 1 || ar2.Status.Approvals[0].Entry != "sso-approvers" || ar2.Status.Approvals[0].Claims["groups"].Matched != "approvers" {
		t.Fatalf("cluster-admin approval = %+v, want entry=sso-approvers claims groups={matched:approvers}", ar2.Status)
	}
}

func TestSubjectScopedApproverInWeb(t *testing.T) {
	opsReq := testRequest("pod-exec-ops", "pod-exec", "app", v1alpha1.PhasePending, "ops task")
	opsReq.Spec.Requester = v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "ops-agent"}
	opsReq.Spec.Subject = v1alpha1.SubjectDetails{
		Entry:  "ops-agent",
		Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: "system:serviceaccount:agents:ops-agent"}},
	}
	opsActive := testRequest("pod-exec-ops-active", "pod-exec", "web", v1alpha1.PhaseGranted, "ops active")
	opsActive.Spec.Requester = v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "ops-agent"}
	opsActive.Spec.Subject = opsReq.Spec.Subject

	e := newTestEnv(t,
		testCatalog(),
		testAccessProvider(),
		testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "build task"),
		testRequest("pod-exec-c3", "pod-exec", "web", v1alpha1.PhaseGranted, "build active"),
		opsReq,
		opsActive,
	)

	// ops-leads covers only ops-agent (not build-agent).
	opsLead := e.session("sub-ops", time.Minute)
	opsLead.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"ops-leads"}, Complete: true}}

	if rr := e.get("/", opsLead); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "pod-exec-ops") || strings.Contains(rr.Body.String(), "pod-exec-a1") {
		t.Fatalf("GET / as ops-lead = %d, should show only ops-agent pending request", rr.Code)
	}
	if rr := e.get("/active", opsLead); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "pod-exec-ops-active") || strings.Contains(rr.Body.String(), "pod-exec-c3") {
		t.Fatalf("GET /active as ops-lead = %d, should show only ops-agent active request", rr.Code)
	}
	if rr := e.get("/history", opsLead); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "2 requests") || strings.Contains(rr.Body.String(), "pod-exec-a1") {
		t.Fatalf("GET /history as ops-lead = %d, should show only 2 ops-agent requests", rr.Code)
	}
	if rr := e.get("/requests/pod-exec-a1", opsLead); rr.Code != http.StatusNotFound {
		t.Fatalf("GET uncovered build-agent request = %d, want 404", rr.Code)
	}
	if rr := e.post("/requests/pod-exec-a1/approve", opsLead, confirmed(opsLead)); rr.Code != http.StatusForbidden {
		t.Fatalf("POST approve uncovered build-agent request = %d, want 403", rr.Code)
	}
	if rr := e.post("/requests/pod-exec-c3/revoke", opsLead, confirmed(opsLead)); rr.Code != http.StatusForbidden {
		t.Fatalf("POST revoke uncovered build-agent request = %d, want 403", rr.Code)
	}
	// Covered ops-agent requests can be viewed and acted on.
	if rr := e.get("/requests/pod-exec-ops", opsLead); rr.Code != http.StatusOK {
		t.Fatalf("GET covered ops-agent request = %d, want 200", rr.Code)
	}
	if rr := e.post("/requests/pod-exec-ops/approve", opsLead, confirmed(opsLead)); rr.Code != http.StatusSeeOther {
		t.Fatalf("POST approve covered ops-agent request = %d, want 303", rr.Code)
	}
	if rr := e.post("/requests/pod-exec-ops-active/revoke", opsLead, confirmed(opsLead)); rr.Code != http.StatusSeeOther {
		t.Fatalf("POST revoke covered ops-agent request = %d, want 303", rr.Code)
	}
}

func TestNotValuesInWeb(t *testing.T) {
	ac := testCatalog()
	all := []string{v1alpha1.WildcardAll}
	ac.Spec.Approvers = []v1alpha1.Approver{
		{Name: "sso-staff", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", Values: []string{"staff"}, NotValues: []string{"contractors"}}}, Grants: all, Subjects: all},
		{Name: "sso-internal", Source: testSource, When: []v1alpha1.ClaimCondition{{Claim: "groups", NotValues: []string{"external"}}}, Grants: []string{"pod-exec"}, Subjects: all},
	}
	e := newTestEnv(t,
		ac,
		testAccessProvider(),
		testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"),
		testRequest("cluster-admin-b2", "cluster-admin", "", v1alpha1.PhasePending, "admin"),
	)

	// Sign-in keeps notValues-referenced groups in the session cookie so a
	// contractor in staff is rejected rather than falsely treated as absent.
	signIn := func(sub string, groups []string) *http.Cookie {
		e.auth.claims = idClaims{
			Issuer:  testIssuer,
			Subject: sub,
			Claims: map[string]catalog.ClaimData{
				"sub":    {Values: []string{sub}, Complete: true},
				"groups": {Values: groups, Complete: true},
			},
			AuthTime: testNow.Unix(),
		}
		rr := e.get("/login", nil)
		u, _ := url.Parse(rr.Header().Get("Location"))
		req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
		for _, ck := range rr.Result().Cookies() {
			req.AddCookie(ck)
		}
		cb := e.do(req)
		if cb.Code != http.StatusSeeOther {
			t.Fatalf("callback for %s = %d", sub, cb.Code)
		}
		for _, ck := range cb.Result().Cookies() {
			if ck.Name == sessionCookie {
				return ck
			}
		}
		t.Fatalf("no session cookie for %s", sub)
		return nil
	}

	// Contractor in staff and external matches neither entry.
	contractorCk := signIn("sub-contractor", []string{"staff", "contractors", "external"})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(contractorCk)
	if rr := e.do(req); rr.Code != http.StatusForbidden {
		t.Fatalf("contractor GET / = %d, want 403", rr.Code)
	}

	// Staff member without contractors approves cluster-admin and records matched+absent.
	staff := e.session("sub-staff", time.Minute)
	staff.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"staff"}, Checked: []string{"staff", "contractors", "external"}}}
	if rr := e.post("/requests/cluster-admin-b2/approve", staff, confirmed(staff, "ack", "1")); rr.Code != http.StatusSeeOther {
		t.Fatalf("staff approve = %d, want 303", rr.Code)
	}
	ar := e.request(t, "cluster-admin-b2")
	rec := ar.Status.Approvals[0].Claims["groups"]
	if rec.Matched != "staff" || len(rec.Absent) != 1 || rec.Absent[0] != "contractors" {
		t.Fatalf("staff approval claims = %+v, want matched:staff absent:[contractors]", rec)
	}

	// Non-external user without staff matches the notValues-only entry for pod-exec.
	internal := e.session("sub-internal", time.Minute)
	internal.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"eng"}, Checked: []string{"staff", "contractors", "external"}}}
	if rr := e.post("/requests/pod-exec-a1/approve", internal, confirmed(internal)); rr.Code != http.StatusSeeOther {
		t.Fatalf("notValues-only approve = %d, want 303", rr.Code)
	}
	ar2 := e.request(t, "pod-exec-a1")
	rec2 := ar2.Status.Approvals[0].Claims["groups"]
	if rec2.Matched != "" || len(rec2.Absent) != 1 || rec2.Absent[0] != "external" {
		t.Fatalf("notValues-only approval claims = %+v, want absent:[external]", rec2)
	}
}

func TestUnknownClaimsFailClosedOnNotValues(t *testing.T) {
	signInWith := func(t *testing.T, e *testEnv, c idClaims) (*http.Cookie, *session) {
		t.Helper()
		e.auth.claims = c
		rr := e.get("/login", nil)
		u, _ := url.Parse(rr.Header().Get("Location"))
		req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
		for _, ck := range rr.Result().Cookies() {
			req.AddCookie(ck)
		}
		cb := e.do(req)
		if cb.Code != http.StatusSeeOther {
			t.Fatalf("callback = %d: %s", cb.Code, cb.Body.String())
		}
		for _, ck := range cb.Result().Cookies() {
			if ck.Name == sessionCookie {
				var sess session
				checkReq := httptest.NewRequest(http.MethodGet, "/", nil)
				checkReq.AddCookie(ck)
				if !readCookie(checkReq, e.srv.sessions, sessionCookie, &sess) {
					t.Fatal("failed to read sealed session cookie")
				}
				return ck, &sess
			}
		}
		t.Fatal("missing session cookie")
		return nil, nil
	}

	all := []string{v1alpha1.WildcardAll}
	t.Run("groups overage never attests notValues absent", func(t *testing.T) {
		ac := testCatalog()
		ac.Spec.Approvers = []v1alpha1.Approver{
			{Name: "sso-no-contractors", Source: testSource, When: []v1alpha1.ClaimCondition{
				{Claim: "sub", Values: []string{"sub-alice"}},
				{Claim: "groups", NotValues: []string{"contractors"}},
			}, Grants: all, Subjects: all},
		}
		e := newTestEnv(t, ac, testAccessProvider(), testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"))
		_, sess := signInWith(t, e, idClaims{
			Issuer:        testIssuer,
			Subject:       "sub-alice",
			GroupsOverage: true,
			Claims: map[string]catalog.ClaimData{
				"sub":    {Values: []string{"sub-alice"}, Complete: true},
				"groups": {Unknown: catalog.ClaimUnknownOverage},
			},
			AuthTime: testNow.Unix(),
		})
		rr := e.get("/", sess)
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "left your groups out") {
			t.Fatalf("GET / with groups overage = %d, body=%s", rr.Code, rr.Body.String())
		}
		rr = e.post("/requests/pod-exec-a1/approve", sess, confirmed(sess))
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "left your groups out") {
			t.Fatalf("POST approve with groups overage = %d, body=%s", rr.Code, rr.Body.String())
		}
		if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
			t.Fatalf("groups overage recorded approvals (%+v)", got)
		}
	})

	t.Run("unverified email never attests notValues absent", func(t *testing.T) {
		ac := testCatalog()
		ac.Spec.Approvers = []v1alpha1.Approver{
			{Name: "sso-staff-email", Source: testSource, When: []v1alpha1.ClaimCondition{
				{Claim: "groups", Values: []string{"staff"}},
				{Claim: "email", NotValues: []string{"blocked@example.com"}},
			}, Grants: all, Subjects: all},
		}
		e := newTestEnv(t, ac, testAccessProvider(), testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"))
		_, sess := signInWith(t, e, idClaims{
			Issuer:  testIssuer,
			Subject: "sub-alice",
			Claims: map[string]catalog.ClaimData{
				"sub":    {Values: []string{"sub-alice"}, Complete: true},
				"groups": {Values: []string{"staff"}, Complete: true},
				"email":  {Unknown: catalog.ClaimUnknownUnverified},
			},
			AuthTime: testNow.Unix(),
		})
		rr := e.post("/requests/pod-exec-a1/approve", sess, confirmed(sess))
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "email_verified") {
			t.Fatalf("POST approve with unverified email = %d, body=%s", rr.Code, rr.Body.String())
		}
		if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
			t.Fatalf("unverified email recorded approvals (%+v)", got)
		}
	})

	t.Run("missing claim never attests notValues absent, explicit empty array does", func(t *testing.T) {
		ac := testCatalog()
		ac.Spec.Approvers = []v1alpha1.Approver{
			{Name: "sso-dept", Source: testSource, When: []v1alpha1.ClaimCondition{
				{Claim: "sub", Values: []string{"sub-alice"}},
				{Claim: "dept", NotValues: []string{"temp"}},
			}, Grants: all, Subjects: all},
		}
		e := newTestEnv(t, ac, testAccessProvider(), testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"))
		_, missingSess := signInWith(t, e, idClaims{
			Issuer:  testIssuer,
			Subject: "sub-alice",
			Claims: map[string]catalog.ClaimData{
				"sub": {Values: []string{"sub-alice"}, Complete: true},
			},
			AuthTime: testNow.Unix(),
		})
		rr := e.post("/requests/pod-exec-a1/approve", missingSess, confirmed(missingSess))
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "dept") {
			t.Fatalf("POST approve with missing dept claim = %d, body=%s", rr.Code, rr.Body.String())
		}
		if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
			t.Fatalf("missing claim recorded approvals (%+v)", got)
		}

		// Explicit empty list is known complete and satisfies notValues.
		_, emptySess := signInWith(t, e, idClaims{
			Issuer:  testIssuer,
			Subject: "sub-alice",
			Claims: map[string]catalog.ClaimData{
				"sub":  {Values: []string{"sub-alice"}, Complete: true},
				"dept": {Values: nil, Complete: true},
			},
			AuthTime: testNow.Unix(),
		})
		if rr := e.post("/requests/pod-exec-a1/approve", emptySess, confirmed(emptySess)); rr.Code != http.StatusSeeOther {
			t.Fatalf("POST approve with explicit empty dept array = %d, want 303: %s", rr.Code, rr.Body.String())
		}
		ar := e.request(t, "pod-exec-a1")
		if ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 1 || len(ar.Status.Approvals[0].Claims["dept"].Absent) != 1 || ar.Status.Approvals[0].Claims["dept"].Absent[0] != "temp" {
			t.Fatalf("approval status = %+v, want dept absent=[temp]", ar.Status)
		}
	})
}

func TestSessionCheckedValuesAndStaleNotValues(t *testing.T) {
	ac := testCatalog()
	all := []string{v1alpha1.WildcardAll}
	ac.Spec.Approvers = []v1alpha1.Approver{
		{Name: "sso-staff", Source: testSource, When: []v1alpha1.ClaimCondition{
			{Claim: "groups", Values: []string{"staff"}},
		}, Grants: all, Subjects: all},
	}
	e := newTestEnv(t, ac, testAccessProvider(), testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"))

	signIn := func(sub string, groups []string) *session {
		e.auth.claims = idClaims{
			Issuer:  testIssuer,
			Subject: sub,
			Claims: map[string]catalog.ClaimData{
				"sub":    {Values: []string{sub}, Complete: true},
				"groups": {Values: groups, Complete: true},
			},
			AuthTime: testNow.Unix(),
		}
		rr := e.get("/login", nil)
		u, _ := url.Parse(rr.Header().Get("Location"))
		req := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
		for _, ck := range rr.Result().Cookies() {
			req.AddCookie(ck)
		}
		cb := e.do(req)
		if cb.Code != http.StatusSeeOther {
			t.Fatalf("callback = %d", cb.Code)
		}
		for _, ck := range cb.Result().Cookies() {
			if ck.Name == sessionCookie {
				var sess session
				checkReq := httptest.NewRequest(http.MethodGet, "/", nil)
				checkReq.AddCookie(ck)
				if !readCookie(checkReq, e.srv.sessions, sessionCookie, &sess) {
					t.Fatal("read session cookie failed")
				}
				return &sess
			}
		}
		t.Fatal("missing session cookie")
		return nil
	}

	// Alice signs in while holding both staff and contractors; the catalog only
	// tracks "staff", so "contractors" is not in Checked.
	aliceOld := signIn("sub-alice", []string{"staff", "contractors"})

	// Admin adds notValues: ["contractors"] to exclude contractors.
	var cur v1alpha1.AccessCatalog
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: "default"}, &cur); err != nil {
		t.Fatal(err)
	}
	cur.Spec.Approvers[0].When[0].NotValues = []string{"contractors"}
	if err := e.c.Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}

	// Alice's existing session cannot attest contractors as absent; it fails
	// closed and prompts a fresh sign-in.
	rr := e.post("/requests/pod-exec-a1/approve", aliceOld, confirmed(aliceOld))
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "Sign in again") {
		t.Fatalf("stale session approve = %d, want 403 prompting sign-in again: %s", rr.Code, rr.Body.String())
	}
	if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
		t.Fatalf("stale session recorded approvals (%+v)", got)
	}

	// After a fresh sign-in, contractors IS checked and present, so Alice is
	// definitively rejected without a re-sign-in prompt.
	aliceFresh := signIn("sub-alice", []string{"staff", "contractors"})
	rr = e.post("/requests/pod-exec-a1/approve", aliceFresh, confirmed(aliceFresh))
	if rr.Code != http.StatusForbidden || strings.Contains(rr.Body.String(), "/login?source=") {
		t.Fatalf("fresh contractor session approve = %d, want 403 without reauth link: %s", rr.Code, rr.Body.String())
	}

	// Bob (not a contractor) signs in after notValues is added and can approve.
	bob := signIn("sub-bob", []string{"staff"})
	if rr := e.post("/requests/pod-exec-a1/approve", bob, confirmed(bob)); rr.Code != http.StatusSeeOther {
		t.Fatalf("bob approve = %d, want 303: %s", rr.Code, rr.Body.String())
	}
	ar := e.request(t, "pod-exec-a1")
	if ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 1 || ar.Status.Approvals[0].Claims["groups"].Matched != "staff" ||
		len(ar.Status.Approvals[0].Claims["groups"].Absent) != 1 || ar.Status.Approvals[0].Claims["groups"].Absent[0] != "contractors" {
		t.Fatalf("bob approval = %+v, want matched=staff absent=[contractors]", ar.Status)
	}

	// Adding a brand-new claim condition requires Bob to sign in again too.
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: "default"}, &cur); err != nil {
		t.Fatal(err)
	}
	cur.Spec.Approvers[0].When = append(cur.Spec.Approvers[0].When, v1alpha1.ClaimCondition{Claim: "dept", NotValues: []string{"temp"}})
	if err := e.c.Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
	if rr := e.get("/", bob); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "Sign in again") {
		t.Fatalf("GET / after new claim added = %d, want 403 prompting sign-in again: %s", rr.Code, rr.Body.String())
	}
}

func TestUncachedCatalogInActionAndCallback(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	staleCat := testCatalog()
	freshCat := testCatalog()
	// Add a maxAge condition on sso-erin and notValues on sso-approvers ONLY in API (fresh), not Cache (stale).
	freshCat.Spec.Approvers[0].When = append(freshCat.Spec.Approvers[0].When, v1alpha1.ClaimCondition{
		Claim:  "auth_time",
		MaxAge: &metav1.Duration{Duration: 5 * time.Minute},
	})
	freshCat.Spec.Approvers[1].When[0].NotValues = []string{"contractors"}

	reqObj := testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug")
	cacheClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(staleCat, testAccessProvider(), reqObj.DeepCopy()).WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).Build()
	apiClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(freshCat, testAccessProvider(), reqObj.DeepCopy()).WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).Build()

	cfg := &Config{
		BaseURL: testBaseURL,
		Sources: []SourceConfig{{
			Name: testSource,
			OIDC: &OIDCConfig{Issuer: testIssuer, ClientID: "jita"},
		}},
		Session: SessionConfig{KeyFile: "unused"},
	}
	if err := cfg.setDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	auth := &fakeAuth{}
	srv, err := New(Options{
		Config:         cfg,
		Store:          Store{Cache: cacheClient, API: apiClient, Writer: apiClient},
		Authenticators: map[string]Authenticator{testSource: auth},
		Notifier:       notify.NewDispatcher(slog.New(slog.DiscardHandler), nil),
		SessionKeys:    []byte("0123456789abcdef0123456789abcdef-test-key"),
		Now:            func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{srv: srv, h: srv.Handler(), c: apiClient, auth: auth}

	// handleAction reads the uncached API catalog and enforces the new maxAge
	// condition even though Cache doesn't have it yet.
	erinOldAuth := e.session("sub-erin", 30*time.Minute)
	rr := e.post("/requests/pod-exec-a1/approve", erinOldAuth, confirmed(erinOldAuth))
	if rr.Code != http.StatusForbidden || !strings.HasPrefix(stepUpLink(rr.Body.String()), "/login?source="+testSource+"&stepup=1") {
		t.Fatalf("handleAction with stale cache and fresh maxAge = %d, want 403 prompting step-up: %s", rr.Code, rr.Body.String())
	}
	if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
		t.Fatalf("stale cache bypassed maxAge (approvals=%+v)", got)
	}

	// handleCallback reads the uncached API catalog so newly added notValues are
	// captured in the session snapshot even while Cache is stale.
	auth.claims = idClaims{
		Issuer:  testIssuer,
		Subject: "sub-contractor",
		Claims: map[string]catalog.ClaimData{
			"sub":    {Values: []string{"sub-contractor"}, Complete: true},
			"groups": {Values: []string{"approvers", "contractors"}, Complete: true},
		},
		AuthTime: testNow.Unix(),
	}
	loginRR := e.get("/login", nil)
	u, _ := url.Parse(loginRR.Header().Get("Location"))
	cbReq := httptest.NewRequest(http.MethodGet, "/callback/"+testSource+"?code=good-code&state="+url.QueryEscape(u.Query().Get("state")), nil)
	for _, ck := range loginRR.Result().Cookies() {
		cbReq.AddCookie(ck)
	}
	cbRR := e.do(cbReq)
	if cbRR.Code != http.StatusSeeOther {
		t.Fatalf("callback = %d", cbRR.Code)
	}
	var sess session
	for _, ck := range cbRR.Result().Cookies() {
		if ck.Name == sessionCookie {
			checkReq := httptest.NewRequest(http.MethodGet, "/", nil)
			checkReq.AddCookie(ck)
			if !readCookie(checkReq, srv.sessions, sessionCookie, &sess) {
				t.Fatal("failed to read session cookie")
			}
		}
	}
	if !strings.Contains(strings.Join(sess.Claims["groups"].Values, ","), "contractors") ||
		!strings.Contains(strings.Join(sess.Claims["groups"].Checked, ","), "contractors") {
		t.Fatalf("handleCallback used stale cache: session groups = %+v, want contractors in Values and Checked", sess.Claims["groups"])
	}
}

type accessRequestErrorReader struct {
	client.Reader
	err error
}

func (r accessRequestErrorReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*v1alpha1.AccessRequest); ok {
		return r.err
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func TestActionReadsAccessRequestFromAPI(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	newEnv := func(t *testing.T, cacheReq, apiReq *v1alpha1.AccessRequest, wrapAPI func(client.Reader) client.Reader) (*testEnv, client.Client) {
		t.Helper()
		cacheClient := fake.NewClientBuilder().WithScheme(scheme).
			WithObjects(testCatalog(), testAccessProvider(), cacheReq).
			WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
			Build()
		apiClient := fake.NewClientBuilder().WithScheme(scheme).
			WithObjects(testCatalog(), testAccessProvider(), apiReq).
			WithStatusSubresource(&v1alpha1.AccessRequest{}, &v1alpha1.AccessProvider{}).
			Build()
		var apiReader client.Reader = apiClient
		if wrapAPI != nil {
			apiReader = wrapAPI(apiReader)
		}
		cfg := &Config{
			BaseURL: testBaseURL,
			Sources: []SourceConfig{{
				Name: testSource,
				OIDC: &OIDCConfig{Issuer: testIssuer, ClientID: "jita"},
			}},
			Session: SessionConfig{KeyFile: "unused"},
		}
		if err := cfg.setDefaultsAndValidate(); err != nil {
			t.Fatal(err)
		}
		auth := &fakeAuth{}
		srv, err := New(Options{
			Config:         cfg,
			Store:          Store{Cache: cacheClient, API: apiReader, Writer: apiClient},
			Authenticators: map[string]Authenticator{testSource: auth},
			Notifier:       notify.NewDispatcher(slog.New(slog.DiscardHandler), nil),
			SessionKeys:    []byte("0123456789abcdef0123456789abcdef-test-key"),
			Now:            func() time.Time { return testNow },
		})
		if err != nil {
			t.Fatal(err)
		}
		return &testEnv{srv: srv, h: srv.Handler(), c: apiClient, auth: auth}, apiClient
	}

	for _, phase := range []v1alpha1.Phase{v1alpha1.PhaseReleased, v1alpha1.PhaseExpired} {
		for _, action := range []string{"approve", "deny", "revoke"} {
			t.Run(string(phase)+"/"+action, func(t *testing.T) {
				cacheReq := testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug")
				apiReq := testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug")
				apiReq.Status.Phase = phase
				if phase == v1alpha1.PhaseReleased {
					apiReq.Spec.Released = true
				}
				e, api := newEnv(t, cacheReq, apiReq, nil)
				sess := e.session("sub-erin", time.Minute)
				rr := e.post("/requests/pod-exec-a1/"+action, sess, confirmed(sess))
				if rr.Code != http.StatusConflict {
					t.Fatalf("POST %s with cache Pending and API %s = %d, want 409: %s", action, phase, rr.Code, rr.Body.String())
				}
				wantMsg := strings.ToLower(string(phase)) + " now."
				if !strings.Contains(rr.Body.String(), wantMsg) {
					t.Fatalf("conflict body doesn't reflect API phase %s: %s", phase, rr.Body.String())
				}
				var got v1alpha1.AccessRequest
				if err := api.Get(context.Background(), types.NamespacedName{Namespace: "jita", Name: "pod-exec-a1"}, &got); err != nil {
					t.Fatalf("get API request: %v", err)
				}
				if got.Status.Phase != phase || len(got.Status.Approvals) != 0 || got.Status.Decision != nil {
					t.Fatalf("conflicting %s wrote to API request: %+v", action, got.Status)
				}
			})
		}
	}

	for _, action := range []string{"approve", "deny", "revoke"} {
		t.Run("API read error/"+action, func(t *testing.T) {
			cacheReq := testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug")
			apiReq := testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug")
			apiErr := errors.New("apiserver unavailable")
			e, api := newEnv(t, cacheReq, apiReq, func(r client.Reader) client.Reader {
				return accessRequestErrorReader{Reader: r, err: apiErr}
			})
			sess := e.session("sub-erin", time.Minute)
			rr := e.post("/requests/pod-exec-a1/"+action, sess, confirmed(sess))
			if rr.Code != http.StatusServiceUnavailable {
				t.Fatalf("POST %s with API read error = %d, want 503: %s", action, rr.Code, rr.Body.String())
			}
			var got v1alpha1.AccessRequest
			if err := api.Get(context.Background(), types.NamespacedName{Namespace: "jita", Name: "pod-exec-a1"}, &got); err != nil {
				t.Fatalf("get API request: %v", err)
			}
			if got.Status.Phase != v1alpha1.PhasePending || len(got.Status.Approvals) != 0 || got.Status.Decision != nil {
				t.Fatalf("failed API read %s wrote to request: %+v", action, got.Status)
			}
		})
	}
}

func TestGrantUnavailableAndTargetDisplayName(t *testing.T) {
	ap := testAccessProvider("cluster-admin")
	ap.Status.Grants = append(ap.Status.Grants, v1alpha1.GrantValidationStatus{
		Name: "pod-exec",
		Conditions: []metav1.Condition{{
			Type:    v1alpha1.ConditionAccepted,
			Status:  metav1.ConditionFalse,
			Reason:  "InvalidConfig",
			Message: "clusterRole is required",
		}},
	})
	e := newTestEnv(t,
		testCatalog(),
		ap,
		testRequest("pod-exec-a1", "pod-exec", "app", v1alpha1.PhasePending, "debug"),
	)
	erin := e.session("sub-erin", time.Minute)

	// Detail page uses the AccessProvider's target.displayName ("Namespace") and
	// marks the unaccepted grant as unavailable while still allowing deny.
	body := e.get("/requests/pod-exec-a1", erin).Body.String()
	if !strings.Contains(body, "<dt>Namespace</dt>") {
		t.Fatalf("detail page doesn't show target displayName 'Namespace': %s", body)
	}
	if !strings.Contains(body, "This grant is unavailable") || !strings.Contains(body, "InvalidConfig") {
		t.Fatalf("detail page doesn't explain unavailable grant: %s", body)
	}
	if strings.Contains(body, "clusterRole is required") {
		t.Fatalf("detail page echoed persisted AccessProvider condition message: %s", body)
	}
	if strings.Contains(body, "/requests/pod-exec-a1/approve") {
		t.Fatal("detail page offered approve button for unavailable grant")
	}
	if !strings.Contains(body, "/requests/pod-exec-a1/deny") {
		t.Fatal("detail page should still offer deny button for unavailable grant")
	}
	// POST approve is refused with 409 and does not append an approval.
	if rr := e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve unavailable grant = %d, want 409", rr.Code)
	}
	if got := e.request(t, "pod-exec-a1").Status.Approvals; len(got) != 0 {
		t.Fatalf("unavailable grant recorded approvals: %+v", got)
	}
	// POST deny still works.
	if rr := e.post("/requests/pod-exec-a1/deny", erin, confirmed(erin, "note", "broken grant")); rr.Code != http.StatusSeeOther {
		t.Fatalf("deny unavailable grant = %d, want 303", rr.Code)
	}
}

func TestMultipleApprovalsAppendOnly(t *testing.T) {
	e := newTestEnv(t)
	erin := e.session("sub-erin", time.Minute)
	frank := e.session("sub-frank", time.Minute)
	frank.Name = "Frank Example"
	frank.Claims = map[string]catalog.ClaimData{"groups": {Values: []string{"approvers"}, Complete: true}}

	if rr := e.post("/requests/pod-exec-a1/approve", erin, confirmed(erin)); rr.Code != http.StatusSeeOther {
		t.Fatalf("erin approve = %d", rr.Code)
	}
	if rr := e.post("/requests/pod-exec-a1/approve", frank, confirmed(frank)); rr.Code != http.StatusSeeOther {
		t.Fatalf("frank approve = %d", rr.Code)
	}
	ar := e.request(t, "pod-exec-a1")
	if ar.Status.Phase != v1alpha1.PhasePending || len(ar.Status.Approvals) != 2 ||
		ar.Status.Approvals[0].By != "sso:sub-erin" || ar.Status.Approvals[1].By != "sso:sub-frank" {
		t.Fatalf("status after two approvals = %+v", ar.Status)
	}
	// Erin sees already-approved callout on detail page and cannot approve again.
	body := e.get("/requests/pod-exec-a1", erin).Body.String()
	if !strings.Contains(body, "You approved this request") || strings.Contains(body, "/requests/pod-exec-a1/approve") {
		t.Fatalf("detail page after own approval missing callout or still shows approve button")
	}
}

func TestTalosUpgradeApprovalUIAndUIDBinding(t *testing.T) {
	ac := testCatalog()
	ac.UID = "uid-ac-talos-ui"
	ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-upgrade-os",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"UpgradeOS",
			"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000"},
			"allowedImagePattern":"^factory\\.talos\\.dev/installer/abc:v1\\.[0-9]+\\.[0-9]+$"
		}`)},
	})
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "talos"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "talos-upgrade-os",
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: ac.Generation,
				}},
			}},
		},
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-cp", Namespace: "jita", UID: types.UID("uid-tu-1")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1", "cp-2"},
			UpgradeOS: &v1alpha1.TalosUpgradeOSSpec{
				Image:      "factory.talos.dev/installer/abc:v1.12.0",
				RebootMode: v1alpha1.TalosRebootModeDefault,
			},
		},
	}
	ar := testRequest("talos-req-1", "talos-upgrade-os", "upgrade-cp@uid-tu-1", v1alpha1.PhasePending, "upgrade control plane")
	ar.Spec.RequesterUID = "uid-agent-1"

	e := newTestEnv(t, ac, testAccessProvider(), ap, tu, ar)
	e.srv.actionLimiter = newLimiter(rate.Every(time.Second), 20)
	erin := e.session("sub-erin", time.Minute)

	// Detail page and pending card show the resolved operation, nodes+endpoints,
	// etcd endpoints, image, mode, UID, and visible plan digest.
	detailBody := e.get("/requests/talos-req-1", erin).Body.String()
	for _, want := range []string{
		"UpgradeOS",
		"cp-1 (10.0.0.1:50000)",
		"cp-2 (10.0.0.2:50000)",
		"Etcd endpoints",
		"10.0.0.1:50000, 10.0.0.2:50000",
		"factory.talos.dev/installer/abc:v1.12.0",
		"default",
		"uid-tu-1",
		"Plan digest",
	} {
		if !strings.Contains(detailBody, want) {
			t.Fatalf("detail page missing resolved TalosUpgrade field %q", want)
		}
	}
	pendingBody := e.get("/", erin).Body.String()
	if !strings.Contains(pendingBody, "UpgradeOS") || !strings.Contains(pendingBody, "cp-1 (10.0.0.1:50000)") {
		t.Fatalf("pending card missing resolved TalosUpgrade summary")
	}

	// Confirmation form embeds the resolved planDigest AND displays it visibly
	// in TargetDetails; approving without it or with a stale digest after
	// endpoint remapping must fail closed (409).
	planPrefix := `name="planDigest" value="`
	idx := strings.Index(detailBody, planPrefix)
	if idx < 0 {
		t.Fatalf("detail page missing hidden planDigest input")
	}
	rest := detailBody[idx+len(planPrefix):]
	endIdx := strings.IndexByte(rest, '"')
	if endIdx <= 0 {
		t.Fatalf("malformed planDigest attribute in detail page")
	}
	planDigest := rest[:endIdx]
	if !strings.HasPrefix(planDigest, "sha256:") {
		t.Fatalf("unexpected planDigest format %q", planDigest)
	}
	if !strings.Contains(detailBody, `<dd class="mono">`+planDigest+`</dd>`) {
		t.Fatalf("detail page does not visibly display planDigest %q", planDigest)
	}

	// Missing planDigest -> 409 Conflict, no approval recorded.
	if rr := e.post("/requests/talos-req-1/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve without planDigest = %d, want 409", rr.Code)
	}
	if got := e.request(t, "talos-req-1").Status.Approvals; len(got) != 0 {
		t.Fatalf("missing planDigest recorded approvals: %+v", got)
	}

	// Remap cp-1 endpoint in the catalog between GET and POST -> stale
	// planDigest must be rejected with 409 Conflict.
	var liveAC v1alpha1.AccessCatalog
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveAC); err != nil {
		t.Fatal(err)
	}
	origConfig := liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1].Config.Raw
	liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1].Config = &apiextensionsv1.JSON{Raw: []byte(`{
		"mode":"controller",
		"operation":"UpgradeOS",
		"endpoints":{"cp-1":"10.0.0.99:50000","cp-2":"10.0.0.2:50000"},
		"allowedImagePattern":"^factory\\.talos\\.dev/installer/abc:v1\\.[0-9]+\\.[0-9]+$"
	}`)}
	if err := e.c.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}
	staleForm := confirmed(erin)
	staleForm.Set("planDigest", planDigest)
	if rr := e.post("/requests/talos-req-1/approve", erin, staleForm); rr.Code != http.StatusConflict {
		t.Fatalf("approve with stale planDigest after endpoint remap = %d, want 409", rr.Code)
	}
	if got := e.request(t, "talos-req-1").Status.Approvals; len(got) != 0 {
		t.Fatalf("stale planDigest recorded approvals: %+v", got)
	}

	// Restore original endpoint config and approve with matching planDigest.
	liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1].Config = &apiextensionsv1.JSON{Raw: origConfig}
	if err := e.c.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}
	validForm := confirmed(erin)
	validForm.Set("planDigest", planDigest)
	if rr := e.post("/requests/talos-req-1/approve", erin, validForm); rr.Code != http.StatusSeeOther {
		t.Fatalf("approve valid TalosUpgrade = %d, want 303 (body=%s)", rr.Code, rr.Body.String())
	}
	if got := e.request(t, "talos-req-1").Status.Approvals; len(got) != 1 || got[0].PlanDigest != planDigest {
		t.Fatalf("recorded approval planDigest = %+v, want %q", got, planDigest)
	}

	// Replace the TalosUpgrade with a different UID for a second request targeting uid-old.
	arMismatch := testRequest("talos-req-mismatch", "talos-upgrade-os", "upgrade-cp@uid-old", v1alpha1.PhasePending, "stale target")
	arMismatch.Spec.RequesterUID = "uid-agent-1"
	if err := e.c.Create(context.Background(), arMismatch); err != nil {
		t.Fatal(err)
	}
	mismatchBody := e.get("/requests/talos-req-mismatch", erin).Body.String()
	if !strings.Contains(mismatchBody, "UID does not match") {
		t.Fatalf("expected UID mismatch warning on detail page")
	}
	if rr := e.post("/requests/talos-req-mismatch/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve UID-mismatched TalosUpgrade = %d, want 409", rr.Code)
	}
	if got := e.request(t, "talos-req-mismatch").Status.Approvals; len(got) != 0 {
		t.Fatalf("UID-mismatched TalosUpgrade recorded approvals: %+v", got)
	}

	// UpgradeK8s confirmation displays selected Control-plane endpoint, Etcd
	// endpoints, and visible Plan digest.
	var curAC v1alpha1.AccessCatalog
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &curAC); err != nil {
		t.Fatal(err)
	}
	curAC.Spec.Grants = append(curAC.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-upgrade-k8s",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"UpgradeK8s",
			"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000"},
			"etcdEndpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000"}
		}`)},
	})
	if err := e.c.Update(context.Background(), &curAC); err != nil {
		t.Fatal(err)
	}
	var curAP v1alpha1.AccessProvider
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: "talos"}, &curAP); err != nil {
		t.Fatal(err)
	}
	curAP.Status.ObservedCatalogGeneration = curAC.Generation
	curAP.Status.Grants = append(curAP.Status.Grants, v1alpha1.GrantValidationStatus{
		Name:               "talos-upgrade-k8s",
		ObservedCatalogUID: string(curAC.UID),
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: curAC.Generation,
		}},
	})
	if err := e.c.Status().Update(context.Background(), &curAP); err != nil {
		t.Fatal(err)
	}
	tuK8s := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-k8s", Namespace: "jita", UID: types.UID("uid-tu-k8s")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationUpgradeK8s,
			UpgradeK8s:   &v1alpha1.TalosUpgradeK8sSpec{ToVersion: "v1.34.0"},
		},
	}
	if err := e.c.Create(context.Background(), tuK8s); err != nil {
		t.Fatal(err)
	}
	arK8s := testRequest("talos-req-k8s", "talos-upgrade-k8s", "upgrade-k8s@uid-tu-k8s", v1alpha1.PhasePending, "upgrade k8s")
	arK8s.Spec.RequesterUID = "uid-agent-1"
	if err := e.c.Create(context.Background(), arK8s); err != nil {
		t.Fatal(err)
	}
	k8sRR := e.get("/requests/talos-req-k8s", erin)
	k8sDetail := k8sRR.Body.String()
	for _, want := range []string{
		"UpgradeK8s",
		"does not sync CoreDNS or other bootstrap manifests",
		"Control-plane endpoint",
		"cp-1 (10.0.0.1:50000)",
		"Etcd endpoints",
		"10.0.0.1:50000, 10.0.0.2:50000",
		"Plan digest",
		"sha256:",
	} {
		if !strings.Contains(k8sDetail, want) {
			t.Fatalf("UpgradeK8s detail page (status=%d) missing %q:\n%s", k8sRR.Code, want, k8sDetail)
		}
	}

	// Long valid DNS hostnames (>64 chars) are shown untruncated on confirmation.
	longHost := "cp-01.very-long-production-talos-control-plane-cluster-west.internal.example.com:50000"
	curAC.Spec.Grants[len(curAC.Spec.Grants)-1].Config = &apiextensionsv1.JSON{Raw: []byte(`{
		"mode":"controller",
		"operation":"UpgradeK8s",
		"endpoints":{"cp-1":"` + longHost + `"},
		"etcdEndpoints":{"cp-1":"` + longHost + `"}
	}`)}
	if err := e.c.Update(context.Background(), &curAC); err != nil {
		t.Fatal(err)
	}
	longDetail := e.get("/requests/talos-req-k8s", erin).Body.String()
	if !strings.Contains(longDetail, longHost) {
		t.Fatalf("expected untruncated long hostname %q in confirmation page", longHost)
	}

	// Long UpgradeOS image references (>200 chars) are shown untruncated.
	longImg := "registry.internal.example.com/" + strings.Repeat("segment/", 25) + "installer/" + strings.Repeat("a", 64) + ":v1.12.3"
	if len(longImg) <= 200 {
		t.Fatalf("test image length %d must exceed 200", len(longImg))
	}
	curAC.Spec.Grants = append(curAC.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-upgrade-os-long",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"UpgradeOS",
			"endpoints":{"cp-1":"10.0.0.1:50000"},
			"allowedImagePattern":"^registry\\.internal\\.example\\.com/(segment/){25}installer/[a-f0-9]{64}:v1\\.[0-9]+\\.[0-9]+$"
		}`)},
	})
	if err := e.c.Update(context.Background(), &curAC); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: "talos"}, &curAP); err != nil {
		t.Fatal(err)
	}
	curAP.Status.Grants = append(curAP.Status.Grants, v1alpha1.GrantValidationStatus{
		Name:               "talos-upgrade-os-long",
		ObservedCatalogUID: string(curAC.UID),
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: curAC.Generation,
		}},
	})
	if err := e.c.Status().Update(context.Background(), &curAP); err != nil {
		t.Fatal(err)
	}
	tuLong := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-long-img", Namespace: "jita", UID: types.UID("uid-tu-long")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: longImg},
		},
	}
	if err := e.c.Create(context.Background(), tuLong); err != nil {
		t.Fatal(err)
	}
	arLong := testRequest("talos-req-long-img", "talos-upgrade-os-long", "upgrade-long-img@uid-tu-long", v1alpha1.PhasePending, "upgrade long image")
	arLong.Spec.RequesterUID = "uid-agent-1"
	if err := e.c.Create(context.Background(), arLong); err != nil {
		t.Fatal(err)
	}
	longImgDetail := e.get("/requests/talos-req-long-img", erin).Body.String()
	if !strings.Contains(longImgDetail, longImg) {
		t.Fatalf("expected untruncated long image %q in confirmation page", longImg)
	}

	// ClearFence blocks approval while status.clearFence is pending, displays full
	// read-only per-node & cluster evidence once populated, and binds planDigest.
	curAC.Spec.Grants = append(curAC.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-clear-fence",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"ClearFence",
			"endpoints":{"cp-1":"10.0.0.1:50000"}
		}`)},
	})
	if err := e.c.Update(context.Background(), &curAC); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: "talos"}, &curAP); err != nil {
		t.Fatal(err)
	}
	curAP.Status.ObservedCatalogGeneration = curAC.Generation
	curAP.Status.Grants = append(curAP.Status.Grants, v1alpha1.GrantValidationStatus{
		Name:               "talos-clear-fence",
		ObservedCatalogUID: string(curAC.UID),
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: curAC.Generation,
		}},
	})
	if err := e.c.Status().Update(context.Background(), &curAP); err != nil {
		t.Fatal(err)
	}

	dispatchedAt := metav1.NewTime(time.Date(2026, 12, 15, 11, 55, 0, 0, time.UTC))
	fencedTU := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-fenced", Namespace: "jita", UID: types.UID("uid-tu-fenced")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.0"},
		},
	}
	if err := e.c.Create(context.Background(), fencedTU); err != nil {
		t.Fatal(err)
	}
	fencedTU.Status = v1alpha1.TalosUpgradeStatus{
		Phase: v1alpha1.TalosUpgradePhaseFailed,
		Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseFailed,
			PreBootID:    "boot-before-1",
			DispatchedAt: &dispatchedAt,
		}},
	}
	if err := e.c.Status().Update(context.Background(), fencedTU); err != nil {
		t.Fatal(err)
	}

	tuCF := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "clear-fenced-1", Namespace: "jita", UID: types.UID("uid-tu-cf")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationClearFence,
			ClearFence:   &v1alpha1.TalosClearFenceSpec{TargetUpgrade: fencedTU.Name},
		},
	}
	if err := e.c.Create(context.Background(), tuCF); err != nil {
		t.Fatal(err)
	}
	arCF := testRequest("talos-req-cf", "talos-clear-fence", "clear-fenced-1@uid-tu-cf", v1alpha1.PhasePending, "clear fence after verification")
	arCF.UID = "uid-ar-cf"
	arCF.Spec.RequesterUID = "uid-agent-1"
	if err := e.c.Create(context.Background(), arCF); err != nil {
		t.Fatal(err)
	}

	// Before evidence is gathered, detail page shows pending message and POST /approve returns 409.
	cfPendingDetail := e.get("/requests/talos-req-cf", erin).Body.String()
	if !strings.Contains(cfPendingDetail, "gather read-only ClearFence evidence") {
		t.Fatalf("expected pending ClearFence evidence warning on detail page, got:\n%s", cfPendingDetail)
	}
	if rr := e.post("/requests/talos-req-cf/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve ClearFence before evidence gathered = %d, want 409", rr.Code)
	}

	// Populate read-only evidence on tuCF.Status.ClearFence and verify approval page + planDigest binding.
	rbYes := true
	tuCF.Status.ClearFence = &v1alpha1.TalosClearFenceEvidence{
		TargetUpgrade:    fencedTU.Name,
		TargetUpgradeUID: fencedTU.UID,
		TargetOperation:  v1alpha1.TalosOperationUpgradeOS,
		TargetPhase:      v1alpha1.TalosUpgradePhaseFailed,
		GatheredAt:       metav1.NewTime(testNow),
		EtcdMembership:   "3 voting members: cp-1, cp-2, cp-3",
		EtcdHealth:       "3/3 healthy",
		Nodes: []v1alpha1.TalosFenceNodeEvidence{{
			Name:           "cp-1",
			Endpoint:       "10.0.0.1:50000",
			DispatchedAt:   &dispatchedAt,
			TalosVersion:   "v1.12.0",
			PreBootID:      "boot-before-1",
			PostBootID:     "boot-after-2",
			Rebooted:       &rbYes,
			ServiceHealth:  "healthy",
			EtcdMembership: "3 voting members: cp-1, cp-2, cp-3",
			EtcdHealth:     "healthy",
			KubeNodeName:   "cp-1",
			KubeNodeReady:  "True",
			KubeletVersion: "v1.33.5",
		}},
	}
	publishWebFixtureEvidence(t, e.c, &curAC, tuCF, arCF)

	cfDetail := e.get("/requests/talos-req-cf", erin).Body.String()
	for _, want := range []string{
		"ClearFence",
		"upgrade-fenced",
		"uid-tu-fenced",
		"3 voting members: cp-1, cp-2, cp-3",
		"3/3 healthy",
		"Talos=v1.12.0",
		"boot-before-1",
		"boot-after-2",
		"rebooted=yes",
		"Services=healthy",
		"Ready=True",
		"kubelet=v1.33.5",
		"Plan digest",
	} {
		if !strings.Contains(cfDetail, want) {
			t.Fatalf("ClearFence detail page missing %q:\n%s", want, cfDetail)
		}
	}

	cfIdx := strings.Index(cfDetail, planPrefix)
	if cfIdx < 0 {
		t.Fatalf("ClearFence detail page missing hidden planDigest input")
	}
	cfRest := cfDetail[cfIdx+len(planPrefix):]
	cfEnd := strings.IndexByte(cfRest, '"')
	cfPlanDigest := cfRest[:cfEnd]

	// Missing planDigest -> 409.
	if rr := e.post("/requests/talos-req-cf/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve ClearFence without planDigest = %d, want 409", rr.Code)
	}
	// Matching planDigest -> 303 and records PlanDigest.
	cfForm := confirmed(erin)
	cfForm.Set("planDigest", cfPlanDigest)
	cfForm.Set("requestUID", string(arCF.UID))
	if rr := e.post("/requests/talos-req-cf/approve", erin, cfForm); rr.Code != http.StatusConflict {
		t.Fatalf("approve ClearFence without planRevision = %d, want 409", rr.Code)
	}
	cfForm.Set("planRevision", arCF.Status.Plan.Revision)
	if rr := e.post("/requests/talos-req-cf/approve", erin, cfForm); rr.Code != http.StatusSeeOther {
		t.Fatalf("approve ClearFence with planDigest = %d, want 303 (body=%s)", rr.Code, rr.Body.String())
	}
	if got := e.request(t, "talos-req-cf").Status.Approvals; len(got) != 1 || got[0].PlanDigest != cfPlanDigest || got[0].PlanRevision != arCF.Status.Plan.Revision {
		t.Fatalf("ClearFence recorded approval planDigest = %+v, want %q", got, cfPlanDigest)
	}

	// Rollback blocks approval while status.rollback is pending, displays node,
	// current -> rollback version, reason, and read-only evidence once populated,
	// and binds planDigest (blocking if target UpgradeOS UID drifts).
	curAC.Spec.Grants = append(curAC.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-rollback",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"Rollback",
			"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
			"etcdEndpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"}
		}`)},
	})
	if err := e.c.Update(context.Background(), &curAC); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: "talos"}, &curAP); err != nil {
		t.Fatal(err)
	}
	curAP.Status.ObservedCatalogGeneration = curAC.Generation
	curAP.Status.Grants = append(curAP.Status.Grants, v1alpha1.GrantValidationStatus{
		Name:               "talos-rollback",
		ObservedCatalogUID: string(curAC.UID),
		Conditions: []metav1.Condition{{
			Type:               v1alpha1.ConditionAccepted,
			Status:             metav1.ConditionTrue,
			ObservedGeneration: curAC.Generation,
		}},
	})
	if err := e.c.Status().Update(context.Background(), &curAP); err != nil {
		t.Fatal(err)
	}

	upgDone := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-os-done", Namespace: "jita", UID: types.UID("uid-tu-os-done")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
		},
	}
	if err := e.c.Create(context.Background(), upgDone); err != nil {
		t.Fatal(err)
	}
	upgDoneDispatchedAt := metav1.NewTime(dispatchedAt.Add(time.Hour))
	lineageCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: talos.BootLineageKey().Namespace,
			Name:      talos.BootLineageKey().Name,
		},
	}
	if err := talos.SetBootLineageEntry(lineageCM, talos.BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: upgDone.UID,
		Operation:       v1alpha1.TalosOperationUpgradeOS,
		DispatchedAt:    upgDoneDispatchedAt.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Create(context.Background(), lineageCM); err != nil {
		t.Fatal(err)
	}
	upgDone.Status = v1alpha1.TalosUpgradeStatus{
		Phase: v1alpha1.TalosUpgradePhaseSucceeded,
		Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
			Name:         "cp-1",
			Endpoint:     "10.0.0.1:50000",
			Phase:        v1alpha1.TalosNodePhaseSucceeded,
			FromVersion:  "v1.10.9",
			ToVersion:    "v1.11.0",
			NodeIdentity: "cp-1",
			HardwareUUID: "uuid-cp-1",
			DispatchedAt: &upgDoneDispatchedAt,
		}},
	}
	if err := e.c.Status().Update(context.Background(), upgDone); err != nil {
		t.Fatal(err)
	}

	tuRB := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rollback-cp-1", Namespace: "jita", UID: types.UID("uid-tu-rb")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationRollback,
			Nodes:        []string{"cp-1"},
			Rollback: &v1alpha1.TalosRollbackSpec{
				TargetUpgrade: upgDone.Name,
				ToVersion:     "v1.10.9",
				Reason:        "kubelet crashloop after v1.11.0",
			},
		},
	}
	if err := e.c.Create(context.Background(), tuRB); err != nil {
		t.Fatal(err)
	}
	arRB := testRequest("talos-req-rb", "talos-rollback", "rollback-cp-1@uid-tu-rb", v1alpha1.PhasePending, "rollback cp-1 after regression")
	arRB.UID = "uid-ar-rb"
	arRB.Spec.RequesterUID = "uid-agent-1"
	if err := e.c.Create(context.Background(), arRB); err != nil {
		t.Fatal(err)
	}

	// Before evidence is gathered: detail page blocks approval, warns about no drain, and POST /approve returns 409.
	rbPendingDetail := e.get("/requests/talos-req-rb", erin).Body.String()
	if !strings.Contains(rbPendingDetail, "gather read-only Rollback evidence") {
		t.Fatalf("expected pending Rollback evidence warning on detail page, got:\n%s", rbPendingDetail)
	}
	if !strings.Contains(rbPendingDetail, "does not cordon or drain") {
		t.Fatalf("expected pending Rollback no-drain warning on detail page, got:\n%s", rbPendingDetail)
	}
	if rr := e.post("/requests/talos-req-rb/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve Rollback before evidence gathered = %d, want 409", rr.Code)
	}

	// Populate read-only evidence on tuRB.Status.Rollback and verify approval page + planDigest binding.
	tuRB.Status.Rollback = &v1alpha1.TalosRollbackEvidence{
		TargetUpgrade:    upgDone.Name,
		TargetUpgradeUID: upgDone.UID,
		TargetPhase:      v1alpha1.TalosUpgradePhaseSucceeded,
		GatheredAt:       metav1.NewTime(testNow),
		Node:             "cp-1",
		Endpoint:         "10.0.0.1:50000",
		CurrentVersion:   "v1.11.0",
		RollbackVersion:  "v1.10.9",
		BootID:           "boot-time:1700000001",
		NodeIdentity:     "cp-1",
		HardwareUUID:     "uuid-cp-1",
		ServiceHealth:    "unhealthy: kubelet failed",
		KubeNodeName:     "cp-1",
		KubeNodeReady:    "False",
		EtcdMembership:   "3 voting members: cp-1, cp-2, cp-3",
		EtcdHealth:       "2/3 voting members healthy without cp-1 (leader=2)",
		OtherNodes: []v1alpha1.TalosRollbackPeerEvidence{
			{Name: "cp-2", Endpoint: "10.0.0.2:50000", TalosVersion: "v1.10.9", ServiceHealth: "healthy", EtcdHealth: "healthy", KubeNodeName: "cp-2", KubeNodeReady: "True"},
			{Name: "cp-3", Endpoint: "10.0.0.3:50000", TalosVersion: "v1.10.9", ServiceHealth: "healthy", EtcdHealth: "healthy", KubeNodeName: "cp-3", KubeNodeReady: "True"},
		},
	}
	publishWebFixtureEvidence(t, e.c, &curAC, tuRB, arRB)

	rbDetail := e.get("/requests/talos-req-rb", erin).Body.String()
	for _, want := range []string{
		"Rollback",
		"cp-1 (10.0.0.1:50000)",
		"Node identity",
		"Hardware UUID",
		"uuid-cp-1",
		"does not cordon or drain",
		"v1.11.0 -&gt; v1.10.9",
		"upgrade-os-done",
		"uid-tu-os-done",
		"kubelet crashloop after v1.11.0",
		"rollback cp-1 after regression",
		"unhealthy (details withheld)",
		"Ready=False",
		"2/3 voting members healthy without cp-1",
		"Other node cp-2 (10.0.0.2:50000)",
		"Other node cp-3 (10.0.0.3:50000)",
		"Plan digest",
		"expires in",
	} {
		if !strings.Contains(rbDetail, want) {
			t.Fatalf("Rollback detail page missing %q:\n%s", want, rbDetail)
		}
	}

	rbIdx := strings.Index(rbDetail, planPrefix)
	if rbIdx < 0 {
		t.Fatalf("Rollback detail page missing hidden planDigest input")
	}
	rbRest := rbDetail[rbIdx+len(planPrefix):]
	rbEnd := strings.IndexByte(rbRest, '"')
	rbPlanDigest := rbRest[:rbEnd]

	// Matching planDigest -> 303 and records PlanDigest.
	rbForm := confirmed(erin)
	rbForm.Set("planDigest", rbPlanDigest)
	rbForm.Set("planRevision", arRB.Status.Plan.Revision)
	if rr := e.post("/requests/talos-req-rb/approve", erin, rbForm); rr.Code != http.StatusConflict {
		t.Fatalf("approve Rollback without requestUID = %d, want 409", rr.Code)
	}
	rbForm.Set("requestUID", string(arRB.UID))
	t.Run("Rollback confirmation rejects nearly expired or expired evidence", func(t *testing.T) {
		originalClock := e.srv.now
		t.Cleanup(func() { e.srv.now = originalClock })
		for _, tc := range []struct {
			now     time.Time
			message string
		}{
			{arRB.Status.Plan.ValidUntil.Add(-talos.EvidenceApprovalMargin), "Less than two minutes"},
			{arRB.Status.Plan.ValidUntil.Time, "Waiting for a fresh, published Talos evidence revision"},
		} {
			e.srv.now = func() time.Time { return tc.now }
			if rr := e.post("/requests/talos-req-rb/approve", erin, rbForm); rr.Code != http.StatusConflict ||
				!strings.Contains(rr.Body.String(), tc.message) {
				t.Fatalf("approve Rollback at %s = %d, want 409 with %q", tc.now, rr.Code, tc.message)
			}
		}
	})
	t.Run("Rollback detail does not offer a mismatched digest", func(t *testing.T) {
		original := arRB.Status.Plan.Digest
		arRB.Status.Plan.Digest = "sha256:" + strings.Repeat("b", 64)
		if err := e.c.Status().Update(context.Background(), arRB); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			arRB.Status.Plan.Digest = original
			if err := e.c.Status().Update(context.Background(), arRB); err != nil {
				t.Error(err)
			}
		})
		if detail := e.get("/requests/talos-req-rb", erin).Body.String(); strings.Contains(detail, planPrefix) ||
			!strings.Contains(detail, "Waiting for a fresh, published Talos evidence revision") {
			t.Fatal("mismatched evidence must render as unavailable without a confirmation digest")
		}
		if rr := e.post("/requests/talos-req-rb/approve", erin, rbForm); rr.Code != http.StatusConflict {
			t.Fatalf("approve Rollback with a mismatched digest = %d, want 409", rr.Code)
		}
	})
	if rr := e.post("/requests/talos-req-rb/approve", erin, rbForm); rr.Code != http.StatusSeeOther {
		t.Fatalf("approve Rollback with planDigest = %d, want 303 (body=%s)", rr.Code, rr.Body.String())
	}
	if got := e.request(t, "talos-req-rb").Status.Approvals; len(got) != 1 || got[0].PlanDigest != rbPlanDigest || got[0].PlanRevision != arRB.Status.Plan.Revision {
		t.Fatalf("Rollback recorded approval planDigest = %+v, want %q", got, rbPlanDigest)
	}
}

func publishWebFixtureEvidence(t *testing.T, c client.Client, ac *v1alpha1.AccessCatalog, tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest) {
	t.Helper()
	record, err := talos.NewEvidencePlan(tu, ar, ac, "sha256:"+strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	tu.Status.EvidencePlan = record
	if err := c.Status().Update(context.Background(), tu); err != nil {
		t.Fatal(err)
	}
	ar.Status.Plan = &record.Plan
	if err := c.Status().Update(context.Background(), ar); err != nil {
		t.Fatal(err)
	}
}

func TestTalosRollbackApprovalIdentityAndLineageGuards(t *testing.T) {
	ac := testCatalog()
	ac.UID = types.UID("uid-ac-rb-guards")
	ac.Generation = 1
	ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-rollback",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 30 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"Rollback",
			"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
			"etcdEndpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"}
		}`)},
	})
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "talos"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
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
				}},
			}},
		},
	}

	disp1 := metav1.NewTime(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	upgDone := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-os-a", Namespace: "jita", UID: types.UID("uid-tu-os-a")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationUpgradeOS,
			Nodes:        []string{"cp-1"},
			UpgradeOS:    &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.11.0"},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Phase: v1alpha1.TalosUpgradePhaseSucceeded,
			Nodes: []v1alpha1.TalosUpgradeNodeStatus{{
				Name:         "cp-1",
				Endpoint:     "10.0.0.1:50000",
				Phase:        v1alpha1.TalosNodePhaseSucceeded,
				FromVersion:  "v1.10.9",
				ToVersion:    "v1.11.0",
				NodeIdentity: "cp-1",
				HardwareUUID: "uuid-cp-1",
				DispatchedAt: &disp1,
			}},
		},
	}
	tuRB := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "rollback-cp-1", Namespace: "jita", UID: types.UID("uid-tu-rb-g")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationRollback,
			Nodes:        []string{"cp-1"},
			Rollback: &v1alpha1.TalosRollbackSpec{
				TargetUpgrade: upgDone.Name,
				ToVersion:     "v1.10.9",
			},
		},
		Status: v1alpha1.TalosUpgradeStatus{
			Rollback: &v1alpha1.TalosRollbackEvidence{
				TargetUpgrade:    upgDone.Name,
				TargetUpgradeUID: upgDone.UID,
				TargetPhase:      v1alpha1.TalosUpgradePhaseSucceeded,
				GatheredAt:       metav1.NewTime(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)),
				Node:             "cp-1",
				Endpoint:         "10.0.0.1:50000",
				CurrentVersion:   "v1.11.0",
				RollbackVersion:  "v1.10.9",
				BootID:           "boot-time:1700000001",
				NodeIdentity:     "wk-1", // mismatched against upgDone's "cp-1"
				HardwareUUID:     "uuid-cp-1",
				ServiceHealth:    "healthy",
			},
		},
	}
	arRB := testRequest("talos-req-rb-g", "talos-rollback", "rollback-cp-1@uid-tu-rb-g", v1alpha1.PhasePending, "rollback cp-1")
	arRB.Spec.RequesterUID = "uid-agent-1"

	e := newTestEnv(t, ac, testAccessProvider(), ap, upgDone, tuRB, arRB)
	erin := e.session("sub-erin", time.Minute)

	// Mismatched node identity blocks approval (409).
	mismatchDetail := e.get("/requests/talos-req-rb-g", erin).Body.String()
	if !strings.Contains(mismatchDetail, "Rollback target validation failed") {
		t.Fatalf("expected Rollback target validation error on detail page, got:\n%s", mismatchDetail)
	}
	if rr := e.post("/requests/talos-req-rb-g/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve Rollback with mismatched nodeIdentity = %d, want 409", rr.Code)
	}

	// Fix node identity; without a boot lineage ConfigMap, approval is blocked fail-closed (409).
	tuRB.Status.Rollback.NodeIdentity = "cp-1"
	if err := e.c.Status().Update(context.Background(), tuRB); err != nil {
		t.Fatal(err)
	}
	missingLineageDetail := e.get("/requests/talos-req-rb-g", erin).Body.String()
	if !strings.Contains(missingLineageDetail, "Rollback lineage check failed") {
		t.Fatalf("expected missing boot lineage error on detail page, got:\n%s", missingLineageDetail)
	}
	if rr := e.post("/requests/talos-req-rb-g/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve Rollback with missing boot lineage = %d, want 409", rr.Code)
	}

	// Create boot lineage pointing to a superseding (already deleted) UpgradeOS UID -> still blocks approval (409).
	disp2 := metav1.NewTime(disp1.Add(30 * time.Minute))
	lineageCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: talos.BootLineageKey().Namespace,
			Name:      talos.BootLineageKey().Name,
		},
	}
	if err := talos.SetBootLineageEntry(lineageCM, talos.BootLineageEntry{
		HardwareUUID:    "uuid-cp-1",
		NodeIdentity:    "cp-1",
		TalosUpgradeUID: "uid-tu-os-b-deleted",
		Operation:       v1alpha1.TalosOperationUpgradeOS,
		DispatchedAt:    disp2.Time,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Create(context.Background(), lineageCM); err != nil {
		t.Fatal(err)
	}
	lineageDetail := e.get("/requests/talos-req-rb-g", erin).Body.String()
	if !strings.Contains(lineageDetail, "Rollback lineage check failed") {
		t.Fatalf("expected lineage check error on detail page, got:\n%s", lineageDetail)
	}
	if rr := e.post("/requests/talos-req-rb-g/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve Rollback with broken lineage = %d, want 409", rr.Code)
	}
}

func TestTalosMaintenanceCheckApprovalUIAndDrift(t *testing.T) {
	ac := testCatalog()
	origMaintCfg := []byte(`{
		"mode":"controller",
		"operation":"Reboot",
		"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
		"etcdEndpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
		"maintenance":{
			"prometheus":{"namespace":"monitoring","service":"http:prometheus-k8s:web"},
			"ceph":{
				"namespace":"rook-ceph",
				"cluster":"rook-ceph",
				"metricSelector":{"instance":"10.0.0.9:9283"},
				"osds":{"cp-1":[0,1],"cp-2":[2,3],"cp-3":[4,5]},
				"mons":{"a":"cp-1","b":"cp-2","c":"cp-3"},
				"pools":["replicapool"],
				"poolSize":3
			}
		}
	}`)
	ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-maintenance-check",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: time.Hour},
		Config:          &apiextensionsv1.JSON{Raw: origMaintCfg},
	})
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "talos"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "talos-maintenance-check",
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: ac.Generation,
				}},
			}},
		},
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "maint-cp2", Namespace: "jita", UID: types.UID("uid-tu-maint")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationReboot,
			Nodes:        []string{"cp-2"},
			Reboot:       &v1alpha1.TalosRebootSpec{},
			Maintenance:  &v1alpha1.TalosMaintenanceSpec{DryRun: true},
		},
	}
	ar := testRequest("talos-req-maint", "talos-maintenance-check", "maint-cp2@uid-tu-maint", v1alpha1.PhasePending, "pre-maintenance check for cp-2")
	ar.Spec.RequesterUID = "uid-agent-1"

	e := newTestEnv(t, ac, testAccessProvider(), ap, tu, ar)
	erin := e.session("sub-erin", time.Minute)

	// Detail page and pending card lead with "Read-only maintenance check",
	// show the single target node, bound etcd member pairs, maintenance config,
	// and visible plan digest, and omit removed HTTP probes.
	detailBody := e.get("/requests/talos-req-maint", erin).Body.String()
	for _, want := range []string{
		"Read-only maintenance check",
		"cp-2 (10.0.0.2:50000)",
		"Etcd members",
		"cp-1 (10.0.0.1:50000), cp-2 (10.0.0.2:50000), cp-3 (10.0.0.3:50000)",
		"monitoring/http:prometheus-k8s:web",
		"rook-ceph",
		"uid-tu-maint",
		"Plan digest",
	} {
		if !strings.Contains(detailBody, want) {
			t.Fatalf("maintenance detail page missing %q:\n%s", want, detailBody)
		}
	}
	if strings.Contains(detailBody, "HTTP probe") {
		t.Fatalf("maintenance detail page must not reference removed HTTP probes:\n%s", detailBody)
	}
	pendingBody := e.get("/", erin).Body.String()
	if !strings.Contains(pendingBody, "Read-only maintenance check") || !strings.Contains(pendingBody, "cp-2 (10.0.0.2:50000)") {
		t.Fatalf("pending card missing read-only maintenance check summary:\n%s", pendingBody)
	}

	planPrefix := `name="planDigest" value="`
	idx := strings.Index(detailBody, planPrefix)
	if idx < 0 {
		t.Fatalf("maintenance detail page missing hidden planDigest input")
	}
	rest := detailBody[idx+len(planPrefix):]
	endIdx := strings.IndexByte(rest, '"')
	if endIdx <= 0 {
		t.Fatalf("malformed planDigest attribute")
	}
	planDigest := rest[:endIdx]
	if !strings.HasPrefix(planDigest, "sha256:") {
		t.Fatalf("unexpected planDigest %q", planDigest)
	}

	// Missing planDigest -> 409 Conflict.
	if rr := e.post("/requests/talos-req-maint/approve", erin, confirmed(erin)); rr.Code != http.StatusConflict {
		t.Fatalf("approve maintenance without planDigest = %d, want 409", rr.Code)
	}

	// Drift 1 (Finding 6): swap cp-1 and cp-3 addresses in etcdEndpoints while
	// preserving the flat address set -> old planDigest rejected with 409!
	var liveAC v1alpha1.AccessCatalog
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveAC); err != nil {
		t.Fatal(err)
	}
	liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1].Config = &apiextensionsv1.JSON{Raw: []byte(`{
		"mode":"controller",
		"operation":"Reboot",
		"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
		"etcdEndpoints":{"cp-1":"10.0.0.3:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.1:50000"},
		"maintenance":{
			"prometheus":{"namespace":"monitoring","service":"http:prometheus-k8s:web"},
			"ceph":{
				"namespace":"rook-ceph",
				"cluster":"rook-ceph",
				"metricSelector":{"instance":"10.0.0.9:9283"},
				"osds":{"cp-1":[0,1],"cp-2":[2,3],"cp-3":[4,5]},
				"mons":{"a":"cp-1","b":"cp-2","c":"cp-3"},
				"pools":["replicapool"],
				"poolSize":3
			}
		}
	}`)}
	if err := e.c.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}
	staleForm := confirmed(erin)
	staleForm.Set("planDigest", planDigest)
	if rr := e.post("/requests/talos-req-maint/approve", erin, staleForm); rr.Code != http.StatusConflict {
		t.Fatalf("approve maintenance after etcd member-endpoint swap = %d, want 409", rr.Code)
	}
	if got := e.request(t, "talos-req-maint").Status.Approvals; len(got) != 0 {
		t.Fatalf("swapped etcdEndpoints recorded approvals: %+v", got)
	}

	// Drift 2: change maintenance config threshold -> old planDigest rejected with 409!
	liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1].Config = &apiextensionsv1.JSON{Raw: []byte(`{
		"mode":"controller",
		"operation":"Reboot",
		"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
		"etcdEndpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
		"maintenance":{
			"prometheus":{"namespace":"monitoring","service":"http:prometheus-k8s:web"},
			"ceph":{
				"namespace":"rook-ceph",
				"cluster":"rook-ceph",
				"metricSelector":{"instance":"10.0.0.9:9283"},
				"osds":{"cp-1":[0,1],"cp-2":[2,3],"cp-3":[4,5]},
				"mons":{"a":"cp-1","b":"cp-2","c":"cp-3"},
				"pools":["replicapool"],
				"poolSize":2
			}
		}
	}`)}
	if err := e.c.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}
	if rr := e.post("/requests/talos-req-maint/approve", erin, staleForm); rr.Code != http.StatusConflict {
		t.Fatalf("approve maintenance after maintenance config drift = %d, want 409", rr.Code)
	}

	// Restore original config and approve with matching planDigest -> 303 See Other.
	liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1].Config = &apiextensionsv1.JSON{Raw: origMaintCfg}
	if err := e.c.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}
	validForm := confirmed(erin)
	validForm.Set("planDigest", planDigest)
	if rr := e.post("/requests/talos-req-maint/approve", erin, validForm); rr.Code != http.StatusSeeOther {
		t.Fatalf("approve valid maintenance check = %d, want 303 (body=%s)", rr.Code, rr.Body.String())
	}
	if got := e.request(t, "talos-req-maint").Status.Approvals; len(got) != 1 || got[0].PlanDigest != planDigest {
		t.Fatalf("recorded maintenance approval planDigest = %+v, want %q", got, planDigest)
	}
}

func TestTalosNodeMaintenanceApprovalUI(t *testing.T) {
	ac := testCatalog()
	grantCfg := func(drain string) []byte {
		return []byte(`{
			"mode":"controller",
			"operation":"NodeMaintenance",
			"endpoints":{"cp-1":"10.0.0.1:50000","cp-2":"10.0.0.2:50000","cp-3":"10.0.0.3:50000"},
			"allowedImagePattern":"^factory\\.talos\\.dev/installer/abc:v[0-9]+\\.[0-9]+\\.[0-9]+$",
			"maintenance":{
				"prometheus":{"namespace":"monitoring","service":"http:prometheus-k8s:web"},
				"ceph":{
					"namespace":"rook-ceph",
					"cluster":"rook-ceph",
					"metricSelector":{"instance":"10.0.0.9:9283"},
					"osds":{"cp-1":[0,1],"cp-2":[2,3],"cp-3":[4,5]},
					"mons":{"a":"cp-1","b":"cp-2","c":"cp-3"},
					"pools":["replicapool"],
					"poolSize":3
				}
			},
			"nodeMaintenance":{"allowedActions":["Reboot","UpgradeOS"],"allowedVMIs":[{"namespace":"devbox","name":"devbox"}],"drainTimeout":"` + drain + `"}
		}`)
	}
	ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-node-maintenance",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: time.Hour},
		MaxDuration:     metav1.Duration{Duration: 2 * time.Hour},
		Config:          &apiextensionsv1.JSON{Raw: grantCfg("25m")},
	})
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "talos"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "talos-node-maintenance",
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: ac.Generation,
				}},
			}},
		},
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "nm-cp2", Namespace: "jita", UID: types.UID("uid-tu-nm")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationNodeMaintenance,
			Nodes:        []string{"cp-2"},
			NodeMaintenance: &v1alpha1.TalosNodeMaintenanceSpec{
				Action:    v1alpha1.TalosNodeMaintenanceUpgradeOS,
				UpgradeOS: &v1alpha1.TalosUpgradeOSSpec{Image: "factory.talos.dev/installer/abc:v1.12.1"},
			},
		},
	}
	ar := testRequest("talos-req-nm", "talos-node-maintenance", "nm-cp2@uid-tu-nm", v1alpha1.PhasePending, "OS upgrade of cp-2")
	ar.Spec.RequesterUID = "uid-agent-1"

	e := newTestEnv(t, ac, testAccessProvider(), ap, tu, ar)
	erin := e.session("sub-erin", time.Minute)
	body := e.get("/requests/talos-req-nm", erin).Body.String()
	for _, want := range []string{
		"NodeMaintenance",
		"cp-2 (10.0.0.2:50000)",
		"UpgradeOS",
		"factory.talos.dev/installer/abc:v1.12.1",
		"kubectl drain --ignore-daemonsets --delete-emptydir-data",
		"migration 10m0s, drain 25m0s, window 10m0s, restore 20m0s; post-uncordon hold 15m0s; needs 1h0m0s of grant left at preflight",
		"Waits out the post-uncordon hold after the previous maintenance",
		"devbox/devbox",
		"monitoring/http:prometheus-k8s:web",
		"Requester attests",
		"apiserver-readyz",
		"ceph-balancer",
		"Plan digest",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("node maintenance detail page missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "boot-proof") {
		t.Fatalf("boot-proof is supplied by the run, not attested:\n%s", body)
	}
	// An omitted block's gate can't be attested; dynamic manual gates are.
	attests := body[strings.Index(body, "Requester attests"):]
	unconfigured := strings.Index(attests, "Unconfigured gates")
	if unconfigured < 0 {
		t.Fatalf("node maintenance detail page missing the unconfigured gates:\n%s", body)
	}
	if a := attests[:unconfigured]; strings.Contains(a, "-unconfigured") ||
		!strings.Contains(a, "ceph-noout-scope (when Ceph reports OSD_FLAGS)") ||
		!strings.Contains(a, "target-apiserver-readyz (unless a check verifies the target is a worker)") {
		t.Fatalf("requester attests the wrong gates:\n%s", a)
	}
	if !strings.Contains(attests[unconfigured:], "cnpg-unconfigured") {
		t.Fatalf("unconfigured gates missing cnpg-unconfigured:\n%s", attests[unconfigured:])
	}

	planPrefix := `name="planDigest" value="`
	idx := strings.Index(body, planPrefix)
	if idx < 0 {
		t.Fatal("node maintenance detail page missing hidden planDigest input")
	}
	rest := body[idx+len(planPrefix):]
	planDigest := rest[:strings.IndexByte(rest, '"')]

	// A changed drain timeout changes the plan: the old digest is refused.
	var liveAC v1alpha1.AccessCatalog
	if err := e.c.Get(context.Background(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &liveAC); err != nil {
		t.Fatal(err)
	}
	liveAC.Spec.Grants[len(liveAC.Spec.Grants)-1].Config = &apiextensionsv1.JSON{Raw: grantCfg("20m")}
	if err := e.c.Update(context.Background(), &liveAC); err != nil {
		t.Fatal(err)
	}
	stale := confirmed(erin)
	stale.Set("planDigest", planDigest)
	if rr := e.post("/requests/talos-req-nm/approve", erin, stale); rr.Code != http.StatusConflict {
		t.Fatalf("approve after a drain timeout change = %d, want 409", rr.Code)
	}
	if got := e.request(t, "talos-req-nm").Status.Approvals; len(got) != 0 {
		t.Fatalf("stale digest recorded approvals: %+v", got)
	}
}

func configPatchWebFixture(t *testing.T, endpoint string) (*v1alpha1.AccessCatalog, *v1alpha1.AccessProvider, *v1alpha1.TalosUpgrade, *v1alpha1.AccessRequest) {
	t.Helper()
	ac := testCatalog()
	ac.UID = types.UID("uid-ac-patch")
	ac.Generation = 1
	ac.Spec.Grants = append(ac.Spec.Grants, v1alpha1.CatalogGrant{
		Name:            "talos-config-patch",
		Provider:        "talos",
		Target:          v1alpha1.TargetRequired,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Config: &apiextensionsv1.JSON{Raw: []byte(`{
			"mode":"controller",
			"operation":"ConfigPatch",
			"endpoints":{"cp-1":"` + endpoint + `"},
			"configPatch":{"allowedEdits":[{"path":"/cluster/scheduler/extraArgs/v","valuePattern":"^[0-4]$"}]}
		}`)},
	})
	ap := &v1alpha1.AccessProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "talos"},
		Spec: v1alpha1.AccessProviderSpec{
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "jita-system", Name: "jita-talos-provider"},
			Target:         v1alpha1.AccessProviderTarget{Modes: []v1alpha1.TargetMode{v1alpha1.TargetRequired, v1alpha1.TargetNone}},
		},
		Status: v1alpha1.AccessProviderStatus{
			ObservedCatalogUID:        string(ac.UID),
			ObservedCatalogGeneration: ac.Generation,
			Grants: []v1alpha1.GrantValidationStatus{{
				Name:               "talos-config-patch",
				ObservedCatalogUID: string(ac.UID),
				Conditions: []metav1.Condition{{
					Type:               v1alpha1.ConditionAccepted,
					Status:             metav1.ConditionTrue,
					ObservedGeneration: ac.Generation,
				}},
			}},
		},
	}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "patch-cp-1", Namespace: "jita", UID: types.UID("uid-tu-patch")},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "build-agent"},
			RequesterUID: "uid-agent-1",
			Operation:    v1alpha1.TalosOperationConfigPatch,
			Nodes:        []string{"cp-1"},
			ConfigPatch: &v1alpha1.TalosConfigPatchSpec{Edits: []v1alpha1.TalosConfigPatchEdit{{
				Op: v1alpha1.TalosConfigPatchReplace, Path: "/cluster/scheduler/extraArgs/v", Value: "3",
			}}},
		},
	}
	ar := testRequest("talos-req-patch", "talos-config-patch", "patch-cp-1@uid-tu-patch", v1alpha1.PhasePending, "debug scheduling")
	ar.Spec.RequesterUID = "uid-agent-1"
	ar.UID = types.UID("uid-ar-patch")
	return ac, ap, tu, ar
}

// publishTestPreview sets a preview on tu whose digest is computed over
// exactly the given change, gathered at "at". before runs on the preview
// before the digest is computed, after runs on it afterward (to tamper).
func publishTestPreview(t *testing.T, ac *v1alpha1.AccessCatalog, tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, change v1alpha1.TalosConfigPatchChange, at time.Time, edits ...func(before, after *v1alpha1.TalosConfigPatchPreview)) {
	t.Helper()
	p := &v1alpha1.TalosConfigPatchPreview{
		AccessRequestName:  ar.Name,
		AccessRequestUID:   ar.UID,
		Node:               "cp-1",
		Endpoint:           "10.0.0.1:50000",
		TalosReleaseLine:   "v1.11",
		NodeEvidenceSHA256: "sha256:" + strings.Repeat("c", 64),
		BaselineSHA256:     "sha256:" + strings.Repeat("a", 64),
		CandidateSHA256:    "sha256:" + strings.Repeat("b", 64),
		Changes:            []v1alpha1.TalosConfigPatchChange{change},
		Revision:           "rev-1",
		GatheredAt:         metav1.NewTime(at),
		ValidUntil:         metav1.NewTime(at.Add(talos.ConfigPatchPreviewTTL)),
	}
	for _, edit := range edits {
		edit(p, nil)
	}
	digest, err := talos.ConfigPatchPlanDigest(tu, ar, ac, p)
	if err != nil {
		t.Fatal(err)
	}
	p.PlanDigest = digest
	for _, edit := range edits {
		edit(nil, p)
	}
	tu.Status = v1alpha1.TalosUpgradeStatus{Phase: v1alpha1.TalosUpgradePhaseWaitingForApproval, ConfigPatch: p}
}

func TestTalosConfigPatchPreviewIsShownButNotApprovable(t *testing.T) {
	ac, ap, tu, ar := configPatchWebFixture(t, "10.0.0.1:50000")
	shown := "2"
	publishTestPreview(t, ac, tu, ar, v1alpha1.TalosConfigPatchChange{
		Path: "/cluster/scheduler/extraArgs/v", Op: v1alpha1.TalosConfigPatchReplace,
		OldValueState: v1alpha1.TalosConfigPatchOldValueShown, OldValue: &shown, NewValue: "3",
	}, testNow.Add(-time.Minute))

	e := newTestEnv(t, ac, testAccessProvider(), ap, tu, ar)
	erin := e.session("sub-erin", time.Minute)
	detail := e.get("/requests/talos-req-patch", erin).Body.String()
	for _, want := range []string{
		"preview-only",
		"/cluster/scheduler/extraArgs/v: 2 -&gt; 3",
		"cp-1 (10.0.0.1:50000)",
		"Talos release line",
		"v1.11",
		"sha256:" + strings.Repeat("c", 64),
		"sha256:" + strings.Repeat("a", 64),
		tu.Status.ConfigPatch.PlanDigest,
	} {
		if !strings.Contains(detail, want) {
			t.Fatalf("ConfigPatch detail page missing %q:\n%s", want, detail)
		}
	}
	if strings.Contains(detail, `name="planDigest"`) {
		t.Fatal("ConfigPatch detail page offers a planDigest approval form")
	}
	form := confirmed(erin)
	form.Set("planDigest", tu.Status.ConfigPatch.PlanDigest)
	if rr := e.post("/requests/talos-req-patch/approve", erin, form); rr.Code != http.StatusConflict {
		t.Fatalf("approve ConfigPatch = %d, want 409", rr.Code)
	}
	if got := e.request(t, "talos-req-patch").Status.Approvals; len(got) != 0 {
		t.Fatalf("ConfigPatch approval recorded: %+v", got)
	}
}

// TestTalosConfigPatchPreviewWebShowsOnlyVerifiedValues: the web shows a
// preview's values only while it is fresh and verifies against the current
// grant, and never shows an old value that isn't a vetted literal.
func TestTalosConfigPatchPreviewWebShowsOnlyVerifiedValues(t *testing.T) {
	const canary = "SENTINEL-web-canary"
	const stale = "stale or no longer matches"
	canaryValue := canary
	withheld := v1alpha1.TalosConfigPatchChange{
		Path: "/cluster/scheduler/extraArgs/v", Op: v1alpha1.TalosConfigPatchReplace,
		OldValueState: v1alpha1.TalosConfigPatchOldValueWithheld, NewValue: "3",
	}
	for name, tc := range map[string]struct {
		endpoint string
		change   v1alpha1.TalosConfigPatchChange
		at       time.Time
		edit     func(before, after *v1alpha1.TalosConfigPatchPreview)
		catalog  func(ac *v1alpha1.AccessCatalog)
		want     string
	}{
		// Only a provider-owned release-line literal is rendered; any
		// other string in status is never shown.
		"canary in the Talos release line": {
			change: withheld,
			at:     testNow.Add(-time.Minute),
			edit: func(_, after *v1alpha1.TalosConfigPatchPreview) {
				if after != nil {
					after.TalosReleaseLine = "v1.11-" + canary
				}
			},
			want: stale,
		},
		"full patch version in the Talos release line": {
			change: withheld,
			at:     testNow.Add(-time.Minute),
			edit: func(_, after *v1alpha1.TalosConfigPatchPreview) {
				if after != nil {
					after.TalosReleaseLine = "v1.11.99"
				}
			},
			want: stale,
		},
		"validUntil capped at the pending deadline": {
			change: withheld,
			at:     testNow.Add(-time.Minute),
			edit: func(before, _ *v1alpha1.TalosConfigPatchPreview) {
				if before != nil {
					before.ValidUntil = metav1.NewTime(testNow.Add(time.Minute))
				}
			},
			want: "/cluster/scheduler/extraArgs/v: (current value withheld) -&gt; 3",
		},
		"validUntil past the preview TTL": {
			change: withheld,
			at:     testNow.Add(-time.Minute),
			edit: func(before, _ *v1alpha1.TalosConfigPatchPreview) {
				if before != nil {
					before.ValidUntil = metav1.NewTime(before.GatheredAt.Add(talos.ConfigPatchPreviewTTL + time.Second))
				}
			},
			want: stale,
		},
		"requester no longer matches its subject entry": {
			change: withheld,
			at:     testNow.Add(-time.Minute),
			catalog: func(ac *v1alpha1.AccessCatalog) {
				for i := range ac.Spec.Subjects {
					if ac.Spec.Subjects[i].Name == "build-agent" {
						ac.Spec.Subjects[i].When = []v1alpha1.ClaimCondition{{Claim: "username", Values: []string{"system:serviceaccount:agents:someone-else"}}}
					}
				}
			},
			want: "no longer matches its subject entry",
		},
		"withheld old value": {
			change: v1alpha1.TalosConfigPatchChange{
				Path: "/cluster/scheduler/extraArgs/v", Op: v1alpha1.TalosConfigPatchReplace,
				OldValueState: v1alpha1.TalosConfigPatchOldValueWithheld, NewValue: "3",
			},
			at:   testNow.Add(-time.Minute),
			want: "/cluster/scheduler/extraArgs/v: (current value withheld) -&gt; 3",
		},
		"canary in a shown old value": {
			change: v1alpha1.TalosConfigPatchChange{
				Path: "/cluster/scheduler/extraArgs/v", Op: v1alpha1.TalosConfigPatchReplace,
				OldValueState: v1alpha1.TalosConfigPatchOldValueShown, OldValue: &canaryValue, NewValue: "3",
			},
			at:   testNow.Add(-time.Minute),
			want: stale,
		},
		"expired preview": {
			change: v1alpha1.TalosConfigPatchChange{
				Path: "/cluster/scheduler/extraArgs/v", Op: v1alpha1.TalosConfigPatchReplace,
				OldValueState: v1alpha1.TalosConfigPatchOldValueWithheld, NewValue: "3",
			},
			at:   testNow.Add(-talos.ConfigPatchPreviewTTL - time.Second),
			want: stale,
		},
		"endpoint remapped since the preview": {
			endpoint: "10.0.0.9:50000",
			change: v1alpha1.TalosConfigPatchChange{
				Path: "/cluster/scheduler/extraArgs/v", Op: v1alpha1.TalosConfigPatchReplace,
				OldValueState: v1alpha1.TalosConfigPatchOldValueWithheld, NewValue: "3",
			},
			at:   testNow.Add(-time.Minute),
			want: stale,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ac, ap, tu, ar := configPatchWebFixture(t, "10.0.0.1:50000")
			var edits []func(before, after *v1alpha1.TalosConfigPatchPreview)
			if tc.edit != nil {
				edits = append(edits, tc.edit)
			}
			publishTestPreview(t, ac, tu, ar, tc.change, tc.at, edits...)
			if tc.endpoint != "" {
				remapped, _, _, _ := configPatchWebFixture(t, tc.endpoint)
				ac = remapped
			}
			if tc.catalog != nil {
				tc.catalog(ac)
			}
			e := newTestEnv(t, ac, testAccessProvider(), ap, tu, ar)
			erin := e.session("sub-erin", time.Minute)
			detail := e.get("/requests/talos-req-patch", erin).Body.String()
			if !strings.Contains(detail, tc.want) {
				t.Fatalf("detail page missing %q:\n%s", tc.want, detail)
			}
			if strings.Contains(detail, "SENTINEL") || strings.Contains(detail, "1.11.99") {
				t.Fatal("detail page shows an unvetted value")
			}
			if tc.want != "" && !strings.Contains(tc.want, "-&gt;") && strings.Contains(detail, "-&gt; 3") {
				t.Fatal("detail page shows changes from a preview that doesn't verify")
			}
		})
	}
}

func TestAutomaticApprovalNotificationAndView(t *testing.T) {
	e := newTestEnv(t)
	pending := testRequest("talos-auto", "pod-exec", "app", v1alpha1.PhasePending, "read node services")
	e.srv.OnRequestEvent(nil, pending, false)
	approved := pending.DeepCopy()
	approved.Status.Phase = v1alpha1.PhaseApproved
	approved.Status.Approvals = []v1alpha1.Approval{{
		By:         v1alpha1.AutoApproveBy,
		At:         metav1.NewTime(testNow),
		Entry:      v1alpha1.AutoApproveEntry,
		RecordedBy: "system:serviceaccount:jita-system:jita-talos-provider",
		Reason:     "read-only grant pod-exec opts in to autoApprove; duration 30m0s is within 30m0s",
		Claims: map[string]v1alpha1.ClaimRecord{
			"grant":   {Matched: "pod-exec"},
			"subject": {Matched: "build-agent"},
		},
	}}
	approved.Status.Approvals = append(approved.Status.Approvals, v1alpha1.Approval{
		By: "kubernetes:racing-human", DisplayName: "Racing human", At: metav1.NewTime(testNow.Add(time.Second)),
	})
	e.srv.OnRequestEvent(pending, approved, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.srv.StopNotifications(ctx)
	e.disp.Close(ctx)

	e.rec.mu.Lock()
	events := append([]notify.Event(nil), e.rec.events...)
	e.rec.mu.Unlock()
	if len(events) != 2 || events[0].Kind != notify.EventCreated {
		t.Fatalf("got notifications %+v, want created then decided", events)
	}
	decided := events[1]
	if decided.Kind != notify.EventDecided || decided.Outcome != "Approved" || decided.DecidedBy != v1alpha1.AutoApproveBy ||
		!decided.Automatic || !strings.Contains(decided.AutoReason, "autoApprove") || decided.DecidedByName != "" {
		t.Fatalf("decided event = %+v", decided)
	}
	body, err := notify.WebhookBody(decided)
	if err != nil {
		t.Fatal(err)
	}
	var webhook notify.WebhookPayload
	if err := json.Unmarshal(body, &webhook); err != nil {
		t.Fatal(err)
	}
	if d := webhook.Decision; d == nil || !d.Automatic || d.DecidedBy != v1alpha1.AutoApproveBy || d.Reason != decided.AutoReason || d.DecidedByName != "" {
		t.Fatalf("racing approval webhook decision: %+v", d)
	}

	rv := e.srv.viewRequest(context.Background(), approved, nil, nil, nil, 200)
	if !rv.AutoApproved || rv.ApprovedBy != v1alpha1.AutoApproveBy || rv.ApprovedAt == nil || !rv.ApprovedAt.Equal(testNow) ||
		len(rv.Approvals) != 2 || !rv.Approvals[0].Automatic ||
		!strings.Contains(rv.Approvals[0].Reason, "autoApprove") || rv.Approvals[0].Claims != "" {
		t.Fatalf("view = %+v", rv)
	}
}
