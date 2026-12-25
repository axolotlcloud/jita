// Package cli implements the jita command-line interface for requesters and
// approvers.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
	"github.com/axolotlcloud/jita/pkg/provider/talos"
)

// ExitError carries a specific process exit code without necessarily printing
// an additional error message.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

type App struct {
	Kubeconfig string
	Context    string
	Namespace  string

	// Config overrides kubeconfig and in-cluster loading in tests.
	Config *rest.Config

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	Now func() time.Time

	// releaseRetryTimeout, releaseRetryBaseDelay, and releaseAttemptTimeout
	// override release retry timing in tests.
	releaseRetryTimeout   time.Duration
	releaseRetryBaseDelay time.Duration
	releaseAttemptTimeout time.Duration
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) namespace() string {
	if a.Namespace == "" {
		return catalog.DefaultNamespace
	}
	return a.Namespace
}

func (a *App) NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "jita",
		Short:         "Just-in-time Kubernetes access requests",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVar(&a.Kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	root.PersistentFlags().StringVar(&a.Context, "context", "", "Kubeconfig context to use")
	root.PersistentFlags().StringVarP(&a.Namespace, "namespace", "n", catalog.DefaultNamespace, "Namespace containing AccessRequests")

	root.AddCommand(
		a.newRequestCmd(),
		a.newReleaseCmd(),
		a.newRunCmd(),
		a.newLsCmd(),
		a.newGrantsCmd(),
		a.newApproveCmd(),
		a.newDenyCmd(),
		a.newRevokeCmd(),
	)

	return root
}

func (a *App) restConfig() (*rest.Config, error) {
	if a.Config != nil {
		return a.Config, nil
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if a.Kubeconfig != "" {
		rules.ExplicitPath = a.Kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{}
	if a.Context != "" {
		overrides.CurrentContext = a.Context
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubernetes config: %w", err)
	}
	return cfg, nil
}

func (a *App) kubeClient() (client.WithWatch, *rest.Config, error) {
	cfg, err := a.restConfig()
	if err != nil {
		return nil, nil, err
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return nil, nil, err
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		return nil, nil, err
	}
	c, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, nil, fmt.Errorf("create kubernetes client: %w", err)
	}
	return c, cfg, nil
}

func (a *App) userInfo(ctx context.Context, cfg *rest.Config) (authenticationv1.UserInfo, error) {
	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return authenticationv1.UserInfo{}, fmt.Errorf("create authentication client: %w", err)
	}
	review, err := clientset.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return authenticationv1.UserInfo{}, fmt.Errorf("determine authenticated user via SelfSubjectReview: %w", err)
	}
	ui := review.Status.UserInfo
	ui.Username = strings.TrimSpace(ui.Username)
	if ui.Username == "" {
		return authenticationv1.UserInfo{}, errors.New("SelfSubjectReview returned an empty username")
	}
	return ui, nil
}

// approverMatch reads the default AccessCatalog and returns the matching
// approver entry name and claim records for ui on grant and subject. If the
// catalog can't be read, it falls back to username alone and returns the read
// error so a policy rejection can be explained.
func approverMatch(ctx context.Context, c client.Client, ui authenticationv1.UserInfo, grant, subject string) (entry string, claims map[string]v1alpha1.ClaimRecord, ac *v1alpha1.AccessCatalog, catalogErr error, err error) {
	var cat v1alpha1.AccessCatalog
	if readErr := c.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &cat); readErr != nil {
		fallbackEntry := ""
		if catalog.ValidEntryName(ui.Username) {
			fallbackEntry = ui.Username
		}
		return fallbackEntry, map[string]v1alpha1.ClaimRecord{"username": {Matched: ui.Username}}, nil, readErr, nil
	}
	extra := make(map[string][]string, len(ui.Extra))
	for k, v := range ui.Extra {
		extra[k] = []string(v)
	}
	m, ok := catalog.MatchKubernetesApprover(&cat, ui.Username, ui.UID, ui.Groups, extra, grant, subject)
	if !ok {
		return "", nil, &cat, nil, fmt.Errorf("you (%s) do not match any kubernetes approver entry in AccessCatalog %q for grant %q and subject %q",
			safe(ui.Username), v1alpha1.DefaultAccessCatalogName, safe(grant), safe(subject))
	}
	return m.Approver.Name, m.Claims, &cat, nil, nil
}

// subjectMatch reads the default AccessCatalog and returns the matching
// subject entry and claim records for ui on grant. If the catalog can't be
// read, it falls back to username alone and returns the read error.
func subjectMatch(ctx context.Context, c client.Client, ui authenticationv1.UserInfo, ref v1alpha1.ServiceAccountReference, grant string) (v1alpha1.SubjectDetails, *v1alpha1.AccessCatalog, error, error) {
	var ac v1alpha1.AccessCatalog
	if readErr := c.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); readErr != nil {
		fallbackEntry := ""
		if catalog.ValidEntryName(ref.Name) {
			fallbackEntry = ref.Name
		}
		return v1alpha1.SubjectDetails{
			Entry:  fallbackEntry,
			Claims: map[string]v1alpha1.ClaimRecord{"username": {Matched: ui.Username}},
		}, nil, readErr, nil
	}
	extra := make(map[string][]string, len(ui.Extra))
	for k, v := range ui.Extra {
		extra[k] = []string(v)
	}
	m, ok := catalog.MatchKubernetesSubject(&ac, ui.Username, ui.UID, ui.Groups, extra, grant)
	if !ok {
		return v1alpha1.SubjectDetails{}, &ac, nil, fmt.Errorf("you (%s) do not match any subject entry in AccessCatalog %q for grant %q",
			safe(ui.Username), v1alpha1.DefaultAccessCatalogName, safe(grant))
	}
	return v1alpha1.SubjectDetails{Entry: m.Subject.Name, Claims: m.Claims}, &ac, nil, nil
}

// loadAccessProvider reads the AccessProvider for name, returning nil when it
// doesn't exist or can't be read.
func loadAccessProvider(ctx context.Context, c client.Client, name string) *v1alpha1.AccessProvider {
	if name == "" {
		return nil
	}
	var ap v1alpha1.AccessProvider
	if err := c.Get(ctx, types.NamespacedName{Name: name}, &ap); err != nil {
		return nil
	}
	return &ap
}

// grantTargetDisplayName returns the AccessProvider's target displayName for
// grant, capitalized for labels, falling back to "Target".
func grantTargetDisplayName(ctx context.Context, c client.Client, ac *v1alpha1.AccessCatalog, grantName string) string {
	if ac != nil {
		if g, ok := catalog.FindGrant(ac, grantName); ok {
			if ap := loadAccessProvider(ctx, c, g.Provider); ap != nil && ap.Spec.Target.DisplayName != "" {
				return ap.Spec.Target.DisplayName
			}
		}
	}
	return "Target"
}

type requestParams struct {
	Grant    string
	Target   string
	Duration time.Duration
	Reason   string
}

func parseRequestArgs(args []string) (requestParams, error) {
	var p requestParams
	var durStr string

	switch len(args) {
	case 3:
		p.Grant = args[0]
		durStr = args[1]
		p.Reason = args[2]
	case 4:
		p.Grant = args[0]
		p.Target = args[1]
		durStr = args[2]
		p.Reason = args[3]
	default:
		return p, errors.New("expected <grant> [target] <duration> <reason>")
	}

	dur, err := time.ParseDuration(durStr)
	if err != nil {
		return p, fmt.Errorf("invalid duration %q: %w", durStr, err)
	}
	if dur <= 0 {
		return p, fmt.Errorf("duration must be positive, got %s", durStr)
	}
	if strings.TrimSpace(p.Reason) == "" {
		return p, errors.New("reason must not be empty")
	}
	p.Duration = dur
	return p, nil
}

func (a *App) createRequest(ctx context.Context, c client.Client, cfg *rest.Config, p requestParams) (*v1alpha1.AccessRequest, error) {
	ui, err := a.userInfo(ctx, cfg)
	if err != nil {
		return nil, err
	}
	requester, ok := catalog.ParseServiceAccountUsername(ui.Username)
	if !ok {
		return nil, fmt.Errorf("requests must be created by a ServiceAccount, but you are authenticated as %q", ui.Username)
	}
	subject, ac, catalogErr, err := subjectMatch(ctx, c, ui, requester, p.Grant)
	if err != nil {
		return nil, err
	}
	if ac != nil {
		if g, found := catalog.FindGrant(ac, p.Grant); found {
			if ap := loadAccessProvider(ctx, c, g.Provider); ap != nil {
				if ok, _, msg := catalog.GrantAccepted(ap, g, ac); !ok {
					return nil, fmt.Errorf("grant %q is unavailable: %s", safe(p.Grant), safe(msg))
				}
			}
		}
	}
	dur := metav1.Duration{Duration: p.Duration}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: p.Grant + "-",
			Namespace:    a.namespace(),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester:    requester,
			RequesterUID: ui.UID,
			Subject:      subject,
			Grant:        p.Grant,
			Target:       p.Target,
			Duration:     &dur,
			Reason:       p.Reason,
		},
	}
	if err := c.Create(ctx, ar); err != nil {
		if catalogErr != nil {
			return nil, fmt.Errorf("%w (could not read AccessCatalog %q to determine matching subject entry and claims: %w; fell back to username claim only)",
				err, v1alpha1.DefaultAccessCatalogName, catalogErr)
		}
		return nil, err
	}
	return ar, nil
}

func isReadyDecision(ar *v1alpha1.AccessRequest) bool {
	if ar.Status.Phase.IsTerminal() {
		return true
	}
	if ar.Status.Phase != v1alpha1.PhaseGranted {
		return false
	}
	if cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionCredentialPublished); cond != nil && cond.Status != metav1.ConditionTrue {
		return false
	}
	return true
}

func waitForDecision(ctx context.Context, c client.WithWatch, namespace, name string) (*v1alpha1.AccessRequest, error) {
	key := types.NamespacedName{Namespace: namespace, Name: name}

	for {
		var current v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &current); err != nil {
			return nil, err
		}
		if isReadyDecision(&current) {
			return &current, nil
		}

		watcher, err := c.Watch(ctx, &v1alpha1.AccessRequestList{}, &client.ListOptions{
			Namespace: namespace,
			Raw: &metav1.ListOptions{
				FieldSelector:   "metadata.name=" + name,
				ResourceVersion: current.ResourceVersion,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("watch AccessRequest %s: %w", name, err)
		}

		decided, recheck, err := consumeWatch(ctx, watcher, name)
		watcher.Stop()
		if err != nil {
			return nil, err
		}
		if decided != nil {
			return decided, nil
		}
		if !recheck {
			return nil, fmt.Errorf("watch ended unexpectedly for AccessRequest %s", name)
		}
	}
}

func consumeWatch(ctx context.Context, watcher watch.Interface, name string) (*v1alpha1.AccessRequest, bool, error) {
	ch := watcher.ResultChan()
	for {
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case evt, ok := <-ch:
			if !ok {
				return nil, true, nil
			}
			switch evt.Type {
			case watch.Deleted:
				return nil, false, fmt.Errorf("AccessRequest %s was deleted", name)
			case watch.Error:
				return nil, true, nil
			case watch.Added, watch.Modified:
				ar, ok := evt.Object.(*v1alpha1.AccessRequest)
				if !ok {
					continue
				}
				if isReadyDecision(ar) {
					return ar, false, nil
				}
			}
		}
	}
}

func formatResult(ar *v1alpha1.AccessRequest) string {
	switch ar.Status.Phase {
	case v1alpha1.PhaseGranted:
		expires := ""
		if ar.Status.ExpiresAt != nil {
			expires = fmt.Sprintf(", expires %s", ar.Status.ExpiresAt.UTC().Format(time.RFC3339))
		}
		return fmt.Sprintf("granted: %s%s", safe(ar.Status.GrantRef), expires)
	default:
		msg := ""
		if ar.Status.Decision != nil && ar.Status.Decision.By != "" {
			msg = fmt.Sprintf(": %s by %s", strings.ToLower(string(ar.Status.Phase)), safe(ar.Status.Decision.By))
			if ar.Status.Decision.Reason != "" {
				msg += ": " + safe(ar.Status.Decision.Reason)
			}
		} else if cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted); cond != nil && cond.Message != "" {
			msg = ": " + safe(cond.Message)
		}
		return fmt.Sprintf("%s%s", strings.ToLower(safe(string(ar.Status.Phase))), msg)
	}
}

const (
	releaseRetryTimeout   = 60 * time.Second
	releaseRetryBaseDelay = time.Second
	releaseRetryMaxDelay  = 10 * time.Second
	releaseAttemptTimeout = 15 * time.Second
)

func (a *App) releaseRetrySettings() (timeout, delay, attemptTimeout time.Duration) {
	timeout = a.releaseRetryTimeout
	if timeout <= 0 {
		timeout = releaseRetryTimeout
	}
	delay = a.releaseRetryBaseDelay
	if delay <= 0 {
		delay = releaseRetryBaseDelay
	}
	attemptTimeout = a.releaseAttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = releaseAttemptTimeout
	}
	return timeout, delay, attemptTimeout
}

func (a *App) releaseRequest(ctx context.Context, c client.Client, name string, skipIfTerminal bool) (alreadyReleased bool, err error) {
	timeout, delay, attemptTimeout := a.releaseRetrySettings()
	retryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	for {
		if retryCtx.Err() != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if lastErr != nil {
				return false, lastErr
			}
			return false, retryCtx.Err()
		}

		attemptCtx, cancelAttempt := context.WithTimeout(retryCtx, attemptTimeout)
		already, err := a.tryReleaseRequest(attemptCtx, c, name, skipIfTerminal)
		cancelAttempt()
		if err == nil {
			return already, nil
		}
		if !isTransientReleaseError(err) {
			return false, err
		}
		lastErr = err
		if retryCtx.Err() != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, lastErr
		}

		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-retryCtx.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			return false, lastErr
		}
		if delay < releaseRetryMaxDelay {
			delay *= 2
			if delay > releaseRetryMaxDelay {
				delay = releaseRetryMaxDelay
			}
		}
	}
}

func (a *App) tryReleaseRequest(ctx context.Context, c client.Client, name string, skipIfTerminal bool) (alreadyReleased bool, err error) {
	var ar v1alpha1.AccessRequest
	if err := c.Get(ctx, types.NamespacedName{Namespace: a.namespace(), Name: name}, &ar); err != nil {
		return false, err
	}
	if ar.Spec.Released || (skipIfTerminal && ar.Status.Phase.IsTerminal()) {
		return true, nil
	}
	patch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"released":true}}`))
	if err := c.Patch(ctx, &ar, patch); err != nil {
		return false, err
	}
	return false, nil
}

// isTransientReleaseError reports whether releasing a request may succeed on a
// later attempt. NotFound and already-released requests are handled before
// retrying; permanent admission and validation rejections stop immediately.
func isTransientReleaseError(err error) bool {
	if err == nil || apierrors.IsNotFound(err) || errors.Is(err, context.Canceled) {
		return false
	}
	if apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err) || apierrors.IsConflict(err) ||
		apierrors.IsInternalError(err) || apierrors.IsServiceUnavailable(err) ||
		apierrors.IsTooManyRequests(err) || apierrors.IsUnexpectedServerError(err) {
		return true
	}
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		if code := status.Status().Code; code >= 500 && code <= 599 {
			return true
		}
	}
	// A freshly restarted kube-apiserver can reject writes until its
	// ValidatingAdmissionPolicy has loaded the AccessCatalog paramKind.
	if apierrors.IsForbidden(err) &&
		strings.Contains(err.Error(), "failed to configure policy: failed to find resource referenced by paramKind") {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	for _, errno := range []error{
		syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.EPIPE,
		syscall.ETIMEDOUT,
		syscall.EAGAIN,
		syscall.ENETUNREACH,
		syscall.EHOSTUNREACH,
	} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

func releaseWarning(name string, err error) string {
	safeName := safe(name)
	return fmt.Sprintf("jita: warning: failed to release %s: %v; release it manually with: jita release %s", safeName, err, safeName)
}

func (a *App) newRequestCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "request <grant> [target] <duration> <reason>",
		Short: "Create an AccessRequest and wait until it is Granted, Denied, or Expired",
		Args:  cobra.RangeArgs(3, 4),
		RunE: func(cmd *cobra.Command, args []string) error {
			params, err := parseRequestArgs(args)
			if err != nil {
				return err
			}
			c, cfg, err := a.kubeClient()
			if err != nil {
				return err
			}
			ar, err := a.createRequest(cmd.Context(), c, cfg, params)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(a.Stdout, safe(ar.Name))

			decided, err := waitForDecision(cmd.Context(), c, a.namespace(), ar.Name)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(a.Stdout, formatResult(decided))
			if decided.Status.Phase != v1alpha1.PhaseGranted {
				return &ExitError{Code: 1}
			}
			if decided.Status.Credential != nil {
				_, _ = fmt.Fprintln(a.Stdout, formatCredential(decided.Status.Credential))
			}
			return nil
		},
	}
}

func (a *App) newReleaseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "release <name>",
		Short: "End an AccessRequest early by setting spec.released=true",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := a.kubeClient()
			if err != nil {
				return err
			}
			already, err := a.releaseRequest(cmd.Context(), c, args[0], false)
			if err != nil {
				return err
			}
			if already {
				_, _ = fmt.Fprintf(a.Stdout, "%s already released\n", safe(args[0]))
				return nil
			}
			_, _ = fmt.Fprintf(a.Stdout, "released %s\n", safe(args[0]))
			return nil
		},
	}
}

func (a *App) newRunCmd() *cobra.Command {
	var allowCredEnv []string
	cmd := &cobra.Command{
		Use:   "run <grant> [target] <duration> <reason> -- <command...>",
		Short: "Request access, run a command once granted, and always release afterwards",
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash < 0 || dash >= len(args) {
				return errors.New("usage: jita run <grant> [target] <duration> <reason> -- <command...>")
			}
			allowedEnvSet, err := parseAllowedCredentialEnvVars(allowCredEnv)
			if err != nil {
				return err
			}
			params, err := parseRequestArgs(args[:dash])
			if err != nil {
				return err
			}
			command := args[dash:]

			c, cfg, err := a.kubeClient()
			if err != nil {
				return err
			}
			ar, err := a.createRequest(cmd.Context(), c, cfg, params)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.Stderr, "jita: request %s created; waiting for approval...\n", safe(ar.Name))

			shouldRelease := true
			defer func() {
				if !shouldRelease {
					return
				}
				relCtx, stopReleaseSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
				defer stopReleaseSignals()
				if _, relErr := a.releaseRequest(relCtx, c, ar.Name, true); relErr != nil {
					_, _ = fmt.Fprintln(a.Stderr, releaseWarning(ar.Name, relErr))
				}
			}()

			decided, err := waitForDecision(cmd.Context(), c, a.namespace(), ar.Name)
			if err != nil {
				return err
			}
			if decided.Status.Phase != v1alpha1.PhaseGranted {
				shouldRelease = false
				_, _ = fmt.Fprintf(a.Stderr, "jita: %s %s\n", safe(ar.Name), formatResult(decided))
				return &ExitError{Code: 1}
			}

			_, _ = fmt.Fprintf(a.Stderr, "jita: %s %s\n", safe(ar.Name), formatResult(decided))

			var extraEnv map[string]string
			if decided.Status.Credential != nil {
				var cleanup func()
				extraEnv, cleanup, err = materializeCredential(cmd.Context(), c, decided, allowedEnvSet)
				if err != nil {
					return err
				}
				defer cleanup()
			}

			sub := exec.CommandContext(cmd.Context(), command[0], command[1:]...)
			if len(extraEnv) > 0 {
				sub.Env = mergeEnv(os.Environ(), extraEnv)
			}
			sub.Stdin = a.Stdin
			sub.Stdout = a.Stdout
			sub.Stderr = a.Stderr
			// On cancellation, give the command a chance to clean up before
			// it is killed and the grant released.
			sub.Cancel = func() error { return sub.Process.Signal(syscall.SIGTERM) }
			sub.WaitDelay = childWaitDelay

			if err := sub.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					return &ExitError{Code: exitCode(exitErr)}
				}
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&allowCredEnv, "allow-credential-env", nil,
		"Explicitly allow the provider's advertised credential environment variable (for example TALOSCONFIG); by default only JITA_CREDENTIAL_FILE is set")
	return cmd
}

// childWaitDelay is how long jita run waits for the command to exit after
// SIGTERM before killing it.
const childWaitDelay = 10 * time.Second

// exitCode follows the shell convention of 128 plus the signal number for a
// command killed by a signal.
func exitCode(err *exec.ExitError) int {
	if status, ok := err.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return err.ExitCode()
}

func (a *App) newLsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List AccessRequests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := a.kubeClient()
			if err != nil {
				return err
			}
			var list v1alpha1.AccessRequestList
			if err := c.List(cmd.Context(), &list, client.InNamespace(a.namespace())); err != nil {
				return err
			}

			sort.Slice(list.Items, func(i, j int) bool {
				ti := list.Items[i].CreationTimestamp.Time
				tj := list.Items[j].CreationTimestamp.Time
				if !ti.Equal(tj) {
					return ti.After(tj)
				}
				return list.Items[i].Name < list.Items[j].Name
			})

			now := a.now()
			tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tREQUESTER\tGRANT\tTARGET\tDURATION\tPHASE\tAPPROVED BY\tEXPIRES\tAGE")
			for i := range list.Items {
				ar := &list.Items[i]
				target := ar.Spec.Target
				if target == "" {
					target = "-"
				}
				dur := "default"
				if ar.Spec.Duration != nil {
					dur = ar.Spec.Duration.Duration.String()
				}
				phase := string(ar.Status.Phase)
				if phase == "" {
					phase = string(v1alpha1.PhasePending)
				}
				approvedBy := formatApprovedBy(ar.Status.Approvals)
				expires := "-"
				if ar.Status.ExpiresAt != nil {
					rem := ar.Status.ExpiresAt.Sub(now)
					if rem > 0 {
						expires = formatShortDuration(rem)
					} else {
						expires = "expired"
					}
				}
				age := formatShortDuration(now.Sub(ar.CreationTimestamp.Time))
				requester := ar.Spec.Requester.Namespace + "/" + ar.Spec.Requester.Name
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					safe(ar.Name), safe(requester), safe(ar.Spec.Grant), safe(target), dur, safe(phase), safe(approvedBy), expires, age)
			}
			return tw.Flush()
		},
	}
}

func formatApprovedBy(approvals []v1alpha1.Approval) string {
	if len(approvals) == 0 {
		return "-"
	}
	names := make([]string, len(approvals))
	for i, ap := range approvals {
		names[i] = ap.By
	}
	return strings.Join(names, ",")
}

func (a *App) newGrantsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "grants",
		Short: "List catalog grants and whether each provider accepts them",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := a.kubeClient()
			if err != nil {
				return err
			}
			var ac v1alpha1.AccessCatalog
			if err := c.Get(cmd.Context(), types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
				return err
			}
			providers := map[string]*v1alpha1.AccessProvider{}
			var apList v1alpha1.AccessProviderList
			if err := c.List(cmd.Context(), &apList); err == nil {
				for i := range apList.Items {
					providers[apList.Items[i].Name] = &apList.Items[i]
				}
			}

			tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tPROVIDER\tTARGET\tDEFAULT\tMAX\tSTATUS")
			for _, g := range ac.Spec.Grants {
				ap := providers[g.Provider]
				if ap == nil {
					ap = loadAccessProvider(cmd.Context(), c, g.Provider)
				}
				targetDesc := "-"
				if mode, ok := catalog.EffectiveTargetMode(g, ap, &ac); ok {
					if mode == v1alpha1.TargetRequired {
						targetDesc = catalog.TargetDisplayName(ap)
					} else {
						targetDesc = "none"
					}
				}
				status := "available"
				if ok, _, msg := catalog.GrantAccepted(ap, g, &ac); !ok {
					status = "unavailable (" + msg + ")"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
					safe(g.Name), safe(g.Provider), safe(targetDesc),
					g.DefaultDuration.Duration.String(), g.MaxDuration.Duration.String(), safe(status))
			}
			return tw.Flush()
		},
	}
}

func (a *App) newApproveCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "approve <name>",
		Short: "Show a pending AccessRequest and approve it after confirmation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, cfg, err := a.kubeClient()
			if err != nil {
				return err
			}
			ui, err := a.userInfo(cmd.Context(), cfg)
			if err != nil {
				return err
			}

			var ar v1alpha1.AccessRequest
			if err := c.Get(cmd.Context(), types.NamespacedName{Namespace: a.namespace(), Name: args[0]}, &ar); err != nil {
				return err
			}
			if ar.Spec.Released {
				return fmt.Errorf("request %s was already released by the requester", safe(ar.Name))
			}
			if ar.Status.Phase != "" && ar.Status.Phase != v1alpha1.PhasePending {
				return fmt.Errorf("request %s is in phase %s and cannot be approved", safe(ar.Name), safe(string(ar.Status.Phase)))
			}
			if ar.Status.IsBreakGlass() {
				return fmt.Errorf("BREAK-GLASS request %s requires fresh sign-in and confirmation through jita-web", safe(ar.Name))
			}
			if ar.Status.Plan != nil {
				return fmt.Errorf("request %s requires evidence confirmation through jita-web", safe(ar.Name))
			}

			approvedBy := catalog.ApprovedBy(catalog.KubernetesSource, ui.Username)
			for _, existing := range ar.Status.Approvals {
				if existing.By == approvedBy {
					return fmt.Errorf("request %s is already approved by %s", safe(ar.Name), safe(approvedBy))
				}
			}

			entry, claims, ac, catalogErr, err := approverMatch(cmd.Context(), c, ui, ar.Spec.Grant, ar.Spec.Subject.Entry)
			if err != nil {
				return err
			}

			targetLabel := grantTargetDisplayName(cmd.Context(), c, ac, ar.Spec.Grant)
			if ac != nil {
				if g, found := catalog.FindGrant(ac, ar.Spec.Grant); found {
					if talos.RequiresEvidenceApproval(g) {
						return fmt.Errorf("request %s requires evidence confirmation through jita-web", safe(ar.Name))
					}
					if ap := loadAccessProvider(cmd.Context(), c, g.Provider); ap != nil {
						if ok, _, msg := catalog.GrantAccepted(ap, g, ac); !ok {
							return fmt.Errorf("grant %q is unavailable: %s", safe(ar.Spec.Grant), safe(msg))
						}
					}
				}
			}

			// The request name is chosen by the requester, so show what the
			// approval actually grants.
			a.describeRequest(&ar, targetLabel)
			if !yes {
				ok, err := a.confirm("Approve this request?")
				if err != nil {
					return err
				}
				if !ok {
					return &ExitError{Code: 1, Err: errors.New("not approved")}
				}
			}

			now := metav1.NewTime(a.now().UTC().Truncate(time.Second))
			ar.Status.Approvals = append(ar.Status.Approvals, v1alpha1.Approval{
				By:         approvedBy,
				RecordedBy: ui.Username,
				At:         now,
				Entry:      entry,
				Claims:     claims,
			})
			if err := c.Status().Update(cmd.Context(), &ar); err != nil {
				if catalogErr != nil {
					return fmt.Errorf("%w (could not read AccessCatalog %q to determine matching entry and claims: %w; fell back to username claim only)",
						err, v1alpha1.DefaultAccessCatalogName, catalogErr)
				}
				return err
			}
			_, _ = fmt.Fprintf(a.Stdout, "approved %s as %s\n", safe(ar.Name), safe(approvedBy))
			return nil
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Approve without asking for confirmation")
	return cmd
}

// describeRequest prints what approving ar would grant.
func (a *App) describeRequest(ar *v1alpha1.AccessRequest, targetLabel string) {
	if targetLabel == "" {
		targetLabel = "Target"
	}
	target := ar.Spec.Target
	if target == "" {
		target = "(none)"
	}
	dur := "the grant's default"
	if ar.Spec.Duration != nil {
		dur = ar.Spec.Duration.Duration.String()
	}
	tw := tabwriter.NewWriter(a.Stderr, 0, 0, 1, ' ', 0)
	for _, row := range [][2]string{
		{"Request:", safe(ar.Name)},
		{"Requester:", safe(ar.Spec.Requester.Namespace + "/" + ar.Spec.Requester.Name)},
		{"Grant:", safe(ar.Spec.Grant)},
		{safe(targetLabel) + ":", safe(target)},
		{"Duration:", dur},
		{"Reason:", safe(ar.Spec.Reason)},
		{"Age:", formatShortDuration(a.now().Sub(ar.CreationTimestamp.Time))},
	} {
		_, _ = fmt.Fprintf(tw, "%s\t%s\n", row[0], row[1])
	}
	_ = tw.Flush()
}

// confirm asks a yes/no question on Stderr and reads the answer from Stdin.
func (a *App) confirm(question string) (bool, error) {
	_, _ = fmt.Fprintf(a.Stderr, "%s [y/N] ", question)
	if a.Stdin == nil {
		return false, nil
	}
	line, err := bufio.NewReader(a.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// safe returns s unchanged if it's printable, and quoted with escapes
// otherwise, so values from the API server can't inject terminal control
// sequences or fake table rows.
func safe(s string) string {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

func (a *App) newDenyCmd() *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "deny <name>",
		Short: "Deny a pending AccessRequest",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, cfg, err := a.kubeClient()
			if err != nil {
				return err
			}
			ui, err := a.userInfo(cmd.Context(), cfg)
			if err != nil {
				return err
			}

			var ar v1alpha1.AccessRequest
			if err := c.Get(cmd.Context(), types.NamespacedName{Namespace: a.namespace(), Name: args[0]}, &ar); err != nil {
				return err
			}
			switch ar.Status.Phase {
			case "", v1alpha1.PhasePending:
			case v1alpha1.PhaseApproved, v1alpha1.PhaseGranted:
				return fmt.Errorf("request %s is already %s; use revoke instead", safe(ar.Name), safe(string(ar.Status.Phase)))
			default:
				return fmt.Errorf("request %s is already in terminal phase %s", safe(ar.Name), safe(string(ar.Status.Phase)))
			}

			entry, _, _, catalogErr, err := approverMatch(cmd.Context(), c, ui, ar.Spec.Grant, ar.Spec.Subject.Entry)
			if err != nil {
				return err
			}

			now := metav1.NewTime(a.now().UTC())
			ar.Status.Phase = v1alpha1.PhaseDenied
			ar.Status.Decision = &v1alpha1.Decision{
				By:     catalog.ApprovedBy(catalog.KubernetesSource, ui.Username),
				At:     now,
				Entry:  entry,
				Reason: strings.TrimSpace(reason),
			}
			if err := c.Status().Update(cmd.Context(), &ar); err != nil {
				if catalogErr != nil {
					return fmt.Errorf("%w (could not read AccessCatalog %q to determine matching entry: %w)",
						err, v1alpha1.DefaultAccessCatalogName, catalogErr)
				}
				return err
			}
			_, _ = fmt.Fprintf(a.Stdout, "denied %s\n", safe(ar.Name))
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "Optional reason for denying the request")
	return cmd
}

func (a *App) newRevokeCmd() *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "revoke <name>",
		Short: "Revoke an Approved or Granted AccessRequest",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, cfg, err := a.kubeClient()
			if err != nil {
				return err
			}
			ui, err := a.userInfo(cmd.Context(), cfg)
			if err != nil {
				return err
			}

			var ar v1alpha1.AccessRequest
			if err := c.Get(cmd.Context(), types.NamespacedName{Namespace: a.namespace(), Name: args[0]}, &ar); err != nil {
				return err
			}
			if ar.Status.Phase == v1alpha1.PhaseRevoked {
				_, _ = fmt.Fprintf(a.Stdout, "%s already revoked\n", safe(ar.Name))
				return nil
			}
			switch ar.Status.Phase {
			case v1alpha1.PhaseApproved, v1alpha1.PhaseGranted:
			case "", v1alpha1.PhasePending:
				return fmt.Errorf("request %s is %s; use deny instead", safe(ar.Name), safe(string(phaseOrPending(ar.Status.Phase))))
			default:
				return fmt.Errorf("request %s is already in terminal phase %s", safe(ar.Name), safe(string(ar.Status.Phase)))
			}

			entry, _, _, catalogErr, err := approverMatch(cmd.Context(), c, ui, ar.Spec.Grant, ar.Spec.Subject.Entry)
			if err != nil {
				return err
			}

			now := metav1.NewTime(a.now().UTC())
			ar.Status.Phase = v1alpha1.PhaseRevoked
			ar.Status.Decision = &v1alpha1.Decision{
				By:     catalog.ApprovedBy(catalog.KubernetesSource, ui.Username),
				At:     now,
				Entry:  entry,
				Reason: strings.TrimSpace(reason),
			}
			if err := c.Status().Update(cmd.Context(), &ar); err != nil {
				if catalogErr != nil {
					return fmt.Errorf("%w (could not read AccessCatalog %q to determine matching entry: %w)",
						err, v1alpha1.DefaultAccessCatalogName, catalogErr)
				}
				return err
			}
			_, _ = fmt.Fprintf(a.Stdout, "revoked %s\n", safe(ar.Name))
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "Optional reason for revoking the request")
	return cmd
}

func phaseOrPending(p v1alpha1.Phase) v1alpha1.Phase {
	if p == "" {
		return v1alpha1.PhasePending
	}
	return p
}

func formatShortDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

//nolint:gosec // environment variable name, not a secret value
const credentialFileEnvVar = "JITA_CREDENTIAL_FILE"

var blockedCredentialEnvPrefixes = []string{
	"LD_",
	"DYLD_",
	"BASH_FUNC_",
}

var blockedCredentialEnvVars = map[string]struct{}{
	credentialFileEnvVar: {},
	"PATH":               {},
	"HOME":               {},
	"SHELL":              {},
	"USER":               {},
	"LOGNAME":            {},
	"IFS":                {},
	"ENV":                {},
	"BASH_ENV":           {},
	"TMPDIR":             {},
	"TEMP":               {},
	"TMP":                {},
	"PWD":                {},
	"OLDPWD":             {},
	"GOCACHE":            {},
	"GOPATH":             {},
	"GOFLAGS":            {},
	"GOROOT":             {},
	"PYTHONPATH":         {},
	"PYTHONSTARTUP":      {},
	"PERL5LIB":           {},
	"PERL5OPT":           {},
	"RUBYLIB":            {},
	"RUBYOPT":            {},
	"NODE_OPTIONS":       {},
	"NODE_PATH":          {},
	"JAVA_TOOL_OPTIONS":  {},
	"CLASSPATH":          {},
	"GIT_SSH":            {},
	"GIT_SSH_COMMAND":    {},
	"GIT_EXEC_PATH":      {},
	"SSH_AUTH_SOCK":      {},
	"HTTP_PROXY":         {},
	"HTTPS_PROXY":        {},
	"ALL_PROXY":          {},
	"NO_PROXY":           {},
	"SSL_CERT_FILE":      {},
	"SSL_CERT_DIR":       {},
}

func formatCredential(cred *v1alpha1.CredentialRef) string {
	out := fmt.Sprintf("credential: secret/%s/%s key=%s",
		safe(cred.SecretRef.Namespace), safe(cred.SecretRef.Name), safe(cred.Key))
	if cred.EnvVar != "" {
		out += " env=" + safe(cred.EnvVar)
	}
	return out
}

func validateCredentialKey(key string) error {
	if key == "" || key == "." || key == ".." {
		return fmt.Errorf("invalid credential key %q", key)
	}
	for i := range len(key) {
		c := key[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("invalid credential key %q", key)
	}
	return nil
}

func validateCredentialEnvVar(name string) error {
	if name == "" {
		return nil
	}
	for i := range len(name) {
		c := name[i]
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isUpper {
			return fmt.Errorf("invalid credential envVar %q", name)
		}
		if !isUpper && !isDigit && c != '_' {
			return fmt.Errorf("invalid credential envVar %q", name)
		}
	}
	for _, prefix := range blockedCredentialEnvPrefixes {
		if strings.HasPrefix(name, prefix) {
			return fmt.Errorf("credential envVar %q is not allowed", name)
		}
	}
	if _, blocked := blockedCredentialEnvVars[name]; blocked {
		return fmt.Errorf("credential envVar %q is not allowed", name)
	}
	return nil
}

func parseAllowedCredentialEnvVars(names []string) (map[string]struct{}, error) {
	if len(names) == 0 {
		return nil, nil
	}
	out := make(map[string]struct{}, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if err := validateCredentialEnvVar(name); err != nil {
			return nil, fmt.Errorf("--allow-credential-env: %w", err)
		}
		out[name] = struct{}{}
	}
	return out, nil
}

func materializeCredential(ctx context.Context, c client.Client, ar *v1alpha1.AccessRequest, allowedEnvVars map[string]struct{}) (map[string]string, func(), error) {
	cred := ar.Status.Credential
	if cred == nil {
		return nil, func() {}, nil
	}
	if cred.SecretRef.Namespace == "" || cred.SecretRef.Name == "" {
		return nil, nil, errors.New("status.credential.secretRef is incomplete")
	}
	if cred.SecretRef.Namespace != ar.Spec.Requester.Namespace {
		return nil, nil, fmt.Errorf("credential Secret namespace %q does not match requester namespace %q",
			cred.SecretRef.Namespace, ar.Spec.Requester.Namespace)
	}
	if err := validateCredentialKey(cred.Key); err != nil {
		return nil, nil, err
	}
	if err := validateCredentialEnvVar(cred.EnvVar); err != nil {
		return nil, nil, err
	}

	if ar.Spec.Released {
		return nil, nil, fmt.Errorf("AccessRequest %s has been released", ar.Name)
	}
	if ar.Status.ExpiresAt != nil && !time.Now().Before(ar.Status.ExpiresAt.Time) {
		return nil, nil, fmt.Errorf("AccessRequest %s has expired", ar.Name)
	}

	verifiedAR := ar
	twoPhase := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionCredentialPublished) != nil
	if twoPhase {
		var err error
		verifiedAR, err = waitForPublishedRequest(ctx, c, ar)
		if err != nil {
			return nil, nil, err
		}
		cred = verifiedAR.Status.Credential
	}

	var sec corev1.Secret
	secKey := types.NamespacedName{
		Namespace: cred.SecretRef.Namespace,
		Name:      cred.SecretRef.Name,
	}
	if err := fetchCredentialSecret(ctx, c, verifiedAR, secKey, &sec); err != nil {
		return nil, nil, fmt.Errorf("read credential Secret %s/%s: %w",
			cred.SecretRef.Namespace, cred.SecretRef.Name, err)
	}
	if err := credential.MatchesRequestMetadata(&sec, verifiedAR, verifiedAR.Status.Provider); err != nil {
		return nil, nil, fmt.Errorf("credential Secret %s/%s failed verification for AccessRequest %s: %w",
			cred.SecretRef.Namespace, cred.SecretRef.Name, verifiedAR.Name, err)
	}
	if twoPhase {
		if _, err := verifyPublishedRequestOnce(ctx, c, verifiedAR); err != nil {
			return nil, nil, err
		}
	}
	payload, ok := sec.Data[cred.Key]
	if !ok {
		return nil, nil, fmt.Errorf("credential Secret %s/%s is missing key %q",
			cred.SecretRef.Namespace, cred.SecretRef.Name, cred.Key)
	}

	dir, err := os.MkdirTemp("", "jita-cred-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create credential temp directory: %w", err)
	}

	credFile, err := writeCredentialFile(dir, cred.Key, payload)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, err
	}

	path := filepath.Join(dir, cred.Key)
	env := map[string]string{
		credentialFileEnvVar: path,
	}
	if cred.EnvVar != "" {
		if _, allowed := allowedEnvVars[cred.EnvVar]; allowed {
			env[cred.EnvVar] = path
		}
	}

	payloadLen := len(payload)
	cleanup := func() {
		wipeAndRemoveCredentialDir(dir, credFile, payloadLen)
	}
	return env, cleanup, nil
}

func checkLivePublishedRequest(expected, live *v1alpha1.AccessRequest) (ready bool, err error) {
	if live.UID != expected.UID || !live.DeletionTimestamp.IsZero() {
		return false, fmt.Errorf("AccessRequest %s was deleted or replaced", expected.Name)
	}
	if live.Spec.Released {
		return false, fmt.Errorf("AccessRequest %s has been released", expected.Name)
	}
	if live.Status.Phase != v1alpha1.PhaseGranted {
		return false, fmt.Errorf("AccessRequest %s is no longer granted (phase %s)", expected.Name, live.Status.Phase)
	}
	if live.Status.ExpiresAt == nil || !time.Now().Before(live.Status.ExpiresAt.Time) {
		return false, fmt.Errorf("AccessRequest %s has expired", expected.Name)
	}
	if live.Status.Credential == nil || expected.Status.Credential == nil || *live.Status.Credential != *expected.Status.Credential {
		return false, fmt.Errorf("AccessRequest %s credential reference changed", expected.Name)
	}
	cond := meta.FindStatusCondition(live.Status.Conditions, v1alpha1.ConditionCredentialPublished)
	if cond == nil || cond.Status != metav1.ConditionTrue {
		return false, nil
	}
	if cond.ObservedGeneration != 0 && cond.ObservedGeneration != live.Generation {
		return false, nil
	}
	return true, nil
}

func verifyPublishedRequestOnce(ctx context.Context, c client.Client, ar *v1alpha1.AccessRequest) (*v1alpha1.AccessRequest, error) {
	if ar.Namespace == "" || ar.Name == "" {
		return nil, errors.New("AccessRequest namespace and name are required for live publication verification")
	}
	var live v1alpha1.AccessRequest
	if err := c.Get(ctx, types.NamespacedName{Namespace: ar.Namespace, Name: ar.Name}, &live); err != nil {
		return nil, fmt.Errorf("verify live AccessRequest %s: %w", ar.Name, err)
	}
	ready, err := checkLivePublishedRequest(ar, &live)
	if err != nil {
		return nil, err
	}
	if !ready {
		return nil, fmt.Errorf("credential for AccessRequest %s is not published and verified", ar.Name)
	}
	return &live, nil
}

// waitForPublishedRequest waits until a two-phase AccessRequest reports live
// CredentialPublished=True on the same unreleased, unexpired Granted request
// before allowing the CLI to read or materialize the Secret.
func waitForPublishedRequest(ctx context.Context, c client.Client, ar *v1alpha1.AccessRequest) (*v1alpha1.AccessRequest, error) {
	if ar.Namespace == "" || ar.Name == "" {
		return nil, errors.New("AccessRequest namespace and name are required for live publication verification")
	}
	const (
		maxWait = 5 * time.Second
		poll    = 50 * time.Millisecond
	)
	key := types.NamespacedName{Namespace: ar.Namespace, Name: ar.Name}
	deadline := time.Now().Add(maxWait)
	for {
		var live v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &live); err != nil {
			return nil, fmt.Errorf("verify live AccessRequest %s: %w", ar.Name, err)
		}
		ready, err := checkLivePublishedRequest(ar, &live)
		if err != nil {
			return nil, err
		}
		if ready {
			return &live, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("credential for AccessRequest %s was not published and verified before deadline", ar.Name)
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// fetchCredentialSecret reads the delivered Secret, briefly retrying Forbidden
// responses while RBAC propagation completes on an already verified grant.
func fetchCredentialSecret(ctx context.Context, c client.Client, ar *v1alpha1.AccessRequest, secKey types.NamespacedName, out *corev1.Secret) error {
	const (
		maxWait = 5 * time.Second
		poll    = 50 * time.Millisecond
	)
	twoPhase := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionCredentialPublished) != nil
	deadline := time.Now().Add(maxWait)
	for {
		err := c.Get(ctx, secKey, out)
		if err == nil || !apierrors.IsForbidden(err) {
			return err
		}
		if ar.Namespace != "" && ar.Name != "" {
			var cur v1alpha1.AccessRequest
			if getErr := c.Get(ctx, types.NamespacedName{Namespace: ar.Namespace, Name: ar.Name}, &cur); getErr == nil {
				if twoPhase {
					if _, checkErr := checkLivePublishedRequest(ar, &cur); checkErr != nil {
						return checkErr
					}
				} else if cur.Status.Phase != v1alpha1.PhaseGranted {
					return err
				}
			}
		}
		if time.Now().After(deadline) {
			return err
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func writeCredentialFile(dir, name string, payload []byte) (*os.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open credential temp directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	// Keep the original O_EXCL file handle open (O_CLOEXEC by default in Go so
	// child processes never inherit it) so cleanup wipes the original inode
	// without ever reopening a child-controlled path.
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create credential file: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write credential file: %w", err)
	}
	return f, nil
}

func wipeAndRemoveCredentialDir(dir string, f *os.File, payloadLen int) {
	if f != nil {
		if payloadLen > 0 {
			zeros := make([]byte, payloadLen)
			_, _ = f.WriteAt(zeros, 0)
		}
		_ = f.Truncate(0)
		_ = f.Close()
	}
	_ = os.RemoveAll(dir)
}

func mergeEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, replace := overrides[k]; replace {
				continue
			}
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}
