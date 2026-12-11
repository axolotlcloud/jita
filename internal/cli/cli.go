// Package cli implements the jita command-line interface for requesters and
// approvers.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/spf13/cobra"
	authenticationv1 "k8s.io/api/authentication/v1"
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
	c, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, nil, fmt.Errorf("create kubernetes client: %w", err)
	}
	return c, cfg, nil
}

func (a *App) whoami(ctx context.Context, cfg *rest.Config) (string, error) {
	ui, err := a.userInfo(ctx, cfg)
	if err != nil {
		return "", err
	}
	return ui.Username, nil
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
// approver entry name and claim records for ui on grant. If the catalog can't
// be read, it falls back to username alone and returns the read error so a
// policy rejection can be explained.
func approverMatch(ctx context.Context, c client.Client, ui authenticationv1.UserInfo, grant string) (entry string, claims map[string]v1alpha1.ClaimRecord, catalogErr error, err error) {
	var ac v1alpha1.AccessCatalog
	if readErr := c.Get(ctx, types.NamespacedName{Name: v1alpha1.DefaultAccessCatalogName}, &ac); readErr != nil {
		fallbackEntry := ""
		if catalog.ValidEntryName(ui.Username) {
			fallbackEntry = ui.Username
		}
		return fallbackEntry, map[string]v1alpha1.ClaimRecord{"username": {Matched: ui.Username}}, readErr, nil
	}
	extra := make(map[string][]string, len(ui.Extra))
	for k, v := range ui.Extra {
		extra[k] = []string(v)
	}
	m, ok := catalog.MatchKubernetesApprover(&ac, ui.Username, ui.UID, ui.Groups, extra, grant)
	if !ok {
		return "", nil, nil, fmt.Errorf("you (%s) do not match any kubernetes approver entry in AccessCatalog %q for grant %q",
			safe(ui.Username), v1alpha1.DefaultAccessCatalogName, safe(grant))
	}
	return m.Approver.Name, m.Claims, nil, nil
}

// requester returns the ServiceAccount the CLI is authenticated as, which the
// admission policy requires in spec.requester.
func (a *App) requester(ctx context.Context, cfg *rest.Config) (v1alpha1.ServiceAccountReference, error) {
	username, err := a.whoami(ctx, cfg)
	if err != nil {
		return v1alpha1.ServiceAccountReference{}, err
	}
	ref, ok := catalog.ParseServiceAccountUsername(username)
	if !ok {
		return v1alpha1.ServiceAccountReference{}, fmt.Errorf("requests must be created by a ServiceAccount, but you are authenticated as %q", username)
	}
	return ref, nil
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
	requester, err := a.requester(ctx, cfg)
	if err != nil {
		return nil, err
	}
	dur := metav1.Duration{Duration: p.Duration}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: p.Grant + "-",
			Namespace:    a.namespace(),
		},
		Spec: v1alpha1.AccessRequestSpec{
			Requester: requester,
			Grant:     p.Grant,
			Target:    p.Target,
			Duration:  &dur,
			Reason:    p.Reason,
		},
	}
	if err := c.Create(ctx, ar); err != nil {
		return nil, err
	}
	return ar, nil
}

func waitForDecision(ctx context.Context, c client.WithWatch, namespace, name string) (*v1alpha1.AccessRequest, error) {
	key := types.NamespacedName{Namespace: namespace, Name: name}

	for {
		var current v1alpha1.AccessRequest
		if err := c.Get(ctx, key, &current); err != nil {
			return nil, err
		}
		if current.Status.Phase == v1alpha1.PhaseGranted || current.Status.Phase.IsTerminal() {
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
				if ar.Status.Phase == v1alpha1.PhaseGranted || ar.Status.Phase.IsTerminal() {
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
		if ar.Status.DecidedBy != "" {
			msg = fmt.Sprintf(": %s by %s", strings.ToLower(string(ar.Status.Phase)), safe(ar.Status.DecidedBy))
			if ar.Status.DecisionReason != "" {
				msg += ": " + safe(ar.Status.DecisionReason)
			}
		} else if cond := meta.FindStatusCondition(ar.Status.Conditions, v1alpha1.ConditionGranted); cond != nil && cond.Message != "" {
			msg = ": " + safe(cond.Message)
		}
		return fmt.Sprintf("%s%s", strings.ToLower(safe(string(ar.Status.Phase))), msg)
	}
}

func (a *App) releaseRequest(ctx context.Context, c client.Client, name string, skipIfTerminal bool) (alreadyReleased bool, err error) {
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
	return &cobra.Command{
		Use:   "run <grant> [target] <duration> <reason> -- <command...>",
		Short: "Request access, run a command once granted, and always release afterwards",
		RunE: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if dash < 0 || dash >= len(args) {
				return errors.New("usage: jita run <grant> [target] <duration> <reason> -- <command...>")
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
				relCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if _, relErr := a.releaseRequest(relCtx, c, ar.Name, true); relErr != nil {
					_, _ = fmt.Fprintf(a.Stderr, "jita: warning: failed to release %s: %v\n", safe(ar.Name), relErr)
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

			sub := exec.CommandContext(cmd.Context(), command[0], command[1:]...)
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
				approvedBy := ar.Status.ApprovedBy
				if approvedBy == "" {
					approvedBy = "-"
				}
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

			entry, claims, catalogErr, err := approverMatch(cmd.Context(), c, ui, ar.Spec.Grant)
			if err != nil {
				return err
			}

			// The request name is chosen by the requester, so show what the
			// approval actually grants.
			a.describeRequest(&ar)
			if !yes {
				ok, err := a.confirm("Approve this request?")
				if err != nil {
					return err
				}
				if !ok {
					return &ExitError{Code: 1, Err: errors.New("not approved")}
				}
			}

			now := metav1.NewTime(a.now().UTC())
			approvedBy := catalog.ApprovedBy(catalog.KubernetesSource, ui.Username)
			ar.Status.Phase = v1alpha1.PhaseApproved
			ar.Status.ApprovedBy = approvedBy
			ar.Status.ApprovedAt = &now
			ar.Status.Approver = &v1alpha1.ApproverDetails{Entry: entry, Claims: claims}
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
func (a *App) describeRequest(ar *v1alpha1.AccessRequest) {
	target := ar.Spec.Target
	if target == "" {
		target = "(none, cluster-wide)"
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
		{"Target:", safe(target)},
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

			entry, _, catalogErr, err := approverMatch(cmd.Context(), c, ui, ar.Spec.Grant)
			if err != nil {
				return err
			}

			now := metav1.NewTime(a.now().UTC())
			ar.Status.Phase = v1alpha1.PhaseDenied
			ar.Status.DecidedBy = catalog.ApprovedBy(catalog.KubernetesSource, ui.Username)
			ar.Status.DecidedAt = &now
			ar.Status.DecisionReason = strings.TrimSpace(reason)
			ar.Status.DecisionEntry = entry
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

			entry, _, catalogErr, err := approverMatch(cmd.Context(), c, ui, ar.Spec.Grant)
			if err != nil {
				return err
			}

			now := metav1.NewTime(a.now().UTC())
			ar.Status.Phase = v1alpha1.PhaseRevoked
			ar.Status.DecidedBy = catalog.ApprovedBy(catalog.KubernetesSource, ui.Username)
			ar.Status.DecidedAt = &now
			ar.Status.DecisionReason = strings.TrimSpace(reason)
			ar.Status.DecisionEntry = entry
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
