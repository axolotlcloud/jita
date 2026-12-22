package cephactuator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// Token claims the API server puts in a TokenReview's user extras for a
// token bound to a Pod.
const (
	extraPodName = "authentication.kubernetes.io/pod-name"
	extraPodUID  = "authentication.kubernetes.io/pod-uid"
)

// CallerPolicy names the one workload allowed to read status: Pods of one
// Deployment, pinned by UID, running as one ServiceAccount.
type CallerPolicy struct {
	// Audience is the token audience; TokenReview is sent with exactly it.
	Audience       string
	Namespace      string
	ServiceAccount string
	Deployment     string
	DeploymentUID  types.UID
}

// Validate checks the policy is complete.
func (p CallerPolicy) Validate() error {
	switch {
	case p.Audience == "":
		return errors.New("caller audience is empty")
	case p.Namespace == "", p.ServiceAccount == "", p.Deployment == "":
		return errors.New("caller namespace, ServiceAccount, and Deployment are required")
	case !uuidRE.MatchString(string(p.DeploymentUID)) || p.DeploymentUID == zeroUUID:
		return errors.New("caller Deployment UID is not a lowercase, non-zero UUID")
	}
	return nil
}

func (p CallerPolicy) username() string {
	return "system:serviceaccount:" + p.Namespace + ":" + p.ServiceAccount
}

// Caller is an authenticated provider Pod.
type Caller struct {
	PodName string
	PodUID  types.UID
}

// errUnauthenticated means the token itself was not accepted (401);
// errForbidden means a valid token named the wrong workload (403).
var (
	errUnauthenticated = errors.New("unauthenticated")
	errForbidden       = errors.New("forbidden")
)

// Authenticator applies the read rule: a TokenReview with exactly the
// actuator audience, the provider ServiceAccount by name and live UID, and a
// live, Running provider Pod whose controller chain is ReplicaSet to the
// pinned Deployment. It consults no Lease or claim, and caches nothing.
type Authenticator struct {
	Kube   kubernetes.Interface
	Policy CallerPolicy
}

// Authenticate returns the caller or an error wrapping errUnauthenticated or
// errForbidden. Any API error is a refusal.
func (a *Authenticator) Authenticate(ctx context.Context, token string) (*Caller, error) {
	p := a.Policy
	tr, err := a.Kube.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: []string{p.Audience}},
	}, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: token review: %w", errUnauthenticated, err)
	}
	s := tr.Status
	switch {
	case s.Error != "":
		return nil, fmt.Errorf("%w: token review error", errUnauthenticated)
	case !s.Authenticated:
		return nil, fmt.Errorf("%w: token not authenticated", errUnauthenticated)
	case len(s.Audiences) != 1 || s.Audiences[0] != p.Audience:
		return nil, fmt.Errorf("%w: token audiences %q, want exactly %q", errUnauthenticated, s.Audiences, p.Audience)
	}
	// TokenReview returns the intersection of the token's audiences and the
	// requested one, so a token minted for several audiences would pass the
	// check above. Only a token minted for this audience alone is accepted.
	if aud, err := jwtAudiences(token); err != nil || len(aud) != 1 || aud[0] != p.Audience {
		return nil, fmt.Errorf("%w: token audiences %q, want only %q", errForbidden, aud, p.Audience)
	}
	if s.User.Username != p.username() {
		return nil, fmt.Errorf("%w: user %q is not %s", errForbidden, s.User.Username, p.username())
	}
	podName, err := singleExtra(s.User.Extra, extraPodName)
	if err != nil {
		return nil, err
	}
	podUID, err := singleExtra(s.User.Extra, extraPodUID)
	if err != nil {
		return nil, err
	}

	sa, err := a.Kube.CoreV1().ServiceAccounts(p.Namespace).Get(ctx, p.ServiceAccount, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: get ServiceAccount: %w", errForbidden, err)
	}
	// TokenReview carries the ServiceAccount UID in status.user.uid.
	if s.User.UID == "" || s.User.UID != string(sa.UID) || sa.DeletionTimestamp != nil {
		return nil, fmt.Errorf("%w: token is for ServiceAccount UID %q, the live one is %q", errForbidden, s.User.UID, sa.UID)
	}

	pod, err := a.Kube.CoreV1().Pods(p.Namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: get Pod %s: %w", errForbidden, podName, err)
	}
	if err := checkPod(pod, types.UID(podUID), p.ServiceAccount); err != nil {
		return nil, fmt.Errorf("%w: Pod %s: %w", errForbidden, podName, err)
	}
	rsRef := metav1.GetControllerOfNoCopy(pod)
	if rsRef == nil || rsRef.APIVersion != "apps/v1" || rsRef.Kind != "ReplicaSet" {
		return nil, fmt.Errorf("%w: Pod %s is not controlled by a ReplicaSet", errForbidden, podName)
	}
	rs, err := a.Kube.AppsV1().ReplicaSets(p.Namespace).Get(ctx, rsRef.Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: get ReplicaSet %s: %w", errForbidden, rsRef.Name, err)
	}
	if err := checkReplicaSet(rs, rsRef.UID, p); err != nil {
		return nil, fmt.Errorf("%w: ReplicaSet %s: %w", errForbidden, rs.Name, err)
	}
	dep, err := a.Kube.AppsV1().Deployments(p.Namespace).Get(ctx, p.Deployment, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("%w: get Deployment %s: %w", errForbidden, p.Deployment, err)
	}
	if dep.UID != p.DeploymentUID || dep.DeletionTimestamp != nil {
		return nil, fmt.Errorf("%w: Deployment %s is UID %s (deleting: %t), not the pinned %s", errForbidden, dep.Name, dep.UID, dep.DeletionTimestamp != nil, p.DeploymentUID)
	}
	return &Caller{PodName: pod.Name, PodUID: pod.UID}, nil
}

// jwtAudiences reads the aud claim of a token the API server has already
// authenticated. It does not verify anything itself.
func jwtAudiences(token string) ([]string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims struct {
		Aud json.RawMessage `json:"aud"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	var one string
	if err := json.Unmarshal(claims.Aud, &one); err == nil {
		return []string{one}, nil
	}
	var many []string
	if err := json.Unmarshal(claims.Aud, &many); err != nil {
		return nil, errors.New("no aud claim")
	}
	return many, nil
}

func singleExtra(extra map[string]authenticationv1.ExtraValue, key string) (string, error) {
	v := extra[key]
	if len(v) != 1 || v[0] == "" {
		return "", fmt.Errorf("%w: token is not bound to a Pod (%s has %d values)", errForbidden, key, len(v))
	}
	return v[0], nil
}

func checkPod(pod *corev1.Pod, uid types.UID, sa string) error {
	switch {
	case pod.UID != uid:
		return fmt.Errorf("UID %s, but the token is bound to %s", pod.UID, uid)
	case pod.DeletionTimestamp != nil:
		return errors.New("is being deleted")
	case pod.Status.Phase != corev1.PodRunning:
		return fmt.Errorf("phase %s, not Running", pod.Status.Phase)
	case pod.Spec.ServiceAccountName != sa:
		return fmt.Errorf("runs as ServiceAccount %q", pod.Spec.ServiceAccountName)
	}
	return nil
}

func checkReplicaSet(rs *appsv1.ReplicaSet, uid types.UID, p CallerPolicy) error {
	if rs.UID != uid {
		return fmt.Errorf("UID %s, but the Pod's owner reference names %s", rs.UID, uid)
	}
	if rs.DeletionTimestamp != nil {
		return errors.New("is being deleted")
	}
	ref := metav1.GetControllerOfNoCopy(rs)
	if ref == nil || ref.APIVersion != "apps/v1" || ref.Kind != "Deployment" || ref.Name != p.Deployment || ref.UID != p.DeploymentUID {
		return fmt.Errorf("is not controlled by Deployment %s with UID %s", p.Deployment, p.DeploymentUID)
	}
	return nil
}
