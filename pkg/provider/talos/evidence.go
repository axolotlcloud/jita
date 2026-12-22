package talos

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/internal/catalog"
	"github.com/axolotlcloud/jita/pkg/provider"
)

const EvidenceTTL = 5 * time.Minute
const EvidenceApprovalMargin = 2 * time.Minute // Keep in sync with the evidence approval VAP.
const evidenceApprovalWriter = "system:serviceaccount:jita-system:jita-web"

func RequiresEvidence(op v1alpha1.TalosUpgradeOperation) bool {
	return op == v1alpha1.TalosOperationClearFence || op == v1alpha1.TalosOperationRollback
}

func RequiresEvidenceApproval(grant v1alpha1.CatalogGrant) bool {
	if grant.Provider != ProviderName {
		return false
	}
	cfg, err := ParseConfig(grant)
	// Keep this in sync with requiresEvidence in the VAP: omitted mode is cert.
	return err == nil && cfg.EffectiveMode() == ModeController && RequiresEvidence(cfg.Operation)
}

// NewEvidencePlan binds the exact provider-owned snapshot to this request.
func NewEvidencePlan(tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, admissionRevision string) (*v1alpha1.TalosEvidencePlan, error) {
	record := &v1alpha1.TalosEvidencePlan{
		RequestUID:        string(ar.UID),
		AdmissionRevision: admissionRevision,
		Plan:              v1alpha1.AccessRequestPlan{TargetUID: string(tu.UID), Revision: string(uuid.NewUUID())},
	}
	plan, err := computeEvidencePlan(tu, ar, ac, record)
	if err != nil {
		return nil, err
	}
	record.Plan = plan
	return record, nil
}

func computeEvidencePlan(tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, record *v1alpha1.TalosEvidencePlan) (v1alpha1.AccessRequestPlan, error) {
	var plan v1alpha1.AccessRequestPlan
	if ac == nil || ac.UID == "" || ar.UID == "" || tu.UID == "" || record.RequestUID != string(ar.UID) ||
		tu.Namespace != ar.Namespace || ar.Spec.Target != FormatControllerTarget(tu.Name, tu.UID) ||
		ar.Spec.RequesterUID == "" || ar.Spec.RequesterUID != tu.Spec.RequesterUID || ar.Spec.Requester != tu.Spec.Requester ||
		record.Plan.TargetUID != string(tu.UID) || record.Plan.Revision == "" || record.AdmissionRevision == "" {
		return plan, errors.New("evidence plan is not bound to this AccessRequest and TalosUpgrade")
	}
	grant, found := catalog.FindGrant(ac, ar.Spec.Grant)
	if !found || grant.Provider != ProviderName {
		return plan, errors.New("effective grant no longer requires Talos evidence")
	}
	cfg, err := ParseConfig(grant)
	if err != nil || cfg.EffectiveMode() != ModeController || !RequiresEvidence(cfg.Operation) || cfg.Operation != tu.Spec.Operation {
		return plan, errors.New("effective grant does not match the evidence operation")
	}
	upgrade, err := ComputeUpgradePlan(tu, cfg)
	if err != nil {
		return plan, err
	}
	var gatheredAt metav1.Time
	switch tu.Spec.Operation {
	case v1alpha1.TalosOperationClearFence:
		gatheredAt = tu.Status.ClearFence.GatheredAt
	case v1alpha1.TalosOperationRollback:
		gatheredAt = tu.Status.Rollback.GatheredAt
	}
	if gatheredAt.IsZero() {
		return plan, errors.New("evidence has no collection time")
	}
	plan = v1alpha1.AccessRequestPlan{
		TargetUID:  string(tu.UID),
		Revision:   record.Plan.Revision,
		GatheredAt: metav1.NewTime(gatheredAt.UTC().Truncate(time.Second)),
		ValidUntil: metav1.NewTime(gatheredAt.UTC().Truncate(time.Second).Add(EvidenceTTL)),
	}
	duration := grant.DefaultDuration
	if ar.Spec.Duration != nil {
		duration = *ar.Spec.Duration
	}

	// Hash the whole canonical envelope. The decoded, typed grant config avoids
	// treating JSON key order or whitespace as authorization changes.
	grant.Config = nil
	raw, err := json.Marshal(struct {
		Version           int
		CatalogUID        string
		AdmissionRevision string
		RequestUID        string
		RequesterUID      string
		Requester         v1alpha1.ServiceAccountReference
		Subject           v1alpha1.SubjectDetails
		Reason            string
		Duration          metav1.Duration
		Grant             v1alpha1.CatalogGrant
		Config            GrantConfig
		Plan              v1alpha1.AccessRequestPlan
		Operation         json.RawMessage
		ClearFence        *v1alpha1.TalosClearFenceEvidence
		Rollback          *v1alpha1.TalosRollbackEvidence
	}{
		Version: 1, CatalogUID: string(ac.UID), AdmissionRevision: record.AdmissionRevision,
		RequestUID: string(ar.UID), RequesterUID: string(ar.Spec.RequesterUID),
		Requester: ar.Spec.Requester, Subject: ar.Spec.Subject, Reason: ar.Spec.Reason,
		Duration: duration, Grant: grant, Config: cfg, Plan: plan, Operation: upgrade.canonical,
		ClearFence: tu.Status.ClearFence, Rollback: tu.Status.Rollback,
	})
	if err != nil {
		return plan, fmt.Errorf("marshal canonical Talos evidence: %w", err)
	}
	plan.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	return plan, nil
}

// CheckEvidencePlan verifies the published metadata against independent provider
// state and recomputes the digest, including the live effective grant.
func CheckEvidencePlan(tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog) error {
	record := tu.Status.EvidencePlan
	if record == nil || ar.Status.Plan == nil {
		return errors.New("no Talos evidence plan has been published for this request")
	}
	plan, err := computeEvidencePlan(tu, ar, ac, record)
	if err != nil {
		return err
	}
	if !sameEvidencePlan(&plan, ar.Status.Plan) || !sameEvidencePlan(&plan, &record.Plan) {
		return errors.New("the Talos evidence plan changed; request fresh approval")
	}
	return nil
}

func sameEvidencePlan(a, b *v1alpha1.AccessRequestPlan) bool {
	return a.TargetUID == b.TargetUID && a.Revision == b.Revision && a.Digest == b.Digest &&
		a.GatheredAt.Equal(&b.GatheredAt) && a.ValidUntil.Equal(&b.ValidUntil)
}

func EvidenceFresh(plan *v1alpha1.AccessRequestPlan, now time.Time) bool {
	return plan != nil && !now.Before(plan.GatheredAt.Time) && now.Before(plan.ValidUntil.Time)
}

func EvidenceReadyForApproval(plan *v1alpha1.AccessRequestPlan, now time.Time) bool {
	return EvidenceFresh(plan, now) && now.Before(plan.ValidUntil.Add(-EvidenceApprovalMargin))
}

func checkEvidenceApprovals(ar *v1alpha1.AccessRequest, pendingTimeout time.Duration, now time.Time) error {
	if ar.Status.Plan == nil || len(ar.Status.Approvals) == 0 {
		return errors.New("approval of the published Talos evidence digest and revision is required")
	}
	plan := ar.Status.Plan
	for _, ap := range ar.Status.Approvals {
		source, _, ok := strings.Cut(ap.By, ":")
		if !ok || source == "" || source == catalog.KubernetesSource || ap.RecordedBy != evidenceApprovalWriter ||
			ap.PlanDigest != plan.Digest || ap.PlanRevision != plan.Revision ||
			ap.At.After(now) ||
			!EvidenceReadyForApproval(plan, ap.At.Time) || !ap.At.Time.Before(ar.CreationTimestamp.Add(pendingTimeout)) {
			return errors.New("approval did not confirm the published Talos evidence within its validity window")
		}
	}
	return nil
}

// VerifyEvidenceApproval is for authorization and new dispatch, not post-dispatch verification.
func (p *Provider) VerifyEvidenceApproval(ctx context.Context, tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest) error {
	if ar.Status.Plan == nil || tu.Status.EvidencePlan == nil {
		return fmt.Errorf("%w: no Talos evidence plan has been published for this request", provider.ErrRejected)
	}
	var ac v1alpha1.AccessCatalog
	if err := p.reader().Get(ctx, client.ObjectKey{Name: v1alpha1.DefaultAccessCatalogName}, &ac); err != nil {
		return fmt.Errorf("read AccessCatalog for Talos evidence: %w", err)
	}
	if err := CheckEvidencePlan(tu, ar, &ac); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	if !EvidenceFresh(ar.Status.Plan, p.now()) {
		return fmt.Errorf("%w: the Talos evidence expired; submit a new request", provider.ErrRejected)
	}
	guard, pendingTimeout, err := p.VerifyEvidenceAdmission(ctx, ar, tu)
	if err != nil {
		if errors.Is(err, ErrEvidenceAdmissionChanged) {
			return fmt.Errorf("%w: %w", provider.ErrRejected, err)
		}
		return err
	}
	if guard != tu.Status.EvidencePlan.AdmissionRevision {
		return fmt.Errorf("%w: the Talos evidence admission guards changed; submit a new request", provider.ErrRejected)
	}
	now := p.now()
	if err := checkEvidenceApprovals(ar, pendingTimeout, now); err != nil {
		return fmt.Errorf("%w: %w", provider.ErrRejected, err)
	}
	if !EvidenceFresh(ar.Status.Plan, now) {
		return fmt.Errorf("%w: the Talos evidence expired; submit a new request", provider.ErrRejected)
	}
	return nil
}
