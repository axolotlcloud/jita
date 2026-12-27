package talos

import "github.com/axolotlcloud/jita/internal/redact"

// The sentinels' text is fixed, so redact.Reason may name them in published
// status, Events, logs, and web responses.
func init() {
	redact.Register(
		ErrEvidenceAdmissionChanged,
		ErrClearFenceEvidencePending,
		ErrRollbackEvidencePending,
		ErrConfigPatchPreviewOnly,
		ErrAutoApproveNoOptIn,
		ErrAutoApproveConfig,
		ErrAutoApproveTarget,
		ErrAutoApproveMode,
		ErrAutoApproveBreakGlass,
		ErrAutoApproveRoles,
		ErrAutoApproveConfigKey,
		ErrAutoApproveNoReader,
		ErrAutoApproveCA,
		ErrAutoApproveProbe,
	)
}
