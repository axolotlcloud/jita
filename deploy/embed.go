package deploy

import _ "embed"

// TalosValidatingAdmissionPolicyYAML embeds the shipped Talos provider
// ValidatingAdmissionPolicy manifests so jita-controller can verify the live
// jita-talos-provider-manifest-sync policy spec matches the shipped policy
// before creating transient manifest-sync RBAC bindings.
//
//go:embed providers/talos/validatingadmissionpolicy.yaml
var TalosValidatingAdmissionPolicyYAML []byte
