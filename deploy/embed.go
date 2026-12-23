package deploy

import _ "embed"

// TalosValidatingAdmissionPolicyYAML embeds the shipped Talos provider
// ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding manifests so
// jita-talos-provider can verify the live cluster policy matches the exact
// shipped spec before dispatching UpgradeK8s or minting manifest-sync tokens.
//
//go:embed providers/talos/validatingadmissionpolicy.yaml
var TalosValidatingAdmissionPolicyYAML []byte

// TalosMaintenanceAdmissionPolicyYAML embeds the node maintenance write and
// Lease policies so jita-talos-provider can verify the live policies match
// before claiming the maintenance Lease or sending a maintenance write.
//
//go:embed providers/talos/maintenance-rehearsal/validatingadmissionpolicy.yaml
var TalosMaintenanceAdmissionPolicyYAML []byte
