package deploy

import _ "embed"

// TalosValidatingAdmissionPolicyYAML embeds the shipped Talos provider
// ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding manifests so
// jita-talos-provider can verify the live cluster policy matches the exact
// shipped spec before dispatching UpgradeK8s or minting manifest-sync tokens.
//
//go:embed providers/talos/validatingadmissionpolicy.yaml
var TalosValidatingAdmissionPolicyYAML []byte

// TalosNodeMaintenanceValidatingAdmissionPolicyYAML embeds the
// jita-talos-node-drain policy and binding from the opt-in node-maintenance
// overlay, which jita-talos-provider verifies before every NodeMaintenance
// write step.
//
//go:embed providers/talos/node-maintenance/validatingadmissionpolicy.yaml
var TalosNodeMaintenanceValidatingAdmissionPolicyYAML []byte

//go:embed policy/validatingadmissionpolicy.yaml
var ValidatingAdmissionPolicyYAML []byte
