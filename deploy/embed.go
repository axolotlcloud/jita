package deploy

import _ "embed"

// TalosValidatingAdmissionPolicyYAML embeds the shipped Talos provider
// ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding manifests so
// jita-talos-provider can verify the live cluster policy matches the exact
// shipped spec before dispatching UpgradeK8s or minting manifest-sync tokens.
//
//go:embed providers/talos/validatingadmissionpolicy.yaml
var TalosValidatingAdmissionPolicyYAML []byte

//go:embed policy/validatingadmissionpolicy.yaml
var ValidatingAdmissionPolicyYAML []byte
