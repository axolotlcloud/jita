package talos

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

// ErrConfigPatchPreviewOnly is returned wherever a ConfigPatch would need to
// be approved, authorized, or executed. This release only previews patches.
var ErrConfigPatchPreviewOnly = errors.New("ConfigPatch is preview-only: jita shows the planned machine config change but cannot apply it")

// ErrConfigPatchRejected marks a ConfigPatch that the grant policy, the
// provider ceiling, or the node's machine config does not allow. Its messages
// name requester-supplied paths only, never machine config values.
var ErrConfigPatchRejected = errors.New("ConfigPatch rejected")

const (
	// ConfigPatchPreviewTTL is how long a published preview stays valid.
	ConfigPatchPreviewTTL = 5 * time.Minute
	// ConfigPatchApplyMode is the only mode a later apply step may use. It is
	// bound into the plan digest so an approval can't be reused for another
	// mode.
	ConfigPatchApplyMode = "NO_REBOOT"

	maxConfigPatchRules    = 16
	maxConfigPatchEdits    = 8
	maxMachineConfigBytes  = 4 << 20
	maxMachineConfigNodes  = 200000
	maxMachineConfigDepth  = 64
	maxEditValueBytes      = 512
	configPatchPlanVersion = 3
)

// configPatchPathRe accepts only canonical JSON pointers whose segments are
// plain identifiers. Rejecting "~" removes every RFC 6901 escape, so the raw
// pointer and its decoded segments are the same text. Digits-first segments
// (array indexes) and "-" (array append) are rejected too.
var configPatchPathRe = regexp.MustCompile(`^(/[A-Za-z][A-Za-z0-9-]{0,62}){1,8}$`)

var (
	verbosityRe = regexp.MustCompile(`^([0-9]|10)$`)
	printableRe = regexp.MustCompile(`^[ -~]*$`)
)

type configPatchLeaf struct {
	// controlPlane leaves exist only on control-plane machine configs.
	controlPlane bool
	// check reports whether a requested new value is valid for the leaf.
	check func(string) bool
	// public reports whether a value is one of the leaf's vetted public
	// literals. Only such values are ever copied into a preview; anything
	// else found at the leaf is withheld, because an allowlisted path says
	// nothing about what an operator actually stored there.
	public func(string) bool
}

// configPatchCeiling is the provider's hardcoded set of leaves a grant may
// allowlist. The #40 pilot allows one bounded, runtime-effective scheduler
// argument; etcd, the API server, kubelet, trust, and networking are out of
// scope. A grant can narrow this set but never widen it.
var configPatchCeiling = map[string]configPatchLeaf{
	"/cluster/scheduler/extraArgs/v": {controlPlane: true, check: verbosityRe.MatchString, public: verbosityRe.MatchString},
}

// configPatchDefaultPort is the Talos API port used when an endpoint omits one.
const configPatchDefaultPort = 50000

// ConfigPatchEndpoint parses a ConfigPatch grant endpoint. A preview reads the
// node's secret machine config, so the endpoint must name the node directly:
// a canonical IP literal with an optional port (default 50000). DNS names are
// refused because a resolver change could send the read to another machine.
func ConfigPatchEndpoint(ep string) (netip.AddrPort, error) {
	host, portText := ep, ""
	if h, p, err := net.SplitHostPort(ep); err == nil {
		host, portText = h, p
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != host {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q must be the node's own IP address, not a DNS name", ep)
	}
	port := uint64(configPatchDefaultPort)
	if portText != "" {
		port, err = strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 || strconv.FormatUint(port, 10) != portText {
			return netip.AddrPort{}, fmt.Errorf("endpoint %q has an invalid port", ep)
		}
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

// ConfigPatchPolicy is the grant's config.configPatch block.
type ConfigPatchPolicy struct {
	// AllowedEdits lists the exact leaf paths requesters may edit and the
	// values allowed at each.
	AllowedEdits []ConfigPatchRule `json:"allowedEdits"`
}

// ConfigPatchRule allows one exact leaf path.
type ConfigPatchRule struct {
	// Path is a canonical JSON pointer inside the provider ceiling.
	Path string `json:"path"`
	// ValuePattern is an anchored (^...$) RE2 expression that every new value
	// must match in full, in addition to the provider's own check for the
	// leaf. jita compiles it as \A(?:pattern)\z, so a top-level alternation
	// can't leave one branch unanchored.
	ValuePattern string `json:"valuePattern"`

	re *regexp.Regexp
}

// ParseConfigPatchPath splits a canonical JSON pointer into its segments. It
// rejects escapes, empty or array segments, and anything outside
// [A-Za-z][A-Za-z0-9-]*, so equal pointers are always equal strings.
func ParseConfigPatchPath(path string) ([]string, error) {
	if !configPatchPathRe.MatchString(path) {
		return nil, fmt.Errorf("path %q is not a canonical JSON pointer of plain identifiers", path)
	}
	return strings.Split(path[1:], "/"), nil
}

func validateConfigPatchPolicy(grantName string, policy *ConfigPatchPolicy) error {
	if policy == nil || len(policy.AllowedEdits) == 0 {
		return fmt.Errorf("grant %q with operation %s requires config.configPatch.allowedEdits", grantName, v1alpha1.TalosOperationConfigPatch)
	}
	if len(policy.AllowedEdits) > maxConfigPatchRules {
		return fmt.Errorf("grant %q config.configPatch.allowedEdits allows at most %d paths", grantName, maxConfigPatchRules)
	}
	seen := make(map[string]struct{}, len(policy.AllowedEdits))
	for i := range policy.AllowedEdits {
		rule := &policy.AllowedEdits[i]
		segs, err := ParseConfigPatchPath(rule.Path)
		if err != nil {
			return fmt.Errorf("grant %q config.configPatch.allowedEdits[%d]: %w", grantName, i, err)
		}
		if IsSecretConfigPath(segs) {
			return fmt.Errorf("grant %q config.configPatch.allowedEdits[%d] path %q holds secret material", grantName, i, rule.Path)
		}
		if _, ok := configPatchCeiling[rule.Path]; !ok {
			return fmt.Errorf("grant %q config.configPatch.allowedEdits[%d] path %q is not one of the leaves jita allows (%s)",
				grantName, i, rule.Path, strings.Join(ConfigPatchCeilingPaths(), ", "))
		}
		if _, dup := seen[rule.Path]; dup {
			return fmt.Errorf("grant %q config.configPatch.allowedEdits lists path %q more than once", grantName, rule.Path)
		}
		seen[rule.Path] = struct{}{}
		if len(rule.ValuePattern) < 2 || !strings.HasPrefix(rule.ValuePattern, "^") || !strings.HasSuffix(rule.ValuePattern, "$") {
			return fmt.Errorf("grant %q config.configPatch.allowedEdits[%d].valuePattern must be anchored with ^ and $", grantName, i)
		}
		re, err := compileFullMatch(rule.ValuePattern)
		if err != nil {
			return fmt.Errorf("grant %q config.configPatch.allowedEdits[%d].valuePattern is invalid: %w", grantName, i, err)
		}
		rule.re = re
	}
	return nil
}

// compileFullMatch compiles pattern so that it must match the whole input.
// "^a|b$" alone would match any value starting with "a" or ending with "b".
func compileFullMatch(pattern string) (*regexp.Regexp, error) {
	if _, err := regexp.Compile(pattern); err != nil {
		return nil, err
	}
	return regexp.Compile(`\A(?:` + pattern + `)\z`)
}

// ConfigPatchCeilingPaths returns the sorted leaves a grant may allowlist.
func ConfigPatchCeilingPaths() []string {
	paths := make([]string, 0, len(configPatchCeiling))
	for p := range configPatchCeiling {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return paths
}

func (c GrantConfig) configPatchRule(path string) (*ConfigPatchRule, bool) {
	if c.ConfigPatch == nil {
		return nil, false
	}
	for i := range c.ConfigPatch.AllowedEdits {
		if c.ConfigPatch.AllowedEdits[i].Path == path && c.ConfigPatch.AllowedEdits[i].re != nil {
			return &c.ConfigPatch.AllowedEdits[i], true
		}
	}
	return nil, false
}

// ValidateConfigPatchEdits checks a TalosUpgrade's edits against the grant
// policy and the provider ceiling without reading any machine config.
func ValidateConfigPatchEdits(spec *v1alpha1.TalosConfigPatchSpec, cfg GrantConfig) error {
	if spec == nil || len(spec.Edits) == 0 {
		return fmt.Errorf("%w: ConfigPatch requires spec.configPatch.edits", ErrConfigPatchRejected)
	}
	if len(spec.Edits) > maxConfigPatchEdits {
		return fmt.Errorf("%w: ConfigPatch allows at most %d edits", ErrConfigPatchRejected, maxConfigPatchEdits)
	}
	seen := make(map[string]struct{}, len(spec.Edits))
	for i, edit := range spec.Edits {
		if edit.Op != v1alpha1.TalosConfigPatchAdd && edit.Op != v1alpha1.TalosConfigPatchReplace {
			return fmt.Errorf("%w: edits[%d].op must be add or replace", ErrConfigPatchRejected, i)
		}
		segs, err := ParseConfigPatchPath(edit.Path)
		if err != nil {
			return fmt.Errorf("%w: edits[%d]: %w", ErrConfigPatchRejected, i, err)
		}
		leaf, inCeiling := configPatchCeiling[edit.Path]
		rule, allowed := cfg.configPatchRule(edit.Path)
		if !inCeiling || !allowed || IsSecretConfigPath(segs) {
			return fmt.Errorf("%w: edits[%d].path %q is not allowlisted by the grant", ErrConfigPatchRejected, i, edit.Path)
		}
		if _, dup := seen[edit.Path]; dup {
			return fmt.Errorf("%w: edits list path %q more than once", ErrConfigPatchRejected, edit.Path)
		}
		seen[edit.Path] = struct{}{}
		if len(edit.Value) == 0 || len(edit.Value) > maxEditValueBytes || !printableRe.MatchString(edit.Value) ||
			strings.Contains(edit.Value, " ") {
			return fmt.Errorf("%w: edits[%d].value must be 1-%d printable characters without spaces", ErrConfigPatchRejected, i, maxEditValueBytes)
		}
		if !rule.re.MatchString(edit.Value) {
			return fmt.Errorf("%w: edits[%d].value does not match the grant's valuePattern for %q", ErrConfigPatchRejected, i, edit.Path)
		}
		if !leaf.check(edit.Value) {
			return fmt.Errorf("%w: edits[%d].value is not a valid value for %q", ErrConfigPatchRejected, i, edit.Path)
		}
	}
	return nil
}

// secretConfigPaths lists the v1alpha1 machine config fields that hold
// secrets or arbitrary content that may hold secrets. "*" matches one mapping
// key, "[]" one sequence item, and "**" any remainder.
var secretConfigPaths = [][]string{
	{"machine", "token"},
	{"machine", "ca", "key"},
	{"machine", "registries", "config", "*", "auth", "**"},
	{"machine", "registries", "config", "*", "tls", "clientIdentity", "key"},
	{"machine", "network", "interfaces", "[]", "wireguard", "privateKey"},
	{"machine", "network", "interfaces", "[]", "wireguard", "peers", "[]", "presharedKey"},
	{"machine", "network", "interfaces", "[]", "vip", "equinixMetal", "apiToken"},
	{"machine", "network", "interfaces", "[]", "vip", "hcloud", "apiToken"},
	{"machine", "network", "interfaces", "[]", "vlans", "[]", "vip", "equinixMetal", "apiToken"},
	{"machine", "network", "interfaces", "[]", "vlans", "[]", "vip", "hcloud", "apiToken"},
	{"machine", "systemDiskEncryption", "*", "keys", "[]", "static", "**"},
	{"machine", "systemDiskEncryption", "*", "keys", "[]", "kms", "**"},
	{"machine", "files", "[]", "content"},
	{"machine", "env", "**"},
	{"machine", "kubelet", "extraArgs", "**"},
	{"machine", "kubelet", "extraConfig", "**"},
	{"machine", "kubelet", "credentialProviderConfig", "**"},
	{"cluster", "secret"},
	{"cluster", "token"},
	{"cluster", "ca", "key"},
	{"cluster", "aggregatorCA", "key"},
	{"cluster", "serviceAccount", "key"},
	{"cluster", "etcd", "ca", "key"},
	{"cluster", "aescbcEncryptionSecret"},
	{"cluster", "secretboxEncryptionSecret"},
	{"cluster", "inlineManifests", "[]", "contents"},
	{"cluster", "extraManifestHeaders", "**"},
	{"cluster", "apiServer", "extraArgs", "**"},
	{"cluster", "apiServer", "auditPolicy", "**"},
	{"cluster", "apiServer", "authorizationConfig", "**"},
	{"cluster", "etcd", "extraArgs", "**"},
}

// secretLeafNames are field names that hold secrets wherever they appear.
var secretLeafNames = map[string]struct{}{
	"key": {}, "token": {}, "secret": {}, "password": {}, "passphrase": {}, "privateKey": {},
	"apiToken": {}, "identityToken": {}, "auth": {}, "content": {}, "contents": {},
	"presharedKey": {}, "aescbcEncryptionSecret": {}, "secretboxEncryptionSecret": {},
}

// IsSecretConfigPath reports whether a machine config path, or any path it is
// nested in, may hold secret material. Sequence items are written "[n]".
func IsSecretConfigPath(path []string) bool {
	norm := make([]string, len(path))
	for i, seg := range path {
		if isSequenceIndex(seg) {
			norm[i] = "[]"
		} else {
			norm[i] = seg
		}
	}
	if len(norm) > 0 {
		if _, ok := secretLeafNames[norm[len(norm)-1]]; ok {
			return true
		}
	}
	for _, pattern := range secretConfigPaths {
		if matchSecretPattern(pattern, norm) {
			return true
		}
	}
	return false
}

func isSequenceIndex(seg string) bool {
	if len(seg) < 3 || seg[0] != '[' || seg[len(seg)-1] != ']' {
		return false
	}
	_, err := strconv.Atoi(seg[1 : len(seg)-1])
	return err == nil
}

// matchSecretPattern reports whether path is the pattern, inside it, or a
// parent of it; a parent would expose the secret subtree.
func matchSecretPattern(pattern, path []string) bool {
	for i, seg := range path {
		if i >= len(pattern) {
			return true
		}
		switch pattern[i] {
		case "**":
			return true
		case "*":
			if seg == "[]" {
				return false
			}
		default:
			if pattern[i] != seg {
				return false
			}
		}
	}
	return true
}

// ConfigPatchCandidate is the in-memory result of a preview. Candidate holds
// the whole patched machine config, including secrets; callers must keep it
// in memory, never log or publish it, and clear it when done.
type ConfigPatchCandidate struct {
	Candidate       []byte
	BaselineSHA256  string
	CandidateSHA256 string
	Changes         []v1alpha1.TalosConfigPatchChange
	MachineType     string
}

// PreviewConfigPatch applies the edits to the raw machine config bytes read
// from the node, using the generic YAML tree rather than Talos machinery, then
// re-reads both byte slices and checks that exactly the edited leaves differ.
// It never returns machine config values in errors.
func PreviewConfigPatch(raw []byte, spec *v1alpha1.TalosConfigPatchSpec, cfg GrantConfig) (*ConfigPatchCandidate, error) {
	if err := ValidateConfigPatchEdits(spec, cfg); err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maxMachineConfigBytes {
		return nil, fmt.Errorf("%w: machine config is empty or larger than %d bytes", ErrConfigPatchRejected, maxMachineConfigBytes)
	}
	docs, err := decodeMachineConfigDocuments(raw)
	if err != nil {
		return nil, err
	}
	idx, err := v1alpha1DocumentIndex(docs)
	if err != nil {
		return nil, err
	}
	root := docs[idx].Content[0]
	machineType := scalarAt(root, "machine", "type")
	controlPlane := machineType == "controlplane" || machineType == "init"

	changes := make([]v1alpha1.TalosConfigPatchChange, 0, len(spec.Edits))
	for _, edit := range spec.Edits {
		if configPatchCeiling[edit.Path].controlPlane && !controlPlane {
			return nil, fmt.Errorf("%w: %q exists only on control-plane nodes, and the target node is not one", ErrConfigPatchRejected, edit.Path)
		}
		segs, _ := ParseConfigPatchPath(edit.Path)
		old, err := setYAMLLeaf(root, segs, edit.Op, edit.Value)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ErrConfigPatchRejected, edit.Path, err)
		}
		change, err := publishConfigPatchChange(edit.Path, edit.Op, old, edit.Value)
		if err != nil {
			return nil, err
		}
		changes = append(changes, change)
	}

	// Size the buffer up front so growing it doesn't leave uncleared copies
	// of the secret-bearing candidate behind.
	var buf bytes.Buffer
	buf.Grow(2*len(raw) + 4096)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(4)
	for _, d := range docs {
		if err := enc.Encode(d); err != nil {
			clear(buf.Bytes())
			return nil, fmt.Errorf("%w: could not encode the patched machine config", ErrConfigPatchRejected)
		}
	}
	if err := enc.Close(); err != nil {
		clear(buf.Bytes())
		return nil, fmt.Errorf("%w: could not encode the patched machine config", ErrConfigPatchRejected)
	}
	candidate := buf.Bytes()
	if err := verifyConfigPatchCandidate(raw, candidate, spec); err != nil {
		clear(candidate)
		return nil, err
	}
	return &ConfigPatchCandidate{
		Candidate:       candidate,
		BaselineSHA256:  sha256Digest(raw),
		CandidateSHA256: sha256Digest(candidate),
		Changes:         changes,
		MachineType:     machineType,
	}, nil
}

func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// publishConfigPatchChange builds the only form of a change that may leave
// the provider (status, logs, events, or the web). It allowlists rather than
// redacts: the path must be a non-secret ceiling leaf, the new value must be
// one of the leaf's vetted public literals, and the current value is shown
// only when it is one too. Any other current value is withheld; it is never
// copied, truncated, or summarized.
func publishConfigPatchChange(path string, op v1alpha1.TalosConfigPatchOp, old *string, newValue string) (v1alpha1.TalosConfigPatchChange, error) {
	segs, err := ParseConfigPatchPath(path)
	leaf, inCeiling := configPatchCeiling[path]
	if err != nil || !inCeiling || leaf.public == nil || IsSecretConfigPath(segs) {
		return v1alpha1.TalosConfigPatchChange{}, fmt.Errorf("%w: %q can't be shown in a preview", ErrConfigPatchRejected, path)
	}
	if !leaf.public(newValue) {
		return v1alpha1.TalosConfigPatchChange{}, fmt.Errorf("%w: the new value for %q can't be shown in a preview", ErrConfigPatchRejected, path)
	}
	c := v1alpha1.TalosConfigPatchChange{Path: path, Op: op, NewValue: newValue}
	switch {
	case old == nil:
		c.OldValueState = v1alpha1.TalosConfigPatchOldValueAbsent
	case leaf.public(*old):
		v := strings.Clone(*old)
		c.OldValueState, c.OldValue = v1alpha1.TalosConfigPatchOldValueShown, &v
	default:
		c.OldValueState = v1alpha1.TalosConfigPatchOldValueWithheld
	}
	return c, nil
}

// checkPublishedChange verifies that a published change is exactly what
// publishConfigPatchChange would produce for edit, given the old value state
// it claims.
func checkPublishedChange(edit v1alpha1.TalosConfigPatchEdit, c v1alpha1.TalosConfigPatchChange) error {
	var old *string
	switch c.OldValueState {
	case v1alpha1.TalosConfigPatchOldValueAbsent:
		if edit.Op != v1alpha1.TalosConfigPatchAdd || c.OldValue != nil {
			return errors.New("the ConfigPatch preview does not match the requested edits")
		}
	case v1alpha1.TalosConfigPatchOldValueShown:
		if edit.Op != v1alpha1.TalosConfigPatchReplace || c.OldValue == nil {
			return errors.New("the ConfigPatch preview does not match the requested edits")
		}
		old = c.OldValue
	case v1alpha1.TalosConfigPatchOldValueWithheld:
		if edit.Op != v1alpha1.TalosConfigPatchReplace || c.OldValue != nil {
			return errors.New("the ConfigPatch preview does not match the requested edits")
		}
	default:
		return errors.New("the ConfigPatch preview does not match the requested edits")
	}
	want, err := publishConfigPatchChange(edit.Path, edit.Op, old, edit.Value)
	if err != nil {
		return err
	}
	if c.OldValueState == v1alpha1.TalosConfigPatchOldValueWithheld {
		// A withheld value is any existing value that isn't public.
		want.OldValueState, want.OldValue = v1alpha1.TalosConfigPatchOldValueWithheld, nil
	}
	if want.Path != c.Path || want.Op != c.Op || want.NewValue != c.NewValue || want.OldValueState != c.OldValueState ||
		(want.OldValue == nil) != (c.OldValue == nil) || (want.OldValue != nil && *want.OldValue != *c.OldValue) {
		return errors.New("the ConfigPatch preview does not match the requested edits")
	}
	return nil
}

func decodeMachineConfigDocuments(raw []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []*yaml.Node
	budget := maxMachineConfigNodes
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// yaml errors can quote input; never pass them on.
			return nil, fmt.Errorf("%w: machine config is not valid YAML", ErrConfigPatchRejected)
		}
		if err := checkYAMLNode(&doc, 0, &budget); err != nil {
			return nil, err
		}
		// Every Talos config document, including an empty one, must be a
		// mapping; anything else could be read differently by the node.
		if doc.Content[0].Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%w: machine config has a document that is not a mapping", ErrConfigPatchRejected)
		}
		docs = append(docs, &doc)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("%w: machine config has no documents", ErrConfigPatchRejected)
	}
	return docs, nil
}

// supportedYAMLTags are the standard YAML tags. Custom tags could make two
// readers decode the same node differently.
var supportedYAMLTags = map[string]struct{}{
	"!!str": {}, "!!int": {}, "!!bool": {}, "!!null": {}, "!!float": {}, "!!timestamp": {}, "!!binary": {}, "!!map": {}, "!!seq": {},
}

// checkYAMLNode rejects YAML features that make two readers disagree about a
// document: anchors, aliases, merge keys, duplicate keys, and complex keys.
func checkYAMLNode(n *yaml.Node, depth int, budget *int) error {
	*budget--
	if *budget < 0 || depth > maxMachineConfigDepth {
		return fmt.Errorf("%w: machine config is too large or too deeply nested", ErrConfigPatchRejected)
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("%w: machine config uses YAML anchors or aliases", ErrConfigPatchRejected)
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return fmt.Errorf("%w: machine config has an empty document", ErrConfigPatchRejected)
		}
	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return fmt.Errorf("%w: machine config has a malformed mapping", ErrConfigPatchRejected)
		}
		keys := make(map[string]struct{}, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Anchor != "" {
				return fmt.Errorf("%w: machine config has a non-scalar mapping key", ErrConfigPatchRejected)
			}
			if k.ShortTag() == "!!merge" || (k.Value == "<<" && k.Style == 0) {
				return fmt.Errorf("%w: machine config uses YAML merge keys", ErrConfigPatchRejected)
			}
			if _, dup := keys[k.Value]; dup {
				return fmt.Errorf("%w: machine config has a duplicate mapping key", ErrConfigPatchRejected)
			}
			keys[k.Value] = struct{}{}
		}
	case yaml.SequenceNode, yaml.ScalarNode:
	default:
		return fmt.Errorf("%w: machine config has an unsupported YAML node", ErrConfigPatchRejected)
	}
	if n.Kind != yaml.DocumentNode {
		if _, ok := supportedYAMLTags[n.ShortTag()]; !ok {
			return fmt.Errorf("%w: machine config uses an unsupported YAML tag", ErrConfigPatchRejected)
		}
	}
	for _, c := range n.Content {
		if err := checkYAMLNode(c, depth+1, budget); err != nil {
			return err
		}
	}
	return nil
}

// v1alpha1DocumentIndex finds the one legacy v1alpha1 document: a mapping
// with version: v1alpha1 and no apiVersion or kind.
func v1alpha1DocumentIndex(docs []*yaml.Node) (int, error) {
	found := -1
	for i, d := range docs {
		root := d.Content[0]
		if root.Kind != yaml.MappingNode || scalarAt(root, "version") != "v1alpha1" ||
			mappingValue(root, "apiVersion") != nil || mappingValue(root, "kind") != nil {
			continue
		}
		if found >= 0 {
			return 0, fmt.Errorf("%w: machine config has more than one v1alpha1 document", ErrConfigPatchRejected)
		}
		found = i
	}
	if found < 0 {
		return 0, fmt.Errorf("%w: machine config has no v1alpha1 document", ErrConfigPatchRejected)
	}
	return found, nil
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalarAt(m *yaml.Node, path ...string) string {
	n := m
	for _, seg := range path {
		n = mappingValue(n, seg)
	}
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func newStringNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value, Style: yaml.DoubleQuotedStyle}
}

// setYAMLLeaf sets one string leaf. add requires the leaf to be absent and
// creates missing parent mappings; replace requires an existing non-null
// scalar. Parents must be mappings, so sequences and whole subtrees can't be
// edited.
func setYAMLLeaf(root *yaml.Node, segs []string, op v1alpha1.TalosConfigPatchOp, value string) (*string, error) {
	cur := root
	for _, seg := range segs[:len(segs)-1] {
		child := mappingValue(cur, seg)
		switch {
		case child == nil && op == v1alpha1.TalosConfigPatchAdd:
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			cur.Content = append(cur.Content, newKeyNode(seg), child)
		case child == nil:
			return nil, errors.New("replace target does not exist")
		case child.Kind != yaml.MappingNode:
			return nil, errors.New("a parent of the leaf is not a mapping")
		}
		cur = child
	}
	last := segs[len(segs)-1]
	leaf := mappingValue(cur, last)
	switch op {
	case v1alpha1.TalosConfigPatchAdd:
		if leaf != nil {
			return nil, errors.New("add requires the leaf to be absent; use replace")
		}
		cur.Content = append(cur.Content, newKeyNode(last), newStringNode(value))
		return nil, nil
	case v1alpha1.TalosConfigPatchReplace:
		if leaf == nil {
			return nil, errors.New("replace target does not exist")
		}
		if leaf.Kind != yaml.ScalarNode || leaf.ShortTag() == "!!null" {
			return nil, errors.New("replace target is not a scalar")
		}
		if leaf.Value == value && leaf.ShortTag() == "!!str" {
			return nil, errors.New("replace does not change the value")
		}
		old := leaf.Value
		*leaf = *newStringNode(value)
		return &old, nil
	default:
		return nil, errors.New("unsupported op")
	}
}

func newKeyNode(key string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
}

// verifyConfigPatchCandidate re-decodes the original and candidate bytes
// independently and walks both trees together. Every node must match in
// kind, tag, key tags, key order, and scalar value, except that each
// requested edit must appear exactly once: a replace leaf changes from an
// existing non-null scalar to the requested string, and an add leaf (with any
// mapping parents it needs) appears where nothing was before.
func verifyConfigPatchCandidate(raw, candidate []byte, spec *v1alpha1.TalosConfigPatchSpec) error {
	fail := fmt.Errorf("%w: the patched machine config differs from the requested edits", ErrConfigPatchRejected)
	before, err := decodeMachineConfigDocuments(raw)
	if err != nil {
		return err
	}
	after, err := decodeMachineConfigDocuments(candidate)
	if err != nil {
		return fail
	}
	if len(before) != len(after) {
		return fail
	}
	idx, err := v1alpha1DocumentIndex(before)
	if err != nil {
		return err
	}
	if afterIdx, err := v1alpha1DocumentIndex(after); err != nil || afterIdx != idx {
		return fail
	}
	v := &candidateVerifier{edits: map[string]v1alpha1.TalosConfigPatchEdit{}, applied: map[string]bool{}}
	for _, e := range spec.Edits {
		if _, err := ParseConfigPatchPath(e.Path); err != nil {
			return fail
		}
		if _, dup := v.edits[e.Path]; dup {
			return fail
		}
		v.edits[e.Path] = e
	}
	for i := range before {
		edited := i == idx
		if !v.sameNode(before[i].Content[0], after[i].Content[0], "", edited) {
			return fail
		}
	}
	for path := range v.edits {
		if !v.applied[path] {
			return fail
		}
	}
	return nil
}

type candidateVerifier struct {
	edits   map[string]v1alpha1.TalosConfigPatchEdit
	applied map[string]bool
}

var configPatchSegmentRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,62}$`)

// childPath appends key to a JSON-pointer-like path. A key that can't be an
// edit segment (one with "/" in it, for example) is marked with a NUL so it
// never equals or prefixes an edit path.
func childPath(path, key string) string {
	if configPatchSegmentRe.MatchString(key) {
		return path + "/" + key
	}
	return path + "/\x00" + strconv.Quote(key)
}

func sameScalar(b, a *yaml.Node) bool {
	return b.Kind == yaml.ScalarNode && a.Kind == yaml.ScalarNode && b.ShortTag() == a.ShortTag() && b.Value == a.Value
}

// isEditPrefix reports whether path is an edit path or one of its parents.
func (v *candidateVerifier) isEditPrefix(path string) bool {
	for p := range v.edits {
		if p == path || strings.HasPrefix(p, path+"/") {
			return true
		}
	}
	return false
}

// sameNode compares b and a at path. edited is true inside the v1alpha1
// document, the only place an edit may apply.
func (v *candidateVerifier) sameNode(b, a *yaml.Node, path string, edited bool) bool {
	if b.Kind != a.Kind || b.ShortTag() != a.ShortTag() {
		return false
	}
	switch b.Kind {
	case yaml.ScalarNode:
		return b.Value == a.Value
	case yaml.SequenceNode:
		if len(b.Content) != len(a.Content) {
			return false
		}
		for i := range b.Content {
			// Edits never address sequence items.
			if !v.sameNode(b.Content[i], a.Content[i], path+"/["+strconv.Itoa(i)+"]", false) {
				return false
			}
		}
		return true
	case yaml.MappingNode:
		return v.sameMapping(b, a, path, edited)
	default:
		return false
	}
}

func (v *candidateVerifier) sameMapping(b, a *yaml.Node, path string, edited bool) bool {
	if len(a.Content) < len(b.Content) {
		return false
	}
	// Existing keys keep their order, tags, and position; new keys may only
	// follow them.
	for i := 0; i < len(b.Content); i += 2 {
		bk, ak := b.Content[i], a.Content[i]
		if !sameScalar(bk, ak) {
			return false
		}
		child := childPath(path, bk.Value)
		if e, ok := v.edits[child]; ok && edited {
			if e.Op != v1alpha1.TalosConfigPatchReplace || v.applied[child] {
				return false
			}
			bv, av := b.Content[i+1], a.Content[i+1]
			if bv.Kind != yaml.ScalarNode || bv.ShortTag() == "!!null" ||
				av.Kind != yaml.ScalarNode || av.ShortTag() != "!!str" || av.Value != e.Value ||
				(bv.ShortTag() == "!!str" && bv.Value == e.Value) {
				return false
			}
			v.applied[child] = true
			continue
		}
		if !v.sameNode(b.Content[i+1], a.Content[i+1], child, edited && v.isEditPrefix(child)) {
			return false
		}
	}
	for i := len(b.Content); i < len(a.Content); i += 2 {
		ak, av := a.Content[i], a.Content[i+1]
		if !edited || ak.Kind != yaml.ScalarNode || ak.ShortTag() != "!!str" {
			return false
		}
		if mappingValue(b, ak.Value) != nil {
			return false
		}
		if !v.addedNode(av, childPath(path, ak.Value)) {
			return false
		}
	}
	return true
}

// addedNode accepts a node that did not exist before: an add leaf with the
// requested string, or a mapping that holds only such new nodes.
func (v *candidateVerifier) addedNode(n *yaml.Node, path string) bool {
	if e, ok := v.edits[path]; ok {
		if e.Op != v1alpha1.TalosConfigPatchAdd || v.applied[path] ||
			n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" || n.Value != e.Value {
			return false
		}
		v.applied[path] = true
		return true
	}
	if n.Kind != yaml.MappingNode || n.ShortTag() != "!!map" || len(n.Content) == 0 || !v.isEditPrefix(path) {
		return false
	}
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || !v.addedNode(n.Content[i+1], childPath(path, k.Value)) {
			return false
		}
	}
	return true
}

type canonicalConfigPatchPlan struct {
	Version          int                               `json:"version"`
	Kind             string                            `json:"kind"`
	CatalogUID       string                            `json:"catalogUID"`
	Grant            v1alpha1.CatalogGrant             `json:"grant"`
	Config           GrantConfig                       `json:"config"`
	Namespace        string                            `json:"namespace"`
	Name             string                            `json:"name"`
	UID              string                            `json:"uid"`
	Requester        v1alpha1.ServiceAccountReference  `json:"requester"`
	RequesterUID     string                            `json:"requesterUID"`
	RequestName      string                            `json:"requestName"`
	RequestUID       string                            `json:"requestUID"`
	Reason           string                            `json:"reason"`
	Duration         string                            `json:"duration"`
	Edits            []v1alpha1.TalosConfigPatchEdit   `json:"edits"`
	Node             string                            `json:"node"`
	Endpoint         string                            `json:"endpoint"`
	TalosReleaseLine string                            `json:"talosReleaseLine"`
	NodeEvidence     string                            `json:"nodeEvidenceSHA256"`
	ApplyMode        string                            `json:"applyMode"`
	BaselineSHA256   string                            `json:"baselineSHA256"`
	CandidateSHA256  string                            `json:"candidateSHA256"`
	Changes          []v1alpha1.TalosConfigPatchChange `json:"changes"`
	Revision         string                            `json:"revision"`
	GatheredAt       string                            `json:"gatheredAt"`
	ValidUntil       string                            `json:"validUntil"`
}

// configPatchTalosVersionRe is the only form of a node-reported Talos version
// a preview accepts. The parsed numbers only select a release line; none of
// them is published.
var configPatchTalosVersionRe = regexp.MustCompile(`^v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)

var sha256DigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// configPatchSupportedTalosReleaseLines are the Talos release lines a preview
// supports, the ones whose machine config and API behavior the preview was
// checked against (v1.10 and v1.11, through v1.11.6 as deployed). line is the
// provider-owned literal a preview publishes; nothing else about the reported
// version leaves the provider.
var configPatchSupportedTalosReleaseLines = []struct {
	major, minor uint64
	line         string
}{
	{1, 10, "v1.10"},
	{1, 11, "v1.11"},
}

// ConfigPatchTalosReleaseLine returns the provider-owned literal of the
// supported release line ("v1.10" or "v1.11") that the node-reported Talos
// version tag belongs to, if the tag is exactly vMAJOR.MINOR.PATCH. The
// reported patch number is never part of the result. Anything else, including
// pre-release or build suffixes and well-formed tags of other release lines, is
// refused without echoing the value.
func ConfigPatchTalosReleaseLine(tag string) (string, error) {
	m := configPatchTalosVersionRe.FindStringSubmatch(tag)
	if m == nil {
		return "", errors.New("the node reported a Talos version that is not a plain vMAJOR.MINOR.PATCH release")
	}
	var n [2]uint64
	for i := range n {
		v, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return "", errors.New("the node reported a Talos version that is not a plain vMAJOR.MINOR.PATCH release")
		}
		n[i] = v
	}
	for _, rel := range configPatchSupportedTalosReleaseLines {
		if n[0] == rel.major && n[1] == rel.minor {
			return rel.line, nil
		}
	}
	return "", errors.New("the node reported a Talos version that is not on a supported release line for ConfigPatch previews")
}

// supportedConfigPatchTalosReleaseLine reports whether v is one of the
// provider-owned release-line literals a preview may publish.
func supportedConfigPatchTalosReleaseLine(v string) bool {
	for _, rel := range configPatchSupportedTalosReleaseLines {
		if v == rel.line {
			return true
		}
	}
	return false
}

// ConfigPatchNodeEvidence is what a preview observed about the node. None of
// it is published; NodeEvidenceSHA256 commits to it. TalosVersion is the full
// tag the node reported, patch number included; only its release line is
// published.
type ConfigPatchNodeEvidence struct {
	TalosVersion string
	Hostname     string
	HardwareUUID string
	BootProof    string
}

// ConfigPatchNodeEvidenceSHA256 returns "sha256:<hex>" over a versioned,
// length-prefixed encoding of ev followed by the whole raw active machine
// config. The config's secret material makes the commitment infeasible to
// invert or confirm guesses against, so it can be published while the
// reported strings stay private; anyone who reads the same config and the
// same evidence again gets the same value.
func ConfigPatchNodeEvidenceSHA256(ev ConfigPatchNodeEvidence, rawConfig []byte) string {
	h := sha256.New()
	write := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	write([]byte("jita.axolotl.cloud/configpatch-node-evidence/v1"))
	for _, f := range []string{ev.TalosVersion, ev.Hostname, ev.HardwareUUID, ev.BootProof} {
		write([]byte(f))
	}
	write(rawConfig)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// ConfigPatchPlanDigest computes the "sha256:<hex>" digest of the canonical
// ConfigPatch plan: SHA-256 over the whole canonical JSON envelope binding the
// catalog, the effective grant, the request, the target object, the node
// identity, the edits, the leaf changes, and SHA-256 commitments to the whole
// baseline and candidate config bytes. It never hashes an individual secret.
func ConfigPatchPlanDigest(tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, preview *v1alpha1.TalosConfigPatchPreview) (string, error) {
	if tu == nil || ar == nil || ac == nil || preview == nil {
		return "", errors.New("ConfigPatch plan is incomplete")
	}
	if ac.UID == "" || ar.UID == "" || tu.UID == "" || tu.Spec.ConfigPatch == nil ||
		tu.Spec.Operation != v1alpha1.TalosOperationConfigPatch || len(tu.Spec.Nodes) != 1 ||
		preview.AccessRequestUID != ar.UID || preview.Revision == "" ||
		tu.Namespace != ar.Namespace || ar.Spec.Target != FormatControllerTarget(tu.Name, tu.UID) ||
		ar.Spec.Requester != tu.Spec.Requester || ar.Spec.RequesterUID == "" || ar.Spec.RequesterUID != tu.Spec.RequesterUID {
		return "", errors.New("ConfigPatch plan is not bound to this AccessRequest and TalosUpgrade")
	}
	var grant v1alpha1.CatalogGrant
	found := false
	for _, g := range ac.Spec.Grants {
		if g.Name == ar.Spec.Grant {
			grant, found = g, true
			break
		}
	}
	if !found || grant.Provider != ProviderName {
		return "", errors.New("the ConfigPatch grant no longer exists")
	}
	cfg, err := ParseConfig(grant)
	if err != nil || cfg.EffectiveMode() != ModeController || cfg.Operation != v1alpha1.TalosOperationConfigPatch {
		return "", errors.New("the grant is not a ConfigPatch controller grant")
	}
	if preview.Node != tu.Spec.Nodes[0] || preview.Endpoint == "" || preview.Endpoint != cfg.Endpoints[preview.Node] {
		return "", errors.New("the ConfigPatch preview node or endpoint does not match the request and grant")
	}
	if !supportedConfigPatchTalosReleaseLine(preview.TalosReleaseLine) || !sha256DigestRe.MatchString(preview.NodeEvidenceSHA256) {
		return "", errors.New("the ConfigPatch preview's node evidence is malformed")
	}
	duration := grant.DefaultDuration
	if ar.Spec.Duration != nil {
		duration = *ar.Spec.Duration
	}
	grant.Config = nil
	raw, err := json.Marshal(canonicalConfigPatchPlan{
		Version:          configPatchPlanVersion,
		Kind:             "TalosConfigPatch",
		CatalogUID:       string(ac.UID),
		Grant:            grant,
		Config:           cfg,
		Namespace:        tu.Namespace,
		Name:             tu.Name,
		UID:              string(tu.UID),
		Requester:        ar.Spec.Requester,
		RequesterUID:     ar.Spec.RequesterUID,
		RequestName:      ar.Name,
		RequestUID:       string(ar.UID),
		Reason:           ar.Spec.Reason,
		Duration:         duration.Duration.String(),
		Edits:            tu.Spec.ConfigPatch.Edits,
		Node:             preview.Node,
		Endpoint:         preview.Endpoint,
		TalosReleaseLine: preview.TalosReleaseLine,
		NodeEvidence:     preview.NodeEvidenceSHA256,
		ApplyMode:        ConfigPatchApplyMode,
		BaselineSHA256:   preview.BaselineSHA256,
		CandidateSHA256:  preview.CandidateSHA256,
		Changes:          preview.Changes,
		Revision:         preview.Revision,
		GatheredAt:       canonicalTime(preview.GatheredAt),
		ValidUntil:       canonicalTime(preview.ValidUntil),
	})
	if err != nil {
		return "", fmt.Errorf("marshal canonical ConfigPatch plan: %w", err)
	}
	return sha256Digest(raw), nil
}

func canonicalTime(t metav1.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// CheckConfigPatchPreview verifies that a published preview still belongs to
// this pending request, matches the spec and live grant, and recomputes to
// its digest.
func CheckConfigPatchPreview(tu *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog) error {
	p := tu.Status.ConfigPatch
	if p == nil {
		return errors.New("no ConfigPatch preview has been published")
	}
	if tu.Spec.ConfigPatch == nil || len(tu.Spec.Nodes) != 1 || p.Node != tu.Spec.Nodes[0] ||
		p.AccessRequestUID != ar.UID || p.AccessRequestName != ar.Name ||
		len(p.Changes) != len(tu.Spec.ConfigPatch.Edits) ||
		!p.ValidUntil.After(p.GatheredAt.Time) || p.ValidUntil.After(p.GatheredAt.Add(ConfigPatchPreviewTTL)) {
		return errors.New("the ConfigPatch preview does not match this request")
	}
	for i, e := range tu.Spec.ConfigPatch.Edits {
		if err := checkPublishedChange(e, p.Changes[i]); err != nil {
			return err
		}
	}
	digest, err := ConfigPatchPlanDigest(tu, ar, ac, p)
	if err != nil {
		return err
	}
	if digest != p.PlanDigest {
		return errors.New("the ConfigPatch preview digest no longer matches the grant or request")
	}
	return nil
}

// ConfigPatchPreviewFresh reports whether now is inside the preview's
// validity window.
func ConfigPatchPreviewFresh(p *v1alpha1.TalosConfigPatchPreview, now time.Time) bool {
	return p != nil && !now.Before(p.GatheredAt.Time) && now.Before(p.ValidUntil.Time)
}
