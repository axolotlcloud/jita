package talos

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/config/encoder"
	"go.yaml.in/yaml/v3"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/axolotlcloud/jita/api/v1alpha1"
)

const (
	testEtcdImage  = "gcr.io/etcd-development/etcd:v3.5.21"
	verbosityPath  = "/cluster/scheduler/extraArgs/v"
	schedulerImage = "        image: registry.k8s.io/kube-scheduler:v1.33.2\n"
)

// withSchedulerArgs adds a scheduler extraArgs block to a fixture.
func withSchedulerArgs(fixture, args string) string {
	return strings.Replace(fixture, schedulerImage, schedulerImage+"        extraArgs:\n"+args, 1)
}

// withVerbosity sets the scheduler's current v argument in a fixture.
func withVerbosity(fixture, v string) string {
	return withSchedulerArgs(fixture, "            v: "+v+"\n")
}

// flattenYAML maps every leaf path to its tag and value. Empty mappings and
// sequences are leaves too.
func flattenYAML(n *yaml.Node, prefix string, out map[string]string) {
	switch n.Kind {
	case yaml.DocumentNode:
		flattenYAML(n.Content[0], prefix, out)
	case yaml.MappingNode:
		if len(n.Content) == 0 {
			out[prefix] = "{}"
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			flattenYAML(n.Content[i+1], prefix+"/"+strconv.Quote(n.Content[i].Value), out)
		}
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			out[prefix] = "[]"
			return
		}
		for i, c := range n.Content {
			flattenYAML(c, prefix+"/["+strconv.Itoa(i)+"]", out)
		}
	case yaml.ScalarNode:
		out[prefix] = n.ShortTag() + "\x00" + n.Value
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// secretSentinels are planted in every secret-bearing field of the fixture.
// Keys and certificates are base64-encoded bytes in the v1alpha1 schema.
var secretSentinels = []string{
	"SENTINEL-machine-token",
	"SENTINEL-machine-ca-key",
	"SENTINEL-wg-private-key",
	"SENTINEL-equinix-token",
	"SENTINEL-hcloud-token",
	"SENTINEL-file-content",
	"SENTINEL-proxy-password",
	"SENTINEL-registry-password",
	"SENTINEL-registry-auth",
	"SENTINEL-registry-identity-token",
	"SENTINEL-registry-client-key",
	"SENTINEL-disk-passphrase",
	"SENTINEL-cluster-secret",
	"SENTINEL-bootstrap-token",
	"SENTINEL-secretbox",
	"SENTINEL-aescbc",
	"SENTINEL-cluster-ca-key",
	"SENTINEL-aggregator-ca-key",
	"SENTINEL-service-account-key",
	"SENTINEL-etcd-ca-key",
	"SENTINEL-manifest-header",
	"SENTINEL-inline-manifest",
	"SENTINEL-apiserver-arg",
	"SENTINEL-kubelet-arg",
}

// secretFixture is a Talos v1.11-style control-plane config with a value in
// every field that Talos redacts, plus free-form fields that can carry secrets.
func secretFixture() string {
	return fmt.Sprintf(`version: v1alpha1
debug: false
persist: true
machine:
    type: controlplane
    token: SENTINEL-machine-token
    ca:
        crt: %[1]s
        key: %[2]s
    certSANs: []
    kubelet:
        image: ghcr.io/siderolabs/kubelet:v1.33.2
        extraArgs:
            bootstrap-token: SENTINEL-kubelet-arg
    network:
        interfaces:
            - interface: eth0
              wireguard:
                  privateKey: SENTINEL-wg-private-key
                  listenPort: 51111
              vip:
                  ip: 10.0.0.5
                  equinixMetal:
                      apiToken: SENTINEL-equinix-token
              vlans:
                  - vlanId: 10
                    vip:
                        ip: 10.0.1.5
                        hcloud:
                            apiToken: SENTINEL-hcloud-token
    files:
        - content: SENTINEL-file-content
          permissions: 0o644
          path: /var/etc/secret.conf
          op: create
    env:
        https_proxy: http://user:SENTINEL-proxy-password@proxy:3128
    install:
        disk: /dev/sda
        image: ghcr.io/siderolabs/installer:v1.11.6
    registries:
        config:
            registry.example.com:
                auth:
                    username: robot
                    password: SENTINEL-registry-password
                    auth: SENTINEL-registry-auth
                    identityToken: SENTINEL-registry-identity-token
                tls:
                    clientIdentity:
                        crt: %[1]s
                        key: %[3]s
    systemDiskEncryption:
        state:
            provider: luks2
            keys:
                - static:
                      passphrase: SENTINEL-disk-passphrase
                  slot: 0
cluster:
    id: Y2x1c3Rlci1pZA==
    secret: SENTINEL-cluster-secret
    controlPlane:
        endpoint: https://10.0.0.5:6443
    clusterName: test
    network:
        dnsDomain: cluster.local
        podSubnets:
            - 10.244.0.0/16
        serviceSubnets:
            - 10.96.0.0/12
    token: SENTINEL-bootstrap-token
    secretboxEncryptionSecret: SENTINEL-secretbox
    aescbcEncryptionSecret: SENTINEL-aescbc
    ca:
        crt: %[1]s
        key: %[4]s
    aggregatorCA:
        crt: %[1]s
        key: %[5]s
    serviceAccount:
        key: %[6]s
    apiServer:
        image: registry.k8s.io/kube-apiserver:v1.33.2
        extraArgs:
            token-auth-file: SENTINEL-apiserver-arg
    controllerManager:
        image: registry.k8s.io/kube-controller-manager:v1.33.2
    scheduler:
        image: registry.k8s.io/kube-scheduler:v1.33.2
    etcd:
        image: %[8]s
        ca:
            crt: %[1]s
            key: %[7]s
    extraManifestHeaders:
        Authorization: SENTINEL-manifest-header
    inlineManifests:
        - name: secret-manifest
          contents: SENTINEL-inline-manifest
`,
		b64("public-crt"),
		b64("SENTINEL-machine-ca-key"),
		b64("SENTINEL-registry-client-key"),
		b64("SENTINEL-cluster-ca-key"),
		b64("SENTINEL-aggregator-ca-key"),
		b64("SENTINEL-service-account-key"),
		b64("SENTINEL-etcd-ca-key"),
		testEtcdImage,
	)
}

func assertNoSentinel(t *testing.T, label, s string) {
	t.Helper()
	for _, sentinel := range secretSentinels {
		if strings.Contains(s, sentinel) || strings.Contains(s, b64(sentinel)) {
			t.Fatalf("%s leaked secret %q: %s", label, sentinel, s)
		}
	}
	if strings.Contains(s, "SENTINEL") {
		t.Fatalf("%s leaked a secret: %s", label, s)
	}
}

func configPatchGrantJSON(t *testing.T, cfg map[string]any) v1alpha1.CatalogGrant {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return configPatchGrantRaw(raw)
}

func configPatchGrantRaw(raw []byte) v1alpha1.CatalogGrant {
	return v1alpha1.CatalogGrant{
		Name:            "talos-config-patch",
		Provider:        ProviderName,
		DefaultDuration: metav1.Duration{Duration: 15 * time.Minute},
		MaxDuration:     metav1.Duration{Duration: 30 * time.Minute},
		Target:          v1alpha1.TargetRequired,
		Config:          &apiextensionsv1.JSON{Raw: raw},
	}
}

func baseConfigPatchConfig() map[string]any {
	return map[string]any{
		"mode":      ModeController,
		"operation": "ConfigPatch",
		"endpoints": map[string]string{"cp-1": "10.0.0.11:50000", "cp-2": "10.0.0.12:50000"},
		"configPatch": map[string]any{
			"allowedEdits": []map[string]string{
				{"path": verbosityPath, "valuePattern": `^[0-4]$`},
			},
		},
	}
}

func mustConfigPatchConfig(t *testing.T) (v1alpha1.CatalogGrant, GrantConfig) {
	t.Helper()
	grant := configPatchGrantJSON(t, baseConfigPatchConfig())
	cfg, err := ParseConfig(grant)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	return grant, cfg
}

func edits(e ...v1alpha1.TalosConfigPatchEdit) *v1alpha1.TalosConfigPatchSpec {
	return &v1alpha1.TalosConfigPatchSpec{Edits: e}
}

func replaceEdit(path, value string) v1alpha1.TalosConfigPatchEdit {
	return v1alpha1.TalosConfigPatchEdit{Op: v1alpha1.TalosConfigPatchReplace, Path: path, Value: value}
}

func addEdit(path, value string) v1alpha1.TalosConfigPatchEdit {
	return v1alpha1.TalosConfigPatchEdit{Op: v1alpha1.TalosConfigPatchAdd, Path: path, Value: value}
}

func TestParseConfigPatchPathRejectsPointerTricks(t *testing.T) {
	for _, ok := range []string{
		"/cluster/etcd/image",
		"/cluster/scheduler/extraArgs/bind-address",
	} {
		if _, err := ParseConfigPatchPath(ok); err != nil {
			t.Errorf("ParseConfigPatchPath(%q) = %v, want ok", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"/",
		"cluster/etcd/image",
		"#/cluster/etcd/image",
		"/cluster/etcd/image/",
		"//cluster/etcd/image",
		"/cluster//etcd/image",
		"/cluster/etcd/./image",
		"/cluster/etcd/../etcd/image",
		"/cluster/etcd~1image",
		"/cluster/etcd/~1image",
		"/cluster/etcd/image~0",
		"/cluster/etcd/im~2age",
		"/cluster/etcd/image%2F",
		"/cluster/etcd/image ",
		"/cluster/etcd/image\x00",
		"/cluster/etcd/image\n",
		"/cluster/etcd/ımage",
		"/cluster／etcd/image",
		"/cluster/scheduler/extraArgs/0",
		"/cluster/scheduler/extraArgs/-",
		"/machine/files/0/content",
		"/cluster/etcd/image/",
		"/a/b/c/d/e/f/g/h/i",
		"/" + strings.Repeat("a", 64),
	} {
		if _, err := ParseConfigPatchPath(bad); err == nil {
			t.Errorf("ParseConfigPatchPath(%q) accepted a non-canonical pointer", bad)
		}
	}
}

func TestConfigPatchGrantValidation(t *testing.T) {
	if _, err := ParseConfig(configPatchGrantJSON(t, baseConfigPatchConfig())); err != nil {
		t.Fatalf("valid ConfigPatch grant rejected: %v", err)
	}
	withEdits := func(rules ...map[string]string) map[string]any {
		c := baseConfigPatchConfig()
		c["configPatch"] = map[string]any{"allowedEdits": rules}
		return c
	}
	withEndpoint := func(ep string) map[string]any {
		c := baseConfigPatchConfig()
		c["endpoints"] = map[string]string{"cp-1": ep}
		return c
	}
	rule := func(path, pattern string) map[string]string {
		return map[string]string{"path": path, "valuePattern": pattern}
	}
	cases := map[string]map[string]any{
		"no policy": func() map[string]any {
			c := baseConfigPatchConfig()
			delete(c, "configPatch")
			return c
		}(),
		"empty allowedEdits":         withEdits(),
		"outside ceiling":            withEdits(rule("/machine/install/image", "^.*$")),
		"etcd image":                 withEdits(rule("/cluster/etcd/image", "^.*$")),
		"scheduler bind-address":     withEdits(rule("/cluster/scheduler/extraArgs/bind-address", "^.*$")),
		"scheduler profiling":        withEdits(rule("/cluster/scheduler/extraArgs/profiling", "^.*$")),
		"controller-manager v":       withEdits(rule("/cluster/controllerManager/extraArgs/v", "^.*$")),
		"kubelet image":              withEdits(rule("/machine/kubelet/image", "^.*$")),
		"apiserver image":            withEdits(rule("/cluster/apiServer/image", "^.*$")),
		"arbitrary extraArg":         withEdits(rule("/cluster/scheduler/extraArgs/kubeconfig", "^.*$")),
		"parent mapping":             withEdits(rule("/cluster/scheduler", "^.*$")),
		"parent extraArgs":           withEdits(rule("/cluster/scheduler/extraArgs", "^.*$")),
		"root-level":                 withEdits(rule("/cluster", "^.*$")),
		"escaped pointer":            withEdits(rule("/cluster/scheduler/extraArgs~1v", "^.*$")),
		"escaped segment":            withEdits(rule("/cluster/scheduler/~1extraArgs/v", "^.*$")),
		"trailing slash":             withEdits(rule(verbosityPath+"/", "^.*$")),
		"case variant":               withEdits(rule("/Cluster/scheduler/extraArgs/v", "^.*$")),
		"unanchored pattern":         withEdits(rule(verbosityPath, "[0-4]")),
		"half-anchored pattern":      withEdits(rule(verbosityPath, "^[0-4]")),
		"invalid pattern":            withEdits(rule(verbosityPath, "^([0-4]$")),
		"duplicate path":             withEdits(rule(verbosityPath, "^1$"), rule(verbosityPath, "^2$")),
		"allowedImagePattern":        func() map[string]any { c := baseConfigPatchConfig(); c["allowedImagePattern"] = "^a$"; return c }(),
		"maxVersion":                 func() map[string]any { c := baseConfigPatchConfig(); c["maxVersion"] = "v1.10.9"; return c }(),
		"DNS endpoint":               withEndpoint("cp-1.example.com:50000"),
		"DNS endpoint without port":  withEndpoint("cp-1.example.com"),
		"IPv6 zone":                  withEndpoint("fe80::1%eth0"),
		"IPv4-mapped IPv6":           withEndpoint("[::ffff:10.0.0.11]:50000"),
		"non-canonical IPv6":         withEndpoint("[fd00::0011]:50000"),
		"zero port":                  withEndpoint("10.0.0.11:0"),
		"port out of range":          withEndpoint("10.0.0.11:65536"),
		"port with leading zero":     withEndpoint("10.0.0.11:050000"),
		"IPv4 with leading zero":     withEndpoint("010.0.0.11"),
		"endpoint with URL scheme":   withEndpoint("https://10.0.0.11:50000"),
		"endpoint with trailing dot": withEndpoint("10.0.0.11."),
		"etcdEndpoints": func() map[string]any {
			c := baseConfigPatchConfig()
			c["etcdEndpoints"] = map[string]string{"cp-1": "10.0.0.11"}
			return c
		}(),
		"configPatch on Reboot": func() map[string]any { c := baseConfigPatchConfig(); c["operation"] = "Reboot"; return c }(),
		"configPatch on cert mode": func() map[string]any {
			c := baseConfigPatchConfig()
			delete(c, "operation")
			c["mode"] = ModeCert
			return c
		}(),
	}
	for _, secret := range []string{
		"/machine/token", "/machine/ca/key", "/cluster/secret", "/cluster/token", "/cluster/ca/key",
		"/cluster/aggregatorCA/key", "/cluster/serviceAccount/key", "/cluster/etcd/ca/key",
		"/cluster/aescbcEncryptionSecret", "/cluster/secretboxEncryptionSecret",
		"/cluster/apiServer/extraArgs/token-auth-file", "/cluster/etcd/extraArgs/peer-key-file",
		"/machine/env/https-proxy", "/machine/kubelet/extraArgs/bootstrap-token",
		"/cluster/extraManifestHeaders/Authorization", "/machine/ca", "/cluster/etcd/ca",
	} {
		cases["secret "+secret] = withEdits(rule(secret, "^.*$"))
	}
	for name, c := range cases {
		if _, err := ParseConfig(configPatchGrantJSON(t, c)); err == nil {
			t.Errorf("%s: grant accepted, want rejection", name)
		}
	}
	for _, ep := range []string{"10.0.0.11", "10.0.0.11:50000", "fd00::11", "[fd00::11]:50000"} {
		if _, err := ParseConfig(configPatchGrantJSON(t, withEndpoint(ep))); err != nil {
			t.Errorf("pinned endpoint %q rejected: %v", ep, err)
		}
	}

	// The admission policy reads the exact, case-sensitive config.operation
	// key; Go's decoder doesn't. A grant must not look like ConfigPatch to one
	// and like something else to the other.
	base := `"mode":"controller","endpoints":{"cp-1":"10.0.0.11"},"configPatch":{"allowedEdits":[{"path":"` + verbosityPath + `","valuePattern":"^1$"}]}`
	for name, raw := range map[string]string{
		"capitalized key":       `{"Operation":"ConfigPatch",` + base + `}`,
		"shadowed by later key": `{"operation":"Reboot","Operation":"ConfigPatch",` + base + `}`,
	} {
		if _, err := ParseConfig(configPatchGrantRaw([]byte(raw))); err == nil {
			t.Errorf("%s: grant accepted, want rejection", name)
		}
	}
	if _, err := ParseConfig(configPatchGrantRaw([]byte(`{"operation":"ConfigPatch",` + base + `}`))); err != nil {
		t.Fatalf("exact key grant rejected: %v", err)
	}
}

func TestConfigPatchEndpointParsesPinnedAddresses(t *testing.T) {
	for ep, want := range map[string]string{
		"10.0.0.11":        "10.0.0.11:50000",
		"10.0.0.11:50001":  "10.0.0.11:50001",
		"fd00::11":         "[fd00::11]:50000",
		"[fd00::11]:50000": "[fd00::11]:50000",
	} {
		got, err := ConfigPatchEndpoint(ep)
		if err != nil || got.String() != want {
			t.Errorf("ConfigPatchEndpoint(%q) = %v, %v; want %s", ep, got, err, want)
		}
	}
}

// TestConfigPatchValuePatternIsFullMatch: a grant pattern must match the
// whole value even when a top-level alternation leaves each branch anchored
// at one end only.
func TestConfigPatchValuePatternIsFullMatch(t *testing.T) {
	for _, pattern := range []string{`^1|2$`, `^1|^2|3$`, `^(1)|2$`} {
		if !regexp.MustCompile(pattern).MatchString("10") {
			t.Fatalf("test pattern %q does not partially match 10", pattern)
		}
		c := baseConfigPatchConfig()
		c["configPatch"] = map[string]any{"allowedEdits": []map[string]string{{"path": verbosityPath, "valuePattern": pattern}}}
		cfg, err := ParseConfig(configPatchGrantJSON(t, c))
		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		if err := ValidateConfigPatchEdits(edits(replaceEdit(verbosityPath, "10")), cfg); !errors.Is(err, ErrConfigPatchRejected) {
			t.Errorf("%s: value 10 accepted by a partial match: %v", pattern, err)
		}
		if err := ValidateConfigPatchEdits(edits(replaceEdit(verbosityPath, "2")), cfg); err != nil {
			t.Errorf("%s: value 2 rejected: %v", pattern, err)
		}
	}
	c := baseConfigPatchConfig()
	c["configPatch"] = map[string]any{"allowedEdits": []map[string]string{{"path": verbosityPath, "valuePattern": `^1$|^2$`}}}
	cfg, err := ParseConfig(configPatchGrantJSON(t, c))
	if err != nil {
		t.Fatal(err)
	}
	for v, ok := range map[string]bool{"1": true, "2": true, "10": false, "12": false, "21": false} {
		if err := ValidateConfigPatchEdits(edits(replaceEdit(verbosityPath, v)), cfg); (err == nil) != ok {
			t.Errorf("value %s: err = %v, want ok=%v", v, err, ok)
		}
	}
}

func TestValidateConfigPatchEdits(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	ok := []*v1alpha1.TalosConfigPatchSpec{
		edits(replaceEdit(verbosityPath, "3")),
		edits(addEdit(verbosityPath, "0")),
	}
	for i, spec := range ok {
		if err := ValidateConfigPatchEdits(spec, cfg); err != nil {
			t.Errorf("ok[%d]: %v", i, err)
		}
	}
	tooMany := make([]v1alpha1.TalosConfigPatchEdit, 9)
	for i := range tooMany {
		tooMany[i] = replaceEdit(verbosityPath, "3")
	}
	bad := map[string]*v1alpha1.TalosConfigPatchSpec{
		"nil":                     nil,
		"empty":                   edits(),
		"too many":                edits(tooMany...),
		"remove op":               edits(v1alpha1.TalosConfigPatchEdit{Op: "remove", Path: verbosityPath, Value: "1"}),
		"move op":                 edits(v1alpha1.TalosConfigPatchEdit{Op: "move", Path: verbosityPath, Value: "1"}),
		"outside ceiling":         edits(replaceEdit("/cluster/etcd/image", testEtcdImage)),
		"secret path":             edits(replaceEdit("/cluster/secret", "x")),
		"pointer escape":          edits(replaceEdit("/cluster/scheduler/extraArgs~1v", "3")),
		"pointer to parent":       edits(replaceEdit("/cluster/scheduler/extraArgs", "3")),
		"duplicate path":          edits(replaceEdit(verbosityPath, "3"), replaceEdit(verbosityPath, "2")),
		"grant value pattern":     edits(replaceEdit(verbosityPath, "5")),
		"value with space":        edits(replaceEdit(verbosityPath, "3 --kubeconfig=/x")),
		"value with newline":      edits(replaceEdit(verbosityPath, "3\n")),
		"empty value":             edits(replaceEdit(verbosityPath, "")),
		"non-numeric value":       edits(replaceEdit(verbosityPath, "x")),
		"negative value":          edits(replaceEdit(verbosityPath, "-1")),
		"value with leading zero": edits(replaceEdit(verbosityPath, "03")),
	}
	for name, spec := range bad {
		err := ValidateConfigPatchEdits(spec, cfg)
		if !errors.Is(err, ErrConfigPatchRejected) {
			t.Errorf("%s: got %v, want ErrConfigPatchRejected", name, err)
		}
	}
	// The provider's own leaf check applies even when the grant pattern is
	// broader.
	c := baseConfigPatchConfig()
	c["configPatch"] = map[string]any{"allowedEdits": []map[string]string{{"path": verbosityPath, "valuePattern": `^[0-9]+$`}}}
	broad, err := ParseConfig(configPatchGrantJSON(t, c))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"11", "010", "99"} {
		if err := ValidateConfigPatchEdits(edits(replaceEdit(verbosityPath, v)), broad); !errors.Is(err, ErrConfigPatchRejected) {
			t.Errorf("value %s outside the provider ceiling accepted: %v", v, err)
		}
	}
}

func scalarIn(t *testing.T, raw []byte, path ...string) string {
	t.Helper()
	docs, err := decodeMachineConfigDocuments(raw)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := v1alpha1DocumentIndex(docs)
	if err != nil {
		t.Fatal(err)
	}
	return scalarAt(docs[idx].Content[0], path...)
}

func TestPreviewConfigPatchEditsRawTree(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	raw := []byte(withVerbosity(secretFixture(), `"2"`) + "---\napiVersion: v1alpha1\nkind: ExtensionServiceConfig\nname: example\nenvironment:\n    - KEY=value\n")

	got, err := PreviewConfigPatch(raw, edits(replaceEdit(verbosityPath, "3")), cfg)
	if err != nil {
		t.Fatalf("PreviewConfigPatch: %v", err)
	}
	if got.BaselineSHA256 != sha256Digest(raw) || got.CandidateSHA256 != sha256Digest(got.Candidate) || got.BaselineSHA256 == got.CandidateSHA256 {
		t.Fatalf("unexpected commitments %q %q", got.BaselineSHA256, got.CandidateSHA256)
	}
	if got.MachineType != "controlplane" || len(got.Changes) != 1 {
		t.Fatalf("unexpected result %+v", got)
	}
	if c := got.Changes[0]; c.OldValueState != v1alpha1.TalosConfigPatchOldValueShown || c.OldValue == nil || *c.OldValue != "2" || c.NewValue != "3" {
		t.Fatalf("unexpected change %+v", c)
	}
	// Talos machinery reads the candidate, every other document survives,
	// and the edited leaf carries the new value.
	prov, err := configloader.NewFromBytes(got.Candidate)
	if err != nil {
		t.Fatalf("candidate does not load: %v", err)
	}
	if len(prov.Documents()) != 2 {
		t.Fatalf("expected the extension document to survive, got %d documents", len(prov.Documents()))
	}
	if v := scalarIn(t, got.Candidate, "cluster", "scheduler", "extraArgs", "v"); v != "3" {
		t.Fatalf("scheduler v = %q", v)
	}
	// Every secret leaf survives byte-for-byte in the candidate.
	flat := func(b []byte) map[string]string {
		docs, err := decodeMachineConfigDocuments(b)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		flattenYAML(docs[0], "", out)
		return out
	}
	before, after := flat(raw), flat(got.Candidate)
	secrets := 0
	for k, v := range before {
		if IsSecretConfigPath(splitFlatPath(t, k)) {
			secrets++
			if after[k] != v {
				t.Fatalf("candidate changed secret leaf %s", k)
			}
		}
	}
	if secrets < 20 {
		t.Fatalf("only %d secret leaves checked", secrets)
	}
	out, _ := json.Marshal(got.Changes)
	assertNoSentinel(t, "changes", string(out))

	// An add creates the missing extraArgs mapping and has no old value.
	added, err := PreviewConfigPatch([]byte(secretFixture()), edits(addEdit(verbosityPath, "1")), cfg)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if c := added.Changes[0]; c.OldValueState != v1alpha1.TalosConfigPatchOldValueAbsent || c.OldValue != nil || c.NewValue != "1" {
		t.Fatalf("unexpected add change %+v", c)
	}
	if v := scalarIn(t, added.Candidate, "cluster", "scheduler", "extraArgs", "v"); v != "1" {
		t.Fatalf("added scheduler v = %q", v)
	}
}

// TestPreviewWithholdsUnvettedOldValues: an allowlisted path says nothing
// about what an operator stored there. Only vetted public literals are
// shown; anything else is withheld, never copied or summarized.
func TestPreviewWithholdsUnvettedOldValues(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	tu, ar, ac := configPatchObjects(t)
	tu.Spec.ConfigPatch = edits(replaceEdit(verbosityPath, "0"))
	for literal, want := range map[string]string{
		`"2"`:                           "2",
		`3`:                             "3",
		`"10"`:                          "10",
		`"SENTINEL-canary-token"`:       "",
		`SENTINEL-canary-plain`:         "",
		`"https://u:SENTINEL-pw@proxy"`: "",
		`"07"`:                          "",
		`"11"`:                          "",
		`"-1"`:                          "",
		`"3 "`:                          "",
		`" 3"`:                          "",
		`"3\n"`:                         "",
		`true`:                          "",
		`1e1`:                           "",
		`0x3`:                           "",
	} {
		got, err := PreviewConfigPatch([]byte(withVerbosity(secretFixture(), literal)), tu.Spec.ConfigPatch, cfg)
		if err != nil {
			t.Fatalf("%s: %v", literal, err)
		}
		c := got.Changes[0]
		switch want {
		case "":
			if c.OldValueState != v1alpha1.TalosConfigPatchOldValueWithheld || c.OldValue != nil {
				t.Errorf("%s: not withheld: %+v", literal, c)
			}
		default:
			if c.OldValueState != v1alpha1.TalosConfigPatchOldValueShown || c.OldValue == nil || *c.OldValue != want {
				t.Errorf("%s: got %+v, want shown %q", literal, c, want)
			}
		}
		// The published status, with its digest, carries no canary and
		// verifies.
		preview := testPreview(ar, got)
		if preview.PlanDigest, err = ConfigPatchPlanDigest(tu, ar, ac, preview); err != nil {
			t.Fatal(err)
		}
		tu.Status.ConfigPatch = preview
		out, err := json.Marshal(tu.Status)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSentinel(t, literal+" status", string(out))
		if err := CheckConfigPatchPreview(tu, ar, ac); err != nil {
			t.Errorf("%s: published preview does not verify: %v", literal, err)
		}
	}

	// The boundary itself refuses anything that isn't a ceiling leaf with a
	// public new value, so nothing upstream can route a value past it.
	old := "SENTINEL-machine-token"
	for name, tc := range map[string]struct {
		path, newValue string
	}{
		"secret path":      {"/machine/token", "SENTINEL-new"},
		"non-ceiling path": {"/cluster/etcd/image", testEtcdImage},
		"parent path":      {"/cluster/scheduler/extraArgs", "3"},
		"non-public value": {verbosityPath, "SENTINEL-new"},
		"malformed path":   {"/cluster/scheduler/extraArgs/v/", "3"},
	} {
		c, err := publishConfigPatchChange(tc.path, v1alpha1.TalosConfigPatchReplace, &old, tc.newValue)
		if !errors.Is(err, ErrConfigPatchRejected) {
			t.Errorf("%s: got %+v, %v", name, c, err)
		}
		assertNoSentinel(t, name+" error", fmt.Sprint(err))
	}
}

func TestPreviewConfigPatchRejectsUnsafeInputs(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	fixture := secretFixture()
	replaceV := edits(replaceEdit(verbosityPath, "3"))
	addV := edits(addEdit(verbosityPath, "3"))
	cases := []struct {
		name string
		raw  string
		spec *v1alpha1.TalosConfigPatchSpec
	}{
		{"add over an existing leaf", withVerbosity(fixture, `"2"`), addV},
		{"replace a missing leaf", fixture, replaceV},
		{"replace a missing leaf beside others", withSchedulerArgs(fixture, "            profiling: \"false\"\n"), replaceV},
		{"no-op replace", withVerbosity(fixture, `"3"`), replaceV},
		{"replace a mapping", withSchedulerArgs(fixture, "            v:\n                nested: x\n"), replaceV},
		{"replace a sequence", withSchedulerArgs(fixture, "            v:\n                - x\n"), replaceV},
		{"replace a null", withVerbosity(fixture, "null"), replaceV},
		{"parent is a sequence", strings.Replace(fixture, schedulerImage, schedulerImage+"        extraArgs:\n            - v\n", 1), addV},
		{"parent is null", strings.Replace(fixture, schedulerImage, schedulerImage+"        extraArgs: null\n", 1), addV},
		{"parent is a scalar", strings.Replace(fixture, schedulerImage, schedulerImage+"        extraArgs: x\n", 1), addV},
		{"anchor", strings.Replace(fixture, "    scheduler:\n", "    scheduler: &sched\n", 1), addV},
		{"alias", strings.Replace(fixture, "    scheduler:\n"+schedulerImage, "    scheduler:\n        image: &img registry.k8s.io/kube-scheduler:v1.33.2\n        other: *img\n", 1), addV},
		{"merge key", strings.Replace(fixture, "    scheduler:\n", "    scheduler:\n        <<: {image: x}\n", 1), addV},
		{"duplicate key", strings.Replace(fixture, "    scheduler:\n", "    etcd:\n        image: x\n    scheduler:\n", 1), addV},
		{"duplicate leaf", withSchedulerArgs(fixture, "            v: \"2\"\n            v: \"1\"\n"), replaceV},
		{"custom tag on the leaf", withVerbosity(fixture, `!custom "2"`), replaceV},
		{"custom tag elsewhere", strings.Replace(fixture, "debug: false", "debug: !custom false", 1), addV},
		{"two v1alpha1 documents", fixture + "---\n" + fixture, addV},
		{"no v1alpha1 document", "apiVersion: v1alpha1\nkind: ExtensionServiceConfig\nname: x\n", addV},
		{"worker node", strings.Replace(fixture, "type: controlplane", "type: worker", 1), addV},
		{"not YAML", "machine: [", addV},
		{"empty", "", addV},
		{"empty document", fixture + "---\n---\n", addV},
	}
	for _, tc := range cases {
		got, err := PreviewConfigPatch([]byte(tc.raw), tc.spec, cfg)
		if !errors.Is(err, ErrConfigPatchRejected) {
			t.Errorf("%s: got %+v, %v; want ErrConfigPatchRejected", tc.name, got, err)
			continue
		}
		assertNoSentinel(t, tc.name+" error", err.Error())
	}

	// An empty extraArgs mapping is filled, not replaced.
	empty := strings.Replace(fixture, schedulerImage, schedulerImage+"        extraArgs: {}\n", 1)
	if _, err := PreviewConfigPatch([]byte(empty), addV, cfg); err != nil {
		t.Fatalf("filling an empty extraArgs mapping: %v", err)
	}
}

func TestVerifyConfigPatchCandidateIsIndependent(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	raw := []byte(withSchedulerArgs(secretFixture(), "            v: \"2\"\n            profiling: \"false\"\n"))
	spec := edits(replaceEdit(verbosityPath, "3"))
	got, err := PreviewConfigPatch(raw, spec, cfg)
	if err != nil {
		t.Fatal(err)
	}
	good := string(got.Candidate)
	if err := verifyConfigPatchCandidate(raw, []byte(good), spec); err != nil {
		t.Fatalf("good candidate rejected: %v", err)
	}
	const newLeaf = "            v: \"3\"\n"
	if !strings.Contains(good, newLeaf) {
		t.Fatalf("candidate encodes the leaf differently:\n%s", good)
	}
	for name, cand := range map[string]string{
		"extra change":     strings.Replace(good, "registry.k8s.io/kube-scheduler:v1.33.2", "registry.k8s.io/kube-scheduler:v1.34.0", 1),
		"dropped secret":   strings.Replace(good, "SENTINEL-cluster-secret", "", 1),
		"wrong new value":  strings.Replace(good, newLeaf, "            v: \"4\"\n", 1),
		"retagged target":  strings.Replace(good, newLeaf, "            v: 3\n", 1),
		"removed target":   strings.Replace(good, newLeaf, "", 1),
		"renamed target":   strings.Replace(good, newLeaf, "            w: \"3\"\n", 1),
		"unchanged":        string(raw),
		"extra document":   good + "---\napiVersion: v1alpha1\nkind: ExtensionServiceConfig\nname: x\n",
		"retyped leaf":     strings.Replace(good, "persist: true", "persist: \"true\"", 1),
		"retagged sibling": strings.Replace(good, "debug: false", "debug: !!str false", 1),
		"added leaf":       strings.Replace(good, "debug: false\n", "debug: false\nextra: x\n", 1),
		"added sibling":    strings.Replace(good, newLeaf, newLeaf+"            w: \"1\"\n", 1),
		"reordered keys":   strings.Replace(good, "debug: false\npersist: true\n", "persist: true\ndebug: false\n", 1),
		"sequence to map":  strings.Replace(good, "        podSubnets:\n            - 10.244.0.0/16\n", "        podSubnets:\n            a: 10.244.0.0/16\n", 1),
	} {
		if cand == good {
			t.Fatalf("%s: test mutation did not apply", name)
		}
		if err := verifyConfigPatchCandidate(raw, []byte(cand), spec); !errors.Is(err, ErrConfigPatchRejected) {
			t.Errorf("%s: got %v, want rejection", name, err)
		}
	}

	// An add must appear exactly as requested, with nothing else in any
	// mapping it creates.
	rawAdd := []byte(secretFixture())
	addSpec := edits(addEdit(verbosityPath, "3"))
	added, err := PreviewConfigPatch(rawAdd, addSpec, cfg)
	if err != nil {
		t.Fatal(err)
	}
	goodAdd := string(added.Candidate)
	const newBlock = "        extraArgs:\n            v: \"3\"\n"
	if !strings.Contains(goodAdd, newBlock) {
		t.Fatalf("candidate encodes the add differently:\n%s", goodAdd)
	}
	for name, cand := range map[string]string{
		"omitted add":           string(rawAdd),
		"empty parent only":     strings.Replace(goodAdd, newBlock, "        extraArgs: {}\n", 1),
		"extra key in new map":  strings.Replace(goodAdd, newBlock, newBlock+"            w: \"1\"\n", 1),
		"add as int":            strings.Replace(goodAdd, newBlock, "        extraArgs:\n            v: 3\n", 1),
		"add under another key": strings.Replace(goodAdd, newBlock, "        extraArgz:\n            v: \"3\"\n", 1),
		"add with slash key":    strings.Replace(goodAdd, newBlock, "        extraArgs/v: \"3\"\n", 1),
	} {
		if cand == goodAdd {
			t.Fatalf("%s: test mutation did not apply", name)
		}
		if err := verifyConfigPatchCandidate(rawAdd, []byte(cand), addSpec); !errors.Is(err, ErrConfigPatchRejected) {
			t.Errorf("%s: got %v, want rejection", name, err)
		}
	}
	// Every requested edit must be present, not just the ones the writer
	// happened to apply.
	twoEdits := edits(addEdit(verbosityPath, "3"), addEdit("/cluster/scheduler/extraArgs/w", "1"))
	if err := verifyConfigPatchCandidate(rawAdd, []byte(goodAdd), twoEdits); !errors.Is(err, ErrConfigPatchRejected) {
		t.Fatalf("candidate missing an edit accepted: %v", err)
	}
}

// TestConfigPatchRedactionCoversTalosSecrets checks the classifier against
// Talos's own definition of secret fields: every leaf that machinery's
// RedactSecrets changes must be classified secret, can't be allowlisted, and
// never reaches the preview output.
func TestConfigPatchRedactionCoversTalosSecrets(t *testing.T) {
	raw := []byte(withVerbosity(secretFixture(), `"2"`))
	prov, err := configloader.NewFromBytes(raw)
	if err != nil {
		t.Fatalf("fixture does not load with Talos machinery: %v", err)
	}
	encode := func(b []byte) map[string]string {
		var n yaml.Node
		if err := yaml.Unmarshal(b, &n); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		flattenYAML(&n, "", out)
		return out
	}
	plain, err := prov.Clone().EncodeBytes(encoder.WithComments(encoder.CommentsDisabled))
	if err != nil {
		t.Fatal(err)
	}
	redacted, err := prov.RedactSecrets("REDACTED").EncodeBytes(encoder.WithComments(encoder.CommentsDisabled))
	if err != nil {
		t.Fatal(err)
	}
	before, after := encode(plain), encode(redacted)
	var talosSecretPaths [][]string
	for k, v := range before {
		if after[k] == v {
			continue
		}
		segs := splitFlatPath(t, k)
		talosSecretPaths = append(talosSecretPaths, segs)
		if !IsSecretConfigPath(segs) {
			t.Errorf("Talos redacts %v but IsSecretConfigPath does not", segs)
		}
	}
	// The fixture sets every field v1alpha1 Config.Redact touches.
	if len(talosSecretPaths) < 18 {
		t.Fatalf("Talos redacted only %d fields; the fixture is missing secret fields: %v", len(talosSecretPaths), talosSecretPaths)
	}

	// Free-form fields Talos doesn't redact can still carry secrets.
	for _, p := range [][]string{
		{"machine", "files", "[0]", "content"},
		{"machine", "env", "https_proxy"},
		{"machine", "kubelet", "extraArgs", "bootstrap-token"},
		{"cluster", "inlineManifests", "[0]", "contents"},
		{"cluster", "extraManifestHeaders", "Authorization"},
		{"cluster", "apiServer", "extraArgs", "token-auth-file"},
		{"cluster", "etcd", "ca"},
		{"cluster"},
	} {
		if !IsSecretConfigPath(p) {
			t.Errorf("IsSecretConfigPath(%v) = false", p)
		}
	}
	for _, p := range ConfigPatchCeilingPaths() {
		segs, _ := ParseConfigPatchPath(p)
		if IsSecretConfigPath(segs) {
			t.Errorf("ceiling path %s is classified secret", p)
		}
	}

	// No secret path can be allowlisted or edited, by any spelling.
	_, cfg := mustConfigPatchConfig(t)
	for _, segs := range talosSecretPaths {
		pointer := "/" + strings.Join(segs, "/")
		c := baseConfigPatchConfig()
		c["configPatch"] = map[string]any{"allowedEdits": []map[string]string{{"path": pointer, "valuePattern": "^.*$"}}}
		if _, err := ParseConfig(configPatchGrantJSON(t, c)); err == nil {
			t.Errorf("grant allowlisting %s accepted", pointer)
		}
		for _, op := range []v1alpha1.TalosConfigPatchOp{v1alpha1.TalosConfigPatchAdd, v1alpha1.TalosConfigPatchReplace} {
			spec := edits(v1alpha1.TalosConfigPatchEdit{Op: op, Path: pointer, Value: "x"})
			if _, err := PreviewConfigPatch(raw, spec, cfg); !errors.Is(err, ErrConfigPatchRejected) {
				t.Errorf("%s %s: got %v, want rejection", op, pointer, err)
			}
		}
	}

	// A full preview over the secret-laden fixture publishes none of it.
	tu, ar, ac := configPatchObjects(t)
	got, err := PreviewConfigPatch(raw, tu.Spec.ConfigPatch, cfg)
	if err != nil {
		t.Fatal(err)
	}
	preview := testPreview(ar, got)
	if preview.PlanDigest, err = ConfigPatchPlanDigest(tu, ar, ac, preview); err != nil {
		t.Fatal(err)
	}
	tu.Status.ConfigPatch = preview
	out, err := json.Marshal(tu.Status)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSentinel(t, "status", string(out))
	for k, v := range before {
		if IsSecretConfigPath(splitFlatPath(t, k)) && len(v) > 12 && strings.Contains(string(out), v[strings.IndexByte(v, 0)+1:]) {
			t.Fatalf("status contains the value of secret field %s", k)
		}
	}
}

func splitFlatPath(t *testing.T, k string) []string {
	t.Helper()
	var segs []string
	for _, part := range strings.Split(strings.TrimPrefix(k, "/"), "/") {
		if strings.HasPrefix(part, "[") {
			segs = append(segs, part)
			continue
		}
		var s string
		if err := json.Unmarshal([]byte(part), &s); err != nil {
			t.Fatalf("bad flat path %q: %v", k, err)
		}
		segs = append(segs, s)
	}
	return segs
}

func configPatchObjects(t *testing.T) (*v1alpha1.TalosUpgrade, *v1alpha1.AccessRequest, *v1alpha1.AccessCatalog) {
	t.Helper()
	grant := configPatchGrantJSON(t, baseConfigPatchConfig())
	requester := v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "upgrader"}
	tu := &v1alpha1.TalosUpgrade{
		ObjectMeta: metav1.ObjectMeta{Name: "patch-cp1", Namespace: "jita", UID: "tu-uid-1"},
		Spec: v1alpha1.TalosUpgradeSpec{
			Requester:    requester,
			RequesterUID: "sa-uid-1",
			Operation:    v1alpha1.TalosOperationConfigPatch,
			Nodes:        []string{"cp-1"},
			ConfigPatch:  edits(replaceEdit(verbosityPath, "3")),
		},
	}
	ar := &v1alpha1.AccessRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-patch-cp1", Namespace: "jita", UID: "ar-uid-1"},
		Spec: v1alpha1.AccessRequestSpec{
			Grant:        grant.Name,
			Target:       FormatControllerTarget(tu.Name, tu.UID),
			Requester:    requester,
			RequesterUID: "sa-uid-1",
			Reason:       "debug scheduling",
		},
		Status: v1alpha1.AccessRequestStatus{Phase: v1alpha1.PhasePending},
	}
	ac := &v1alpha1.AccessCatalog{
		ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultAccessCatalogName, UID: "catalog-uid-1"},
		Spec:       v1alpha1.AccessCatalogSpec{Grants: []v1alpha1.CatalogGrant{grant}},
	}
	return tu, ar, ac
}

func testPreview(ar *v1alpha1.AccessRequest, got *ConfigPatchCandidate) *v1alpha1.TalosConfigPatchPreview {
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	return &v1alpha1.TalosConfigPatchPreview{
		AccessRequestName: ar.Name,
		AccessRequestUID:  ar.UID,
		Node:              "cp-1",
		Endpoint:          "10.0.0.11:50000",
		TalosReleaseLine:  "v1.11",
		NodeEvidenceSHA256: ConfigPatchNodeEvidenceSHA256(ConfigPatchNodeEvidence{
			TalosVersion: "v1.11.6", Hostname: "cp-1", HardwareUUID: "uuid-cp-1", BootProof: "boot-time:1700000000",
		}, []byte("raw-config")),
		BaselineSHA256:  got.BaselineSHA256,
		CandidateSHA256: got.CandidateSHA256,
		Changes:         got.Changes,
		Revision:        "rev-1",
		GatheredAt:      metav1.NewTime(at),
		ValidUntil:      metav1.NewTime(at.Add(ConfigPatchPreviewTTL)),
	}
}

func TestConfigPatchPlanDigestStable(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	tu, ar, ac := configPatchObjects(t)
	raw := withVerbosity(secretFixture(), `"2"`)
	got, err := PreviewConfigPatch([]byte(raw), tu.Spec.ConfigPatch, cfg)
	if err != nil {
		t.Fatal(err)
	}
	preview := testPreview(ar, got)
	digest, err := ConfigPatchPlanDigest(tu, ar, ac, preview)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		t.Fatalf("digest %q is not sha256:<hex>", digest)
	}
	// The same raw bytes and inputs always produce the same commitments and
	// digest, including across separate previews.
	again, err := PreviewConfigPatch([]byte(raw), tu.Spec.ConfigPatch, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if again.BaselineSHA256 != got.BaselineSHA256 || again.CandidateSHA256 != got.CandidateSHA256 {
		t.Fatal("commitments are not deterministic")
	}
	for i := 0; i < 20; i++ {
		if d, _ := ConfigPatchPlanDigest(tu, ar, ac, testPreview(ar, again)); d != digest {
			t.Fatalf("digest changed between runs: %s != %s", d, digest)
		}
	}
	// Key order and whitespace in the grant config are not authorization
	// changes.
	reordered := ac.DeepCopy()
	reordered.Spec.Grants[0].Config.Raw = []byte(`{
		"configPatch": {"allowedEdits": [
			{"valuePattern": "^[0-4]$", "path": "/cluster/scheduler/extraArgs/v"}]},
		"endpoints": {"cp-2": "10.0.0.12:50000", "cp-1": "10.0.0.11:50000"},
		"operation": "ConfigPatch",
		"mode": "controller"}`)
	if d, err := ConfigPatchPlanDigest(tu, ar, reordered, preview); err != nil || d != digest {
		t.Fatalf("reordered grant config changed the digest: %s, %v", d, err)
	}
	// Pin the canonical form so refactors can't silently change it.
	const golden = "sha256:c8ebe99292246d030e9c941b2950eda82082f0a4bda9f900ee69cc6a6b5ad24d"
	if digest != golden {
		t.Errorf("canonical digest changed: got %s, want %s", digest, golden)
	}

	tu.Status.ConfigPatch = preview.DeepCopy()
	tu.Status.ConfigPatch.PlanDigest = digest
	if err := CheckConfigPatchPreview(tu, ar, ac); err != nil {
		t.Fatalf("CheckConfigPatchPreview: %v", err)
	}

	mutations := map[string]func(*v1alpha1.TalosUpgrade, *v1alpha1.AccessRequest, *v1alpha1.AccessCatalog, *v1alpha1.TalosConfigPatchPreview){
		"edit value": func(tu *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, _ *v1alpha1.TalosConfigPatchPreview) {
			tu.Spec.ConfigPatch.Edits[0].Value = "4"
		},
		"baseline bytes": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.BaselineSHA256 = sha256Digest([]byte(raw + "\n"))
		},
		"candidate bytes": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.CandidateSHA256 = sha256Digest([]byte("other"))
		},
		"old value": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			v := "1"
			p.Changes[0].OldValue = &v
		},
		"old value withheld": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.Changes[0].OldValueState, p.Changes[0].OldValue = v1alpha1.TalosConfigPatchOldValueWithheld, nil
		},
		"revision": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.Revision = "rev-2"
		},
		"gathered at": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.GatheredAt = metav1.NewTime(p.GatheredAt.Add(time.Second))
		},
		"node evidence": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.NodeEvidenceSHA256 = ConfigPatchNodeEvidenceSHA256(ConfigPatchNodeEvidence{
				TalosVersion: "v1.11.6", Hostname: "cp-1", HardwareUUID: "uuid-other", BootProof: "boot-time:1700000000",
			}, []byte("raw-config"))
		},
		"talos release line": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.TalosReleaseLine = "v1.10"
		},
		"valid until": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, p *v1alpha1.TalosConfigPatchPreview) {
			p.ValidUntil = metav1.NewTime(p.ValidUntil.Add(-time.Minute))
		},
		"catalog UID": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, _ *v1alpha1.TalosConfigPatchPreview) {
			ac.UID = "catalog-uid-2"
		},
		"grant value pattern": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, _ *v1alpha1.TalosConfigPatchPreview) {
			c := baseConfigPatchConfig()
			c["configPatch"].(map[string]any)["allowedEdits"].([]map[string]string)[0]["valuePattern"] = `^[0-3]$`
			raw, _ := json.Marshal(c)
			ac.Spec.Grants[0].Config.Raw = raw
		},
		"grant endpoint": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, _ *v1alpha1.TalosConfigPatchPreview) {
			c := baseConfigPatchConfig()
			c["endpoints"] = map[string]string{"cp-1": "10.0.0.11:50000", "cp-2": "10.0.0.99:50000"}
			raw, _ := json.Marshal(c)
			ac.Spec.Grants[0].Config.Raw = raw
		},
		"grant max duration": func(_ *v1alpha1.TalosUpgrade, _ *v1alpha1.AccessRequest, ac *v1alpha1.AccessCatalog, _ *v1alpha1.TalosConfigPatchPreview) {
			ac.Spec.Grants[0].MaxDuration = metav1.Duration{Duration: time.Hour}
		},
		"request duration": func(_ *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, _ *v1alpha1.TalosConfigPatchPreview) {
			ar.Spec.Duration = &metav1.Duration{Duration: 20 * time.Minute}
		},
		"request reason": func(_ *v1alpha1.TalosUpgrade, ar *v1alpha1.AccessRequest, _ *v1alpha1.AccessCatalog, _ *v1alpha1.TalosConfigPatchPreview) {
			ar.Spec.Reason = "other"
		},
	}
	for name, mutate := range mutations {
		tu2, ar2, ac2 := tu.DeepCopy(), ar.DeepCopy(), ac.DeepCopy()
		p2 := preview.DeepCopy()
		mutate(tu2, ar2, ac2, p2)
		d, err := ConfigPatchPlanDigest(tu2, ar2, ac2, p2)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d == digest {
			t.Errorf("%s did not change the digest", name)
		}
	}

	// A published change that doesn't follow the publication rules is
	// refused even before the digest is checked.
	canary := "SENTINEL-canary"
	one := "1"
	for name, mutate := range map[string]func(*v1alpha1.TalosConfigPatchChange){
		"shown non-public value": func(c *v1alpha1.TalosConfigPatchChange) { c.OldValue = &canary },
		"withheld with a value": func(c *v1alpha1.TalosConfigPatchChange) {
			c.OldValueState, c.OldValue = v1alpha1.TalosConfigPatchOldValueWithheld, &one
		},
		"absent on replace": func(c *v1alpha1.TalosConfigPatchChange) {
			c.OldValueState, c.OldValue = v1alpha1.TalosConfigPatchOldValueAbsent, nil
		},
		"shown without a value": func(c *v1alpha1.TalosConfigPatchChange) { c.OldValue = nil },
		"unknown state":         func(c *v1alpha1.TalosConfigPatchChange) { c.OldValueState = "Redacted" },
		"other new value":       func(c *v1alpha1.TalosConfigPatchChange) { c.NewValue = "4" },
	} {
		tampered := tu.DeepCopy()
		mutate(&tampered.Status.ConfigPatch.Changes[0])
		if err := CheckConfigPatchPreview(tampered, ar, ac); err == nil {
			t.Errorf("%s: tampered preview accepted", name)
		}
	}

	// A preview bound to a different request, target, or requester has no
	// digest at all.
	other := ar.DeepCopy()
	other.UID = "ar-uid-2"
	if _, err := ConfigPatchPlanDigest(tu, other, ac, preview); err == nil {
		t.Fatal("digest computed for another request")
	}
	if err := CheckConfigPatchPreview(tu, other, ac); err == nil {
		t.Fatal("preview accepted for another request")
	}
	for name, mutate := range map[string]func(*v1alpha1.TalosConfigPatchPreview){
		"other node":     func(p *v1alpha1.TalosConfigPatchPreview) { p.Node = "cp-2"; p.Endpoint = "10.0.0.12:50000" },
		"other endpoint": func(p *v1alpha1.TalosConfigPatchPreview) { p.Endpoint = "10.0.0.99:50000" },
	} {
		p2 := preview.DeepCopy()
		mutate(p2)
		if _, err := ConfigPatchPlanDigest(tu, ar, ac, p2); err == nil {
			t.Errorf("%s: digest computed for a preview of another node", name)
		}
	}
	remapped := ac.DeepCopy()
	c := baseConfigPatchConfig()
	c["endpoints"] = map[string]string{"cp-1": "10.0.0.99:50000", "cp-2": "10.0.0.12:50000"}
	remapped.Spec.Grants[0].Config.Raw, _ = json.Marshal(c)
	if _, err := ConfigPatchPlanDigest(tu, ar, remapped, preview); err == nil {
		t.Fatal("digest computed after the grant remapped the target node")
	}
	wrongTarget := ar.DeepCopy()
	wrongTarget.Spec.Target = FormatControllerTarget(tu.Name, "other-uid")
	if _, err := ConfigPatchPlanDigest(tu, wrongTarget, ac, preview); err == nil {
		t.Fatal("digest computed for another target")
	}
	changedGrant := ac.DeepCopy()
	changedGrant.Spec.Grants[0].MaxDuration = metav1.Duration{Duration: time.Hour}
	if err := CheckConfigPatchPreview(tu, ar, changedGrant); err == nil {
		t.Fatal("preview accepted after the grant changed")
	}
	changedEdit := tu.DeepCopy()
	changedEdit.Spec.ConfigPatch.Edits[0].Value = "4"
	if err := CheckConfigPatchPreview(changedEdit, ar, ac); err == nil {
		t.Fatal("preview accepted for different edits")
	}
}

func TestConfigPatchIsPreviewOnly(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	tu, ar, _ := configPatchObjects(t)
	if _, err := ComputeUpgradePlan(tu, cfg); !errors.Is(err, ErrConfigPatchPreviewOnly) {
		t.Fatalf("ComputeUpgradePlan: got %v, want ErrConfigPatchPreviewOnly", err)
	}
	if err := ValidateUpgradeBinding(tu, ar, cfg, ""); err != nil {
		t.Fatalf("pending ConfigPatch request rejected: %v", err)
	}
	approved := ar.DeepCopy()
	approved.Status.Approvals = []v1alpha1.Approval{{By: "kubernetes:alice", Entry: "alice", At: metav1.Now()}}
	if err := ValidateUpgradeBinding(tu, approved, cfg, ""); !errors.Is(err, ErrConfigPatchPreviewOnly) {
		t.Fatalf("approved ConfigPatch: got %v, want ErrConfigPatchPreviewOnly", err)
	}
	bound := tu.DeepCopy()
	bound.Status.AccessRequestName, bound.Status.AccessRequestUID = ar.Name, ar.UID
	if err := ValidateUpgradeBinding(bound, ar, cfg, ""); !errors.Is(err, ErrConfigPatchPreviewOnly) {
		t.Fatalf("bound ConfigPatch: got %v, want ErrConfigPatchPreviewOnly", err)
	}
	disallowed := tu.DeepCopy()
	disallowed.Spec.ConfigPatch = edits(replaceEdit("/cluster/secret", "x"))
	if err := ValidateUpgradeBinding(disallowed, ar, cfg, ""); err == nil {
		t.Fatal("ConfigPatch with a secret path accepted")
	}
	twoNodes := tu.DeepCopy()
	twoNodes.Spec.Nodes = []string{"cp-1", "cp-2"}
	if err := ValidateUpgradeBinding(twoNodes, ar, cfg, ""); err == nil {
		t.Fatal("ConfigPatch with two nodes accepted")
	}
}

// TestConfigPatchNodeEvidenceIsPrivate: node-reported strings reach status
// only as a provider-owned release-line literal and a commitment that also
// covers the whole raw config.
func TestConfigPatchNodeEvidenceIsPrivate(t *testing.T) {
	for tag, want := range map[string]string{
		"v1.11.6": "v1.11", "v1.11.0": "v1.11", "v1.11.99": "v1.11", "v1.11.100": "v1.11",
		"v1.10.9": "v1.10", "v1.10.0": "v1.10", "v1.10.4823": "v1.10",
	} {
		if got, err := ConfigPatchTalosReleaseLine(tag); err != nil || got != want {
			t.Errorf("ConfigPatchTalosReleaseLine(%q) = %q, %v; want %q", tag, got, err, want)
		}
	}
	const canary = "SENTINEL-version"
	for _, tag := range []string{
		"", "1.11.6", "v1.11", "v1.11.6-alpha.1", "v1.11.6+build", "v01.11.6", "v1.11.6\n", " v1.11.6", "v1.11.6-" + canary, "v12345.0.0",
		// Well-formed tags of release lines the preview doesn't support.
		"v0.0.0", "v12.345.6789", "v1.9.5", "v1.12.0", "v2.11.6", "v1.1.10", "v11.0.0",
	} {
		got, err := ConfigPatchTalosReleaseLine(tag)
		if err == nil || got != "" {
			t.Errorf("ConfigPatchTalosReleaseLine(%q) = %q, %v; want a refusal", tag, got, err)
		}
		if err != nil && strings.Contains(err.Error(), canary) {
			t.Errorf("refusal echoes the reported version: %v", err)
		}
	}

	base := ConfigPatchNodeEvidence{TalosVersion: "v1.11.6", Hostname: "cp-1", HardwareUUID: "uuid-cp-1", BootProof: "boot-time:1700000000"}
	raw := []byte("machine: {}\n")
	want := ConfigPatchNodeEvidenceSHA256(base, raw)
	if !sha256DigestRe.MatchString(want) || ConfigPatchNodeEvidenceSHA256(base, raw) != want {
		t.Fatalf("commitment %q is not a deterministic sha256:<hex>", want)
	}
	for name, ev := range map[string]ConfigPatchNodeEvidence{
		"hostname":       {TalosVersion: "v1.11.6", Hostname: "cp-2", HardwareUUID: "uuid-cp-1", BootProof: "boot-time:1700000000"},
		"hardware UUID":  {TalosVersion: "v1.11.6", Hostname: "cp-1", HardwareUUID: "uuid-cp-2", BootProof: "boot-time:1700000000"},
		"version":        {TalosVersion: "v1.11.5", Hostname: "cp-1", HardwareUUID: "uuid-cp-1", BootProof: "boot-time:1700000000"},
		"boot proof":     {TalosVersion: "v1.11.6", Hostname: "cp-1", HardwareUUID: "uuid-cp-1", BootProof: "boot-time:1700000001"},
		"field boundary": {TalosVersion: "v1.11.6", Hostname: "cp-1uuid", HardwareUUID: "-cp-1", BootProof: "boot-time:1700000000"},
	} {
		if ConfigPatchNodeEvidenceSHA256(ev, raw) == want {
			t.Errorf("%s did not change the commitment", name)
		}
	}
	if ConfigPatchNodeEvidenceSHA256(base, []byte("machine: {a: b}\n")) == want {
		t.Error("the raw config did not change the commitment")
	}
	if strings.Contains(want, "cp-1") || strings.Contains(want, "uuid") {
		t.Errorf("commitment %q contains evidence text", want)
	}
}

// TestConfigPatchPreviewValidityWindow: validUntil may be capped below the
// TTL (at the pending deadline) but never extended past it, and malformed
// node evidence never yields a digest.
func TestConfigPatchPreviewValidityWindow(t *testing.T) {
	_, cfg := mustConfigPatchConfig(t)
	tu, ar, ac := configPatchObjects(t)
	got, err := PreviewConfigPatch([]byte(withVerbosity(secretFixture(), `"2"`)), tu.Spec.ConfigPatch, cfg)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(p *v1alpha1.TalosConfigPatchPreview) error {
		d, err := ConfigPatchPlanDigest(tu, ar, ac, p)
		if err != nil {
			return err
		}
		p.PlanDigest = d
		tu.Status.ConfigPatch = p
		return CheckConfigPatchPreview(tu, ar, ac)
	}
	capped := testPreview(ar, got)
	capped.ValidUntil = metav1.NewTime(capped.GatheredAt.Add(time.Minute))
	if err := publish(capped); err != nil {
		t.Fatalf("a preview capped at the pending deadline does not verify: %v", err)
	}
	for name, mutate := range map[string]func(*v1alpha1.TalosConfigPatchPreview){
		"past the TTL": func(p *v1alpha1.TalosConfigPatchPreview) {
			p.ValidUntil = metav1.NewTime(p.GatheredAt.Add(ConfigPatchPreviewTTL + time.Second))
		},
		"not after gathered": func(p *v1alpha1.TalosConfigPatchPreview) { p.ValidUntil = p.GatheredAt },
	} {
		p := testPreview(ar, got)
		mutate(p)
		if err := publish(p); err == nil {
			t.Errorf("%s: preview verifies", name)
		}
	}
	for name, mutate := range map[string]func(*v1alpha1.TalosConfigPatchPreview){
		"raw hostname as evidence": func(p *v1alpha1.TalosConfigPatchPreview) { p.NodeEvidenceSHA256 = "cp-1" },
		"full version":             func(p *v1alpha1.TalosConfigPatchPreview) { p.TalosReleaseLine = "v1.11.6" },
		"suffixed release line":    func(p *v1alpha1.TalosConfigPatchPreview) { p.TalosReleaseLine = "v1.11-SENTINEL" },
		"unsupported release line": func(p *v1alpha1.TalosConfigPatchPreview) { p.TalosReleaseLine = "v1.12" },
		"empty release line":       func(p *v1alpha1.TalosConfigPatchPreview) { p.TalosReleaseLine = "" },
	} {
		p := testPreview(ar, got)
		mutate(p)
		if _, err := ConfigPatchPlanDigest(tu, ar, ac, p); err == nil {
			t.Errorf("%s: digest computed over malformed node evidence", name)
		}
	}
}
