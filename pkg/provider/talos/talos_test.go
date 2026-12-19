package talos

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/axolotlcloud/jita/api/v1alpha1"
	"github.com/axolotlcloud/jita/pkg/provider"
	"github.com/axolotlcloud/jita/pkg/provider/credential"
)

func generateTestCA(t *testing.T, cn string, notBefore, notAfter time.Time, ed25519Header bool) (certPEM, keyPEM []byte, cert *x509.Certificate) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal CA key: %v", err)
	}
	keyType := "PRIVATE KEY"
	if ed25519Header {
		keyType = "ED25519 PRIVATE KEY"
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: keyType, Bytes: keyDER}),
		parsed
}

func generateTestECDSACA(t *testing.T, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "test-ecdsa-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create ECDSA CA cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ECDSA CA key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestParseCASecretAndMintClientCert(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caCertPEM, caKeyPEM, caCert := generateTestCA(t, "jita-talos-ca", now.Add(-time.Hour), now.Add(24*time.Hour), false)
	serverCAPEM, _, _ := generateTestCA(t, "talos-os-root", now.Add(-time.Hour), now.Add(24*time.Hour), false)

	t.Run("mints Ed25519 client cert with exact role, ExtKeyUsage, and lifetime", func(t *testing.T) {
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-ca", Namespace: "jita-system"},
			Type:       corev1.SecretTypeTLS,
			Data: map[string][]byte{
				corev1.TLSCertKey:       caCertPEM,
				corev1.TLSPrivateKeyKey: caKeyPEM,
				"ca.crt":                serverCAPEM,
			},
		}
		signer, err := ParseCASecret(sec)
		if err != nil {
			t.Fatalf("ParseCASecret: %v", err)
		}
		if !bytes.Equal(signer.ServerCAPEM, serverCAPEM) {
			t.Fatal("expected ServerCAPEM to use optional ca.crt when present")
		}

		expiresAt := now.Add(15 * time.Minute)
		minted, err := signer.MintClientCert(MintOptions{
			Roles:      []string{RoleReader},
			CommonName: "jita:jita:talos-read-1",
			NotAfter:   expiresAt,
			Now:        now,
		})
		if err != nil {
			t.Fatalf("MintClientCert: %v", err)
		}

		leaf := minted.Cert
		if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
			t.Fatalf("expected Ed25519 public key, got %T", leaf.PublicKey)
		}
		if leaf.IsCA {
			t.Fatal("client cert must not be a CA")
		}
		if !slices.Equal(leaf.Subject.Organization, []string{RoleReader}) {
			t.Fatalf("Subject.Organization = %v, want [%s]", leaf.Subject.Organization, RoleReader)
		}
		if !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
			t.Fatalf("ExtKeyUsage = %v, want [ExtKeyUsageClientAuth]", leaf.ExtKeyUsage)
		}
		if !leaf.NotAfter.Equal(expiresAt) {
			t.Fatalf("NotAfter = %s, want %s", leaf.NotAfter, expiresAt)
		}
		if !leaf.NotBefore.Before(expiresAt) {
			t.Fatalf("NotBefore %s must be before NotAfter %s", leaf.NotBefore, expiresAt)
		}

		// Verify signature chain against the throwaway CA.
		roots := x509.NewCertPool()
		roots.AddCert(caCert)
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:       roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Fatalf("leaf.Verify against CA failed: %v", err)
		}

		// Verify returned key PEM matches leaf public key.
		parsedKey, err := parsePrivateKeyPEM(minted.KeyPEM)
		if err != nil {
			t.Fatalf("parsePrivateKeyPEM(minted.KeyPEM): %v", err)
		}
		if !publicKeysEqual(leaf.PublicKey, parsedKey.Public()) {
			t.Fatal("minted private key does not match certificate public key")
		}
	})

	t.Run("accepts ED25519 PRIVATE KEY header and ECDSA CA", func(t *testing.T) {
		edCertPEM, edKeyPEM, _ := generateTestCA(t, "talos-ed-ca", now.Add(-time.Hour), now.Add(24*time.Hour), true)
		s1, err := ParseCASecret(&corev1.Secret{
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: edCertPEM, corev1.TLSPrivateKeyKey: edKeyPEM},
		})
		if err != nil {
			t.Fatalf("ParseCASecret(ED25519 header): %v", err)
		}
		if !bytes.Equal(s1.ServerCAPEM, edCertPEM) {
			t.Fatal("expected ServerCAPEM to default to tls.crt when ca.crt is absent")
		}
		if _, err := s1.MintClientCert(MintOptions{Roles: []string{RoleReader}, NotAfter: now.Add(5 * time.Minute), Now: now}); err != nil {
			t.Fatalf("MintClientCert(ED25519 header): %v", err)
		}

		ecCertPEM, ecKeyPEM := generateTestECDSACA(t, now.Add(-time.Hour), now.Add(24*time.Hour))
		s2, err := ParseCASecret(&corev1.Secret{
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: ecCertPEM, corev1.TLSPrivateKeyKey: ecKeyPEM},
		})
		if err != nil {
			t.Fatalf("ParseCASecret(ECDSA): %v", err)
		}
		if _, err := s2.MintClientCert(MintOptions{Roles: []string{RoleReader}, NotAfter: now.Add(5 * time.Minute), Now: now}); err != nil {
			t.Fatalf("MintClientCert(ECDSA): %v", err)
		}
	})

	t.Run("rejects invalid CA secrets and invalid lifetimes", func(t *testing.T) {
		otherCertPEM, otherKeyPEM, _ := generateTestCA(t, "other", now.Add(-time.Hour), now.Add(24*time.Hour), false)

		badSecrets := []struct {
			name string
			sec  *corev1.Secret
		}{
			{"nil secret", nil},
			{"wrong type", &corev1.Secret{Type: corev1.SecretTypeOpaque, Data: map[string][]byte{corev1.TLSCertKey: caCertPEM, corev1.TLSPrivateKeyKey: caKeyPEM}}},
			{"missing cert", &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSPrivateKeyKey: caKeyPEM}}},
			{"missing key", &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: caCertPEM}}},
			{"mismatched pair", &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: caCertPEM, corev1.TLSPrivateKeyKey: otherKeyPEM}}},
			{"bad ca.crt", &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: caCertPEM, corev1.TLSPrivateKeyKey: caKeyPEM, "ca.crt": []byte("not-pem")}}},
			{"mixed cert and private key in tls.crt", &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{
				corev1.TLSCertKey:       append(slices.Clone(caCertPEM), caKeyPEM...),
				corev1.TLSPrivateKeyKey: caKeyPEM,
			}}},
			{"mixed cert and private key in ca.crt", &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{
				corev1.TLSCertKey:       caCertPEM,
				corev1.TLSPrivateKeyKey: caKeyPEM,
				"ca.crt":                append(slices.Clone(caCertPEM), caKeyPEM...),
			}}},
			{"non-CA cert", func() *corev1.Secret {
				s, _ := ParseCASecret(&corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: otherCertPEM, corev1.TLSPrivateKeyKey: otherKeyPEM}})
				leaf, _ := s.MintClientCert(MintOptions{Roles: []string{RoleReader}, NotAfter: now.Add(10 * time.Minute), Now: now})
				return &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: leaf.CertPEM, corev1.TLSPrivateKeyKey: leaf.KeyPEM}}
			}()},
		}
		for _, tc := range badSecrets {
			if _, err := ParseCASecret(tc.sec); err == nil {
				t.Errorf("ParseCASecret(%s): expected error", tc.name)
			}
		}

		signer, err := ParseCASecret(&corev1.Secret{
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: caCertPEM, corev1.TLSPrivateKeyKey: caKeyPEM},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signer.MintClientCert(MintOptions{Roles: []string{RoleReader}, NotAfter: now.Add(-time.Minute), Now: now}); err == nil {
			t.Error("expected error when NotAfter is in the past")
		}
		if _, err := signer.MintClientCert(MintOptions{Roles: []string{RoleReader}, NotAfter: now.Add(48 * time.Hour), Now: now}); err == nil {
			t.Error("expected error when NotAfter exceeds CA NotAfter")
		}
		if _, err := signer.MintClientCert(MintOptions{Roles: []string{RoleReader}, NotAfter: now.Add(5 * time.Minute), Now: now.Add(25 * time.Hour)}); err == nil {
			t.Error("expected error when CA is expired")
		}
	})

	t.Run("sanitizes exported CA PEM by re-encoding certificates only", func(t *testing.T) {
		dirtyCert := append([]byte("# secret-comment-preamble\n"), caCertPEM...)
		dirtyExtra := append([]byte("extra-preamble-text\n"), caCertPEM...)

		s1, err := ParseCASecret(&corev1.Secret{
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{
				corev1.TLSCertKey:       dirtyCert,
				corev1.TLSPrivateKeyKey: caKeyPEM,
			},
		})
		if err != nil {
			t.Fatalf("ParseCASecret with preamble failed: %v", err)
		}
		if bytes.Contains(s1.CertPEM, []byte("secret-comment-preamble")) || bytes.Contains(s1.ServerCAPEM, []byte("secret-comment-preamble")) {
			t.Fatalf("expected preamble stripped on re-encode, got CertPEM=%q ServerCAPEM=%q", s1.CertPEM, s1.ServerCAPEM)
		}

		s2, err := ParseCASecret(&corev1.Secret{
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{
				corev1.TLSCertKey:       caCertPEM,
				corev1.TLSPrivateKeyKey: caKeyPEM,
				"ca.crt":                dirtyExtra,
			},
		})
		if err != nil {
			t.Fatalf("ParseCASecret with ca.crt preamble failed: %v", err)
		}
		if bytes.Contains(s2.ServerCAPEM, []byte("extra-preamble-text")) {
			t.Fatalf("expected ca.crt preamble stripped on re-encode, got %q", s2.ServerCAPEM)
		}
	})
}

type secretKeyTrackingReader struct {
	client.Reader
	certPEM    []byte
	keyBuf     []byte
	secretType corev1.SecretType
}

func (r *secretKeyTrackingReader) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	sec := obj.(*corev1.Secret)
	sec.Namespace = key.Namespace
	sec.Name = key.Name
	sec.Type = r.secretType
	sec.Data = map[string][]byte{
		corev1.TLSCertKey:       r.certPEM,
		corev1.TLSPrivateKeyKey: r.keyBuf,
	}
	return nil
}

// getSecretAfterPublish retries transient Forbidden errors while kube-apiserver's
// RBAC authorizer cache observes a newly-created RoleBinding from Publish.
func getSecretAfterPublish(ctx context.Context, c client.Client, key types.NamespacedName, out *corev1.Secret) error {
	var lastErr error
	if err := wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, 5*time.Second, true, func(pollCtx context.Context) (bool, error) {
		err := c.Get(pollCtx, key, out)
		if err == nil {
			return true, nil
		}
		if apierrors.IsForbidden(err) {
			lastErr = err
			return false, nil
		}
		return false, err
	}); err != nil {
		if lastErr != nil {
			return lastErr
		}
		return err
	}
	return nil
}

func TestLoadCASignerClearsSecretKeyBytes(t *testing.T) {
	now := time.Now().UTC()
	caCertPEM, caKeyPEM, _ := generateTestCA(t, "talos-root", now.Add(-time.Hour), now.Add(24*time.Hour), false)

	assertZeroed := func(t *testing.T, buf []byte) {
		t.Helper()
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("Secret tls.key byte %d was not cleared: got 0x%02x", i, b)
			}
		}
	}

	t.Run("valid secret clears tls.key bytes after parsing", func(t *testing.T) {
		keyBuf := append([]byte(nil), caKeyPEM...)
		reader := &secretKeyTrackingReader{
			certPEM:    caCertPEM,
			keyBuf:     keyBuf,
			secretType: corev1.SecretTypeTLS,
		}
		signer, err := LoadCASigner(context.Background(), reader, types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"})
		if err != nil {
			t.Fatalf("LoadCASigner: %v", err)
		}
		assertZeroed(t, keyBuf)

		// Signer remains usable after the Secret's PEM buffer is cleared.
		if _, err := signer.MintClientCert(MintOptions{
			Roles:      []string{RoleReader},
			CommonName: "test",
			Now:        now,
			NotAfter:   now.Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("MintClientCert: %v", err)
		}
	})

	t.Run("invalid secret still clears tls.key bytes", func(t *testing.T) {
		keyBuf := []byte("sensitive-unparseable-key-bytes")
		reader := &secretKeyTrackingReader{
			certPEM:    caCertPEM,
			keyBuf:     keyBuf,
			secretType: corev1.SecretTypeTLS,
		}
		if _, err := LoadCASigner(context.Background(), reader, types.NamespacedName{Namespace: "jita-system", Name: "jita-talos-ca"}); err == nil {
			t.Fatal("expected parse error for invalid tls.key")
		}
		assertZeroed(t, keyBuf)
	})
}

func TestValidateGrantConfig(t *testing.T) {
	p := New(Options{})
	now := time.Now().UTC()
	validServerCA, validServerKey, _ := generateTestCA(t, "talos-root", now.Add(-time.Hour), now.Add(time.Hour), false)

	validCases := []struct {
		name  string
		grant v1alpha1.CatalogGrant
	}{
		{
			name: "single node os:reader",
			grant: v1alpha1.CatalogGrant{
				Name:   "talos-read",
				Target: v1alpha1.TargetRequired,
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11","worker-1":"10.0.0.21:50000"}}`)},
			},
		},
		{
			name: "all nodes os:reader with hostname and IPv6",
			grant: v1alpha1.CatalogGrant{
				Name:   "talos-cluster-read",
				Target: v1alpha1.TargetNone,
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"cp1.cluster.internal:50000","cp-2":"[fd00::1]:50000"},"contextName":"prod-reader"}`)},
			},
		},
		{
			name: "valid serverCA PEM",
			grant: v1alpha1.CatalogGrant{
				Name:   "talos-with-ca",
				Target: v1alpha1.TargetNone,
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"},"serverCA":` + quoteJSON(string(validServerCA)) + `}`)},
			},
		},
	}
	for _, tc := range validCases {
		if err := p.ValidateGrantConfig(context.Background(), tc.grant); err != nil {
			t.Errorf("ValidateGrantConfig(%s) unexpected error: %v", tc.name, err)
		}
	}

	invalidCases := []struct {
		name    string
		grant   v1alpha1.CatalogGrant
		wantSub string
	}{
		{
			name:    "rejects os:admin",
			grant:   v1alpha1.CatalogGrant{Name: "bad-admin", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "forbids role \"os:admin\": os:admin certificates are never issued to requesters",
		},
		{
			name: "rejects break-glass over thirty minutes",
			grant: v1alpha1.CatalogGrant{Name: "long-admin", Target: v1alpha1.TargetNone,
				MaxDuration: metav1.Duration{Duration: 31 * time.Minute},
				Config:      &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "maxDuration",
		},
		{
			name: "rejects break-glass with mixed roles",
			grant: v1alpha1.CatalogGrant{Name: "mixed-admin", Target: v1alpha1.TargetNone,
				MaxDuration: metav1.Duration{Duration: 30 * time.Minute},
				Config:      &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":["os:reader","os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "exactly [os:admin]",
		},
		{
			name: "rejects break-glass without roles",
			grant: v1alpha1.CatalogGrant{Name: "empty-break-glass", Target: v1alpha1.TargetNone,
				MaxDuration: metav1.Duration{Duration: 30 * time.Minute},
				Config:      &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":[],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "exactly [os:admin]",
		},
		{
			name: "rejects break-glass with reader role alone",
			grant: v1alpha1.CatalogGrant{Name: "reader-break-glass", Target: v1alpha1.TargetNone,
				MaxDuration: metav1.Duration{Duration: 30 * time.Minute},
				Config:      &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "exactly [os:admin]",
		},
		{
			name: "rejects zero break-glass duration",
			grant: v1alpha1.CatalogGrant{Name: "zero-break-glass", Target: v1alpha1.TargetNone,
				Config: &apiextensionsv1.JSON{Raw: []byte(`{"breakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "maxDuration",
		},
		{
			name: "rejects break-glass in controller mode",
			grant: v1alpha1.CatalogGrant{Name: "controller-break-glass", Target: v1alpha1.TargetRequired,
				MaxDuration: metav1.Duration{Duration: 30 * time.Minute},
				Config:      &apiextensionsv1.JSON{Raw: []byte(`{"mode":"controller","breakGlass":true,"operation":"Reboot","endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "forbids config.breakGlass",
		},
		{
			name: "rejects noncanonical break-glass key",
			grant: v1alpha1.CatalogGrant{Name: "noncanonical-break-glass", Target: v1alpha1.TargetNone,
				MaxDuration: metav1.Duration{Duration: 30 * time.Minute},
				Config:      &apiextensionsv1.JSON{Raw: []byte(`{"BreakGlass":true,"roles":["os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "exact config.breakGlass",
		},
		{
			name:    "rejects os:etcd:backup",
			grant:   v1alpha1.CatalogGrant{Name: "bad-backup", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:etcd:backup"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "EtcdSnapshot",
		},
		{
			name:    "rejects os:operator",
			grant:   v1alpha1.CatalogGrant{Name: "bad-operator", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:operator"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "EtcdSnapshot",
		},
		{
			name:    "rejects os:admin combined with os:reader",
			grant:   v1alpha1.CatalogGrant{Name: "bad-mixed", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader","os:admin"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "os:admin",
		},
		{
			name:    "rejects os:impersonator",
			grant:   v1alpha1.CatalogGrant{Name: "bad-imp", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:impersonator"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "os:impersonator",
		},
		{
			name:    "rejects unknown role",
			grant:   v1alpha1.CatalogGrant{Name: "bad-role", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:superuser"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "unsupported Talos role",
		},
		{
			name:    "rejects duplicate role",
			grant:   v1alpha1.CatalogGrant{Name: "dup-role", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader","os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "duplicate role",
		},
		{
			name:    "rejects empty roles",
			grant:   v1alpha1.CatalogGrant{Name: "no-roles", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":[],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "at least one role",
		},
		{
			name:    "rejects missing config",
			grant:   v1alpha1.CatalogGrant{Name: "nil-cfg", Target: v1alpha1.TargetNone},
			wantSub: "requires talos config",
		},
		{
			name:    "rejects unknown json field",
			grant:   v1alpha1.CatalogGrant{Name: "unknown-field", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"},"extra":true}`)}},
			wantSub: "unknown field",
		},
		{
			name:    "rejects empty endpoints",
			grant:   v1alpha1.CatalogGrant{Name: "no-ep", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{}}`)}},
			wantSub: "at least one entry",
		},
		{
			name:    "rejects URL scheme in endpoint",
			grant:   v1alpha1.CatalogGrant{Name: "url-ep", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"https://10.0.0.11"}}`)}},
			wantSub: "invalid endpoint",
		},
		{
			name:    "rejects invalid node name",
			grant:   v1alpha1.CatalogGrant{Name: "bad-node", Target: v1alpha1.TargetRequired, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"../bad":"10.0.0.11"}}`)}},
			wantSub: "invalid node name",
		},
		{
			name:    "rejects bad serverCA PEM",
			grant:   v1alpha1.CatalogGrant{Name: "bad-ca", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"},"serverCA":"garbage"}`)}},
			wantSub: "invalid config.serverCA",
		},
		{
			name:    "rejects mixed cert and private key in serverCA",
			grant:   v1alpha1.CatalogGrant{Name: "bad-mixed-ca", Target: v1alpha1.TargetNone, Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"},"serverCA":` + quoteJSON(string(append(slices.Clone(validServerCA), validServerKey...))) + `}`)}},
			wantSub: "unexpected PEM block type",
		},
		{
			name:    "rejects unknown target mode",
			grant:   v1alpha1.CatalogGrant{Name: "bad-mode", Target: "Optional", Config: &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11"}}`)}},
			wantSub: "unknown target mode",
		},
	}
	for _, tc := range invalidCases {
		err := p.ValidateGrantConfig(context.Background(), tc.grant)
		if err == nil {
			t.Errorf("ValidateGrantConfig(%s): expected error containing %q", tc.name, tc.wantSub)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("ValidateGrantConfig(%s) error = %q, want substring %q", tc.name, err.Error(), tc.wantSub)
		}
	}
}

func quoteJSON(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}

func TestProviderEnvtest(t *testing.T) {
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v (set KUBEBUILDER_ASSETS via setup-envtest)", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	adminClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create admin client: %v", err)
	}
	ctx := context.Background()

	for _, ns := range []string{"jita-system", "agents", "other-ns"} {
		if err := adminClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatalf("create ns %s: %v", ns, err)
		}
	}
	for _, sa := range []string{"agent-a", "agent-b"} {
		if err := adminClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa, Namespace: "agents"}}); err != nil {
			t.Fatalf("create sa %s: %v", sa, err)
		}
	}
	if err := adminClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "jita-talos-provider", Namespace: "jita-system"}}); err != nil {
		t.Fatalf("create provider sa: %v", err)
	}

	// Minimal real RBAC matching deploy/providers/talos/rbac.yaml:
	// - get ONLY jita-talos-ca Secret in jita-system
	// - credential Secret/Role/RoleBinding CRUD in agents only
	caRole := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-ca-reader", Namespace: "jita-system"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{DefaultCASecretName}, Verbs: []string{"get"}},
		},
	}
	if err := adminClient.Create(ctx, caRole); err != nil {
		t.Fatalf("create caRole: %v", err)
	}
	if err := adminClient.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-ca-reader", Namespace: "jita-system"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: caRole.Name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
	}); err != nil {
		t.Fatalf("create caRB: %v", err)
	}

	credRole := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-cred-delivery", Namespace: "agents"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch", "create", "delete"}},
			{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles", "rolebindings"}, Verbs: []string{"get", "list", "watch", "create", "delete"}},
		},
	}
	if err := adminClient.Create(ctx, credRole); err != nil {
		t.Fatalf("create credRole: %v", err)
	}
	if err := adminClient.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "talos-cred-delivery", Namespace: "agents"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: credRole.Name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "jita-talos-provider", Namespace: "jita-system"}},
	}); err != nil {
		t.Fatalf("create credRB: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	caCertPEM, caKeyPEM, caCert := generateTestCA(t, "jita-talos-ca", now.Add(-time.Hour), now.Add(24*time.Hour), false)
	serverCAPEM, _, _ := generateTestCA(t, "talos-server-ca", now.Add(-time.Hour), now.Add(24*time.Hour), false)

	caSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: DefaultCASecretName, Namespace: DefaultCASecretNamespace},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       caCertPEM,
			corev1.TLSPrivateKeyKey: caKeyPEM,
			"ca.crt":                serverCAPEM,
		},
	}
	if err := adminClient.Create(ctx, caSecret); err != nil {
		t.Fatalf("create CA secret: %v", err)
	}

	impersonate := func(ns, sa string) client.Client {
		icfg := rest.CopyConfig(cfg)
		icfg.Impersonate = rest.ImpersonationConfig{
			UserName: "system:serviceaccount:" + ns + ":" + sa,
			Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"},
		}
		c, err := client.New(icfg, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatalf("impersonate %s/%s: %v", ns, sa, err)
		}
		return c
	}

	provClient := impersonate("jita-system", "jita-talos-provider")
	agentAClient := impersonate("agents", "agent-a")
	agentBClient := impersonate("agents", "agent-b")

	p := New(Options{
		CredentialNamespaces: []string{"agents"},
		Clock:                func() time.Time { return now },
	})
	p.Client = provClient
	p.APIReader = provClient

	singleNodeGrant := v1alpha1.CatalogGrant{
		Name:     "talos-node-read",
		Provider: ProviderName,
		Target:   v1alpha1.TargetRequired,
		Config:   &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.11:50000","worker-1":"10.0.0.21:50000"}}`)},
	}
	allNodesGrant := v1alpha1.CatalogGrant{
		Name:     "talos-cluster-read",
		Provider: ProviderName,
		Target:   v1alpha1.TargetNone,
		Config:   &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"worker-1":"10.0.0.21","cp-1":"10.0.0.11"}}`)},
	}

	t.Run("single-node grant mints verified cert and isolates RBAC", func(t *testing.T) {
		req := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "talos-read-cp1", Namespace: "jita", UID: "uid-single-1"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "agent-a"},
				Grant:     singleNodeGrant.Name,
				Target:    "cp-1",
				Reason:    "inspect kubelet logs",
			},
		}
		if err := p.Validate(ctx, req, singleNodeGrant); err != nil {
			t.Fatalf("Validate: %v", err)
		}

		// Unknown target node must be rejected.
		badNodeReq := req.DeepCopy()
		badNodeReq.Spec.Target = "unknown-node"
		if err := p.Validate(ctx, badNodeReq, singleNodeGrant); !errors.Is(err, provider.ErrRejected) {
			t.Fatalf("Validate unknown node = %v, want ErrRejected", err)
		}

		expiresAt := now.Add(20 * time.Minute)
		gctx := provider.GrantContext{
			Request:   req,
			Grant:     singleNodeGrant,
			Requester: req.Spec.Requester,
			GrantRef:  p.NewGrantRef(req, singleNodeGrant),
			ExpiresAt: expiresAt,
		}

		if err := p.Grant(ctx, gctx); err != nil {
			t.Fatalf("Grant: %v", err)
		}

		ref := p.CredentialRef(req, singleNodeGrant)
		if ref.Key != CredentialKey || ref.EnvVar != CredentialEnvVar || ref.SecretRef.Namespace != "agents" {
			t.Fatalf("unexpected CredentialRef: %+v", ref)
		}
		secKey := types.NamespacedName{Namespace: ref.SecretRef.Namespace, Name: ref.SecretRef.Name}

		// Before Publish, Grant and PreparePublish only stage the Secret and Role:
		// agent-a MUST still be Forbidden.
		if err := agentAClient.Get(ctx, secKey, &corev1.Secret{}); !apierrors.IsForbidden(err) {
			t.Fatalf("agent-a Get before PreparePublish = %v, want Forbidden", err)
		}
		if err := p.PreparePublish(ctx, gctx); err != nil {
			t.Fatalf("PreparePublish: %v", err)
		}
		if err := agentAClient.Get(ctx, secKey, &corev1.Secret{}); !apierrors.IsForbidden(err) {
			t.Fatalf("agent-a Get after PreparePublish (before Publish) = %v, want Forbidden", err)
		}
		if err := p.Publish(ctx, gctx); err != nil {
			t.Fatalf("Publish: %v", err)
		}

		// agent-a reads the Secret and verifies the minted talosconfig + certificate.
		var sec corev1.Secret
		if err := getSecretAfterPublish(ctx, agentAClient, secKey, &sec); err != nil {
			t.Fatalf("agent-a Get credential Secret: %v", err)
		}
		// agent-b in the same namespace is Forbidden.
		if err := agentBClient.Get(ctx, secKey, &corev1.Secret{}); !apierrors.IsForbidden(err) {
			t.Fatalf("agent-b Get credential Secret = %v, want Forbidden", err)
		}

		parsed, err := ParseTalosConfig(sec.Data[CredentialKey])
		if err != nil {
			t.Fatalf("ParseTalosConfig: %v", err)
		}
		if parsed.ContextName != "jita-talos-node-read" {
			t.Fatalf("ContextName = %q, want jita-talos-node-read", parsed.ContextName)
		}
		if !slices.Equal(parsed.Endpoints, []string{"10.0.0.11:50000"}) {
			t.Fatalf("Endpoints = %v, want [10.0.0.11:50000]", parsed.Endpoints)
		}
		if !slices.Equal(parsed.Nodes, []string{"10.0.0.11"}) {
			t.Fatalf("Nodes = %v, want [10.0.0.11] (port stripped)", parsed.Nodes)
		}
		if !bytes.Equal(parsed.CAPEM, serverCAPEM) {
			t.Fatal("talosconfig CA does not match ca.crt server CA")
		}
		if !slices.Equal(parsed.Cert.Subject.Organization, []string{RoleReader}) {
			t.Fatalf("Cert roles = %v, want [%s]", parsed.Cert.Subject.Organization, RoleReader)
		}
		if !parsed.Cert.NotAfter.Equal(expiresAt) {
			t.Fatalf("Cert NotAfter = %s, want %s", parsed.Cert.NotAfter, expiresAt)
		}
		roots := x509.NewCertPool()
		roots.AddCert(caCert)
		if _, err := parsed.Cert.Verify(x509.VerifyOptions{
			Roots:       roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			t.Fatalf("cert failed CA verification: %v", err)
		}

		// Idempotent Grant reuses the exact same certificate bytes.
		if err := p.Grant(ctx, gctx); err != nil {
			t.Fatalf("idempotent Grant: %v", err)
		}
		var sec2 corev1.Secret
		if err := agentAClient.Get(ctx, secKey, &sec2); err != nil {
			t.Fatalf("agent-a second Get: %v", err)
		}
		if !bytes.Equal(sec.Data[CredentialKey], sec2.Data[CredentialKey]) {
			t.Fatal("idempotent Grant rotated the credential Secret")
		}

		// Requester cannot read the signing CA Secret in jita-system even while active.
		if err := agentAClient.Get(ctx, types.NamespacedName{Namespace: DefaultCASecretNamespace, Name: DefaultCASecretName}, &corev1.Secret{}); !apierrors.IsForbidden(err) {
			t.Fatalf("agent-a Get signing CA Secret = %v, want Forbidden", err)
		}

		// Runtime delivery into jita-system is always rejected even without an allowlist.
		unrestricted := New(Options{Clock: func() time.Time { return now }})
		jitaSysReq := req.DeepCopy()
		jitaSysReq.Spec.Requester.Namespace = DefaultCASecretNamespace
		if err := unrestricted.Validate(ctx, jitaSysReq, singleNodeGrant); !errors.Is(err, provider.ErrRejected) {
			t.Fatalf("Validate jita-system requester = %v, want ErrRejected", err)
		}

		// IsActive passes for matching grant and flags ErrGrantChanged when endpoints change.
		if active, err := p.IsActive(ctx, gctx); err != nil || !active {
			t.Fatalf("IsActive = (%v, %v), want (true, nil)", active, err)
		}
		changedCtx := gctx
		changedCtx.Grant.Config = &apiextensionsv1.JSON{Raw: []byte(`{"roles":["os:reader"],"endpoints":{"cp-1":"10.0.0.99:50000"}}`)}
		if active, err := p.IsActive(ctx, changedCtx); active || !errors.Is(err, provider.ErrGrantChanged) {
			t.Fatalf("IsActive after endpoint change = (%v, %v), want (false, ErrGrantChanged)", active, err)
		}

		// Partial-provisioning drift with shorter expiry fails closed and deletes stale Secret.
		shorterCtx := gctx
		shorterCtx.ExpiresAt = now.Add(5 * time.Minute)
		if err := p.Grant(ctx, shorterCtx); !errors.Is(err, provider.ErrPermanent) {
			t.Fatalf("Grant with shorter expiry on existing Secret = %v, want ErrPermanent", err)
		}
		if err := adminClient.Get(ctx, secKey, &corev1.Secret{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected stale Secret deleted on shorter expiry drift, got %v", err)
		}
	})

	t.Run("all-nodes grant sorts endpoints and Revoke cleans up", func(t *testing.T) {
		req := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "talos-ops-all", Namespace: "jita", UID: "uid-all-1"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "agent-a"},
				Grant:     allNodesGrant.Name,
				Reason:    "etcd backup",
			},
		}
		// TargetNone forbids non-empty spec.target.
		withTarget := req.DeepCopy()
		withTarget.Spec.Target = "cp-1"
		if err := p.Validate(ctx, withTarget, allNodesGrant); !errors.Is(err, provider.ErrRejected) {
			t.Fatalf("Validate TargetNone with target = %v, want ErrRejected", err)
		}

		expiresAt := now.Add(30 * time.Minute)
		gctx := provider.GrantContext{
			Request:   req,
			Grant:     allNodesGrant,
			Requester: req.Spec.Requester,
			GrantRef:  p.NewGrantRef(req, allNodesGrant),
			ExpiresAt: expiresAt,
		}
		if err := p.Grant(ctx, gctx); err != nil {
			t.Fatalf("Grant all-nodes: %v", err)
		}
		if err := p.PreparePublish(ctx, gctx); err != nil {
			t.Fatalf("PreparePublish all-nodes: %v", err)
		}
		if err := p.Publish(ctx, gctx); err != nil {
			t.Fatalf("Publish all-nodes: %v", err)
		}

		secKey := types.NamespacedName{Namespace: "agents", Name: credential.SecretName(ProviderName, req.UID)}
		var sec corev1.Secret
		if err := getSecretAfterPublish(ctx, agentAClient, secKey, &sec); err != nil {
			t.Fatalf("agent-a Get all-nodes Secret: %v", err)
		}
		parsed, err := ParseTalosConfig(sec.Data[CredentialKey])
		if err != nil {
			t.Fatalf("ParseTalosConfig: %v", err)
		}
		if !slices.Equal(parsed.Endpoints, []string{"10.0.0.11", "10.0.0.21"}) {
			t.Fatalf("Endpoints = %v, want sorted [10.0.0.11 10.0.0.21]", parsed.Endpoints)
		}
		if !slices.Equal(parsed.Cert.Subject.Organization, []string{RoleReader}) {
			t.Fatalf("Cert roles = %v, want [%s]", parsed.Cert.Subject.Organization, RoleReader)
		}

		if err := p.Revoke(ctx, req, gctx.GrantRef); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		for _, obj := range []client.Object{&rbacv1.RoleBinding{}, &rbacv1.Role{}, &corev1.Secret{}} {
			if err := adminClient.Get(ctx, secKey, obj); !apierrors.IsNotFound(err) {
				t.Fatalf("expected %T deleted after Revoke, got %v", obj, err)
			}
		}
	})

	t.Run("Revoke skips never-provisioned out-of-allowlist request but cleans up previously provisioned request", func(t *testing.T) {
		// Never-provisioned request in "other-ns" (outside CredentialNamespaces,
		// zero RBAC for provider): Revoke must return nil instead of Forbidden.
		neverProvisioned := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "talos-never-provisioned", Namespace: "jita", UID: "uid-unprov-1"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "other-ns", Name: "agent-other"},
				Grant:     singleNodeGrant.Name,
				Target:    "cp-1",
				Reason:    "out of allowlist",
			},
		}
		if err := p.Revoke(ctx, neverProvisioned, ""); err != nil {
			t.Fatalf("Revoke never-provisioned out-of-allowlist request = %v, want nil", err)
		}

		// Previously provisioned request in "agents": even after CredentialNamespaces
		// is narrowed away from "agents", Revoke with a provisioning marker still deletes.
		provReq := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "talos-narrowed-revoke", Namespace: "jita", UID: "uid-narrowed-1"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "agent-a"},
				Grant:     singleNodeGrant.Name,
				Target:    "cp-1",
				Reason:    "narrowed allowlist cleanup",
			},
		}
		gctx := provider.GrantContext{
			Request:   provReq,
			Grant:     singleNodeGrant,
			Requester: provReq.Spec.Requester,
			GrantRef:  p.NewGrantRef(provReq, singleNodeGrant),
			ExpiresAt: now.Add(15 * time.Minute),
		}
		if err := p.Grant(ctx, gctx); err != nil {
			t.Fatalf("Grant before narrowing: %v", err)
		}
		if err := p.PreparePublish(ctx, gctx); err != nil {
			t.Fatalf("PreparePublish before narrowing: %v", err)
		}
		if err := p.Publish(ctx, gctx); err != nil {
			t.Fatalf("Publish before narrowing: %v", err)
		}

		// During the drain phase, "agents" is moved from CredentialNamespaces
		// to CredentialCleanupNamespaces (while still having RBAC) so Revoke
		// deletes previously provisioned objects in "agents".
		draining := New(Options{
			CASecret:                    types.NamespacedName{Namespace: "jita-system", Name: "custom-talos-ca"},
			CredentialNamespaces:        nil,
			CredentialCleanupNamespaces: []string{"agents"},
			Clock:                       func() time.Time { return now },
		})
		draining.Client = provClient
		draining.APIReader = provClient
		if err := draining.Revoke(ctx, provReq, gctx.GrantRef); err != nil {
			t.Fatalf("Revoke previously provisioned request during drain = %v", err)
		}
		secKey := types.NamespacedName{Namespace: "agents", Name: credential.SecretName(ProviderName, provReq.UID)}
		for _, obj := range []client.Object{&corev1.Secret{}, &rbacv1.Role{}, &rbacv1.RoleBinding{}} {
			if err := adminClient.Get(ctx, secKey, obj); !apierrors.IsNotFound(err) {
				t.Fatalf("expected %T deleted after draining Revoke, got %v", obj, err)
			}
		}

		// After drain completes and "agents" is removed from both delivery and
		// cleanup scopes, a retained terminal request in "other-ns" (no RBAC)
		// must return nil rather than retrying Forbidden indefinitely.
		retired := New(Options{
			CASecret:             types.NamespacedName{Namespace: "jita-system", Name: "custom-talos-ca"},
			CredentialNamespaces: []string{"agents"},
			Clock:                func() time.Time { return now },
		})
		retired.Client = provClient
		retired.APIReader = provClient
		if err := retired.Revoke(ctx, neverProvisioned, "secret/other-ns/jita-cred-talos-uid-unprov-1"); err != nil {
			t.Fatalf("Revoke retained terminal request outside delivery and cleanup scopes = %v, want nil", err)
		}
	})

	t.Run("forbidden CA secret returns ErrPermanent", func(t *testing.T) {
		badCAProv := New(Options{
			CASecret:             types.NamespacedName{Namespace: "jita-system", Name: "forbidden-secret"},
			CredentialNamespaces: []string{"agents"},
			Clock:                func() time.Time { return now },
		})
		badCAProv.Client = provClient
		badCAProv.APIReader = provClient

		req := &v1alpha1.AccessRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "talos-forbidden-ca", Namespace: "jita", UID: "uid-fca-1"},
			Spec: v1alpha1.AccessRequestSpec{
				Requester: v1alpha1.ServiceAccountReference{Namespace: "agents", Name: "agent-a"},
				Grant:     allNodesGrant.Name,
			},
		}
		gctx := provider.GrantContext{
			Request:   req,
			Grant:     allNodesGrant,
			Requester: req.Spec.Requester,
			GrantRef:  badCAProv.NewGrantRef(req, allNodesGrant),
			ExpiresAt: now.Add(10 * time.Minute),
		}
		if err := badCAProv.Grant(ctx, gctx); !errors.Is(err, provider.ErrPermanent) {
			t.Fatalf("Grant with forbidden CA Secret = %v, want ErrPermanent", err)
		}
	})
}
