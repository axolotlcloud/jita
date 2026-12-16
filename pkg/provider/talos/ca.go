package talos

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// CASigner holds a parsed signing CA certificate and private key, plus the
// server-verification CA bundle to embed in generated talosconfigs.
type CASigner struct {
	Cert        *x509.Certificate
	Signer      crypto.Signer
	CertPEM     []byte
	ServerCAPEM []byte
}

// MintOptions configures a short-lived Talos client certificate.
type MintOptions struct {
	Roles      []string
	CommonName string
	NotBefore  time.Time
	NotAfter   time.Time
	Now        time.Time
}

// ClientCert holds a freshly minted Ed25519 Talos client certificate and key.
type ClientCert struct {
	Cert    *x509.Certificate
	CertPEM []byte
	KeyPEM  []byte
}

// ParseCASecret parses a kubernetes.io/tls Secret containing the Talos signing
// CA (tls.crt and tls.key) and an optional server-verification CA bundle
// (ca.crt). When ca.crt is omitted, ServerCAPEM defaults to tls.crt.
func ParseCASecret(sec *corev1.Secret) (*CASigner, error) {
	if sec == nil {
		return nil, errors.New("CA secret is nil")
	}
	if sec.Type != corev1.SecretTypeTLS {
		return nil, fmt.Errorf("CA secret %s/%s must have type %q, got %q",
			sec.Namespace, sec.Name, corev1.SecretTypeTLS, sec.Type)
	}
	certPEM := sec.Data[corev1.TLSCertKey]
	if len(certPEM) == 0 {
		return nil, fmt.Errorf("CA secret %s/%s is missing %q", sec.Namespace, sec.Name, corev1.TLSCertKey)
	}
	keyPEM := sec.Data[corev1.TLSPrivateKeyKey]
	if len(keyPEM) == 0 {
		return nil, fmt.Errorf("CA secret %s/%s is missing %q", sec.Namespace, sec.Name, corev1.TLSPrivateKeyKey)
	}

	certs, sanitizedCertPEM, err := parseAndSanitizeCertBundlePEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse %s in CA secret %s/%s: %w", corev1.TLSCertKey, sec.Namespace, sec.Name, err)
	}
	cert := certs[0]
	if !cert.IsCA {
		return nil, fmt.Errorf("certificate in CA secret %s/%s is not a CA (IsCA=false)", sec.Namespace, sec.Name)
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("certificate in CA secret %s/%s lacks KeyUsageCertSign", sec.Namespace, sec.Name)
	}

	signer, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse %s in CA secret %s/%s: %w", corev1.TLSPrivateKeyKey, sec.Namespace, sec.Name, err)
	}
	if !publicKeysEqual(cert.PublicKey, signer.Public()) {
		return nil, fmt.Errorf("certificate and private key in CA secret %s/%s do not match", sec.Namespace, sec.Name)
	}

	serverCAPEM := slices.Clone(sanitizedCertPEM)
	if extraCA := sec.Data["ca.crt"]; len(extraCA) > 0 {
		_, sanitizedExtraCA, err := parseAndSanitizeCertBundlePEM(extraCA)
		if err != nil {
			return nil, fmt.Errorf("parse ca.crt in CA secret %s/%s: %w", sec.Namespace, sec.Name, err)
		}
		serverCAPEM = sanitizedExtraCA
	}

	return &CASigner{
		Cert:        cert,
		Signer:      signer,
		CertPEM:     sanitizedCertPEM,
		ServerCAPEM: serverCAPEM,
	}, nil
}

// MintClientCert mints an ephemeral Ed25519 client certificate signed by c.
// The roles are encoded in Subject.Organization and ExtKeyUsage is set to the
// exact single-element slice [x509.ExtKeyUsageClientAuth] required by Talos
// apidCheckExtKeyUsage.
func (c *CASigner) MintClientCert(opts MintOptions) (*ClientCert, error) {
	if c == nil || c.Cert == nil || c.Signer == nil {
		return nil, errors.New("CA signer is not initialized")
	}
	if len(opts.Roles) == 0 {
		return nil, errors.New("at least one Talos role is required")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if now.Before(c.Cert.NotBefore) {
		return nil, fmt.Errorf("signing CA is not valid until %s", c.Cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if !now.Before(c.Cert.NotAfter) {
		return nil, fmt.Errorf("signing CA expired at %s", c.Cert.NotAfter.UTC().Format(time.RFC3339))
	}

	notAfter := opts.NotAfter.UTC().Truncate(time.Second)
	if notAfter.IsZero() || !notAfter.After(now.Truncate(time.Second)) {
		return nil, errors.New("certificate NotAfter must be in the future")
	}
	if notAfter.After(c.Cert.NotAfter) {
		return nil, fmt.Errorf("requested expiry %s exceeds signing CA expiry %s",
			notAfter.Format(time.RFC3339), c.Cert.NotAfter.UTC().Format(time.RFC3339))
	}

	notBefore := opts.NotBefore.UTC().Truncate(time.Second)
	if notBefore.IsZero() {
		notBefore = now.Add(-time.Minute).Truncate(time.Second)
	}
	if notBefore.Before(c.Cert.NotBefore) {
		notBefore = c.Cert.NotBefore.UTC()
	}
	if !notBefore.Before(notAfter) {
		return nil, errors.New("certificate NotBefore must be before NotAfter")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key pair: %w", err)
	}
	defer clear(priv)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   opts.CommonName,
			Organization: slices.Clone(opts.Roles),
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, pub, c.Signer)
	if err != nil {
		return nil, fmt.Errorf("sign client certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse signed client certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal Ed25519 private key: %w", err)
	}
	defer clear(keyDER)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return &ClientCert{
		Cert:    leaf,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// parseAndSanitizeCertBundlePEM parses all PEM blocks in data, rejecting any
// non-CERTIFICATE block (such as embedded private keys), and returns the parsed
// certificates together with a freshly re-encoded PEM bundle containing only
// the verified DER certificates so raw Secret or config bytes are never copied
// verbatim into requester credentials.
func parseAndSanitizeCertBundlePEM(data []byte) ([]*x509.Certificate, []byte, error) {
	rest := data
	var certs []*x509.Certificate
	var sanitized []byte
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("unexpected PEM block type %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, cert)
		sanitized = append(sanitized, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})...)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("no PEM CERTIFICATE blocks found")
	}
	return certs, sanitized, nil
}

func parsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM private key block found")
	}
	defer clear(block.Bytes)

	switch block.Type {
	case "PRIVATE KEY", "ED25519 PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("private key type %T does not implement crypto.Signer", key)
		}
		return signer, nil
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported private key PEM block %q", block.Type)
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}
	return eq.Equal(b)
}
