package tools

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCertInspectSingleRSA(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1234ABCD),
		Subject: pkix.Name{
			CommonName:   "api.example.com",
			Organization: []string{"DevPad Inc"},
		},
		NotBefore: now.Add(-10 * 24 * time.Hour),
		NotAfter:  now.Add(30 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		DNSNames:    []string{"api.example.com", "*.api.example.com"},
		IPAddresses: []net.IP{net.ParseIP("192.0.2.10")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pemData := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	res, err := InspectCert(pemData, now)
	if err != nil {
		t.Fatalf("InspectCert failed: %v", err)
	}
	if len(res.Certificates) != 1 {
		t.Fatalf("got %d certificates, want 1", len(res.Certificates))
	}

	c := res.Certificates[0]
	if !strings.Contains(c.Subject, "CN=api.example.com") {
		t.Errorf("Subject = %q", c.Subject)
	}
	if c.Serial != "1234ABCD" {
		t.Errorf("Serial = %q, want 1234ABCD", c.Serial)
	}
	if c.Expired {
		t.Errorf("Expired = true, want false")
	}
	if c.DaysRemaining != 30 {
		t.Errorf("DaysRemaining = %d, want 30", c.DaysRemaining)
	}
	if c.IsCA {
		t.Errorf("IsCA = true, want false")
	}
	if c.KeyAlgorithm != "RSA" || c.KeyBits != 2048 {
		t.Errorf("Key = %s/%d, want RSA/2048", c.KeyAlgorithm, c.KeyBits)
	}
	if len(c.DNSNames) != 2 || c.DNSNames[0] != "api.example.com" {
		t.Errorf("DNSNames = %v", c.DNSNames)
	}
	if len(c.IPAddresses) != 1 || c.IPAddresses[0] != "192.0.2.10" {
		t.Errorf("IPAddresses = %v", c.IPAddresses)
	}

	s256 := sha256.Sum256(der)
	s1 := sha1.Sum(der)
	if c.SHA256Fingerprint != formatFingerprint(s256[:]) || len(strings.Split(c.SHA256Fingerprint, ":")) != 32 {
		t.Errorf("SHA256Fingerprint = %q", c.SHA256Fingerprint)
	}
	if c.SHA1Fingerprint != formatFingerprint(s1[:]) || len(strings.Split(c.SHA1Fingerprint, ":")) != 20 {
		t.Errorf("SHA1Fingerprint = %q", c.SHA1Fingerprint)
	}

	usageStr := strings.Join(c.KeyUsage, ",")
	for _, want := range []string{"Digital Signature", "Key Encipherment", "Server Auth", "Client Auth"} {
		if !strings.Contains(usageStr, want) {
			t.Errorf("KeyUsage %v missing %q", c.KeyUsage, want)
		}
	}
}

func TestCertInspectExpiredECDSAAndEd25519(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	t.Run("expired ECDSA P-256", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "expired.example.com"},
			NotBefore:    now.Add(-20 * 24 * time.Hour),
			NotAfter:     now.Add(-5 * 24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		pemData := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

		res, err := InspectCert(pemData, now)
		if err != nil {
			t.Fatalf("InspectCert: %v", err)
		}
		c := res.Certificates[0]
		if !c.Expired {
			t.Errorf("Expected Expired=true")
		}
		if c.DaysRemaining != -5 {
			t.Errorf("DaysRemaining = %d, want -5", c.DaysRemaining)
		}
		if c.KeyAlgorithm != "ECDSA" || c.KeyBits != 256 {
			t.Errorf("Key = %s/%d, want ECDSA/256", c.KeyAlgorithm, c.KeyBits)
		}
	})

	t.Run("Ed25519", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "ed25519.example.com"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(10 * 24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		pemData := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

		res, err := InspectCert(pemData, now)
		if err != nil {
			t.Fatalf("InspectCert: %v", err)
		}
		c := res.Certificates[0]
		if c.KeyAlgorithm != "Ed25519" || c.KeyBits != 256 {
			t.Errorf("Key = %s/%d, want Ed25519/256", c.KeyAlgorithm, c.KeyBits)
		}
	})
}

func TestCertInspectMultiCertChain(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	caPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root Test CA"},
		NotBefore:             now.Add(-365 * 24 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}

	leafPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "leaf.internal"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"leaf.internal"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}

	chainPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		"\n" +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	res, err := InspectCert(chainPEM, now)
	if err != nil {
		t.Fatalf("InspectCert chain: %v", err)
	}
	if len(res.Certificates) != 2 {
		t.Fatalf("got %d certs, want 2", len(res.Certificates))
	}

	leaf := res.Certificates[0]
	ca := res.Certificates[1]
	if leaf.IsCA || !strings.Contains(leaf.Issuer, "Root Test CA") {
		t.Errorf("leaf cert unexpected: %+v", leaf)
	}
	if !ca.IsCA || ca.KeyAlgorithm != "ECDSA" || ca.KeyBits != 384 {
		t.Errorf("CA cert unexpected: %+v", ca)
	}
}

func TestCertInspectErrors(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name  string
		input string
	}{
		{"empty", "   "},
		{"not pem", "hello world"},
		{"non-certificate pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}))},
		{"corrupt der", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("corrupt")}))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := InspectCert(tc.input, now); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
