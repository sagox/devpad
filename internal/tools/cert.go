package tools

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// CertInfo describes key attributes of a single X.509 certificate.
type CertInfo struct {
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	Serial             string   `json:"serial"`
	NotBefore          string   `json:"not_before"`
	NotAfter           string   `json:"not_after"`
	Expired            bool     `json:"expired"`
	DaysRemaining      int      `json:"days_remaining"`
	IsCA               bool     `json:"is_ca"`
	KeyAlgorithm       string   `json:"key_algorithm"`
	KeyBits            int      `json:"key_bits"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	DNSNames           []string `json:"dns_names"`
	IPAddresses        []string `json:"ip_addresses"`
	SHA256Fingerprint  string   `json:"sha256_fingerprint"`
	SHA1Fingerprint    string   `json:"sha1_fingerprint"`
	KeyUsage           []string `json:"key_usage"`
}

// CertResult holds one or more inspected X.509 certificates from a PEM input.
type CertResult struct {
	Certificates []CertInfo `json:"certificates"`
}

// InspectCert parses a single PEM certificate or multi-certificate PEM chain
// and returns structured metadata for each certificate relative to now.
func InspectCert(pemInput string, now time.Time) (*CertResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	trimmed := strings.TrimSpace(pemInput)
	if trimmed == "" {
		return nil, errors.New("cert: PEM input is empty")
	}

	var certs []CertInfo
	rest := []byte(trimmed)
	sawPEMBlock := false

	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEMBlock = true
		if block.Type != "CERTIFICATE" {
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cert: failed to parse certificate #%d: %w", len(certs)+1, err)
		}
		certs = append(certs, buildCertInfo(cert, now))
	}

	if !sawPEMBlock {
		return nil, errors.New("cert: no valid PEM blocks found")
	}
	if len(certs) == 0 {
		return nil, errors.New("cert: no CERTIFICATE PEM blocks found")
	}

	return &CertResult{Certificates: certs}, nil
}

func buildCertInfo(cert *x509.Certificate, now time.Time) CertInfo {
	keyAlg, keyBits := extractKeyInfo(cert)

	dnsNames := make([]string, len(cert.DNSNames))
	copy(dnsNames, cert.DNSNames)

	ipAddrs := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ipAddrs = append(ipAddrs, ip.String())
	}

	sha256Sum := sha256.Sum256(cert.Raw)
	sha1Sum := sha1.Sum(cert.Raw)

	notAfterUTC := cert.NotAfter.UTC()
	expired := !now.Before(notAfterUTC)
	daysRemaining := int(notAfterUTC.Sub(now) / (24 * time.Hour))

	return CertInfo{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		Serial:             formatSerial(cert.SerialNumber),
		NotBefore:          cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           notAfterUTC.Format(time.RFC3339),
		Expired:            expired,
		DaysRemaining:      daysRemaining,
		IsCA:               cert.IsCA,
		KeyAlgorithm:       keyAlg,
		KeyBits:            keyBits,
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		DNSNames:           dnsNames,
		IPAddresses:        ipAddrs,
		SHA256Fingerprint:  formatFingerprint(sha256Sum[:]),
		SHA1Fingerprint:    formatFingerprint(sha1Sum[:]),
		KeyUsage:           extractKeyUsages(cert),
	}
}

func formatSerial(serial *big.Int) string {
	if serial == nil {
		return "0"
	}
	return strings.ToUpper(serial.Text(16))
}

func formatFingerprint(sum []byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func extractKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *ecdh.PublicKey:
		switch pub.Curve() {
		case ecdh.P256():
			return "ECDH", 256
		case ecdh.P384():
			return "ECDH", 384
		case ecdh.P521():
			return "ECDH", 521
		case ecdh.X25519():
			return "X25519", 256
		default:
			return "ECDH", len(pub.Bytes()) * 8
		}
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}

func extractKeyUsages(cert *x509.Certificate) []string {
	usages := make([]string, 0)

	type usageFlag struct {
		flag x509.KeyUsage
		name string
	}
	flags := []usageFlag{
		{x509.KeyUsageDigitalSignature, "Digital Signature"},
		{x509.KeyUsageContentCommitment, "Content Commitment"},
		{x509.KeyUsageKeyEncipherment, "Key Encipherment"},
		{x509.KeyUsageDataEncipherment, "Data Encipherment"},
		{x509.KeyUsageKeyAgreement, "Key Agreement"},
		{x509.KeyUsageCertSign, "Certificate Sign"},
		{x509.KeyUsageCRLSign, "CRL Sign"},
		{x509.KeyUsageEncipherOnly, "Encipher Only"},
		{x509.KeyUsageDecipherOnly, "Decipher Only"},
	}
	for _, f := range flags {
		if cert.KeyUsage&f.flag != 0 {
			usages = append(usages, f.name)
		}
	}

	for _, eku := range cert.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageAny:
			usages = append(usages, "Any Extended Key Usage")
		case x509.ExtKeyUsageServerAuth:
			usages = append(usages, "Server Auth")
		case x509.ExtKeyUsageClientAuth:
			usages = append(usages, "Client Auth")
		case x509.ExtKeyUsageCodeSigning:
			usages = append(usages, "Code Signing")
		case x509.ExtKeyUsageEmailProtection:
			usages = append(usages, "Email Protection")
		case x509.ExtKeyUsageIPSECEndSystem:
			usages = append(usages, "IPSEC End System")
		case x509.ExtKeyUsageIPSECTunnel:
			usages = append(usages, "IPSEC Tunnel")
		case x509.ExtKeyUsageIPSECUser:
			usages = append(usages, "IPSEC User")
		case x509.ExtKeyUsageTimeStamping:
			usages = append(usages, "Time Stamping")
		case x509.ExtKeyUsageOCSPSigning:
			usages = append(usages, "OCSP Signing")
		default:
			usages = append(usages, fmt.Sprintf("ExtKeyUsage(%d)", int(eku)))
		}
	}

	for _, oid := range cert.UnknownExtKeyUsage {
		usages = append(usages, oid.String())
	}

	return usages
}
