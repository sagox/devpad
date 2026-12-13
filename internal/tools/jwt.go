package tools

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math"
	"math/big"
	"strings"
	"time"
)

// JWTResult holds the decoded header, payload, timestamp claims, and optional
// offline signature verification result of a JSON Web Token.
type JWTResult struct {
	Header       map[string]any `json:"header"`
	Payload      map[string]any `json:"payload"`
	Algorithm    string         `json:"algorithm"`
	Signature    string         `json:"signature"`
	Expired      *bool          `json:"expired,omitempty"`
	ExpiresIn    string         `json:"expires_in,omitempty"`
	IssuedAt     string         `json:"issued_at,omitempty"`
	NotBefore    string         `json:"not_before,omitempty"`
	ExpiresAt    string         `json:"expires_at,omitempty"`
	Verified     *bool          `json:"verified"`
	VerifyDetail string         `json:"verify_detail,omitempty"`
}

// DecodeJWT decodes a JWT (with optional "Bearer " prefix) and computes human-readable
// claim timestamps relative to now (defaulting to time.Now().UTC() when zero).
// When secret or publicKeyPEM is non-empty, it performs offline signature verification.
func DecodeJWT(token string, secret string, publicKeyPEM string, now time.Time) (*JWTResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	raw := strings.TrimSpace(token)
	if len(raw) >= 7 && strings.EqualFold(raw[:7], "bearer ") {
		raw = strings.TrimSpace(raw[7:])
	}
	if raw == "" {
		return nil, errors.New("jwt: token is empty")
	}

	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("jwt: invalid token format, expected 3 segments separated by '.', got %d", len(parts))
	}

	headerBytes, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("jwt: invalid base64url header: %w", err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil || header == nil {
		return nil, errors.New("jwt: header is not a valid JSON object")
	}

	payloadBytes, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("jwt: invalid base64url payload: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil || payload == nil {
		return nil, errors.New("jwt: payload is not a valid JSON object")
	}

	alg, _ := header["alg"].(string)

	res := &JWTResult{
		Header:    header,
		Payload:   payload,
		Algorithm: alg,
		Signature: parts[2],
	}

	if iat, ok := parseNumericDate(payload["iat"]); ok {
		res.IssuedAt = iat.Format(time.RFC3339)
	}
	if nbf, ok := parseNumericDate(payload["nbf"]); ok {
		res.NotBefore = nbf.Format(time.RFC3339)
	}
	if exp, ok := parseNumericDate(payload["exp"]); ok {
		res.ExpiresAt = exp.Format(time.RFC3339)
		isExpired := !now.Before(exp)
		res.Expired = &isExpired
		if isExpired {
			res.ExpiresIn = "expired " + formatHumanDuration(now.Sub(exp)) + " ago"
		} else {
			res.ExpiresIn = "in " + formatHumanDuration(exp.Sub(now))
		}
	}

	if secret != "" || strings.TrimSpace(publicKeyPEM) != "" {
		verified, detail := verifyJWTSignature(alg, parts[0]+"."+parts[1], parts[2], secret, publicKeyPEM)
		res.Verified = &verified
		res.VerifyDetail = detail
	}

	return res, nil
}

func decodeBase64URL(s string) ([]byte, error) {
	if strings.Contains(s, "=") {
		return base64.URLEncoding.DecodeString(s)
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseNumericDate(v any) (time.Time, bool) {
	if v == nil {
		return time.Time{}, false
	}
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case int64:
		return time.Unix(n, 0).UTC(), true
	case int:
		return time.Unix(int64(n), 0).UTC(), true
	case json.Number:
		parsed, err := n.Float64()
		if err != nil {
			return time.Time{}, false
		}
		f = parsed
	default:
		return time.Time{}, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC(), true
}

func formatHumanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	totalSeconds := int64(d.Seconds())
	if totalSeconds == 0 {
		return "0s"
	}

	days := totalSeconds / 86400
	hours := (totalSeconds % 86400) / 3600
	minutes := (totalSeconds % 3600) / 60
	seconds := totalSeconds % 60

	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 && len(parts) < 2 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	if seconds > 0 && len(parts) < 2 && days == 0 {
		parts = append(parts, fmt.Sprintf("%ds", seconds))
	}
	if len(parts) == 0 {
		return "0s"
	}
	return strings.Join(parts, " ")
}

func verifyJWTSignature(alg, signingInput, sigSegment, secret, publicKeyPEM string) (bool, string) {
	if strings.EqualFold(alg, "none") || alg == "" {
		return false, "insecure or missing algorithm (alg: none is rejected)"
	}

	sigBytes, err := decodeBase64URL(sigSegment)
	if err != nil {
		return false, fmt.Sprintf("invalid base64url signature: %v", err)
	}

	switch alg {
	case "HS256", "HS384", "HS512":
		if secret == "" {
			return false, fmt.Sprintf("%s verification requires a shared secret", alg)
		}
		var hashFn func() hash.Hash
		switch alg {
		case "HS256":
			hashFn = sha256.New
		case "HS384":
			hashFn = sha512.New384
		case "HS512":
			hashFn = sha512.New
		}
		mac := hmac.New(hashFn, []byte(secret))
		mac.Write([]byte(signingInput))
		expected := mac.Sum(nil)
		if hmac.Equal(sigBytes, expected) {
			return true, fmt.Sprintf("signature verified (%s)", alg)
		}
		return false, fmt.Sprintf("invalid %s signature", alg)

	case "RS256", "RS384", "RS512":
		if strings.TrimSpace(publicKeyPEM) == "" {
			return false, fmt.Sprintf("%s verification requires a PEM-encoded RSA public key or certificate", alg)
		}
		pubAny, err := parsePublicKeyFromPEM(publicKeyPEM)
		if err != nil {
			return false, err.Error()
		}
		rsaPub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return false, fmt.Sprintf("%s requires an RSA public key, got %T", alg, pubAny)
		}
		h, digest := hashForAlg(alg, []byte(signingInput))
		if err := rsa.VerifyPKCS1v15(rsaPub, h, digest, sigBytes); err != nil {
			return false, fmt.Sprintf("invalid %s signature", alg)
		}
		return true, fmt.Sprintf("signature verified (%s)", alg)

	case "PS256", "PS384", "PS512":
		if strings.TrimSpace(publicKeyPEM) == "" {
			return false, fmt.Sprintf("%s verification requires a PEM-encoded RSA public key or certificate", alg)
		}
		pubAny, err := parsePublicKeyFromPEM(publicKeyPEM)
		if err != nil {
			return false, err.Error()
		}
		rsaPub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return false, fmt.Sprintf("%s requires an RSA public key, got %T", alg, pubAny)
		}
		h, digest := hashForAlg(alg, []byte(signingInput))
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
		if err := rsa.VerifyPSS(rsaPub, h, digest, sigBytes, opts); err != nil {
			return false, fmt.Sprintf("invalid %s signature", alg)
		}
		return true, fmt.Sprintf("signature verified (%s)", alg)

	case "ES256", "ES384", "ES512":
		if strings.TrimSpace(publicKeyPEM) == "" {
			return false, fmt.Sprintf("%s verification requires a PEM-encoded ECDSA public key or certificate", alg)
		}
		pubAny, err := parsePublicKeyFromPEM(publicKeyPEM)
		if err != nil {
			return false, err.Error()
		}
		ecPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return false, fmt.Sprintf("%s requires an ECDSA public key, got %T", alg, pubAny)
		}
		var expectedCoordLen int
		var expectedBitSize int
		switch alg {
		case "ES256":
			expectedCoordLen = 32
			expectedBitSize = 256
		case "ES384":
			expectedCoordLen = 48
			expectedBitSize = 384
		case "ES512":
			expectedCoordLen = 66
			expectedBitSize = 521
		}
		if ecPub.Curve.Params().BitSize != expectedBitSize {
			return false, fmt.Sprintf("%s requires a P-%d key, got P-%d", alg, expectedBitSize, ecPub.Curve.Params().BitSize)
		}
		if len(sigBytes) != 2*expectedCoordLen {
			return false, fmt.Sprintf("invalid %s signature length: expected %d bytes, got %d", alg, 2*expectedCoordLen, len(sigBytes))
		}
		r := new(big.Int).SetBytes(sigBytes[:expectedCoordLen])
		s := new(big.Int).SetBytes(sigBytes[expectedCoordLen:])
		_, digest := hashForAlg(alg, []byte(signingInput))
		if !ecdsa.Verify(ecPub, digest, r, s) {
			return false, fmt.Sprintf("invalid %s signature", alg)
		}
		return true, fmt.Sprintf("signature verified (%s)", alg)

	case "EdDSA":
		if strings.TrimSpace(publicKeyPEM) == "" {
			return false, "EdDSA verification requires a PEM-encoded Ed25519 public key or certificate"
		}
		pubAny, err := parsePublicKeyFromPEM(publicKeyPEM)
		if err != nil {
			return false, err.Error()
		}
		edPub, ok := pubAny.(ed25519.PublicKey)
		if !ok {
			return false, fmt.Sprintf("EdDSA requires an Ed25519 public key, got %T", pubAny)
		}
		if !ed25519.Verify(edPub, []byte(signingInput), sigBytes) {
			return false, "invalid EdDSA signature"
		}
		return true, "signature verified (EdDSA)"

	default:
		return false, fmt.Sprintf("unsupported JWT algorithm: %q", alg)
	}
}

func hashForAlg(alg string, data []byte) (crypto.Hash, []byte) {
	switch alg {
	case "RS256", "PS256", "ES256":
		sum := sha256.Sum256(data)
		return crypto.SHA256, sum[:]
	case "RS384", "PS384", "ES384":
		sum := sha512.Sum384(data)
		return crypto.SHA384, sum[:]
	case "RS512", "PS512", "ES512":
		sum := sha512.Sum512(data)
		return crypto.SHA512, sum[:]
	default:
		return 0, nil
	}
}

func parsePublicKeyFromPEM(pemStr string) (any, error) {
	rest := []byte(pemStr)
	var block *pem.Block
	for len(rest) > 0 {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "PUBLIC KEY" || b.Type == "RSA PUBLIC KEY" || b.Type == "CERTIFICATE" {
			block = b
			break
		}
	}
	if block == nil {
		return nil, errors.New("invalid PEM: no PUBLIC KEY or CERTIFICATE block found")
	}

	switch block.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid X.509 certificate PEM: %w", err)
		}
		return cert.PublicKey, nil
	case "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKCS#1 RSA public key PEM: %w", err)
		}
		return pub, nil
	case "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PKIX public key PEM: %w", err)
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}
