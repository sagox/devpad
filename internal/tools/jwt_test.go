package tools

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"hash"
	"math/big"
	"strings"
	"testing"
	"time"
)

func buildTestJWT(t *testing.T, header, payload map[string]any, signFn func(signingInput string) string, padded bool) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	enc := base64.RawURLEncoding
	if padded {
		enc = base64.URLEncoding
	}
	signingInput := enc.EncodeToString(hb) + "." + enc.EncodeToString(pb)
	sig := ""
	if signFn != nil {
		sig = signFn(signingInput)
	}
	return signingInput + "." + sig
}

func signHMACJWT(alg, secret string) func(string) string {
	return func(signingInput string) string {
		var hFn func() hash.Hash
		switch alg {
		case "HS256":
			hFn = sha256.New
		case "HS384":
			hFn = sha512.New384
		case "HS512":
			hFn = sha512.New
		}
		mac := hmac.New(hFn, []byte(secret))
		mac.Write([]byte(signingInput))
		return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	}
}

func TestJWTDecodeAndTimestamps(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	t.Run("unexpired with Bearer prefix and padded base64url", func(t *testing.T) {
		exp := now.Add(2*time.Hour + 15*time.Minute)
		iat := now.Add(-1 * time.Hour)
		nbf := now.Add(-30 * time.Minute)
		tok := buildTestJWT(t,
			map[string]any{"alg": "HS256", "typ": "JWT"},
			map[string]any{
				"sub": "user-42",
				"iat": iat.Unix(),
				"nbf": nbf.Unix(),
				"exp": exp.Unix(),
			},
			signHMACJWT("HS256", "s3cr3t"),
			true,
		)

		res, err := DecodeJWT("  Bearer   "+tok+"  ", "", "", now)
		if err != nil {
			t.Fatalf("DecodeJWT failed: %v", err)
		}
		if res.Algorithm != "HS256" {
			t.Errorf("Algorithm = %q, want HS256", res.Algorithm)
		}
		if res.Verified != nil {
			t.Errorf("Verified = %v, want nil when no secret/key provided", *res.Verified)
		}
		if res.Expired == nil || *res.Expired {
			t.Fatalf("Expired = %v, want false", res.Expired)
		}
		if res.ExpiresIn != "in 2h 15m" {
			t.Errorf("ExpiresIn = %q, want %q", res.ExpiresIn, "in 2h 15m")
		}
		if res.IssuedAt != "2026-06-15T11:00:00Z" {
			t.Errorf("IssuedAt = %q", res.IssuedAt)
		}
		if res.NotBefore != "2026-06-15T11:30:00Z" {
			t.Errorf("NotBefore = %q", res.NotBefore)
		}
		if res.ExpiresAt != "2026-06-15T14:15:00Z" {
			t.Errorf("ExpiresAt = %q", res.ExpiresAt)
		}
		if res.Payload["sub"] != "user-42" {
			t.Errorf("Payload[sub] = %v", res.Payload["sub"])
		}
	})

	t.Run("expired days and hours ago", func(t *testing.T) {
		exp := now.Add(-(3*24*time.Hour + 4*time.Hour))
		tok := buildTestJWT(t,
			map[string]any{"alg": "HS256"},
			map[string]any{"exp": exp.Unix()},
			signHMACJWT("HS256", "abc"),
			false,
		)
		res, err := DecodeJWT(tok, "", "", now)
		if err != nil {
			t.Fatalf("DecodeJWT failed: %v", err)
		}
		if res.Expired == nil || !*res.Expired {
			t.Fatalf("Expired = %v, want true", res.Expired)
		}
		if res.ExpiresIn != "expired 3d 4h ago" {
			t.Errorf("ExpiresIn = %q, want %q", res.ExpiresIn, "expired 3d 4h ago")
		}
	})
}

func TestJWTHMACVerification(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	secret := "super-secret-signing-key-2026"

	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		t.Run(alg, func(t *testing.T) {
			tok := buildTestJWT(t,
				map[string]any{"alg": alg, "typ": "JWT"},
				map[string]any{"sub": "alice", "exp": now.Add(time.Hour).Unix()},
				signHMACJWT(alg, secret),
				false,
			)

			res, err := DecodeJWT(tok, secret, "", now)
			if err != nil {
				t.Fatalf("DecodeJWT(%s) error: %v", alg, err)
			}
			if res.Verified == nil || !*res.Verified {
				t.Fatalf("%s expected Verified=true, got %v (%s)", alg, res.Verified, res.VerifyDetail)
			}

			// Wrong secret must fail verification.
			badRes, err := DecodeJWT(tok, "wrong-secret", "", now)
			if err != nil {
				t.Fatalf("DecodeJWT(%s wrong secret) error: %v", alg, err)
			}
			if badRes.Verified == nil || *badRes.Verified {
				t.Fatalf("%s with wrong secret expected Verified=false", alg)
			}

			// Tampered payload must fail verification.
			parts := strings.Split(tok, ".")
			tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"mallory"}`))
			tampered := parts[0] + "." + tamperedPayload + "." + parts[2]
			tampRes, err := DecodeJWT(tampered, secret, "", now)
			if err != nil {
				t.Fatalf("DecodeJWT(%s tampered) error: %v", alg, err)
			}
			if tampRes.Verified == nil || *tampRes.Verified {
				t.Fatalf("%s tampered expected Verified=false", alg)
			}
		})
	}
}

func TestJWTRSAVerification(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	pkixBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pkixPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixBytes}))

	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey),
	}))

	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "jwt-rsa-test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	for _, alg := range []string{"RS256", "RS384", "RS512"} {
		tok := buildTestJWT(t,
			map[string]any{"alg": alg, "typ": "JWT"},
			map[string]any{"sub": "rsa-user"},
			func(signingInput string) string {
				h, digest := hashForAlg(alg, []byte(signingInput))
				sig, signErr := rsa.SignPKCS1v15(rand.Reader, priv, h, digest)
				if signErr != nil {
					t.Fatalf("rsa.SignPKCS1v15: %v", signErr)
				}
				return base64.RawURLEncoding.EncodeToString(sig)
			},
			false,
		)

		for name, pemKey := range map[string]string{
			"PKIX":  pkixPEM,
			"PKCS1": pkcs1PEM,
			"CERT":  certPEM,
		} {
			res, err := DecodeJWT(tok, "", pemKey, now)
			if err != nil {
				t.Fatalf("%s/%s DecodeJWT error: %v", alg, name, err)
			}
			if res.Verified == nil || !*res.Verified {
				t.Fatalf("%s/%s expected Verified=true, got %v (%s)", alg, name, res.Verified, res.VerifyDetail)
			}
		}
	}

	// Verify wrong RSA key fails.
	otherPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherPKIX, _ := x509.MarshalPKIXPublicKey(&otherPriv.PublicKey)
	otherPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: otherPKIX}))
	tok := buildTestJWT(t,
		map[string]any{"alg": "RS256"},
		map[string]any{"sub": "rsa-user"},
		func(signingInput string) string {
			h, digest := hashForAlg("RS256", []byte(signingInput))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, h, digest)
			return base64.RawURLEncoding.EncodeToString(sig)
		},
		false,
	)
	badRes, err := DecodeJWT(tok, "", otherPEM, now)
	if err != nil {
		t.Fatalf("DecodeJWT wrong RSA key: %v", err)
	}
	if badRes.Verified == nil || *badRes.Verified {
		t.Fatalf("expected Verified=false with wrong RSA key")
	}
}

func TestJWTECDSAVerification(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		alg      string
		curve    elliptic.Curve
		coordLen int
	}{
		{"ES256", elliptic.P256(), 32},
		{"ES384", elliptic.P384(), 48},
		{"ES512", elliptic.P521(), 66},
	}

	var p256PEM string
	for _, tc := range cases {
		priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey(%s): %v", tc.alg, err)
		}
		pkixBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixBytes}))
		if tc.alg == "ES256" {
			p256PEM = pubPEM
		}

		tok := buildTestJWT(t,
			map[string]any{"alg": tc.alg, "typ": "JWT"},
			map[string]any{"sub": "ec-user"},
			func(signingInput string) string {
				_, digest := hashForAlg(tc.alg, []byte(signingInput))
				r, s, signErr := ecdsa.Sign(rand.Reader, priv, digest)
				if signErr != nil {
					t.Fatalf("ecdsa.Sign: %v", signErr)
				}
				raw := make([]byte, 2*tc.coordLen)
				r.FillBytes(raw[:tc.coordLen])
				s.FillBytes(raw[tc.coordLen:])
				return base64.RawURLEncoding.EncodeToString(raw)
			},
			false,
		)

		res, err := DecodeJWT(tok, "", pubPEM, now)
		if err != nil {
			t.Fatalf("%s DecodeJWT error: %v", tc.alg, err)
		}
		if res.Verified == nil || !*res.Verified {
			t.Fatalf("%s expected Verified=true, got %v (%s)", tc.alg, res.Verified, res.VerifyDetail)
		}

		if tc.alg == "ES384" && p256PEM != "" {
			mismatchRes, _ := DecodeJWT(tok, "", p256PEM, now)
			if mismatchRes.Verified == nil || *mismatchRes.Verified {
				t.Fatalf("expected curve mismatch for ES384 with P-256 key")
			}
		}
	}
}

func TestJWTEdDSAVerification(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	pkixBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixBytes}))

	tok := buildTestJWT(t,
		map[string]any{"alg": "EdDSA", "typ": "JWT"},
		map[string]any{"sub": "ed-user"},
		func(signingInput string) string {
			sig := ed25519.Sign(priv, []byte(signingInput))
			return base64.RawURLEncoding.EncodeToString(sig)
		},
		false,
	)

	res, err := DecodeJWT(tok, "", pubPEM, now)
	if err != nil {
		t.Fatalf("EdDSA DecodeJWT error: %v", err)
	}
	if res.Verified == nil || !*res.Verified {
		t.Fatalf("EdDSA expected Verified=true, got %v (%s)", res.Verified, res.VerifyDetail)
	}

	// Wrong Ed25519 key
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	pkix2, _ := x509.MarshalPKIXPublicKey(pub2)
	pubPEM2 := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix2}))
	badRes, _ := DecodeJWT(tok, "", pubPEM2, now)
	if badRes.Verified == nil || *badRes.Verified {
		t.Fatalf("EdDSA expected Verified=false for wrong key")
	}
}

func TestJWTAlgNoneAndErrors(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	noneTok := buildTestJWT(t,
		map[string]any{"alg": "none", "typ": "JWT"},
		map[string]any{"sub": "admin"},
		nil,
		false,
	)
	res, err := DecodeJWT(noneTok, "any-secret", "", now)
	if err != nil {
		t.Fatalf("DecodeJWT alg=none returned unexpected error: %v", err)
	}
	if res.Verified == nil || *res.Verified {
		t.Fatalf("alg=none must be Verified=false when verification requested")
	}
	if !strings.Contains(strings.ToLower(res.VerifyDetail), "none") {
		t.Errorf("VerifyDetail = %q, expected mention of 'none'", res.VerifyDetail)
	}

	errorCases := []struct {
		name  string
		token string
	}{
		{"empty", "   "},
		{"bearer empty", "Bearer   "},
		{"two segments", "abc.def"},
		{"four segments", "a.b.c.d"},
		{"bad base64 header", "!!!.e30.sig"},
		{"non-json header", base64.RawURLEncoding.EncodeToString([]byte("not-json")) + ".e30."},
		{"non-object payload", "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte("[1,2]")) + "."},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeJWT(tc.token, "", "", now); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
