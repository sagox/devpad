package detect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/sagox/devpad/internal/tools"
)

func makeTestCertPEM(t *testing.T, cn string, notBefore, notAfter time.Time) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func makeTestJWT(t *testing.T, header, payload map[string]any, secret string) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	hEnc := base64.RawURLEncoding.EncodeToString(hb)
	pEnc := base64.RawURLEncoding.EncodeToString(pb)
	signingInput := hEnc + "." + pEnc
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

func TestInspectAllDetectors(t *testing.T) {
	now := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)

	certPEM := makeTestCertPEM(t, "api.example.com", now.Add(-24*time.Hour), now.Add(30*24*time.Hour))
	jwtTok := makeTestJWT(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{"sub": "user-123", "exp": now.Add(2 * time.Hour).Unix()},
		"super-secret",
	)

	t.Run("pem certificate", func(t *testing.T) {
		res := Inspect(certPEM, now)
		if res.Kind != "cert" {
			t.Fatalf("expected kind cert, got %q", res.Kind)
		}
		if res.Confidence != 0.99 {
			t.Fatalf("expected confidence 0.99, got %v", res.Confidence)
		}
		certRes, ok := res.Result.(*tools.CertResult)
		if !ok || len(certRes.Certificates) != 1 {
			t.Fatalf("unexpected result type/len: %T", res.Result)
		}
		if !strings.Contains(res.Summary, "api.example.com") {
			t.Fatalf("expected summary to mention CN, got %q", res.Summary)
		}
	})

	t.Run("jwt with and without Bearer prefix", func(t *testing.T) {
		for _, in := range []string{jwtTok, "Bearer " + jwtTok, "  bearer " + jwtTok + "\n"} {
			res := Inspect(in, now)
			if res.Kind != "jwt" {
				t.Fatalf("expected kind jwt for %q, got %q", in, res.Kind)
			}
			if res.Confidence != 0.98 {
				t.Fatalf("expected confidence 0.98, got %v", res.Confidence)
			}
			jwtRes, ok := res.Result.(*tools.JWTResult)
			if !ok {
				t.Fatalf("expected *tools.JWTResult, got %T", res.Result)
			}
			if jwtRes.Algorithm != "HS256" || jwtRes.Payload["sub"] != "user-123" {
				t.Fatalf("unexpected decoded JWT: %+v", jwtRes)
			}
		}
	})

	t.Run("cidr ipv4 and ipv6", func(t *testing.T) {
		for _, in := range []string{"10.0.0.0/24", "2001:db8::/32"} {
			res := Inspect(in, now)
			if res.Kind != "cidr" {
				t.Fatalf("expected kind cidr for %q, got %q", in, res.Kind)
			}
			if res.Confidence != 0.97 {
				t.Fatalf("expected confidence 0.97, got %v", res.Confidence)
			}
			if _, ok := res.Result.(*tools.CIDRResult); !ok {
				t.Fatalf("expected *tools.CIDRResult, got %T", res.Result)
			}
		}
	})

	t.Run("uuid and ulid", func(t *testing.T) {
		uuidRes := Inspect("01901234-5678-7abc-8def-0123456789ab", now)
		if uuidRes.Kind != "uuid" || uuidRes.Confidence != 0.96 {
			t.Fatalf("unexpected uuid result: %+v", uuidRes)
		}
		ulidRes := Inspect("01ARZ3NDEKTSV4RRFFQ69G5FAV", now)
		if ulidRes.Kind != "ulid" || ulidRes.Confidence != 0.96 {
			t.Fatalf("unexpected ulid result: %+v", ulidRes)
		}
	})

	t.Run("url schemes", func(t *testing.T) {
		for _, in := range []string{
			"https://api.example.com:8443/v1/users?page=2&sort=asc#top",
			"wss://stream.example.com/ws",
			"ftp://files.example.com/archive.tar.gz",
		} {
			res := Inspect(in, now)
			if res.Kind != "url" || res.Confidence != 0.95 {
				t.Fatalf("unexpected url result for %q: %+v", in, res)
			}
			if _, ok := res.Result.(*tools.URLResult); !ok {
				t.Fatalf("expected *tools.URLResult, got %T", res.Result)
			}
		}
	})

	t.Run("json object and array", func(t *testing.T) {
		for _, in := range []string{`{"service":"devpad","ok":true}`, `[1, 2, 3]`} {
			res := Inspect(in, now)
			if res.Kind != "json" || res.Confidence != 0.95 {
				t.Fatalf("unexpected json result for %q: %+v", in, res)
			}
			if _, ok := res.Result.(*tools.JSONResult); !ok {
				t.Fatalf("expected *tools.JSONResult, got %T", res.Result)
			}
		}
	})

	t.Run("cron expressions and macros", func(t *testing.T) {
		for _, in := range []string{"0 9 * * 1-5", "*/15 * * * *", "@daily", "@hourly"} {
			res := Inspect(in, now)
			if res.Kind != "cron" || res.Confidence != 0.92 {
				t.Fatalf("unexpected cron result for %q: %+v", in, res)
			}
			if _, ok := res.Result.(*tools.CronResult); !ok {
				t.Fatalf("expected *tools.CronResult, got %T", res.Result)
			}
		}
	})

	t.Run("timestamps unix and iso8601", func(t *testing.T) {
		cases := []struct {
			input string
			unit  string
		}{
			{"1749988800", "seconds"},
			{"1749988800000", "milliseconds"},
			{"1749988800000000", "microseconds"},
			{"1749988800000000000", "nanoseconds"},
			{"2025-06-15T12:00:00Z", "rfc3339"},
			{"2025-06-15 12:00:00", "datetime"},
			{"2025-06-15", "date"},
		}
		for _, tc := range cases {
			res := Inspect(tc.input, now)
			if res.Kind != "timestamp" || res.Confidence != 0.90 {
				t.Fatalf("unexpected timestamp result for %q: %+v", tc.input, res)
			}
			tr, ok := res.Result.(*tools.TimeResult)
			if !ok {
				t.Fatalf("expected *tools.TimeResult, got %T", res.Result)
			}
			if tr.DetectedUnit != tc.unit {
				t.Fatalf("for %q expected unit %q, got %q", tc.input, tc.unit, tr.DetectedUnit)
			}
		}
	})

	t.Run("base64 plain and json-inside-base64 and wrapped", func(t *testing.T) {
		b64Text := base64.StdEncoding.EncodeToString([]byte("hello devpad world!"))
		res := Inspect(b64Text, now)
		if res.Kind != "base64" || res.Confidence != 0.80 {
			t.Fatalf("unexpected base64 result: %+v", res)
		}

		// Wrapped multi-line base64
		wrapped := b64Text[:12] + "\n" + b64Text[12:]
		resWrapped := Inspect(wrapped, now)
		if resWrapped.Kind != "base64" {
			t.Fatalf("expected wrapped base64 to be detected, got %q", resWrapped.Kind)
		}

		// Base64-encoded JSON notes JSON in Summary
		b64JSON := base64.StdEncoding.EncodeToString([]byte(`{"hello":"world","count":3}`))
		resJSON := Inspect(b64JSON, now)
		if resJSON.Kind != "base64" {
			t.Fatalf("expected base64, got %q", resJSON.Kind)
		}
		if !strings.Contains(strings.ToLower(resJSON.Summary), "json") {
			t.Fatalf("expected summary to mention JSON, got %q", resJSON.Summary)
		}

		// Base64url with '-' or '_'
		b64URL := base64.RawURLEncoding.EncodeToString([]byte("user?>devpad_url_safe!"))
		resURL := Inspect(b64URL, now)
		if resURL.Kind != "base64" {
			t.Fatalf("expected base64 for base64url input %q, got %q", b64URL, resURL.Kind)
		}
	})

	t.Run("text fallback", func(t *testing.T) {
		res := Inspect("Just some plain developer notes.", now)
		if res.Kind != "text" || res.Confidence != 0.50 {
			t.Fatalf("unexpected text fallback: %+v", res)
		}
		tr, ok := res.Result.(*TextInspectResult)
		if !ok {
			t.Fatalf("expected *TextInspectResult, got %T", res.Result)
		}
		if tr.Stats.Words != 5 || tr.Hashes == nil || len(tr.Hashes.SHA256) != 64 {
			t.Fatalf("unexpected text stats/hashes: %+v", tr)
		}
	})

	t.Run("sse stream and mcp json-rpc", func(t *testing.T) {
		sseIn := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n"
		sseRes := Inspect(sseIn, now)
		if sseRes.Kind != "sse" || sseRes.Confidence != 0.97 {
			t.Fatalf("expected sse detection, got %+v", sseRes)
		}

		mcpIn := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect_payload","arguments":{"input":"abc"}}}`
		mcpRes := Inspect(mcpIn, now)
		if mcpRes.Kind != "mcp" || mcpRes.Confidence != 0.97 {
			t.Fatalf("expected mcp detection, got %+v", mcpRes)
		}
	})

	t.Run("secrets env and api keys", func(t *testing.T) {
		in := "ANTHROPIC_API_KEY=sk-ant-api03-1234567890abcdefghij\nEMAIL=alice@acme.dev"
		res := Inspect(in, now)
		if res.Kind != "secrets" || res.Confidence != 0.90 {
			t.Fatalf("expected secrets detection, got %+v", res)
		}
		sec, ok := res.Result.(*tools.RedactResult)
		if !ok || sec.FindingCount < 2 || strings.Contains(sec.Redacted, "sk-ant-api03") {
			t.Fatalf("unexpected secrets result: %+v", sec)
		}
	})
}

func TestInspectFalsePositivesRejected(t *testing.T) {
	now := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name  string
		input string
	}{
		{"plain lowercase word with digits", "hello123"},
		{"lowercase word", "password"},
		{"hex word", "deadbeef"},
		{"titlecase English word", "Database"},
		{"five word prose", "one two three four five"},
		{"five word cron-like prose", "at noon on every day"},
		{"plain single integer", "42"},
		{"short integer", "123456"},
		{"leading zero 10-digit", "0123456789"},
		{"10-digit phone number", "5551234567"},
		{"unknown @ macro", "@username"},
		{"text starting with http and spaces", "http://example.com is a website"},
		{"invalid JSON starting with brace", "{not: valid json}"},
		{"invalid CIDR with slash", "foo/bar/baz"},
		{"malformed PEM header", "-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----"},
		{"dot-separated non-JWT", "foo.bar.baz"},
		{"short base64 < 8 chars", "TWFu"},
		{"binary base64", base64.StdEncoding.EncodeToString([]byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0xfd, 0x80, 0x90})},
		{"empty string", ""},
		{"whitespace only", "   \n\t  "},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Inspect(tc.input, now)
			if res.Kind != "text" {
				t.Fatalf("expected %q (%q) to fall back to text, got kind %q (summary: %q)", tc.name, tc.input, res.Kind, res.Summary)
			}
		})
	}
}
