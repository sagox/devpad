package wasmbridge_test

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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sagox/devpad/internal/wasmbridge"
)

func mustCall(t *testing.T, path string, payload any, now time.Time) (int, map[string]any) {
	t.Helper()
	var body string
	switch v := payload.(type) {
	case string:
		body = v
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal payload for %s: %v", path, err)
		}
		body = string(raw)
	}

	status, resp := wasmbridge.Dispatch(path, body, now)
	var out map[string]any
	if err := json.Unmarshal([]byte(resp), &out); err != nil {
		t.Fatalf("unmarshal response for %s (status=%d): %v; raw=%s", path, status, err, resp)
	}
	return status, out
}

func TestDispatchAll17Endpoints(t *testing.T) {
	fixedNow := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	sampleJWT := makeTestHS256JWT(t, "devpad-secret")
	sampleCertPEM := makeTestCertPEM(t, fixedNow)

	// 1. /api/health
	t.Run("/api/health", func(t *testing.T) {
		status, out := mustCall(t, "/api/health", "", fixedNow)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200", status)
		}
		if out["status"] != "ok" || out["offline"] != true || out["addr"] != "browser-wasm" {
			t.Fatalf("unexpected health output: %+v", out)
		}
		if out["version"] == "" {
			t.Fatalf("expected non-empty version in health output: %+v", out)
		}
	})

	// 2. /api/inspect
	t.Run("/api/inspect", func(t *testing.T) {
		status, out := mustCall(t, "/api/inspect", map[string]any{"input": sampleJWT}, fixedNow)
		if status != http.StatusOK || out["kind"] != "jwt" {
			t.Fatalf("inspect valid got status=%d out=%+v", status, out)
		}
		status, out = mustCall(t, "/api/inspect", map[string]any{"input": "   "}, fixedNow)
		if status != http.StatusBadRequest || out["error"] != "inspect: input is empty" {
			t.Fatalf("inspect empty got status=%d out=%+v", status, out)
		}
	})

	// 3. /api/jwt
	t.Run("/api/jwt", func(t *testing.T) {
		status, out := mustCall(t, "/api/jwt", map[string]any{
			"token":  sampleJWT,
			"secret": "devpad-secret",
		}, fixedNow)
		if status != http.StatusOK || out["algorithm"] != "HS256" || out["verified"] != true {
			t.Fatalf("jwt valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/jwt", map[string]any{"token": "not-a-jwt"}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("jwt invalid got status=%d, want 400", status)
		}
	})

	// 4. /api/cert
	t.Run("/api/cert", func(t *testing.T) {
		status, out := mustCall(t, "/api/cert", map[string]any{"pem": sampleCertPEM}, fixedNow)
		certs, _ := out["certificates"].([]any)
		if status != http.StatusOK || len(certs) != 1 {
			t.Fatalf("cert valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/cert", map[string]any{"pem": "invalid pem"}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("cert invalid got status=%d, want 400", status)
		}
	})

	// 5. /api/json
	t.Run("/api/json", func(t *testing.T) {
		status, out := mustCall(t, "/api/json", map[string]any{
			"input":     `{"b":1,"users":[{"email":"a@b.local"}]}`,
			"mode":      "query",
			"sort_keys": true,
			"query":     ".users[0].email",
		}, fixedNow)
		if status != http.StatusOK || out["valid"] != true || out["output"] != `"a@b.local"` {
			t.Fatalf("json valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/json", map[string]any{"input": "{bad json"}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("json invalid got status=%d, want 400", status)
		}
	})

	// 6. /api/diff
	t.Run("/api/diff", func(t *testing.T) {
		status, out := mustCall(t, "/api/diff", map[string]any{
			"left":  `{"a":1,"b":2}`,
			"right": `{"a":1,"b":3}`,
			"mode":  "auto",
		}, fixedNow)
		if status != http.StatusOK || out["mode_used"] != "json" || out["equal"] != false {
			t.Fatalf("diff valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/diff", map[string]any{
			"left":  "not json",
			"right": `{"a":1}`,
			"mode":  "json",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("diff invalid got status=%d, want 400", status)
		}
	})

	// 7. /api/convert
	t.Run("/api/convert", func(t *testing.T) {
		status, out := mustCall(t, "/api/convert", map[string]any{
			"input": `{"service":"devpad","offline":true}`,
			"from":  "auto",
			"to":    "yaml",
		}, fixedNow)
		if status != http.StatusOK || out["from_detected"] != "json" || out["to"] != "yaml" {
			t.Fatalf("convert valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/convert", map[string]any{
			"input": `{"a":1}`,
			"from":  "json",
			"to":    "xml",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("convert invalid got status=%d, want 400", status)
		}
	})

	// 8. /api/cron
	t.Run("/api/cron", func(t *testing.T) {
		status, out := mustCall(t, "/api/cron", map[string]any{
			"expr":     "*/15 9-17 * * 1-5",
			"count":    3,
			"timezone": "UTC",
		}, fixedNow)
		runs, _ := out["next_runs"].([]any)
		if status != http.StatusOK || len(runs) != 3 {
			t.Fatalf("cron valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/cron", map[string]any{"expr": "invalid cron"}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("cron invalid got status=%d, want 400", status)
		}
	})

	// 9. /api/regex
	t.Run("/api/regex", func(t *testing.T) {
		status, out := mustCall(t, "/api/regex", map[string]any{
			"pattern":      `(?P<user>[a-z]+)@(?P<domain>[a-z.]+)`,
			"input":        "alice@devpad.local",
			"replace":      "$user at $domain",
			"replace_mode": true,
		}, fixedNow)
		if status != http.StatusOK || out["valid"] != true || out["match_count"] != float64(1) || out["replaced"] != "alice at devpad.local" {
			t.Fatalf("regex valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/regex", map[string]any{
			"pattern": "[unclosed",
			"input":   "abc",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("regex invalid got status=%d, want 400", status)
		}
	})

	// 10. /api/time
	t.Run("/api/time", func(t *testing.T) {
		status, out := mustCall(t, "/api/time", map[string]any{
			"input":    "1735689600",
			"timezone": "UTC",
		}, fixedNow)
		if status != http.StatusOK || out["detected_unit"] != "seconds" || out["utc"] != "2025-01-01T00:00:00Z" {
			t.Fatalf("time valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/time", map[string]any{"input": "not-a-timestamp"}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("time invalid got status=%d, want 400", status)
		}
	})

	// 11. /api/codec
	t.Run("/api/codec", func(t *testing.T) {
		status, out := mustCall(t, "/api/codec", map[string]any{
			"codec": "base64",
			"op":    "encode",
			"input": "devpad",
		}, fixedNow)
		if status != http.StatusOK || out["output"] != "ZGV2cGFk" {
			t.Fatalf("codec valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/codec", map[string]any{
			"codec": "base64",
			"op":    "decode",
			"input": "!!!not-base64!!!",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("codec invalid got status=%d, want 400", status)
		}
	})

	// 12. /api/url
	t.Run("/api/url", func(t *testing.T) {
		status, out := mustCall(t, "/api/url", map[string]any{
			"input": "https://api.devpad.local:8443/v2/inspect?mode=strict#res",
		}, fixedNow)
		if status != http.StatusOK || out["scheme"] != "https" || out["host"] != "api.devpad.local" || out["port"] != "8443" {
			t.Fatalf("url valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/url", map[string]any{"input": ""}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("url invalid got status=%d, want 400", status)
		}
	})

	// 13. /api/hash
	t.Run("/api/hash", func(t *testing.T) {
		status, out := mustCall(t, "/api/hash", map[string]any{
			"input":   "hello",
			"key":     "secret",
			"compare": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
		}, fixedNow)
		if status != http.StatusOK || out["compare_match"] != true || out["hmac_sha256"] == "" {
			t.Fatalf("hash valid got status=%d out=%+v", status, out)
		}
	})

	// 14. /api/id
	t.Run("/api/id", func(t *testing.T) {
		status, out := mustCall(t, "/api/id", map[string]any{
			"op":    "generate",
			"kind":  "uuidv7",
			"count": 3,
		}, fixedNow)
		ids, _ := out["ids"].([]any)
		if status != http.StatusOK || len(ids) != 3 {
			t.Fatalf("id generate got status=%d out=%+v", status, out)
		}

		status, out = mustCall(t, "/api/id", map[string]any{
			"op":    "inspect",
			"input": "01JFE8Z4K1M9R7B2C3D4E5F6G7",
		}, fixedNow)
		inspected, _ := out["inspected"].(map[string]any)
		if status != http.StatusOK || inspected["kind"] != "ulid" {
			t.Fatalf("id inspect got status=%d out=%+v", status, out)
		}

		status, _ = mustCall(t, "/api/id", map[string]any{
			"op":    "inspect",
			"input": "invalid-id",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("id invalid got status=%d, want 400", status)
		}

		status, _ = mustCall(t, "/api/id", map[string]any{
			"op": "nope",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("id unsupported op got status=%d, want 400", status)
		}
	})

	// 15. /api/cidr
	t.Run("/api/cidr", func(t *testing.T) {
		status, out := mustCall(t, "/api/cidr", map[string]any{
			"cidr":     "10.24.0.0/20",
			"contains": "10.24.5.17",
		}, fixedNow)
		if status != http.StatusOK || out["contains_ip"] != true || out["network"] != "10.24.0.0" {
			t.Fatalf("cidr valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/cidr", map[string]any{"cidr": "not-a-cidr"}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("cidr invalid got status=%d, want 400", status)
		}
	})

	// 16. /api/text
	t.Run("/api/text", func(t *testing.T) {
		status, out := mustCall(t, "/api/text", map[string]any{
			"input": "HTTPServerURL",
			"op":    "snake",
		}, fixedNow)
		if status != http.StatusOK || out["output"] != "http_server_url" {
			t.Fatalf("text valid got status=%d out=%+v", status, out)
		}
		status, _ = mustCall(t, "/api/text", map[string]any{
			"input": "hello",
			"op":    "unknown_op",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("text invalid got status=%d, want 400", status)
		}
	})

	// 17. /api/ref
	t.Run("/api/ref", func(t *testing.T) {
		status, out := mustCall(t, "/api/ref", map[string]any{
			"kind":  "chmod",
			"input": "0755",
		}, fixedNow)
		if status != http.StatusOK || out["octal"] != "0755" || out["symbolic"] != "rwxr-xr-x" {
			t.Fatalf("ref chmod got status=%d out=%+v", status, out)
		}

		status, out = mustCall(t, "/api/ref", map[string]any{
			"kind":  "http",
			"input": "429",
		}, fixedNow)
		matches, _ := out["matches"].([]any)
		if status != http.StatusOK || len(matches) != 1 {
			t.Fatalf("ref http got status=%d out=%+v", status, out)
		}

		status, _ = mustCall(t, "/api/ref", map[string]any{
			"kind":  "chmod",
			"input": "999",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("ref invalid chmod got status=%d, want 400", status)
		}

		status, _ = mustCall(t, "/api/ref", map[string]any{
			"kind":  "invalid",
			"input": "429",
		}, fixedNow)
		if status != http.StatusBadRequest {
			t.Fatalf("ref invalid kind got status=%d, want 400", status)
		}
	})

	t.Run("/api/mcp-inspect", func(t *testing.T) {
		status, out := mustCall(t, "/api/mcp-inspect", map[string]any{
			"input": `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		}, fixedNow)
		if status != http.StatusOK || out["format"] != "json-rpc" {
			t.Fatalf("wasm mcp-inspect got status=%d out=%+v", status, out)
		}
	})

	t.Run("/api/sse", func(t *testing.T) {
		status, out := mustCall(t, "/api/sse", map[string]any{
			"input": "event: message_stop\ndata: {\"type\":\"message_stop\"}\n",
		}, fixedNow)
		if status != http.StatusOK || out["done"] != true {
			t.Fatalf("wasm sse got status=%d out=%+v", status, out)
		}
	})

	t.Run("/api/tokens", func(t *testing.T) {
		status, out := mustCall(t, "/api/tokens", map[string]any{
			"input": "Test prompt tokens",
			"model": "deepseek",
		}, fixedNow)
		models, _ := out["models"].([]any)
		if status != http.StatusOK || len(models) != 1 {
			t.Fatalf("wasm tokens got status=%d out=%+v", status, out)
		}
	})

	t.Run("/api/redact", func(t *testing.T) {
		status, out := mustCall(t, "/api/redact", map[string]any{
			"input": "OPENAI_API_KEY=sk-proj-abc1234567890xyz987654321",
			"style": "placeholder",
		}, fixedNow)
		red, _ := out["redacted"].(string)
		if status != http.StatusOK || !strings.Contains(red, "[REDACTED:OPENAI_KEY_1]") {
			t.Fatalf("wasm redact got status=%d out=%+v", status, out)
		}
	})

	t.Run("/api/keygen", func(t *testing.T) {
		status, out := mustCall(t, "/api/keygen", map[string]any{
			"kind":   "token",
			"prefix": "dp_",
			"length": 16,
			"count":  1,
		}, fixedNow)
		vals, _ := out["values"].([]any)
		if status != http.StatusOK || len(vals) != 1 {
			t.Fatalf("wasm keygen got status=%d out=%+v", status, out)
		}
	})

	t.Run("/api/struct", func(t *testing.T) {
		status, out := mustCall(t, "/api/struct", map[string]any{
			"input":  `{"id":1}`,
			"target": "go",
			"name":   "Item",
		}, fixedNow)
		rendered, _ := out["output"].(string)
		if status != http.StatusOK || !strings.Contains(rendered, "type Item struct") {
			t.Fatalf("wasm struct got status=%d out=%+v", status, out)
		}
	})
}

func TestDispatchErrorsAndUnknownRoutes(t *testing.T) {
	fixedNow := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	t.Run("unknown routes return 404", func(t *testing.T) {
		for _, path := range []string{"", "/", "/api/unknown", "/api/health/extra"} {
			status, out := mustCall(t, path, `{}`, fixedNow)
			if status != http.StatusNotFound {
				t.Errorf("%q status = %d, want 404", path, status)
			}
			if out["error"] != "endpoint not found" {
				t.Errorf("%q error = %v, want %q", path, out["error"], "endpoint not found")
			}
		}
	})

	t.Run("invalid JSON request bodies return 400", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{"empty", ""},
			{"whitespace", "   \n\t "},
			{"malformed", `{"input":`},
			{"trailing", `{"input":"a"}{"extra":1}`},
		}
		for _, tc := range cases {
			status, out := mustCall(t, "/api/hash", tc.body, fixedNow)
			if status != http.StatusBadRequest {
				t.Errorf("%s status = %d, want 400", tc.name, status)
			}
			if msg, _ := out["error"].(string); msg == "" {
				t.Errorf("%s expected non-empty error message", tc.name)
			}
		}
	})

	t.Run("oversized payload returns 413", func(t *testing.T) {
		oversized := `{"input":"` + strings.Repeat("x", 10<<20) + `"}`
		status, out := mustCall(t, "/api/hash", oversized, fixedNow)
		if status != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized status = %d, want 413", status)
		}
		if out["error"] != "request body exceeds 10 MB limit" {
			t.Fatalf("oversized error = %v", out["error"])
		}
	})

	t.Run("zero now defaults cleanly", func(t *testing.T) {
		status, out := mustCall(t, "/api/time", map[string]any{"input": "now"}, time.Time{})
		if status != http.StatusOK || out["utc"] == "" {
			t.Fatalf("zero now failed: status=%d out=%+v", status, out)
		}
	})
}

func makeTestHS256JWT(t *testing.T, secret string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"usr_test","iat":1735689600,"exp":1893456000}`))
	signingInput := header + "." + payload
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

func makeTestCertPEM(t *testing.T, now time.Time) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "test.devpad.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		DNSNames:     []string{"test.devpad.local"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate error: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
