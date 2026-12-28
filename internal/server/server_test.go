package server_test

import (
	"bytes"
	"context"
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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagox/devpad/internal/server"
)

const wantCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	checks := map[string]string{
		"Content-Security-Policy": wantCSP,
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
	}
	for k, want := range checks {
		if got := h.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
}

func TestNewLoopbackValidation(t *testing.T) {
	t.Run("default config uses loopback and generates 32-byte hex token", func(t *testing.T) {
		srv, err := server.New(server.Config{})
		if err != nil {
			t.Fatalf("New(Config{}) error: %v", err)
		}
		if len(srv.Token()) != 64 {
			t.Fatalf("token length = %d, want 64 hex chars", len(srv.Token()))
		}
	})

	t.Run("valid loopback addresses", func(t *testing.T) {
		for _, addr := range []string{"127.0.0.1:7890", "localhost:7890", "[::1]:7890", "127.0.0.1:0"} {
			if _, err := server.New(server.Config{Addr: addr}); err != nil {
				t.Errorf("New(%q) unexpected error: %v", addr, err)
			}
		}
	})

	t.Run("rejects non-loopback and malformed addresses by default", func(t *testing.T) {
		badAddrs := []string{
			"0.0.0.0:7890",
			"[::]:7890",
			":7890",
			"192.168.1.50:7890",
			"8.8.8.8:7890",
			"example.com:7890",
			"127.0.0.1",
		}
		for _, addr := range badAddrs {
			if _, err := server.New(server.Config{Addr: addr}); err == nil {
				t.Errorf("New(%q) expected error, got nil", addr)
			}
		}
	})

	t.Run("allows non-loopback when AllowRemote is true", func(t *testing.T) {
		for _, addr := range []string{"0.0.0.0:7890", "192.168.1.50:7890"} {
			if _, err := server.New(server.Config{Addr: addr, AllowRemote: true}); err != nil {
				t.Errorf("New(%q, AllowRemote: true) unexpected error: %v", addr, err)
			}
		}
	})
}

func TestStaticAssetsAndSecurityHeaders(t *testing.T) {
	srv, err := server.New(server.Config{Version: "1.2.3"})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	t.Run("GET / injects session token and removes placeholder", func(t *testing.T) {
		res, err := http.Get(ts.URL + "/")
		if err != nil {
			t.Fatalf("GET / error: %v", err)
		}
		defer res.Body.Close()

		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", res.StatusCode)
		}
		if ct := res.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q", ct)
		}
		assertSecurityHeaders(t, res.Header)

		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("read body error: %v", err)
		}
		html := string(body)
		if strings.Contains(html, "__DEVPAD_TOKEN__") {
			t.Fatal("GET / still contains unreplaced __DEVPAD_TOKEN__ placeholder")
		}
		wantMeta := `<meta name="devpad-token" content="` + srv.Token() + `">`
		if !strings.Contains(html, wantMeta) {
			t.Fatalf("GET / missing injected token meta tag %q", wantMeta)
		}
	})

	t.Run("GET /style.css and /app.js", func(t *testing.T) {
		for _, tc := range []struct {
			path string
			ct   string
		}{
			{"/style.css", "text/css; charset=utf-8"},
			{"/app.js", "application/javascript; charset=utf-8"},
		} {
			res, err := http.Get(ts.URL + tc.path)
			if err != nil {
				t.Fatalf("GET %s error: %v", tc.path, err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()

			if res.StatusCode != http.StatusOK {
				t.Errorf("GET %s status = %d, want 200", tc.path, res.StatusCode)
			}
			if got := res.Header.Get("Content-Type"); got != tc.ct {
				t.Errorf("GET %s Content-Type = %q, want %q", tc.path, got, tc.ct)
			}
			if len(body) == 0 {
				t.Errorf("GET %s returned empty body", tc.path)
			}
			assertSecurityHeaders(t, res.Header)
		}
	})

	t.Run("unknown paths return 404 with security headers", func(t *testing.T) {
		for _, path := range []string{"/does-not-exist", "/api/does-not-exist"} {
			res, err := http.Get(ts.URL + path)
			if err != nil {
				t.Fatalf("GET %s error: %v", path, err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusNotFound {
				t.Errorf("GET %s status = %d, want 404", path, res.StatusCode)
			}
			assertSecurityHeaders(t, res.Header)
		}
	})
}

func TestCSRFAndOriginEnforcement(t *testing.T) {
	srv, err := server.New(server.Config{Version: "test"})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	validBody := []byte(`{"input":"hello"}`)

	doReq := func(method, path string, headers map[string]string, body []byte) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest error: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s) error: %v", method, path, err)
		}
		respBytes, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatalf("read response error: %v", err)
		}
		assertSecurityHeaders(t, res.Header)
		return res, respBytes
	}

	t.Run("rejects non-POST on API tool endpoints", func(t *testing.T) {
		res, _ := doReq(http.MethodGet, "/api/hash", map[string]string{
			"X-Devpad-Token": srv.Token(),
		}, nil)
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET /api/hash status = %d, want 405", res.StatusCode)
		}
		if allow := res.Header.Get("Allow"); allow != http.MethodPost {
			t.Errorf("Allow = %q, want POST", allow)
		}
	})

	t.Run("rejects missing and wrong session token", func(t *testing.T) {
		for _, hdr := range []map[string]string{
			{},
			{"X-Devpad-Token": "wrong-token"},
			{"X-Devpad-Token": strings.Repeat("a", 64)},
		} {
			res, body := doReq(http.MethodPost, "/api/hash", hdr, validBody)
			if res.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body=%s", res.StatusCode, body)
			}
			var errObj map[string]string
			if err := json.Unmarshal(body, &errObj); err != nil {
				t.Fatalf("invalid error JSON: %v", err)
			}
			if errObj["error"] != "invalid or missing session token" {
				t.Errorf("error = %q, want %q", errObj["error"], "invalid or missing session token")
			}
		}
	})

	t.Run("enforces Sec-Fetch-Site", func(t *testing.T) {
		for _, bad := range []string{"cross-site", "same-site"} {
			res, _ := doReq(http.MethodPost, "/api/hash", map[string]string{
				"X-Devpad-Token": srv.Token(),
				"Sec-Fetch-Site": bad,
			}, validBody)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("Sec-Fetch-Site=%q status = %d, want 403", bad, res.StatusCode)
			}
		}

		for _, good := range []string{"same-origin", "none"} {
			res, _ := doReq(http.MethodPost, "/api/hash", map[string]string{
				"X-Devpad-Token": srv.Token(),
				"Sec-Fetch-Site": good,
			}, validBody)
			if res.StatusCode != http.StatusOK {
				t.Errorf("Sec-Fetch-Site=%q status = %d, want 200", good, res.StatusCode)
			}
		}
	})

	t.Run("enforces Origin loopback check", func(t *testing.T) {
		for _, badOrigin := range []string{"https://evil.com", "http://192.168.1.10:7890", "null", "file://"} {
			res, _ := doReq(http.MethodPost, "/api/hash", map[string]string{
				"X-Devpad-Token": srv.Token(),
				"Origin":         badOrigin,
			}, validBody)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("Origin=%q status = %d, want 403", badOrigin, res.StatusCode)
			}
		}

		for _, goodOrigin := range []string{"http://127.0.0.1:7890", "http://localhost:7890", "http://[::1]:7890"} {
			res, _ := doReq(http.MethodPost, "/api/hash", map[string]string{
				"X-Devpad-Token": srv.Token(),
				"Origin":         goodOrigin,
			}, validBody)
			if res.StatusCode != http.StatusOK {
				t.Errorf("Origin=%q status = %d, want 200", goodOrigin, res.StatusCode)
			}
		}
	})

	t.Run("handles malformed, empty, trailing, and oversized bodies", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body []byte
			want int
		}{
			{"empty", []byte{}, http.StatusBadRequest},
			{"malformed", []byte(`{"input":`), http.StatusBadRequest},
			{"trailing", []byte(`{"input":"a"}{"extra":1}`), http.StatusBadRequest},
		} {
			res, _ := doReq(http.MethodPost, "/api/hash", map[string]string{
				"X-Devpad-Token": srv.Token(),
			}, tc.body)
			if res.StatusCode != tc.want {
				t.Errorf("%s body status = %d, want %d", tc.name, res.StatusCode, tc.want)
			}
		}

		// > 10 MB payload
		oversized := append([]byte(`{"input":"`), bytes.Repeat([]byte("x"), 10<<20)...)
		oversized = append(oversized, []byte(`"}`)...)
		res, _ := doReq(http.MethodPost, "/api/hash", map[string]string{
			"X-Devpad-Token": srv.Token(),
		}, oversized)
		if res.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized body status = %d, want 413", res.StatusCode)
		}
	})
}

func TestAll17APIEndpointsEndToEnd(t *testing.T) {
	srv, err := server.New(server.Config{
		Addr:    "127.0.0.1:7890",
		Version: "1.0.0-test",
	})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	postAPI := func(path string, payload any) (int, map[string]any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload error: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("NewRequest error: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Devpad-Token", srv.Token())
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s error: %v", path, err)
		}
		defer res.Body.Close()
		assertSecurityHeaders(t, res.Header)
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("read %s response error: %v", path, err)
		}
		var out map[string]any
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("unmarshal %s JSON error: %v; raw=%s", path, err, body)
		}
		return res.StatusCode, out
	}

	// 1. GET /api/health (no token required)
	t.Run("GET /api/health", func(t *testing.T) {
		res, err := http.Get(ts.URL + "/api/health")
		if err != nil {
			t.Fatalf("GET /api/health error: %v", err)
		}
		defer res.Body.Close()
		assertSecurityHeaders(t, res.Header)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", res.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatalf("decode error: %v", err)
		}
		if out["status"] != "ok" || out["offline"] != true || out["version"] != "1.0.0-test" || out["addr"] != "127.0.0.1:7890" {
			t.Fatalf("unexpected health response: %+v", out)
		}
	})

	sampleJWT := makeTestHS256JWT(t, "devpad-secret")
	sampleCertPEM := makeTestCertPEM(t)

	// 2. POST /api/inspect
	t.Run("POST /api/inspect", func(t *testing.T) {
		code, out := postAPI("/api/inspect", map[string]any{"input": sampleJWT})
		if code != http.StatusOK || out["kind"] != "jwt" {
			t.Fatalf("inspect valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/inspect", map[string]any{"input": "   "})
		if code != http.StatusBadRequest {
			t.Fatalf("inspect empty got code=%d, want 400", code)
		}
	})

	// 3. POST /api/jwt
	t.Run("POST /api/jwt", func(t *testing.T) {
		code, out := postAPI("/api/jwt", map[string]any{
			"token":  sampleJWT,
			"secret": "devpad-secret",
		})
		if code != http.StatusOK || out["algorithm"] != "HS256" || out["verified"] != true {
			t.Fatalf("jwt valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/jwt", map[string]any{"token": "not-a-jwt"})
		if code != http.StatusBadRequest {
			t.Fatalf("jwt invalid got code=%d, want 400", code)
		}
	})

	// 4. POST /api/cert
	t.Run("POST /api/cert", func(t *testing.T) {
		code, out := postAPI("/api/cert", map[string]any{"pem": sampleCertPEM})
		certs, _ := out["certificates"].([]any)
		if code != http.StatusOK || len(certs) != 1 {
			t.Fatalf("cert valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/cert", map[string]any{"pem": "invalid pem"})
		if code != http.StatusBadRequest {
			t.Fatalf("cert invalid got code=%d, want 400", code)
		}
	})

	// 5. POST /api/json
	t.Run("POST /api/json", func(t *testing.T) {
		code, out := postAPI("/api/json", map[string]any{
			"input":     `{"b":1,"users":[{"email":"a@b.local"}]}`,
			"mode":      "query",
			"sort_keys": true,
			"query":     ".users[0].email",
		})
		if code != http.StatusOK || out["valid"] != true || out["output"] != `"a@b.local"` {
			t.Fatalf("json valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/json", map[string]any{"input": "{bad json"})
		if code != http.StatusBadRequest {
			t.Fatalf("json invalid got code=%d, want 400", code)
		}
	})

	// 6. POST /api/diff
	t.Run("POST /api/diff", func(t *testing.T) {
		code, out := postAPI("/api/diff", map[string]any{
			"left":  `{"a":1,"b":2}`,
			"right": `{"a":1,"b":3}`,
			"mode":  "auto",
		})
		if code != http.StatusOK || out["mode_used"] != "json" || out["equal"] != false {
			t.Fatalf("diff valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/diff", map[string]any{
			"left":  "not json",
			"right": `{"a":1}`,
			"mode":  "json",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("diff invalid json mode got code=%d, want 400", code)
		}
	})

	// 7. POST /api/convert
	t.Run("POST /api/convert", func(t *testing.T) {
		code, out := postAPI("/api/convert", map[string]any{
			"input": `{"service":"devpad","offline":true}`,
			"from":  "auto",
			"to":    "yaml",
		})
		if code != http.StatusOK || out["from_detected"] != "json" || out["to"] != "yaml" {
			t.Fatalf("convert valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/convert", map[string]any{
			"input": `{"a":1}`,
			"from":  "json",
			"to":    "xml",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("convert invalid target got code=%d, want 400", code)
		}
	})

	// 8. POST /api/cron
	t.Run("POST /api/cron", func(t *testing.T) {
		code, out := postAPI("/api/cron", map[string]any{
			"expr":     "*/15 9-17 * * 1-5",
			"count":    3,
			"timezone": "UTC",
		})
		runs, _ := out["next_runs"].([]any)
		if code != http.StatusOK || len(runs) != 3 {
			t.Fatalf("cron valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/cron", map[string]any{"expr": "invalid cron"})
		if code != http.StatusBadRequest {
			t.Fatalf("cron invalid got code=%d, want 400", code)
		}
	})

	// 9. POST /api/regex
	t.Run("POST /api/regex", func(t *testing.T) {
		code, out := postAPI("/api/regex", map[string]any{
			"pattern":      `(?P<user>[a-z]+)@(?P<domain>[a-z.]+)`,
			"input":        "alice@devpad.local",
			"replace":      "$user at $domain",
			"replace_mode": true,
		})
		if code != http.StatusOK || out["valid"] != true || out["match_count"] != float64(1) || out["replaced"] != "alice at devpad.local" {
			t.Fatalf("regex valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/regex", map[string]any{
			"pattern": "[unclosed",
			"input":   "abc",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("regex invalid got code=%d, want 400", code)
		}
	})

	// 10. POST /api/time
	t.Run("POST /api/time", func(t *testing.T) {
		code, out := postAPI("/api/time", map[string]any{
			"input":    "1735689600",
			"timezone": "UTC",
		})
		if code != http.StatusOK || out["detected_unit"] != "seconds" || out["utc"] != "2025-01-01T00:00:00Z" {
			t.Fatalf("time valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/time", map[string]any{"input": "not-a-timestamp"})
		if code != http.StatusBadRequest {
			t.Fatalf("time invalid got code=%d, want 400", code)
		}
	})

	// 11. POST /api/codec
	t.Run("POST /api/codec", func(t *testing.T) {
		code, out := postAPI("/api/codec", map[string]any{
			"codec": "base64",
			"op":    "encode",
			"input": "devpad",
		})
		if code != http.StatusOK || out["output"] != "ZGV2cGFk" {
			t.Fatalf("codec valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/codec", map[string]any{
			"codec": "base64",
			"op":    "decode",
			"input": "!!!not-base64!!!",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("codec invalid got code=%d, want 400", code)
		}
	})

	// 12. POST /api/url
	t.Run("POST /api/url", func(t *testing.T) {
		code, out := postAPI("/api/url", map[string]any{
			"input": "https://api.devpad.local:8443/v2/inspect?mode=strict#res",
		})
		if code != http.StatusOK || out["scheme"] != "https" || out["host"] != "api.devpad.local" || out["port"] != "8443" {
			t.Fatalf("url valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/url", map[string]any{"input": ""})
		if code != http.StatusBadRequest {
			t.Fatalf("url invalid got code=%d, want 400", code)
		}
	})

	// 13. POST /api/hash
	t.Run("POST /api/hash", func(t *testing.T) {
		code, out := postAPI("/api/hash", map[string]any{
			"input":   "hello",
			"key":     "secret",
			"compare": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
		})
		if code != http.StatusOK || out["compare_match"] != true || out["hmac_sha256"] == "" {
			t.Fatalf("hash valid got code=%d out=%+v", code, out)
		}
	})

	// 14. POST /api/id
	t.Run("POST /api/id", func(t *testing.T) {
		code, out := postAPI("/api/id", map[string]any{
			"op":    "generate",
			"kind":  "uuidv7",
			"count": 3,
		})
		ids, _ := out["ids"].([]any)
		if code != http.StatusOK || len(ids) != 3 {
			t.Fatalf("id generate got code=%d out=%+v", code, out)
		}

		code, out = postAPI("/api/id", map[string]any{
			"op":    "inspect",
			"input": "01JFE8Z4K1M9R7B2C3D4E5F6G7",
		})
		inspected, _ := out["inspected"].(map[string]any)
		if code != http.StatusOK || inspected["kind"] != "ulid" {
			t.Fatalf("id inspect got code=%d out=%+v", code, out)
		}

		code, _ = postAPI("/api/id", map[string]any{
			"op":    "inspect",
			"input": "invalid-id",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("id invalid got code=%d, want 400", code)
		}
	})

	// 15. POST /api/cidr
	t.Run("POST /api/cidr", func(t *testing.T) {
		code, out := postAPI("/api/cidr", map[string]any{
			"cidr":     "10.24.0.0/20",
			"contains": "10.24.5.17",
		})
		if code != http.StatusOK || out["contains_ip"] != true || out["network"] != "10.24.0.0" {
			t.Fatalf("cidr valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/cidr", map[string]any{"cidr": "not-a-cidr"})
		if code != http.StatusBadRequest {
			t.Fatalf("cidr invalid got code=%d, want 400", code)
		}
	})

	// 16. POST /api/text
	t.Run("POST /api/text", func(t *testing.T) {
		code, out := postAPI("/api/text", map[string]any{
			"input": "HTTPServerURL",
			"op":    "snake",
		})
		if code != http.StatusOK || out["output"] != "http_server_url" {
			t.Fatalf("text valid got code=%d out=%+v", code, out)
		}
		code, _ = postAPI("/api/text", map[string]any{
			"input": "hello",
			"op":    "unknown_op",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("text invalid got code=%d, want 400", code)
		}
	})

	// 17. POST /api/ref
	t.Run("POST /api/ref", func(t *testing.T) {
		code, out := postAPI("/api/ref", map[string]any{
			"kind":  "chmod",
			"input": "0755",
		})
		if code != http.StatusOK || out["octal"] != "0755" || out["symbolic"] != "rwxr-xr-x" {
			t.Fatalf("ref chmod got code=%d out=%+v", code, out)
		}

		code, out = postAPI("/api/ref", map[string]any{
			"kind":  "http",
			"input": "429",
		})
		matches, _ := out["matches"].([]any)
		if code != http.StatusOK || len(matches) != 1 {
			t.Fatalf("ref http got code=%d out=%+v", code, out)
		}

		code, _ = postAPI("/api/ref", map[string]any{
			"kind":  "chmod",
			"input": "999",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("ref invalid chmod got code=%d, want 400", code)
		}

		code, _ = postAPI("/api/ref", map[string]any{
			"kind":  "invalid",
			"input": "429",
		})
		if code != http.StatusBadRequest {
			t.Fatalf("ref invalid kind got code=%d, want 400", code)
		}
	})

	// 18. POST /api/mcp-inspect
	t.Run("POST /api/mcp-inspect", func(t *testing.T) {
		code, out := postAPI("/api/mcp-inspect", map[string]any{
			"input": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"decode_jwt"}}`,
		})
		if code != http.StatusOK || out["format"] != "json-rpc" {
			t.Fatalf("mcp-inspect got code=%d out=%+v", code, out)
		}
	})

	// 19. POST /api/sse
	t.Run("POST /api/sse", func(t *testing.T) {
		code, out := postAPI("/api/sse", map[string]any{
			"input": "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n",
		})
		if code != http.StatusOK || out["text"] != "ok" || out["done"] != true {
			t.Fatalf("sse got code=%d out=%+v", code, out)
		}
	})

	// 20. POST /api/tokens
	t.Run("POST /api/tokens", func(t *testing.T) {
		code, out := postAPI("/api/tokens", map[string]any{
			"input": "Hello world from devpad",
			"model": "claude",
		})
		models, _ := out["models"].([]any)
		if code != http.StatusOK || len(models) < 3 {
			t.Fatalf("tokens got code=%d out=%+v", code, out)
		}
	})

	// 21. POST /api/redact
	t.Run("POST /api/redact", func(t *testing.T) {
		code, out := postAPI("/api/redact", map[string]any{
			"input": "ANTHROPIC_API_KEY=sk-ant-api03-secretvalue1234567890abcd",
			"style": "placeholder",
		})
		red, _ := out["redacted"].(string)
		if code != http.StatusOK || !strings.Contains(red, "[REDACTED:ANTHROPIC_KEY_1]") {
			t.Fatalf("redact got code=%d out=%+v", code, out)
		}
	})

	// 22. POST /api/keygen
	t.Run("POST /api/keygen", func(t *testing.T) {
		code, out := postAPI("/api/keygen", map[string]any{
			"kind": "ed25519",
		})
		pub, _ := out["public_key"].(string)
		if code != http.StatusOK || !strings.Contains(pub, "BEGIN PUBLIC KEY") {
			t.Fatalf("keygen got code=%d out=%+v", code, out)
		}
	})

	// 23. POST /api/struct
	t.Run("POST /api/struct", func(t *testing.T) {
		code, out := postAPI("/api/struct", map[string]any{
			"input":  `{"event_id":1,"ok":true}`,
			"target": "ts",
			"name":   "Payload",
		})
		rendered, _ := out["output"].(string)
		if code != http.StatusOK || !strings.Contains(rendered, "export interface Payload") {
			t.Fatalf("struct got code=%d out=%+v", code, out)
		}
	})
}

func TestListenAndServeEphemeralAndGracefulShutdown(t *testing.T) {
	srv, err := server.New(server.Config{
		Addr:    "127.0.0.1:0",
		Version: "0.9.0",
	})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)

	go func() {
		errCh <- srv.ListenAndServe(ctx, func(url string) {
			readyCh <- url
		})
	}()

	var baseURL string
	select {
	case baseURL = <-readyCh:
	case err := <-errCh:
		t.Fatalf("ListenAndServe exited prematurely: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for onReady")
	}

	if !strings.HasPrefix(baseURL, "http://127.0.0.1:") {
		t.Fatalf("unexpected ready URL %q", baseURL)
	}
	_, port, err := net.SplitHostPort(strings.TrimPrefix(baseURL, "http://"))
	if err != nil || port == "0" || port == "" {
		t.Fatalf("ephemeral port was not resolved in %q (err=%v)", baseURL, err)
	}

	res, err := http.Get(baseURL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health over TCP error: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", res.StatusCode)
	}
	assertSecurityHeaders(t, res.Header)

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe shutdown returned error: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for ListenAndServe graceful shutdown")
	}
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

func makeTestCertPEM(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}
	now := time.Now().UTC()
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
