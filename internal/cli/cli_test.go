package cli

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
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagox/devpad/internal/detect"
	"github.com/sagox/devpad/internal/tools"
)

func runCLI(t *testing.T, args []string, stdinStr string, stdinTTY, stdoutTTY bool) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, strings.NewReader(stdinStr), &stdout, &stderr, stdinTTY, stdoutTTY)
	return code, stdout.String(), stderr.String()
}

func makeSignedJWT(t *testing.T, secret string) string {
	t.Helper()
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"cli-user","role":"admin"}`))
	signingInput := h + "." + p
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

func makeSelfSignedCert(t *testing.T) (certPEM string, pubKeyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "cli.devpad.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"cli.devpad.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
}

func TestBareHelpAndVersion(t *testing.T) {
	code, out, errOut := runCLI(t, nil, "", true, true)
	if code != 0 || errOut != "" {
		t.Fatalf("bare TTY help failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "pbpaste | devpad") || !strings.Contains(out, "devpad ui") {
		t.Fatalf("expected examples in bare help, got:\n%s", out)
	}

	code, out, _ = runCLI(t, []string{"--version"}, "", true, false)
	if code != 0 || !strings.HasPrefix(out, "devpad ") {
		t.Fatalf("expected version output, got code=%d out=%q", code, out)
	}

	code, out, _ = runCLI(t, []string{"-h"}, "", true, false)
	if code != 0 || !strings.Contains(out, "USAGE:") {
		t.Fatalf("expected -h help output, got code=%d out=%q", code, out)
	}

	code, out, _ = runCLI(t, []string{"help", "cidr"}, "", true, false)
	if code != 0 || !strings.Contains(out, "--contains") {
		t.Fatalf("expected subcommand help, got code=%d out=%q", code, out)
	}
}

func TestPipedAutoInspectAndColor(t *testing.T) {
	// Piped JSON -> auto-inspect with color on TTY stdout
	code, out, errOut := runCLI(t, nil, `{"hello":"devpad"}`, false, true)
	if code != 0 || errOut != "" {
		t.Fatalf("piped inspect failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "\x1b[") || !strings.Contains(out, "JSON") {
		t.Fatalf("expected ANSI colorized JSON detection, got %q", out)
	}

	// --no-color disables ANSI escapes even on TTY stdout
	code, outNoColor, _ := runCLI(t, []string{"--no-color"}, `{"hello":"devpad"}`, false, true)
	if code != 0 || strings.Contains(outNoColor, "\x1b[") {
		t.Fatalf("expected no ANSI codes with --no-color, got %q", outNoColor)
	}

	// NO_COLOR env var disables ANSI escapes even on TTY stdout
	t.Setenv("NO_COLOR", "1")
	code, outEnvNoColor, _ := runCLI(t, nil, `{"hello":"devpad"}`, false, true)
	if code != 0 || strings.Contains(outEnvNoColor, "\x1b[") {
		t.Fatalf("expected no ANSI codes with NO_COLOR=1, got %q", outEnvNoColor)
	}

	// Piped --json returns valid detect.Result JSON
	code, jsonOut, _ := runCLI(t, []string{"--json"}, "10.20.0.0/16\n", false, false)
	if code != 0 {
		t.Fatalf("piped --json failed: code=%d", code)
	}
	var det detect.Result
	if err := json.Unmarshal([]byte(jsonOut), &det); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, jsonOut)
	}
	if det.Kind != "cidr" || det.Confidence != 0.97 {
		t.Fatalf("unexpected detect result: %+v", det)
	}
}

func TestAllSubcommands(t *testing.T) {
	tmpDir := t.TempDir()
	certPEM, pubKeyPEM := makeSelfSignedCert(t)
	certPath := filepath.Join(tmpDir, "cert.pem")
	pubPath := filepath.Join(tmpDir, "pub.pem")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(pubKeyPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("inspect", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"inspect", "--json", "01ARZ3NDEKTSV4RRFFQ69G5FAV"}, "", true, false)
		if code != 0 {
			t.Fatalf("inspect failed: %d", code)
		}
		var res detect.Result
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.Kind != "ulid" {
			t.Fatalf("unexpected inspect output: err=%v res=%+v", err, res)
		}
	})

	t.Run("jwt", func(t *testing.T) {
		tok := makeSignedJWT(t, "s3cr3t")
		code, out, errOut := runCLI(t, []string{"jwt", tok, "--secret", "s3cr3t", "--json"}, "", true, false)
		if code != 0 || errOut != "" {
			t.Fatalf("jwt failed: code=%d stderr=%q", code, errOut)
		}
		var res tools.JWTResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("unmarshal jwt: %v", err)
		}
		if res.Verified == nil || !*res.Verified || res.Payload["sub"] != "cli-user" {
			t.Fatalf("unexpected jwt result: %+v", res)
		}

		// Verify --key reads file path without erroring on key read
		code, _, _ = runCLI(t, []string{"jwt", tok, "--key", pubPath, "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("jwt with --key file failed: code=%d", code)
		}
	})

	t.Run("cert", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"cert", certPath, "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("cert file failed: code=%d", code)
		}
		var res tools.CertResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Certificates) != 1 {
			t.Fatalf("unexpected cert result: err=%v out=%s", err, out)
		}
		if !strings.Contains(res.Certificates[0].Subject, "cli.devpad.local") {
			t.Fatalf("unexpected cert subject: %s", res.Certificates[0].Subject)
		}

		// Inline PEM via stdin
		code, out, _ = runCLI(t, []string{"cert"}, certPEM, false, false)
		if code != 0 || !strings.Contains(out, "cli.devpad.local") {
			t.Fatalf("cert stdin failed: code=%d out=%s", code, out)
		}
	})

	t.Run("json", func(t *testing.T) {
		jsonFile := filepath.Join(tmpDir, "data.json")
		if err := os.WriteFile(jsonFile, []byte(`{"b":1,"a":{"x":42}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCLI(t, []string{"json", jsonFile, "--minify", "--sort"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != `{"a":{"x":42},"b":1}` {
			t.Fatalf("json minify+sort failed: code=%d out=%q", code, out)
		}
		code, out, _ = runCLI(t, []string{"json", jsonFile, "--query", "$.a.x"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "42" {
			t.Fatalf("json query failed: code=%d out=%q", code, out)
		}
	})

	t.Run("diff", func(t *testing.T) {
		f1 := filepath.Join(tmpDir, "left.json")
		f2 := filepath.Join(tmpDir, "right.json")
		_ = os.WriteFile(f1, []byte(`{"a":1,"b":2}`), 0o600)
		_ = os.WriteFile(f2, []byte(`{"b":2,"a":99}`), 0o600)

		code, out, _ := runCLI(t, []string{"diff", f1, f2, "--mode", "json", "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("diff failed: code=%d", code)
		}
		var res tools.DiffResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.Equal || res.Stats.Changed != 1 {
			t.Fatalf("unexpected diff result: err=%v res=%+v", err, res)
		}
	})

	t.Run("convert", func(t *testing.T) {
		yamlFile := filepath.Join(tmpDir, "cfg.yaml")
		_ = os.WriteFile(yamlFile, []byte("name: devpad\nport: 7890\n"), 0o600)

		code, out, _ := runCLI(t, []string{"convert", yamlFile, "--to", "toml"}, "", true, false)
		if code != 0 || !strings.Contains(out, "name = 'devpad'") && !strings.Contains(out, `name = "devpad"`) {
			t.Fatalf("convert yaml->toml failed: code=%d out=%q", code, out)
		}
	})

	t.Run("cron", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"cron", "0 9 * * 1-5", "--count", "3", "--tz", "UTC", "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("cron failed: code=%d", code)
		}
		var res tools.CronResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.NextRuns) != 3 {
			t.Fatalf("unexpected cron result: err=%v out=%s", err, out)
		}
	})

	t.Run("regex", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"regex", `(\w+)=(\d+)`, "a=1 b=22", "--replace", "$1:$2", "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("regex failed: code=%d", code)
		}
		var res tools.RegexResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.MatchCount != 2 || res.Replaced != "a:1 b:22" {
			t.Fatalf("unexpected regex result: err=%v res=%+v", err, res)
		}
	})

	t.Run("time", func(t *testing.T) {
		// Default "now"
		code, out, _ := runCLI(t, []string{"time", "--tz", "UTC", "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("time default failed: code=%d", code)
		}
		var res tools.TimeResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.DetectedUnit != "now" {
			t.Fatalf("unexpected time result: err=%v res=%+v", err, res)
		}

		code, out, _ = runCLI(t, []string{"time", "1700000000", "--json"}, "", true, false)
		if code != 0 || !strings.Contains(out, "2023-11-14") {
			t.Fatalf("time epoch failed: code=%d out=%s", code, out)
		}
	})

	t.Run("base64 hex url html", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"base64", "encode", "hi?>"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "aGk/Pg==" {
			t.Fatalf("base64 encode failed: code=%d out=%q", code, out)
		}
		code, out, _ = runCLI(t, []string{"base64", "--url", "encode", "hi?>"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "aGk_Pg" {
			t.Fatalf("base64url encode failed: code=%d out=%q", code, out)
		}
		code, out, _ = runCLI(t, []string{"base64", "-d", "aGk/Pg=="}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "hi?>" {
			t.Fatalf("base64 -d failed: code=%d out=%q", code, out)
		}

		code, out, _ = runCLI(t, []string{"hex", "encode", "AB"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "4142" {
			t.Fatalf("hex encode failed: code=%d out=%q", code, out)
		}
		code, out, _ = runCLI(t, []string{"hex", "decode", "41 42"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "AB" {
			t.Fatalf("hex decode failed: code=%d out=%q", code, out)
		}

		code, out, _ = runCLI(t, []string{"url", "https://example.com/a?x=1&y=2", "--json"}, "", true, false)
		if code != 0 || !strings.Contains(out, `"host": "example.com"`) {
			t.Fatalf("url parse failed: code=%d out=%s", code, out)
		}
		code, out, _ = runCLI(t, []string{"url", "encode", "a b"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "a+b" {
			t.Fatalf("url encode failed: code=%d out=%q", code, out)
		}

		code, out, _ = runCLI(t, []string{"html", "encode", "<b>hi</b>"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "&lt;b&gt;hi&lt;/b&gt;" {
			t.Fatalf("html encode failed: code=%d out=%q", code, out)
		}
	})

	t.Run("hash", func(t *testing.T) {
		f := filepath.Join(tmpDir, "msg.txt")
		_ = os.WriteFile(f, []byte("devpad"), 0o600)
		// sha256("devpad")
		code, out, _ := runCLI(t, []string{"hash", f, "--key", "k", "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("hash failed: code=%d", code)
		}
		var res tools.HashResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.HMACSHA256 == "" || res.InputBytes != 6 {
			t.Fatalf("unexpected hash result: err=%v res=%+v", err, res)
		}

		code, out, _ = runCLI(t, []string{"hash", f, "--compare", res.SHA256, "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("hash compare failed: code=%d", code)
		}
		var resCmp tools.HashResult
		_ = json.Unmarshal([]byte(out), &resCmp)
		if resCmp.CompareMatch == nil || !*resCmp.CompareMatch {
			t.Fatalf("expected CompareMatch true, got %+v", resCmp)
		}
	})

	t.Run("id", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"id", "ulid", "--count", "3"}, "", true, false)
		if code != 0 || len(strings.Split(strings.TrimSpace(out), "\n")) != 3 {
			t.Fatalf("id ulid --count 3 failed: code=%d out=%q", code, out)
		}
		code, out, _ = runCLI(t, []string{"id", "inspect", "01ARZ3NDEKTSV4RRFFQ69G5FAV", "--json"}, "", true, false)
		if code != 0 || !strings.Contains(out, `"kind": "ulid"`) {
			t.Fatalf("id inspect failed: code=%d out=%s", code, out)
		}
	})

	t.Run("cidr", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"cidr", "192.168.1.0/24", "--contains", "192.168.1.50", "--json"}, "", true, false)
		if code != 0 {
			t.Fatalf("cidr failed: code=%d", code)
		}
		var res tools.CIDRResult
		if err := json.Unmarshal([]byte(out), &res); err != nil || res.ContainsIP == nil || !*res.ContainsIP {
			t.Fatalf("unexpected cidr result: err=%v res=%+v", err, res)
		}
	})

	t.Run("text", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"text", "snake", "helloWorldHTTP"}, "", true, false)
		if code != 0 || strings.TrimSpace(out) != "hello_world_http" {
			t.Fatalf("text snake failed: code=%d out=%q", code, out)
		}
		code, out, _ = runCLI(t, []string{"text", "stats"}, "one two\nthree", false, false)
		if code != 0 || !strings.Contains(out, "Words: 3") || !strings.Contains(out, "Lines: 2") {
			t.Fatalf("text stats failed: code=%d out=%q", code, out)
		}
	})

	t.Run("chmod", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"chmod", "755", "--json"}, "", true, false)
		if code != 0 || !strings.Contains(out, `"symbolic": "rwxr-xr-x"`) {
			t.Fatalf("chmod failed: code=%d out=%s", code, out)
		}
	})

	t.Run("http", func(t *testing.T) {
		code, out, _ := runCLI(t, []string{"http", "418", "--json"}, "", true, false)
		if code != 0 || !strings.Contains(out, "teapot") {
			t.Fatalf("http failed: code=%d out=%s", code, out)
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestUICommandLifecycleAndSecurity(t *testing.T) {
	// Rejects non-loopback without --allow-remote
	code, _, errOut := runCLI(t, []string{"ui", "--addr", "0.0.0.0:7890"}, "", true, false)
	if code == 0 || !strings.Contains(errOut, "non-loopback") {
		t.Fatalf("expected ui to reject non-loopback host, got code=%d stderr=%q", code, errOut)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, []string{"ui", "--addr", "127.0.0.1:0"}, strings.NewReader(""), &stdout, &stderr, true, false)
	}()

	var url string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		line := stdout.String()
		if idx := strings.Index(line, "http://127.0.0.1:"); idx >= 0 {
			rest := line[idx:]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				url = fields[0]
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if url == "" {
		cancel()
		t.Fatalf("server did not print listening URL; stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	resp, err := http.Get(url + "/api/health")
	if err != nil {
		cancel()
		t.Fatalf("GET /api/health failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected 200 from /api/health, got %d", resp.StatusCode)
	}

	cancel()
	exitCode := <-done
	if exitCode != 0 {
		t.Fatalf("expected clean shutdown exit 0, got %d (stderr=%q)", exitCode, stderr.String())
	}
}

func TestErrorExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"unknown command", []string{"doesnotexist"}},
		{"unknown global flag", []string{"--bogus"}},
		{"unknown subcommand flag", []string{"jwt", "--bogus", "a.b.c"}},
		{"missing flag value", []string{"jwt", "--secret"}},
		{"missing stdin/arg on TTY", []string{"jwt"}},
		{"invalid json", []string{"json", "{bad"}},
		{"diff missing second arg", []string{"diff", "onlyone"}},
		{"convert missing --to", []string{"convert", `{"a":1}`}},
		{"cron invalid", []string{"cron", "not a cron"}},
		{"regex invalid pattern", []string{"regex", "[", "abc"}},
		{"id invalid count", []string{"id", "uuidv7", "--count", "0"}},
		{"text missing op", []string{"text"}},
		{"chmod invalid", []string{"chmod", "999"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := runCLI(t, tc.args, "", true, false)
			if code == 0 {
				t.Fatalf("expected non-zero exit code for %v", tc.args)
			}
			if strings.TrimSpace(errOut) == "" {
				t.Fatalf("expected helpful error on stderr for %v", tc.args)
			}
		})
	}
}

func TestAIMCPAndSSECommands(t *testing.T) {
	t.Run("mcp-inspect json", func(t *testing.T) {
		in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"decode_jwt","arguments":{"token":"x"}}}`
		code, out, errOut := runCLI(t, []string{"mcp-inspect", "--json"}, in, false, false)
		if code != 0 || errOut != "" || !strings.Contains(out, `"decode_jwt"`) {
			t.Fatalf("mcp-inspect failed: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("sse json", func(t *testing.T) {
		in := "data: {\"choices\":[{\"delta\":{\"content\":\"hi \"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"mcp\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n"
		code, out, errOut := runCLI(t, []string{"sse", "--json"}, in, false, false)
		if code != 0 || errOut != "" || !strings.Contains(out, `"text": "hi mcp"`) {
			t.Fatalf("sse failed: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("tokens --model claude", func(t *testing.T) {
		code, out, errOut := runCLI(t, []string{"tokens", "--model", "claude", "--json", "Estimate tokens for this MCP call."}, "", true, false)
		if code != 0 || errOut != "" || !strings.Contains(out, `"claude-sonnet-4.5"`) {
			t.Fatalf("tokens failed: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("mcp stdio server ndjson and content-length", func(t *testing.T) {
		ndjsonIn := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"estimate_llm_tokens","arguments":{"input":"hello world","model":"gpt-4o"}}}`,
		}, "\n") + "\n"
		code, out, errOut := runCLI(t, []string{"mcp"}, ndjsonIn, false, false)
		if code != 0 || errOut != "" {
			t.Fatalf("mcp ndjson failed: code=%d err=%q", code, errOut)
		}
		if !strings.Contains(out, `"serverInfo"`) || !strings.Contains(out, `"inspect_payload"`) || !strings.Contains(out, `gpt-4o`) {
			t.Fatalf("unexpected mcp ndjson output: %q", out)
		}

		// Content-Length framing
		reqBody := `{"jsonrpc":"2.0","id":7,"method":"ping"}`
		clIn := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(reqBody), reqBody)
		code, out, errOut = runCLI(t, []string{"mcp"}, clIn, false, false)
		if code != 0 || errOut != "" || !strings.HasPrefix(out, "Content-Length: ") {
			t.Fatalf("mcp content-length failed: code=%d out=%q err=%q", code, out, errOut)
		}

		// MCP 2025-11-25 negotiation + new tools
		init25 := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"codex"}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"redact_secrets","arguments":{"input":"KEY=sk-proj-abc1234567890xyz987654321"}}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"json_to_types","arguments":{"input":"{\"user_id\":1}","target":"ts","name":"Ping"}}}`,
		}, "\n") + "\n"
		code, out, errOut = runCLI(t, []string{"mcp"}, init25, false, false)
		if code != 0 || errOut != "" || !strings.Contains(out, `"2025-11-25"`) || !strings.Contains(out, `[REDACTED:OPENAI_KEY_1]`) || !strings.Contains(out, `interface Ping`) {
			t.Fatalf("mcp 2025-11-25 failed: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("redact, keygen, and struct subcommands", func(t *testing.T) {
		code, out, errOut := runCLI(t, []string{"redact", "--json"}, "TOKEN=ghp_1234567890abcdef1234567890abcdef1234", false, false)
		if code != 0 || errOut != "" || !strings.Contains(out, `[REDACTED:GITHUB_TOKEN_1]`) || strings.Contains(out, "ghp_") {
			t.Fatalf("redact cli failed: code=%d out=%q err=%q", code, out, errOut)
		}

		code, out, errOut = runCLI(t, []string{"keygen", "token", "--prefix", "dp_", "-n", "2", "--json"}, "", true, false)
		if code != 0 || errOut != "" || !strings.Contains(out, `"dp_`) {
			t.Fatalf("keygen cli failed: code=%d out=%q err=%q", code, out, errOut)
		}

		code, out, errOut = runCLI(t, []string{"struct", "--to", "go", "--name", "HookEvent"}, `{"session_id":"abc","waste_pct":12.5}`, false, false)
		if code != 0 || errOut != "" || !strings.Contains(out, "type HookEvent struct") || !strings.Contains(out, "SessionID string") {
			t.Fatalf("struct cli failed: code=%d out=%q err=%q", code, out, errOut)
		}
	})
}
