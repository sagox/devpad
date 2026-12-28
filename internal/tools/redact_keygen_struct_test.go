package tools

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestRedactSecretsPlaceholderAndMask(t *testing.T) {
	raw := strings.Join([]string{
		"ANTHROPIC_API_KEY=sk-ant-api03-secretvalue1234567890abcd",
		"OPENAI_KEY=sk-proj-abc1234567890xyz987654321",
		"GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234",
		"DATABASE_URL=postgres://admin:SuperSecret99!@db.internal:5432/prod",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig12345",
		"Contact: alice@acme.dev from 10.24.5.17 (loopback 127.0.0.1 stayed)",
		"DUP_KEY=sk-ant-api03-secretvalue1234567890abcd",
	}, "\n")

	res, err := RedactSecrets(raw, RedactOptions{Style: "placeholder"})
	if err != nil {
		t.Fatalf("RedactSecrets failed: %v", err)
	}
	if res.Clean || res.FindingCount < 6 {
		t.Fatalf("expected >=6 redacted findings, got %+v", res)
	}
	for _, leaked := range []string{
		"sk-ant-api03-secretvalue1234567890abcd",
		"sk-proj-abc1234567890xyz987654321",
		"ghp_1234567890abcdef1234567890abcdef1234",
		"SuperSecret99!",
		"alice@acme.dev",
		"10.24.5.17",
	} {
		if strings.Contains(res.Redacted, leaked) {
			t.Fatalf("secret %q leaked in redacted output:\n%s", leaked, res.Redacted)
		}
	}
	if !strings.Contains(res.Redacted, "127.0.0.1") {
		t.Fatalf("loopback 127.0.0.1 should be preserved:\n%s", res.Redacted)
	}
	if !strings.Contains(res.Redacted, "postgres://admin:[REDACTED:URL_PASSWORD_1]@db.internal:5432/prod") {
		t.Fatalf("DB URL host/user should remain intact:\n%s", res.Redacted)
	}
	if strings.Count(res.Redacted, "[REDACTED:ANTHROPIC_KEY_1]") != 2 {
		t.Fatalf("expected deterministic identical placeholder for duplicate Anthropic key:\n%s", res.Redacted)
	}

	// Verify keep_emails & keep_ips + mask style
	masked, err := RedactSecrets("Email: dev@local.test IP: 192.168.1.10 AWS=AKIAIOSFODNN7EXAMPLE", RedactOptions{
		Style:      "mask",
		KeepEmails: true,
		KeepIPs:    true,
	})
	if err != nil {
		t.Fatalf("RedactSecrets mask failed: %v", err)
	}
	if !strings.Contains(masked.Redacted, "dev@local.test") || !strings.Contains(masked.Redacted, "192.168.1.10") {
		t.Fatalf("KeepEmails/KeepIPs not respected: %s", masked.Redacted)
	}
	if strings.Contains(masked.Redacted, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(masked.Redacted, "AKIA****MPLE") {
		t.Fatalf("expected masked AWS key, got: %s", masked.Redacted)
	}
}

func TestGenerateSecretKeypairsAndTokens(t *testing.T) {
	ed, err := GenerateSecret(KeygenOptions{Kind: "ed25519"})
	if err != nil {
		t.Fatalf("ed25519 keygen failed: %v", err)
	}
	if !strings.HasPrefix(ed.Fingerprint, "SHA256:") || !strings.Contains(ed.PrivateKey, "BEGIN PRIVATE KEY") {
		t.Fatalf("unexpected ed25519 result: %+v", ed)
	}
	blk, _ := pem.Decode([]byte(ed.PublicKey))
	if blk == nil {
		t.Fatal("failed to decode ed25519 public PEM")
	}
	if _, err := x509.ParsePKIXPublicKey(blk.Bytes); err != nil {
		t.Fatalf("invalid PKIX public key: %v", err)
	}

	ec, err := GenerateSecret(KeygenOptions{Kind: "ecdsa-p256"})
	if err != nil {
		t.Fatalf("ecdsa-p256 keygen failed: %v", err)
	}
	if !strings.Contains(ec.PublicKey, "BEGIN PUBLIC KEY") {
		t.Fatalf("unexpected ecdsa result: %+v", ec)
	}

	tok, err := GenerateSecret(KeygenOptions{Kind: "token", Prefix: "dp_", Length: 24, Count: 3})
	if err != nil {
		t.Fatalf("token keygen failed: %v", err)
	}
	if len(tok.Values) != 3 || !strings.HasPrefix(tok.Values[0], "dp_") || tok.Values[0] == tok.Values[1] {
		t.Fatalf("unexpected token batch: %+v", tok)
	}

	pw, err := GenerateSecret(KeygenOptions{Kind: "password", Length: 20, Count: 2})
	if err != nil {
		t.Fatalf("password keygen failed: %v", err)
	}
	if len(pw.Values) != 2 || len(pw.Values[0]) != 20 {
		t.Fatalf("unexpected password batch: %+v", pw)
	}
}

func TestJSONToTypesGoTSAndSchema(t *testing.T) {
	sample := `{
  "user_id": 42,
  "api_url": "https://devpad.local",
  "active": true,
  "tags": ["go", "mcp"],
  "events": [
    {"id": 1, "score": 9.5},
    {"id": 2, "note": "optional"}
  ]
}`

	goRes, err := JSONToTypes(sample, "go", "AccountPayload")
	if err != nil {
		t.Fatalf("JSONToTypes go failed: %v", err)
	}
	for _, want := range []string{
		"type AccountPayload struct {",
		"UserID int64 `json:\"user_id\"`",
		"APIURL string `json:\"api_url\"`",
		"Events []AccountPayloadEvent `json:\"events\"`",
		"Note *string `json:\"note,omitempty\"`",
	} {
		if !strings.Contains(goRes.Output, want) {
			t.Fatalf("missing %q in Go output:\n%s", want, goRes.Output)
		}
	}

	tsRes, err := JSONToTypes(sample, "ts", "AccountPayload")
	if err != nil {
		t.Fatalf("JSONToTypes ts failed: %v", err)
	}
	for _, want := range []string{
		"export interface AccountPayload {",
		"user_id: number;",
		"events: AccountPayloadEvent[];",
		"note?: string;",
	} {
		if !strings.Contains(tsRes.Output, want) {
			t.Fatalf("missing %q in TS output:\n%s", want, tsRes.Output)
		}
	}

	schemaRes, err := JSONToTypes(sample, "schema", "AccountPayload")
	if err != nil {
		t.Fatalf("JSONToTypes schema failed: %v", err)
	}
	if !strings.Contains(schemaRes.Output, `"$schema": "https://json-schema.org/draft/2020-12/schema"`) || !strings.Contains(schemaRes.Output, `"type": "integer"`) {
		t.Fatalf("unexpected JSON Schema output:\n%s", schemaRes.Output)
	}
}
