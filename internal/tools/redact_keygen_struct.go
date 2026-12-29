package tools

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// RedactOptions controls deterministic zero-egress secret and PII redaction.
type RedactOptions struct {
	Style      string `json:"style"` // "placeholder" (default) | "mask"
	KeepEmails bool   `json:"keep_emails"`
	KeepIPs    bool   `json:"keep_ips"`
}

// RedactFinding summarizes a single category of detected and redacted secrets.
type RedactFinding struct {
	Kind    string   `json:"kind"`
	Count   int      `json:"count"`
	Samples []string `json:"samples,omitempty"`
}

// RedactResult holds the redacted payload and structured findings.
type RedactResult struct {
	Style        string          `json:"style"`
	Clean        bool            `json:"clean"`
	FindingCount int             `json:"finding_count"`
	UniqueKinds  int             `json:"unique_kinds"`
	Findings     []RedactFinding `json:"findings,omitempty"`
	Redacted     string          `json:"redacted"`
}

type redactRule struct {
	kind string
	re   *regexp.Regexp
	// submatchIdx > 0 means replace only that capture group (e.g. password in URL or value in .env)
	submatchIdx int
	validate    func(match string) bool
}

var (
	rePEMPrivateKey = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)
	reAnthropicKey  = regexp.MustCompile(`\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{16,}\b`)
	reOpenAIKey     = regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b`)
	reGitHubToken   = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	reAWSAccessKey  = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reStripeKey     = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	reSlackToken    = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reGoogleAPIKey  = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	reJWTCompact    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b`)
	reAuthHeader    = regexp.MustCompile(`(?i)\b(?:Authorization|Proxy-Authorization)\s*:\s*(?:Bearer|Basic|Token)\s+([^\s"'\r\n]+)`)
	reURLPassword   = regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?)://[^:\s/@]+:([^@\s/]+)@`)
	reEnvSecret     = regexp.MustCompile(`(?im)^(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|SECRET|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|WEBHOOK_SECRET|DATABASE_URL|DSN)[A-Z0-9_]*\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s#\r\n]+))`)
	reEmailAddr     = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	reIPv4Addr      = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
)

// RedactSecrets deterministically redacts API keys, tokens, PEM private keys,
// DB passwords, JWTs, emails, and IPv4 addresses prior to LLM or external sharing.
func RedactSecrets(input string, opts RedactOptions) (*RedactResult, error) {
	if strings.TrimSpace(input) == "" {
		return nil, errors.New("redact: input is empty")
	}

	style := strings.ToLower(strings.TrimSpace(opts.Style))
	if style == "" {
		style = "placeholder"
	}
	if style != "placeholder" && style != "mask" {
		return nil, fmt.Errorf("redact: unsupported style %q (expected placeholder or mask)", opts.Style)
	}

	rules := []redactRule{
		{kind: "PEM_PRIVATE_KEY", re: rePEMPrivateKey},
		{kind: "ANTHROPIC_KEY", re: reAnthropicKey},
		{kind: "OPENAI_KEY", re: reOpenAIKey},
		{kind: "GITHUB_TOKEN", re: reGitHubToken},
		{kind: "AWS_ACCESS_KEY", re: reAWSAccessKey},
		{kind: "STRIPE_KEY", re: reStripeKey},
		{kind: "SLACK_TOKEN", re: reSlackToken},
		{kind: "GOOGLE_API_KEY", re: reGoogleAPIKey},
		{kind: "JWT_TOKEN", re: reJWTCompact},
		{kind: "URL_PASSWORD", re: reURLPassword, submatchIdx: 1},
		{kind: "AUTH_TOKEN", re: reAuthHeader, submatchIdx: 1},
		{kind: "ENV_SECRET", re: reEnvSecret, submatchIdx: -1},
	}
	if !opts.KeepEmails {
		rules = append(rules, redactRule{kind: "EMAIL", re: reEmailAddr})
	}
	if !opts.KeepIPs {
		rules = append(rules, redactRule{
			kind: "IPV4",
			re:   reIPv4Addr,
			validate: func(m string) bool {
				return isNonLoopbackIPv4(m)
			},
		})
	}

	type redactSpan struct {
		start  int
		end    int
		kind   string
		secret string
	}

	overlapsAny := func(spans []redactSpan, s, e int) bool {
		for _, sp := range spans {
			if s < sp.end && sp.start < e {
				return true
			}
		}
		return false
	}

	var accepted []redactSpan
	for _, rule := range rules {
		if rule.submatchIdx == -1 {
			// Special handling for ENV_SECRET where value may be in capture group 1, 2, or 3.
			matches := rule.re.FindAllStringSubmatchIndex(input, -1)
			for _, loc := range matches {
				valStart, valEnd := -1, -1
				for g := 1; g <= 3; g++ {
					if loc[2*g] >= 0 && loc[2*g+1] > loc[2*g] {
						valStart, valEnd = loc[2*g], loc[2*g+1]
						break
					}
				}
				if valStart < 0 {
					continue
				}
				val := input[valStart:valEnd]
				if isBenignEnvPlaceholder(val) {
					continue
				}
				if overlapsAny(accepted, valStart, valEnd) {
					continue
				}
				accepted = append(accepted, redactSpan{
					start:  valStart,
					end:    valEnd,
					kind:   rule.kind,
					secret: val,
				})
			}
			continue
		}

		if rule.submatchIdx > 0 {
			matches := rule.re.FindAllStringSubmatchIndex(input, -1)
			for _, loc := range matches {
				s, e := loc[2*rule.submatchIdx], loc[2*rule.submatchIdx+1]
				if s < 0 || e <= s {
					continue
				}
				val := input[s:e]
				if strings.HasPrefix(val, "[REDACTED:") {
					continue
				}
				if rule.validate != nil && !rule.validate(val) {
					continue
				}
				if overlapsAny(accepted, s, e) {
					continue
				}
				accepted = append(accepted, redactSpan{
					start:  s,
					end:    e,
					kind:   rule.kind,
					secret: val,
				})
			}
			continue
		}

		matches := rule.re.FindAllStringIndex(input, -1)
		for _, loc := range matches {
			s, e := loc[0], loc[1]
			if s < 0 || e <= s {
				continue
			}
			val := input[s:e]
			if rule.validate != nil && !rule.validate(val) {
				continue
			}
			if strings.HasPrefix(val, "[REDACTED:") {
				continue
			}
			if overlapsAny(accepted, s, e) {
				continue
			}
			accepted = append(accepted, redactSpan{
				start:  s,
				end:    e,
				kind:   rule.kind,
				secret: val,
			})
		}
	}

	sort.Slice(accepted, func(i, j int) bool {
		if accepted[i].start != accepted[j].start {
			return accepted[i].start < accepted[j].start
		}
		return accepted[i].end < accepted[j].end
	})

	kindCounts := make(map[string]int)
	kindSamples := make(map[string][]string)
	kindOrder := make([]string, 0)
	seenValToToken := make(map[string]string)
	distinctPerKind := make(map[string]int)

	recordSample := func(kind, preview string) {
		if _, ok := kindCounts[kind]; !ok {
			kindOrder = append(kindOrder, kind)
		}
		kindCounts[kind]++
		samples := kindSamples[kind]
		if len(samples) < 3 {
			for _, s := range samples {
				if s == preview {
					return
				}
			}
			kindSamples[kind] = append(samples, preview)
		}
	}

	replaceSecret := func(kind, secret string) string {
		if strings.HasPrefix(secret, "[REDACTED:") && strings.HasSuffix(secret, "]") {
			return secret
		}
		if style == "mask" {
			masked := maskSecret(secret)
			recordSample(kind, masked)
			return masked
		}
		mapKey := kind + "\x00" + secret
		if tok, ok := seenValToToken[mapKey]; ok {
			recordSample(kind, tok)
			return tok
		}
		distinctPerKind[kind]++
		tok := fmt.Sprintf("[REDACTED:%s_%d]", kind, distinctPerKind[kind])
		seenValToToken[mapKey] = tok
		recordSample(kind, tok)
		return tok
	}

	out := input
	if len(accepted) > 0 {
		var b strings.Builder
		b.Grow(len(input))
		cursor := 0
		for _, sp := range accepted {
			b.WriteString(input[cursor:sp.start])
			b.WriteString(replaceSecret(sp.kind, sp.secret))
			cursor = sp.end
		}
		b.WriteString(input[cursor:])
		out = b.String()
	}

	findings := make([]RedactFinding, 0, len(kindOrder))
	total := 0
	for _, k := range kindOrder {
		c := kindCounts[k]
		total += c
		findings = append(findings, RedactFinding{
			Kind:    k,
			Count:   c,
			Samples: kindSamples[k],
		})
	}

	return &RedactResult{
		Style:        style,
		Clean:        total == 0,
		FindingCount: total,
		UniqueKinds:  len(findings),
		Findings:     findings,
		Redacted:     out,
	}, nil
}

func isBenignEnvPlaceholder(v string) bool {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || strings.Contains(trimmed, "[REDACTED:") || (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) {
		return true
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "true", "false", "null", "none", "changeme", "your_api_key", "your-api-key", "xxx", "placeholder":
		return true
	}
	return strings.HasPrefix(trimmed, "$")
}

func isNonLoopbackIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	var nums [4]int
	for i, p := range parts {
		if len(p) > 1 && p[0] == '0' {
			return false
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return false
		}
		nums[i] = v
	}
	if nums[0] == 127 || (nums[0] == 0 && nums[1] == 0 && nums[2] == 0 && nums[3] == 0) {
		return false
	}
	return true
}

func maskSecret(s string) string {
	if strings.Contains(s, "-----BEGIN ") {
		return "[REDACTED_PEM_PRIVATE_KEY]"
	}
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	if len(s) <= 14 {
		return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
	}
	return s[:4] + "****" + s[len(s)-4:]
}

// KeygenOptions controls offline cryptographic keypair, API token, and password generation.
type KeygenOptions struct {
	Kind   string `json:"kind"`   // "ed25519" | "ecdsa-p256" | "token" | "hex" | "password"
	Prefix string `json:"prefix"` // optional token prefix (default "sk_dev_")
	Length int    `json:"length"` // bytes for token/hex, chars for password
	Count  int    `json:"count"`  // 1..20 for token/hex/password
}

// KeygenResult holds generated cryptographic keys or secrets.
type KeygenResult struct {
	Kind        string   `json:"kind"`
	Algorithm   string   `json:"algorithm"`
	EntropyBits int      `json:"entropy_bits"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	PrivateKey  string   `json:"private_key,omitempty"`
	Values      []string `json:"values,omitempty"`
}

const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_+="

// GenerateSecret generates cryptographic keypairs, API tokens, hex secrets, or passphrases offline.
func GenerateSecret(opts KeygenOptions) (*KeygenResult, error) {
	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	if kind == "" {
		kind = "ed25519"
	}
	count := opts.Count
	if count <= 0 {
		count = 1
	}
	if count > 20 {
		return nil, errors.New("keygen: count must be between 1 and 20")
	}

	switch kind {
	case "ed25519":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("keygen: ed25519: %w", err)
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("keygen: marshal private key: %w", err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("keygen: marshal public key: %w", err)
		}
		fp := sha256.Sum256(pubDER)
		return &KeygenResult{
			Kind:        "ed25519",
			Algorithm:   "Ed25519 (PKCS#8 / PKIX PEM)",
			EntropyBits: 256,
			Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(fp[:]),
			PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
			PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		}, nil

	case "ecdsa", "ecdsa-p256", "p256":
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("keygen: ecdsa-p256: %w", err)
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("keygen: marshal private key: %w", err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("keygen: marshal public key: %w", err)
		}
		fp := sha256.Sum256(pubDER)
		return &KeygenResult{
			Kind:        "ecdsa-p256",
			Algorithm:   "ECDSA P-256 (PKCS#8 / PKIX PEM)",
			EntropyBits: 256,
			Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(fp[:]),
			PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
			PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		}, nil

	case "token", "api-key":
		nBytes := opts.Length
		if nBytes == 0 {
			nBytes = 24
		}
		if nBytes < 12 || nBytes > 128 {
			return nil, errors.New("keygen: token byte length must be between 12 and 128")
		}
		prefix := opts.Prefix
		if strings.TrimSpace(prefix) == "" {
			prefix = "sk_dev_"
		}
		vals := make([]string, 0, count)
		for i := 0; i < count; i++ {
			buf := make([]byte, nBytes)
			if _, err := rand.Read(buf); err != nil {
				return nil, fmt.Errorf("keygen: rand: %w", err)
			}
			vals = append(vals, prefix+base64.RawURLEncoding.EncodeToString(buf))
		}
		return &KeygenResult{
			Kind:        "token",
			Algorithm:   fmt.Sprintf("CSPRNG URL-safe Base64 (%d bytes + prefix)", nBytes),
			EntropyBits: nBytes * 8,
			Values:      vals,
		}, nil

	case "hex", "hmac-secret":
		nBytes := opts.Length
		if nBytes == 0 {
			nBytes = 32
		}
		if nBytes < 8 || nBytes > 128 {
			return nil, errors.New("keygen: hex byte length must be between 8 and 128")
		}
		vals := make([]string, 0, count)
		for i := 0; i < count; i++ {
			buf := make([]byte, nBytes)
			if _, err := rand.Read(buf); err != nil {
				return nil, fmt.Errorf("keygen: rand: %w", err)
			}
			vals = append(vals, hex.EncodeToString(buf))
		}
		return &KeygenResult{
			Kind:        "hex",
			Algorithm:   fmt.Sprintf("CSPRNG Hex Secret (%d bytes)", nBytes),
			EntropyBits: nBytes * 8,
			Values:      vals,
		}, nil

	case "password", "pass":
		nChars := opts.Length
		if nChars == 0 {
			nChars = 24
		}
		if nChars < 8 || nChars > 128 {
			return nil, errors.New("keygen: password length must be between 8 and 128")
		}
		maxIdx := big.NewInt(int64(len(passwordAlphabet)))
		vals := make([]string, 0, count)
		for i := 0; i < count; i++ {
			var sb strings.Builder
			sb.Grow(nChars)
			for j := 0; j < nChars; j++ {
				n, err := rand.Int(rand.Reader, maxIdx)
				if err != nil {
					return nil, fmt.Errorf("keygen: rand: %w", err)
				}
				sb.WriteByte(passwordAlphabet[n.Int64()])
			}
			vals = append(vals, sb.String())
		}
		return &KeygenResult{
			Kind:        "password",
			Algorithm:   fmt.Sprintf("Unbiased CSPRNG Password (%d chars)", nChars),
			EntropyBits: nChars * 6,
			Values:      vals,
		}, nil

	default:
		return nil, fmt.Errorf("keygen: unsupported kind %q (expected ed25519, ecdsa-p256, token, hex, or password)", opts.Kind)
	}
}

// StructResult holds generated Go structs, TypeScript interfaces, or JSON Schema.
type StructResult struct {
	Target   string `json:"target"`
	RootName string `json:"root_name"`
	TypeCount int   `json:"type_count"`
	Output   string `json:"output"`
}

// JSONToTypes converts a JSON sample into Go structs, TypeScript interfaces, or JSON Schema offline.
func JSONToTypes(input, target, rootName string) (*StructResult, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("struct: input is empty")
	}

	tgt := strings.ToLower(strings.TrimSpace(target))
	if tgt == "" {
		tgt = "go"
	}
	if tgt != "go" && tgt != "ts" && tgt != "typescript" && tgt != "schema" {
		return nil, fmt.Errorf("struct: unsupported target %q (expected go, ts, or schema)", target)
	}
	if tgt == "typescript" {
		tgt = "ts"
	}

	root := sanitizePascal(rootName)
	if root == "" {
		root = "Root"
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("struct: invalid JSON: %w", err)
	}

	if tgt == "schema" {
		schemaObj := inferJSONSchema(parsed)
		schemaObj["$schema"] = "https://json-schema.org/draft/2020-12/schema"
		schemaObj["title"] = root
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(schemaObj); err != nil {
			return nil, fmt.Errorf("struct: encode schema: %w", err)
		}
		return &StructResult{
			Target:    "schema",
			RootName:  root,
			TypeCount: countSchemaObjects(schemaObj),
			Output:    strings.TrimSuffix(buf.String(), "\n"),
		}, nil
	}

	g := &typeGen{
		target:   tgt,
		seenName: make(map[string]int),
	}

	switch val := parsed.(type) {
	case map[string]any:
		g.buildObjectType(root, []map[string]any{val})
	case []any:
		elemType := g.inferArrayType(root, val)
		if tgt == "go" {
			g.extraAlias = fmt.Sprintf("type %s []%s", root, elemType)
		} else {
			g.extraAlias = fmt.Sprintf("export type %s = %s[];", root, elemType)
		}
	default:
		prim := g.inferScalarType(val)
		if tgt == "go" {
			g.extraAlias = fmt.Sprintf("type %s %s", root, prim)
		} else {
			g.extraAlias = fmt.Sprintf("export type %s = %s;", root, prim)
		}
	}

	var parts []string
	if g.extraAlias != "" {
		parts = append(parts, g.extraAlias)
	}
	parts = append(parts, g.defs...)
	return &StructResult{
		Target:    tgt,
		RootName:  root,
		TypeCount: len(parts),
		Output:    strings.Join(parts, "\n\n"),
	}, nil
}

type fieldShape struct {
	jsonName string
	values   []any
	present  int
	hasNull  bool
}

type typeGen struct {
	target     string
	defs       []string
	extraAlias string
	seenName   map[string]int
}

func (g *typeGen) allocName(preferred string) string {
	base := sanitizePascal(preferred)
	if base == "" {
		base = "Item"
	}
	c := g.seenName[base]
	g.seenName[base] = c + 1
	if c == 0 {
		return base
	}
	return fmt.Sprintf("%s%d", base, c+1)
}

func (g *typeGen) buildObjectType(nameHint string, objs []map[string]any) string {
	typeName := g.allocName(nameHint)
	fieldMap := make(map[string]*fieldShape)
	for _, obj := range objs {
		for k, v := range obj {
			fs, ok := fieldMap[k]
			if !ok {
				fs = &fieldShape{jsonName: k}
				fieldMap[k] = fs
			}
			fs.present++
			if v == nil {
				fs.hasNull = true
			} else {
				fs.values = append(fs.values, v)
			}
		}
	}

	keys := make([]string, 0, len(fieldMap))
	for k := range fieldMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sb strings.Builder
	if g.target == "go" {
		fmt.Fprintf(&sb, "type %s struct {\n", typeName)
		for _, k := range keys {
			fs := fieldMap[k]
			optional := fs.present < len(objs) || fs.hasNull
			fieldType := g.inferMergedType(typeName+sanitizePascal(k), fs.values)
			goName := sanitizePascal(k)
			if goName == "" {
				goName = "Field"
			}
			if optional && !strings.HasPrefix(fieldType, "[]") && !strings.HasPrefix(fieldType, "map[") && fieldType != "any" && !strings.HasPrefix(fieldType, "*") {
				fieldType = "*" + fieldType
			}
			tag := fmt.Sprintf("`json:%q`", k)
			if optional {
				tag = fmt.Sprintf("`json:%q`", k+",omitempty")
			}
			fmt.Fprintf(&sb, "\t%s %s %s\n", goName, fieldType, tag)
		}
		sb.WriteString("}")
	} else {
		fmt.Fprintf(&sb, "export interface %s {\n", typeName)
		for _, k := range keys {
			fs := fieldMap[k]
			optional := fs.present < len(objs)
			fieldType := g.inferMergedType(typeName+sanitizePascal(k), fs.values)
			if fs.hasNull && !strings.Contains(fieldType, "null") {
				fieldType += " | null"
			}
			propKey := formatTSKey(k)
			optMark := ""
			if optional {
				optMark = "?"
			}
			fmt.Fprintf(&sb, "  %s%s: %s;\n", propKey, optMark, fieldType)
		}
		sb.WriteString("}")
	}

	// Prepend parent definition before nested child definitions by appending after? Keep parent first!
	def := sb.String()
	g.defs = append([]string{def}, g.defs...)
	return typeName
}

func (g *typeGen) inferMergedType(nameHint string, values []any) string {
	if len(values) == 0 {
		if g.target == "go" {
			return "any"
		}
		return "unknown"
	}

	var objs []map[string]any
	var arrs [][]any
	scalarTypes := make(map[string]bool)
	hasObj := false
	hasArr := false
	hasScalar := false

	for _, v := range values {
		switch x := v.(type) {
		case map[string]any:
			hasObj = true
			objs = append(objs, x)
		case []any:
			hasArr = true
			arrs = append(arrs, x)
		default:
			hasScalar = true
			scalarTypes[g.inferScalarType(x)] = true
		}
	}

	if hasObj && !hasArr && !hasScalar {
		return g.buildObjectType(nameHint, objs)
	}
	if hasArr && !hasObj && !hasScalar {
		var combined []any
		for _, a := range arrs {
			combined = append(combined, a...)
		}
		elem := g.inferArrayType(nameHint, combined)
		if g.target == "go" {
			return "[]" + elem
		}
		if strings.Contains(elem, " | ") {
			return "(" + elem + ")[]"
		}
		return elem + "[]"
	}
	if hasScalar && !hasObj && !hasArr {
		if len(scalarTypes) == 1 {
			for k := range scalarTypes {
				return k
			}
		}
		if g.target == "go" {
			if scalarTypes["int64"] && scalarTypes["float64"] && len(scalarTypes) == 2 {
				return "float64"
			}
			return "any"
		}
		list := make([]string, 0, len(scalarTypes))
		for k := range scalarTypes {
			list = append(list, k)
		}
		sort.Strings(list)
		return strings.Join(list, " | ")
	}

	if g.target == "go" {
		return "any"
	}
	return "unknown"
}

func (g *typeGen) inferArrayType(nameHint string, items []any) string {
	var nonNull []any
	for _, it := range items {
		if it != nil {
			nonNull = append(nonNull, it)
		}
	}
	hint := singularizeHint(nameHint)
	if hint == nameHint {
		hint = nameHint + "Item"
	}
	return g.inferMergedType(hint, nonNull)
}

func (g *typeGen) inferScalarType(v any) string {
	switch x := v.(type) {
	case bool:
		if g.target == "go" {
			return "bool"
		}
		return "boolean"
	case json.Number:
		if g.target == "ts" {
			return "number"
		}
		if !strings.ContainsAny(x.String(), ".eE") {
			if _, err := x.Int64(); err == nil {
				return "int64"
			}
		}
		return "float64"
	case float64:
		if g.target == "ts" {
			return "number"
		}
		return "float64"
	case string:
		return "string"
	default:
		if g.target == "go" {
			return "any"
		}
		return "unknown"
	}
}

func inferJSONSchema(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		props := make(map[string]any, len(keys))
		req := make([]string, 0, len(keys))
		for _, k := range keys {
			props[k] = inferJSONSchema(x[k])
			if x[k] != nil {
				req = append(req, k)
			}
		}
		out := map[string]any{
			"type":       "object",
			"properties": props,
		}
		if len(req) > 0 {
			out["required"] = req
		}
		return out
	case []any:
		if len(x) == 0 {
			return map[string]any{"type": "array"}
		}
		var firstNonNull any
		for _, it := range x {
			if it != nil {
				firstNonNull = it
				break
			}
		}
		if firstNonNull == nil {
			return map[string]any{"type": "array", "items": map[string]any{"type": "null"}}
		}
		return map[string]any{
			"type":  "array",
			"items": inferJSONSchema(firstNonNull),
		}
	case bool:
		return map[string]any{"type": "boolean"}
	case json.Number:
		if !strings.ContainsAny(x.String(), ".eE") {
			if _, err := x.Int64(); err == nil {
				return map[string]any{"type": "integer"}
			}
		}
		return map[string]any{"type": "number"}
	case float64:
		return map[string]any{"type": "number"}
	case string:
		return map[string]any{"type": "string"}
	case nil:
		return map[string]any{"type": "null"}
	default:
		return map[string]any{}
	}
}

func countSchemaObjects(obj map[string]any) int {
	count := 0
	if t, _ := obj["type"].(string); t == "object" {
		count++
	}
	if props, ok := obj["properties"].(map[string]any); ok {
		for _, v := range props {
			if child, ok := v.(map[string]any); ok {
				count += countSchemaObjects(child)
			}
		}
	}
	if items, ok := obj["items"].(map[string]any); ok {
		count += countSchemaObjects(items)
	}
	return count
}

func sanitizePascal(raw string) string {
	var parts []string
	var cur strings.Builder
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			parts = append(parts, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	if len(parts) == 0 {
		return ""
	}
	var out strings.Builder
	for _, p := range parts {
		lower := strings.ToLower(p)
		switch lower {
		case "id", "url", "uri", "api", "jwt", "http", "https", "mcp", "sse", "llm", "ip", "cidr", "uuid", "ulid", "json", "yaml", "toml":
			out.WriteString(strings.ToUpper(lower))
		default:
			runes := []rune(p)
			runes[0] = unicode.ToUpper(runes[0])
			out.WriteString(string(runes))
		}
	}
	res := out.String()
	if res != "" && unicode.IsDigit(rune(res[0])) {
		res = "Field" + res
	}
	return res
}

func singularizeHint(s string) string {
	if strings.HasSuffix(s, "ies") && len(s) > 4 {
		return s[:len(s)-3] + "y"
	}
	if strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") && len(s) > 3 {
		return s[:len(s)-1]
	}
	return s
}

func formatTSKey(k string) string {
	if k == "" {
		return `""`
	}
	for i, r := range k {
		if i == 0 && !(unicode.IsLetter(r) || r == '_' || r == '$') {
			return strconv.Quote(k)
		}
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '$') {
			return strconv.Quote(k)
		}
	}
	return k
}
