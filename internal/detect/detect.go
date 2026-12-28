package detect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sagox/devpad/internal/tools"
)

// Result holds the auto-detected kind, confidence score, concise summary,
// and structured tool output for an arbitrary input string.
type Result struct {
	Kind       string  `json:"kind"` // "jwt" | "cert" | "sse" | "mcp" | "cron" | "timestamp" | "cidr" | "uuid" | "ulid" | "json" | "url" | "base64" | "text"
	Confidence float64 `json:"confidence"`
	Summary    string  `json:"summary"`
	Result     any     `json:"result"`
}

// TextInspectResult holds text statistics and cryptographic digests for the text fallback.
type TextInspectResult struct {
	Stats  tools.TextStats   `json:"stats"`
	Hashes *tools.HashResult `json:"hashes"`
}

var isoDateTimePrefixRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}($|[T ]\d{2}:\d{2}:\d{2})`)

// Inspect classifies input deterministically and runs the matching devpad tool.
func Inspect(input string, now time.Time) *Result {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	trimmed := strings.TrimSpace(input)

	// 1. PEM Certificate
	if strings.Contains(trimmed, "-----BEGIN CERTIFICATE-----") {
		if res, err := tools.InspectCert(trimmed, now); err == nil && res != nil && len(res.Certificates) > 0 {
			return &Result{
				Kind:       "cert",
				Confidence: 0.99,
				Summary:    summarizeCert(res),
				Result:     res,
			}
		}
	}

	// 2. JWT
	if isLikelyJWT(trimmed) {
		if res, err := tools.DecodeJWT(trimmed, "", "", now); err == nil {
			return &Result{
				Kind:       "jwt",
				Confidence: 0.98,
				Summary:    summarizeJWT(res),
				Result:     res,
			}
		}
	}

	// 3. SSE Stream (OpenAI / Anthropic / Gemini / MCP text/event-stream)
	if isLikelySSE(trimmed) {
		if res, err := tools.DecodeSSE(trimmed); err == nil {
			return &Result{
				Kind:       "sse",
				Confidence: 0.97,
				Summary:    summarizeSSE(res),
				Result:     res,
			}
		}
	}

	// 4. MCP JSON-RPC 2.0 or LLM Tool-Call / Tool-Schema payload
	if isLikelyMCP(trimmed) {
		if res, err := tools.InspectMCP(trimmed); err == nil {
			return &Result{
				Kind:       "mcp",
				Confidence: 0.97,
				Summary:    summarizeMCP(res),
				Result:     res,
			}
		}
	}

	// 5. CIDR
	if strings.Contains(trimmed, "/") && !strings.ContainsAny(trimmed, " \t\r\n") {
		if res, err := tools.InspectCIDR(trimmed, ""); err == nil {
			return &Result{
				Kind:       "cidr",
				Confidence: 0.97,
				Summary:    fmt.Sprintf("IPv%d CIDR %s (%s usable hosts, %s)", res.IPVersion, res.CIDR, res.UsableHosts, res.Scope),
				Result:     res,
			}
		}
	}

	// 6. UUID / ULID
	if trimmed != "" && !strings.ContainsAny(trimmed, " \t\r\n") {
		if res, err := tools.InspectID(trimmed); err == nil {
			return &Result{
				Kind:       res.Kind,
				Confidence: 0.96,
				Summary:    summarizeID(res),
				Result:     res,
			}
		}
	}

	// 7. URL
	if isLikelyURL(trimmed) {
		if res, err := tools.ParseURL(trimmed); err == nil && res.Host != "" {
			summary := fmt.Sprintf("%s URL (%s)", strings.ToUpper(res.Scheme), res.Host)
			if len(res.Params) > 0 {
				summary = fmt.Sprintf("%s, %d query param(s)", summary, len(res.Params))
			}
			return &Result{
				Kind:       "url",
				Confidence: 0.95,
				Summary:    summary,
				Result:     res,
			}
		}
	}

	// 8. JSON
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if res, err := tools.ProcessJSON(trimmed, "format", false, ""); err == nil {
			return &Result{
				Kind:       "json",
				Confidence: 0.95,
				Summary:    summarizeJSON(res),
				Result:     res,
			}
		}
	}

	// 7. Cron Expression
	if isLikelyCron(trimmed) {
		if res, err := tools.ExplainCron(trimmed, 5, "UTC", now); err == nil {
			return &Result{
				Kind:       "cron",
				Confidence: 0.92,
				Summary:    fmt.Sprintf("Cron (%s): %s", res.Normalized, res.Description),
				Result:     res,
			}
		}
	}

	// 8. Timestamp
	if isLikelyTimestamp(trimmed) {
		if res, err := tools.ParseTime(trimmed, "", now); err == nil {
			return &Result{
				Kind:       "timestamp",
				Confidence: 0.90,
				Summary:    fmt.Sprintf("Timestamp (%s): %s (%s)", res.DetectedUnit, res.UTC, res.Relative),
				Result:     res,
			}
		}
	}

	// 9. Base64 / Base64URL
	if res, summary, ok := detectBase64(trimmed); ok {
		return &Result{
			Kind:       "base64",
			Confidence: 0.80,
			Summary:    summary,
			Result:     res,
		}
	}

	// 9.5. Secrets / .env / Credentials in Logs
	if secRes, err := tools.RedactSecrets(input, tools.RedactOptions{Style: "placeholder"}); err == nil && hasHighConfidenceSecrets(secRes) {
		return &Result{
			Kind:       "secrets",
			Confidence: 0.90,
			Summary:    summarizeSecrets(secRes),
			Result:     secRes,
		}
	}

	// 10. Text Fallback
	statsRes, _ := tools.TransformText(input, "stats")
	var stats tools.TextStats
	if statsRes != nil {
		stats = statsRes.Stats
	}
	hashes := tools.ComputeHashes(input, "", "")
	return &Result{
		Kind:       "text",
		Confidence: 0.50,
		Summary:    fmt.Sprintf("Plain text (%d chars, %d words, %d lines)", stats.Chars, stats.Words, stats.Lines),
		Result: &TextInspectResult{
			Stats:  stats,
			Hashes: hashes,
		},
	}
}

func hasHighConfidenceSecrets(res *tools.RedactResult) bool {
	if res == nil || res.FindingCount == 0 {
		return false
	}
	for _, f := range res.Findings {
		if f.Kind != "EMAIL" && f.Kind != "IPV4" {
			return true
		}
	}
	return false
}

func summarizeSecrets(res *tools.RedactResult) string {
	kinds := make([]string, 0, len(res.Findings))
	for _, f := range res.Findings {
		kinds = append(kinds, f.Kind)
	}
	return fmt.Sprintf("Detected %d secret/PII item(s) (%s) — redacted preview", res.FindingCount, strings.Join(kinds, ", "))
}

func summarizeCert(res *tools.CertResult) string {
	leaf := res.Certificates[0]
	status := fmt.Sprintf("valid, %dd remaining", leaf.DaysRemaining)
	if leaf.Expired {
		status = "expired"
	}
	if len(res.Certificates) == 1 {
		return fmt.Sprintf("X.509 certificate (%s, %s)", leaf.Subject, status)
	}
	return fmt.Sprintf("X.509 chain (%d certs, leaf: %s, %s)", len(res.Certificates), leaf.Subject, status)
}

func summarizeJWT(res *tools.JWTResult) string {
	alg := res.Algorithm
	if alg == "" {
		alg = "unknown alg"
	}
	parts := []string{fmt.Sprintf("JWT (%s)", alg)}
	if sub, ok := res.Payload["sub"].(string); ok && sub != "" {
		parts = append(parts, "sub="+sub)
	}
	if res.ExpiresIn != "" {
		parts = append(parts, res.ExpiresIn)
	}
	return strings.Join(parts, ", ")
}

func summarizeID(res *tools.IDInspect) string {
	if res.Kind == "ulid" {
		return fmt.Sprintf("ULID (timestamp %s)", res.Timestamp)
	}
	if res.Timestamp != "" {
		return fmt.Sprintf("UUID v%d (%s, %s)", res.Version, res.Variant, res.Timestamp)
	}
	return fmt.Sprintf("UUID v%d (%s)", res.Version, res.Variant)
}

func summarizeJSON(res *tools.JSONResult) string {
	if res.Stats.Type == "object" {
		return fmt.Sprintf("JSON object (%d keys, depth %d, %d bytes)", res.Stats.Keys, res.Stats.Depth, res.Stats.MinifiedBytes)
	}
	return fmt.Sprintf("JSON %s (depth %d, %d bytes)", res.Stats.Type, res.Stats.Depth, res.Stats.MinifiedBytes)
}

func isLikelyJWT(trimmed string) bool {
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return false
	}
	raw := trimmed
	if len(raw) >= 7 && strings.EqualFold(raw[:7], "bearer ") {
		raw = strings.TrimSpace(raw[7:])
	}
	if strings.ContainsAny(raw, " \t") {
		return false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return false
	}
	for _, p := range parts {
		if !isBase64URLChars(p) {
			return false
		}
	}

	var hdrBytes []byte
	var err error
	if strings.ContainsRune(parts[0], '=') {
		hdrBytes, err = base64.URLEncoding.DecodeString(parts[0])
	} else {
		hdrBytes, err = base64.RawURLEncoding.DecodeString(parts[0])
	}
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr == nil {
		return false
	}
	_, hasAlg := hdr["alg"]
	_, hasTyp := hdr["typ"]
	return hasAlg || hasTyp
}

func isBase64URLChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '=' {
			continue
		}
		return false
	}
	return true
}

func isLikelyURL(trimmed string) bool {
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{"http://", "https://", "ws://", "wss://", "ftp://"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isLikelyCron(trimmed string) bool {
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return false
	}
	if strings.HasPrefix(trimmed, "@") {
		return !strings.ContainsAny(trimmed, " \t")
	}
	fields := strings.Fields(trimmed)
	return len(fields) == 5
}

func isLikelyTimestamp(trimmed string) bool {
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return false
	}

	if isAllDigits(trimmed) {
		n := len(trimmed)
		if n != 10 && n != 13 && n != 16 && n != 19 {
			return false
		}
		if trimmed[0] == '0' {
			return false
		}
		val, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil {
			return false
		}
		const (
			minEpochSec = int64(1_000_000_000) // 2001-09-09T01:46:40Z
			maxEpochSec = int64(4_102_444_800) // 2100-01-01T00:00:00Z
		)
		var scale int64
		switch n {
		case 10:
			scale = 1
		case 13:
			scale = 1_000
		case 16:
			scale = 1_000_000
		case 19:
			scale = 1_000_000_000
		}
		return val >= minEpochSec*scale && val <= maxEpochSec*scale
	}

	return isoDateTimePrefixRE.MatchString(trimmed)
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func detectBase64(trimmed string) (*tools.CodecResult, string, bool) {
	if trimmed == "" || strings.ContainsAny(trimmed, " \t") {
		return nil, "", false
	}

	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, trimmed)

	if len(compact) < 8 {
		return nil, "", false
	}

	hasStdSym := strings.ContainsAny(compact, "+/")
	hasURLSym := strings.ContainsAny(compact, "-_")
	if hasStdSym && hasURLSym {
		return nil, "", false
	}

	hasUpper := false
	hasPad := false
	padCount := 0
	for i := 0; i < len(compact); i++ {
		c := compact[i]
		switch {
		case c >= 'A' && c <= 'Z':
			if hasPad {
				return nil, "", false
			}
			hasUpper = true
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			if hasPad {
				return nil, "", false
			}
		case c == '+', c == '/', c == '-', c == '_':
			if hasPad {
				return nil, "", false
			}
		case c == '=':
			hasPad = true
			padCount++
		default:
			return nil, "", false
		}
	}

	if padCount > 2 {
		return nil, "", false
	}
	if hasPad && len(compact)%4 != 0 {
		return nil, "", false
	}
	// Reject plain lowercase/digit words like "hello123", "deadbeef", "password".
	if !hasUpper && !hasStdSym && !hasURLSym && !hasPad {
		return nil, "", false
	}

	codec := "base64"
	if hasURLSym {
		codec = "base64url"
	}
	res, err := tools.RunCodec(codec, "decode", trimmed)
	if err != nil || !res.UTF8Valid || res.OutputBytes == 0 {
		return nil, "", false
	}

	if printableRuneRatio(res.Output) < 0.90 {
		return nil, "", false
	}

	decTrim := strings.TrimSpace(res.Output)
	if strings.HasPrefix(decTrim, "{") || strings.HasPrefix(decTrim, "[") {
		if _, err := tools.ProcessJSON(decTrim, "format", false, ""); err == nil {
			return res, fmt.Sprintf("Base64-encoded JSON (%d bytes decoded)", res.OutputBytes), true
		}
	}

	return res, fmt.Sprintf("Base64-encoded UTF-8 text (%d bytes decoded)", res.OutputBytes), true
}

func printableRuneRatio(s string) float64 {
	total := 0
	printable := 0
	for _, r := range s {
		if r == utf8.RuneError {
			return 0
		}
		if r == 0 {
			return 0
		}
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	if total == 0 {
		return 0
	}
	return float64(printable) / float64(total)
}

func isLikelySSE(trimmed string) bool {
	if trimmed == "" || (!strings.Contains(trimmed, "data:") && !strings.Contains(trimmed, "event:")) {
		return false
	}
	dataLines := 0
	eventLines := 0
	for _, line := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "data:") {
			dataLines++
		} else if strings.HasPrefix(line, "event:") {
			eventLines++
		}
	}
	return dataLines >= 1 && (dataLines >= 2 || eventLines >= 1 || strings.Contains(trimmed, "[DONE]"))
}

func isLikelyMCP(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, "Content-Length:") && strings.Contains(trimmed, `"jsonrpc"`) {
		return true
	}
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}
	return strings.Contains(trimmed, `"jsonrpc"`) ||
		strings.Contains(trimmed, `"tool_calls"`) ||
		strings.Contains(trimmed, `"tool_use"`) ||
		strings.Contains(trimmed, `"inputSchema"`)
}

func summarizeSSE(res *tools.SSEResult) string {
	parts := []string{fmt.Sprintf("SSE stream (%s, %d event(s))", res.Flavor, res.EventCount)}
	if res.Model != "" {
		parts = append(parts, "model="+res.Model)
	}
	if len(res.ToolCalls) > 0 {
		parts = append(parts, fmt.Sprintf("%d tool call(s)", len(res.ToolCalls)))
	}
	if res.Done {
		parts = append(parts, "done")
	}
	return strings.Join(parts, ", ")
}

func summarizeMCP(res *tools.MCPInspectResult) string {
	summary := fmt.Sprintf("MCP / LLM payload (%s, %d frame(s)", res.Format, res.FrameCount)
	if len(res.ToolNames) > 0 {
		summary += fmt.Sprintf(", %d tool(s)", len(res.ToolNames))
	}
	if res.IssueCount > 0 {
		summary += fmt.Sprintf(", %d issue(s)", res.IssueCount)
	}
	return summary + ")"
}

