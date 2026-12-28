package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sagox/devpad/internal/detect"
	"github.com/sagox/devpad/internal/tools"
)

type mcpFraming int

const (
	framingNewline mcpFraming = iota
	framingContentLength
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func runMCPServer(stdin io.Reader, stdout io.Writer) error {
	reader := bufio.NewReader(stdin)
	writer := bufio.NewWriter(stdout)

	for {
		msg, framing, ok, err := readMCPMessage(reader)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		if strings.TrimSpace(msg) == "" {
			continue
		}
		if resp, send := handleMCPRPC(msg); send {
			if err := writeMCPMessage(writer, resp, framing); err != nil {
				return err
			}
		}
	}
}

func readMCPMessage(r *bufio.Reader) (string, mcpFraming, bool, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil && len(line) == 0 {
			if err == io.EOF {
				return "", framingNewline, false, nil
			}
			return "", framingNewline, false, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if err == io.EOF {
				return "", framingNewline, false, nil
			}
			continue
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
			val := strings.TrimSpace(trimmed[len("content-length:"):])
			n, convErr := strconv.Atoi(val)
			if convErr != nil || n < 0 {
				return "", framingContentLength, false, fmt.Errorf("invalid Content-Length header %q", val)
			}
			// Drain remaining headers until blank line
			for {
				h, hErr := r.ReadString('\n')
				if hErr != nil && len(h) == 0 {
					break
				}
				if strings.TrimSpace(h) == "" {
					break
				}
			}
			buf := make([]byte, n)
			if _, readErr := io.ReadFull(r, buf); readErr != nil {
				return "", framingContentLength, false, readErr
			}
			return string(buf), framingContentLength, true, nil
		}
		return trimmed, framingNewline, true, nil
	}
}

func writeMCPMessage(w *bufio.Writer, body string, framing mcpFraming) error {
	switch framing {
	case framingContentLength:
		if _, err := fmt.Fprintf(w, "Content-Length: %d\r\n\r\n%s", len(body), body); err != nil {
			return err
		}
	default:
		if _, err := fmt.Fprintf(w, "%s\n", body); err != nil {
			return err
		}
	}
	return w.Flush()
}

func handleMCPRPC(raw string) (string, bool) {
	var req rpcRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return rpcErrorJSON("null", -32700, fmt.Sprintf("Parse error: %v", err)), true
	}

	idRaw := "null"
	isNotification := len(bytes.TrimSpace(req.ID)) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
	if !isNotification {
		idRaw = string(bytes.TrimSpace(req.ID))
	}

	if isNotification && strings.HasPrefix(req.Method, "notifications/") {
		return "", false
	}

	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		proto := "2025-11-25"
		if initParams.ProtocolVersion == "2024-11-05" {
			proto = "2024-11-05"
		}
		return encodeRPCResult(idRaw, map[string]any{
			"protocolVersion": proto,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":    "devpad",
				"version": Version,
			},
		}), true
	case "ping":
		return encodeRPCResult(idRaw, map[string]any{}), true
	case "tools/list":
		return encodeRPCResult(idRaw, map[string]any{"tools": mcpToolDefinitions()}), true
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcErrorJSON(idRaw, -32602, fmt.Sprintf("Invalid params: %v", err)), true
		}
		return callMCPTool(idRaw, params.Name, params.Arguments), true
	default:
		if isNotification {
			return "", false
		}
		return rpcErrorJSON(idRaw, -32601, "Method not found"), true
	}
}

func mcpToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "inspect_payload",
			"description": "Auto-detect and decode an arbitrary developer payload offline (JWT, X.509 PEM, SSE stream, MCP JSON-RPC, .env secrets, JSON, cron, CIDR, timestamp, URL, UUID/ULID, Base64).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input": map[string]any{"type": "string", "description": "Raw payload to inspect"},
				},
				"required": []string{"input"},
			},
		},
		{
			"name":        "redact_secrets",
			"description": "Deterministically redact API keys (OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google), JWTs, PEM private keys, DB passwords, emails, and IPv4s before sharing with an LLM.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input":       map[string]any{"type": "string", "description": "Raw .env, log, curl, or trace text to scrub"},
					"style":       map[string]any{"type": "string", "description": "placeholder (default) or mask"},
					"keep_emails": map[string]any{"type": "boolean", "description": "Preserve email addresses"},
					"keep_ips":    map[string]any{"type": "boolean", "description": "Preserve IPv4 addresses"},
				},
				"required": []string{"input"},
			},
		},
		{
			"name":        "generate_secret",
			"description": "Generate Ed25519 or ECDSA P-256 PEM keypairs, prefixed API tokens, hex HMAC secrets, or unbiased CSPRNG passwords offline.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":   map[string]any{"type": "string", "description": "ed25519, ecdsa-p256, token, hex, or password"},
					"prefix": map[string]any{"type": "string", "description": "Token prefix (default sk_dev_)"},
					"length": map[string]any{"type": "integer", "description": "Byte length (token/hex) or char length (password)"},
					"count":  map[string]any{"type": "integer", "description": "Number of tokens/passwords to generate (1-20)"},
				},
				"required": []string{"kind"},
			},
		},
		{
			"name":        "json_to_types",
			"description": "Infer Go structs (with json tags & omitempty), TypeScript interfaces, or JSON Schema (2020-12) from a JSON sample offline.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input":  map[string]any{"type": "string", "description": "Sample JSON payload"},
					"target": map[string]any{"type": "string", "description": "go, ts, or schema"},
					"name":   map[string]any{"type": "string", "description": "Root type name (default Root)"},
				},
				"required": []string{"input", "target"},
			},
		},
		{
			"name":        "inspect_mcp_rpc",
			"description": "Decode and validate MCP JSON-RPC 2.0 frames (single, batch, NDJSON, Content-Length) or OpenAI/Anthropic tool-call schemas offline.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input": map[string]any{"type": "string", "description": "Raw JSON-RPC 2.0, NDJSON, Content-Length, or LLM tool payload"},
				},
				"required": []string{"input"},
			},
		},
		{
			"name":        "decode_sse_stream",
			"description": "Parse raw text/event-stream (SSE) responses from OpenAI, Anthropic, Gemini, or MCP and reassemble streamed text, reasoning, tool calls, and usage.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input": map[string]any{"type": "string", "description": "Raw SSE text/event-stream payload"},
				},
				"required": []string{"input"},
			},
		},
		{
			"name":        "estimate_llm_tokens",
			"description": "Offline BPE token approximation and context/API cost estimate across frontier models (Claude 5.6, GPT-6.3 Astra, Gemini Helium, DeepSeek V4, Kimi K3) with zero external downloads.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input": map[string]any{"type": "string", "description": "Prompt, code, or JSON payload"},
					"model": map[string]any{"type": "string", "description": "Optional model or provider filter"},
				},
				"required": []string{"input"},
			},
		},
		{
			"name":        "decode_jwt",
			"description": "Decode a JWT header/payload/claims and optionally verify HS256/384/512 or PEM public key signatures offline.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"token":      map[string]any{"type": "string", "description": "JWT string"},
					"secret":     map[string]any{"type": "string", "description": "Optional HMAC secret"},
					"public_key": map[string]any{"type": "string", "description": "Optional PEM public key"},
				},
				"required": []string{"token"},
			},
		},
		{
			"name":        "diff_inputs",
			"description": "Structural JSON diff (key-order independent) or unified text diff between two inputs.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"left":  map[string]any{"type": "string", "description": "Baseline JSON or text"},
					"right": map[string]any{"type": "string", "description": "Candidate JSON or text"},
					"mode":  map[string]any{"type": "string", "description": "auto, json, or text"},
				},
				"required": []string{"left", "right"},
			},
		},
		{
			"name":        "convert_format",
			"description": "Lossless conversion between JSON, YAML, and TOML.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input": map[string]any{"type": "string", "description": "Structured input string"},
					"from":  map[string]any{"type": "string", "description": "auto, json, yaml, or toml"},
					"to":    map[string]any{"type": "string", "description": "json, yaml, or toml"},
				},
				"required": []string{"input", "to"},
			},
		},
	}
}

func callMCPTool(idRaw, name string, args map[string]any) string {
	strArg := func(k string) string {
		if args == nil {
			return ""
		}
		v, _ := args[k].(string)
		return v
	}
	boolArg := func(k string) bool {
		if args == nil {
			return false
		}
		v, _ := args[k].(bool)
		return v
	}
	intArg := func(k string) int {
		if args == nil {
			return 0
		}
		if v, ok := args[k].(float64); ok {
			return int(v)
		}
		return 0
	}

	var out any
	var err error
	switch name {
	case "inspect_payload":
		in := strArg("input")
		if strings.TrimSpace(in) == "" {
			return mcpToolErr(idRaw, "input is required")
		}
		out = detect.Inspect(in, time.Now().UTC())
	case "redact_secrets":
		out, err = tools.RedactSecrets(strArg("input"), tools.RedactOptions{
			Style:      strArg("style"),
			KeepEmails: boolArg("keep_emails"),
			KeepIPs:    boolArg("keep_ips"),
		})
	case "generate_secret":
		out, err = tools.GenerateSecret(tools.KeygenOptions{
			Kind:   strArg("kind"),
			Prefix: strArg("prefix"),
			Length: intArg("length"),
			Count:  intArg("count"),
		})
	case "json_to_types":
		out, err = tools.JSONToTypes(strArg("input"), strArg("target"), strArg("name"))
	case "inspect_mcp_rpc":
		out, err = tools.InspectMCP(strArg("input"))
	case "decode_sse_stream":
		out, err = tools.DecodeSSE(strArg("input"))
	case "estimate_llm_tokens":
		out, err = tools.EstimateTokens(strArg("input"), strArg("model"))
	case "decode_jwt":
		out, err = tools.DecodeJWT(strArg("token"), strArg("secret"), strArg("public_key"), time.Now().UTC())
	case "diff_inputs":
		out, err = tools.Diff(strArg("left"), strArg("right"), strArg("mode"))
	case "convert_format":
		out, err = tools.ConvertFormat(strArg("input"), strArg("from"), strArg("to"))
	default:
		return rpcErrorJSON(idRaw, -32601, fmt.Sprintf("Unknown tool: %s", name))
	}

	if err != nil {
		return mcpToolErr(idRaw, err.Error())
	}
	b, mErr := marshalPrettyJSON(out)
	if mErr != nil {
		return mcpToolErr(idRaw, mErr.Error())
	}
	return mcpToolOK(idRaw, b)
}

func marshalPrettyJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func encodeRPCResult(idRaw string, result any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(idRaw),
		"result":  result,
	})
	return strings.TrimSuffix(buf.String(), "\n")
}

func mcpToolOK(idRaw, text string) string {
	return encodeRPCResult(idRaw, map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	})
}

func mcpToolErr(idRaw, msg string) string {
	return encodeRPCResult(idRaw, map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": msg},
		},
		"isError": true,
	})
}

func rpcErrorJSON(idRaw string, code int, msg string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(idRaw),
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
	return strings.TrimSuffix(buf.String(), "\n")
}
