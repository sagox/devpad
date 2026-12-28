---
name: devpad
description: Zero-egress offline developer workbench (Go single binary + WASM + MCP) for redacting secrets & PII before LLM paste, generating Ed25519/ECDSA PEM keypairs & tokens, converting JSON to Go/TS/Schema, decoding MCP JSON-RPC 2.0 & SSE streams, LLM token/cost estimates, JWTs, X.509 PEM certs, JSON/YAML/TOML, structural diffs, cron, regex, CIDR, UUID/ULID, and codecs.
---

# devpad — Offline Developer & AI-Protocol Workbench Skill

Use `devpad` whenever you need deterministic, zero-egress inspection, redaction, codegen, or transformation of developer or AI-agent payloads without sending sensitive secrets, tokens, certificates, or traces to third-party web tools.

## Quick Commands

```bash
# Auto-detect anything piped to stdin (MCP JSON-RPC, SSE stream, .env secrets, JWT, PEM cert, cron, CIDR, JSON, URL, Base64)
pbpaste | devpad

# Redact API keys, JWTs, PEM private keys, DB passwords, emails & IPs before pasting into an LLM
devpad redact .env --style placeholder

# Generate Ed25519/ECDSA PEM keypairs, prefixed API tokens, hex HMAC secrets, or passwords
devpad keygen ed25519 --json
devpad keygen token --prefix sk_live_ -n 3

# Infer Go structs, TypeScript interfaces, or JSON Schema from JSON
devpad struct payload.json --to go --name SessionTrace

# Inspect MCP JSON-RPC 2.0 frames (single, batch, NDJSON, Content-Length) or OpenAI/Anthropic tool schemas
devpad mcp-inspect trace.ndjson --json

# Decode OpenAI / Anthropic / Gemini / MCP text/event-stream (SSE) chunks into reassembled text & tool calls
devpad sse stream.txt --json

# Estimate LLM tokens, context % usage, and frontier model API costs offline (Claude 5.6, GPT-6.3 Astra, Gemini Helium)
devpad tokens prompt.md --model claude

# Decode and verify JWT signatures offline (HS*, RS*, PS*, ES*, EdDSA)
devpad jwt "$TOKEN" --secret "$SECRET"

# Structural JSON diff or unified text diff
devpad diff before.json after.json

# Lossless JSON <-> YAML <-> TOML conversion
devpad convert config.yaml --to json

# Start dual-framed (NDJSON + Content-Length) offline MCP 2.x stdio server
devpad mcp
```

## MCP Tools Exposed (`devpad mcp`)

- `inspect_payload` — Auto-detect and decode arbitrary developer or AI payloads
- `redact_secrets` — Scrub API keys, JWTs, PEM private keys, DB passwords, emails, and IPv4s before LLM sharing
- `generate_secret` — Generate Ed25519/ECDSA PEM keypairs, prefixed tokens, hex secrets, or passwords
- `json_to_types` — Infer Go structs, TypeScript interfaces, or JSON Schema from JSON
- `inspect_mcp_rpc` — Decode and validate MCP JSON-RPC 2.0 frames and OpenAI/Anthropic tool schemas
- `decode_sse_stream` — Reassemble streamed OpenAI/Anthropic/Gemini/MCP SSE chunks
- `estimate_llm_tokens` — Offline BPE token approximation and frontier model API cost table
- `decode_jwt` — Offline JWT header/payload decode and signature verification
- `diff_inputs` — Key-order-independent JSON diff or unified text diff
- `convert_format` — Lossless JSON / YAML / TOML conversion
