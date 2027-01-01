# devpad

English | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

[![skills.sh](https://img.shields.io/badge/skills.sh-devpad-blue)](https://skills.sh/sagox/devpad/devpad)
[![CI](https://github.com/sagox/devpad/actions/workflows/ci.yml/badge.svg)](https://github.com/sagox/devpad/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sagox/devpad)](https://github.com/sagox/devpad/releases)
[![Go Reference](https://img.shields.io/badge/Go-1.24%2B-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A 7.5 MB single-binary, zero-egress offline developer & AI-protocol workbench** for your terminal, browser, and coding agents.

**Try it now in your browser (100% client-side Go WebAssembly, zero backend):** https://sagox.github.io/devpad/ · [Agent Skill](SKILL.md)

Pipe anything from your clipboard (`pbpaste | devpad`) for instant auto-detection in under 5 ms — including **`.env`/log secret & PII redaction (`devpad redact`), Ed25519/ECDSA PEM & token generation (`devpad keygen`), JSON → Go/TS/Schema codegen (`devpad struct`), MCP JSON-RPC 2.0 frames, OpenAI/Anthropic/Gemini SSE streams, LLM token/cost estimates (Claude 5.6, GPT-6.3 Astra, Gemini Helium, DeepSeek V4, Kimi K3), JWTs, X.509 certs, cron, CIDR, and JSON/YAML/TOML** — or run `devpad ui` (`127.0.0.1` `Cmd+K` workbench with local browser snippet history) or `devpad mcp` (offline MCP 2.x stdio server).

![devpad live workbench inspecting secrets, generating Ed25519 keys, converting JSON to Go structs, and decoding MCP JSON-RPC offline](docs/screenshots/hero.gif)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/ui-light.png">
  <img alt="devpad offline localhost workbench showing Secret & PII Redactor and JSON to Go Struct generator" src="docs/screenshots/ui-dark.png">
</picture>

## Why devpad

| Tool | Runtime / Footprint | Unix Pipe (`stdin`) | AI / MCP / Security Tools | Local Web UI | Offline / Zero Egress |
|---|---|---|---|---|---|
| **devpad** | **7.5 MB static Go binary** (2 direct deps, 0 transitive, `CGO_ENABLED=0`) | Auto-detecting + 25 subcommands | **Secret redactor, Ed25519 keygen, JSON→Go/TS, MCP/SSE, LLM tokens, `devpad mcp`** | Embedded `127.0.0.1` (`Cmd+K` + local history) + Go-WASM | Enforced via strict CSP & loopback bind |
| `it-tools` | Docker / Node + Vue web stack | No | No | Yes | Self-hosted |
| `DevToys` | .NET runtime desktop app | Partial | No | Native GUI | Yes |
| `jwt.io` / web utilities | Cloud SaaS websites | No | No | Browser | Sends or runs on third-party origins |

## Quickstart

### Install

```bash
# Zero-install npx launcher (SHA-256 verified against GitHub Releases)
npx @sagox/devpad

# Homebrew (macOS & Linux)
brew install sagox/tap/devpad

# Agent Skill (Claude Code, Codex, Cursor, OpenCode, Antigravity)
npx skills add sagox/devpad

# Shell installer (Linux & macOS, verifies SHA-256 against GitHub Releases)
curl -fsSL https://raw.githubusercontent.com/sagox/devpad/main/install.sh | sh

# Go 1.24+
go install github.com/sagox/devpad/cmd/devpad@latest
```

Or download a prebuilt binary for Linux, macOS, or Windows (`amd64`/`arm64`) with SHA-256 checksums from [GitHub Releases](https://github.com/sagox/devpad/releases), or build from source:

```bash
git clone https://github.com/sagox/devpad.git
cd devpad
make build
```

### 1. Scrub secrets before pasting into an LLM (`devpad redact`)

```bash
# Scrub API keys, JWTs, PEM private keys, DB passwords, emails & IPs deterministically
devpad redact .env
# Or pipe directly — auto-detects leaked credentials in .env / logs!
pbpaste | devpad
```

```text
  Redacted: 6 across 6 category(s) (style=placeholder)
    - ANTHROPIC_KEY    x1  [REDACTED:ANTHROPIC_KEY_1]
    - OPENAI_KEY       x1  [REDACTED:OPENAI_KEY_1]
    - GITHUB_TOKEN     x1  [REDACTED:GITHUB_TOKEN_1]
    - URL_PASSWORD     x1  [REDACTED:URL_PASSWORD_1]
    - JWT_TOKEN        x1  [REDACTED:JWT_TOKEN_1]
    - EMAIL            x1  [REDACTED:EMAIL_1]

ANTHROPIC_API_KEY=[REDACTED:ANTHROPIC_KEY_1]
DATABASE_URL=postgres://admin:[REDACTED:URL_PASSWORD_1]@db.internal:5432/prod
```

### 2. Auto-detect anything piped to stdin

```bash
# Inspect MCP JSON-RPC 2.0 frames & tool schemas automatically
printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"decode_jwt","arguments":{"token":"..."}}}' | devpad

# Reassemble OpenAI / Anthropic / Gemini / MCP SSE streams automatically
cat stream.txt | devpad

# Decode JWTs, PEM certs, cron schedules, CIDRs, timestamps, ULIDs, or Base64
printf 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDJhIiwiZW1haWwiOiJkZXZAZXhhbXBsZS5jb20iLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3OTcxODAwMDAsImV4cCI6MTc5NzI2NjQwMH0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' | devpad
```

### 3. Launch the offline local workbench

```bash
devpad ui
# devpad UI running at http://127.0.0.1:7890 (offline · zero egress · Ctrl+C to stop)
```

Use `Cmd+K` / `Ctrl+K` to jump across all **22 tools**, `Cmd+Enter` / `Ctrl+Enter` to run immediately, `Recent (Local)` in the sidebar to restore recent non-secret snippets from `localStorage`, and `--addr 127.0.0.1:8080` or `--open` to customize binding.

### 4. Offline MCP 2.x Server (`devpad mcp`) & Agent Skill

Connect `devpad` to Claude Code, Codex, Cursor, or Antigravity as a zero-egress MCP `2025-11-25` stdio server:

```json
{
  "mcpServers": {
    "devpad": {
      "command": "devpad",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools (10): `inspect_payload`, `redact_secrets`, `generate_secret`, `json_to_types`, `inspect_mcp_rpc`, `decode_sse_stream`, `estimate_llm_tokens`, `decode_jwt`, `diff_inputs`, `convert_format`.

### 5. Scriptable CLI subcommands (`--json` supported everywhere)

```bash
# Redact secrets & PII before sharing logs with an AI assistant
devpad redact trace.log --style mask --keep-ips

# Generate Ed25519/ECDSA PEM keypairs, prefixed API tokens, or CSPRNG passwords
devpad keygen ed25519 --json
devpad keygen token --prefix sk_live_ -n 3

# Infer Go structs, TypeScript interfaces, or JSON Schema from any JSON sample
devpad struct payload.json --to go --name SessionTrace

# Inspect MCP JSON-RPC 2.0 NDJSON / Content-Length frames or OpenAI/Anthropic tool schemas
devpad mcp-inspect trace.ndjson

# Decode OpenAI / Anthropic / Gemini / MCP SSE streams into reassembled text & tool calls
devpad sse stream.txt

# Estimate LLM tokens, context % usage, and frontier model API costs offline
devpad tokens prompt.md --model claude

# Structural JSON diff (ignores key order)
devpad diff '{"a":1,"b":2}' '{"b":3,"a":1,"c":4}'

# Convert between JSON, YAML, and TOML
printf 'name = "devpad"\nport = 7890\n' | devpad convert --to json

# Verify a JWT signature offline (HS256/384/512, RS/PS256/384/512, ES256/384/512, EdDSA)
devpad jwt "$TOKEN" --secret "my-secret"

# Inspect a PEM certificate or chain from disk or stdin
devpad cert /path/to/cert.pem

# Check CIDR containment (supports IPv4 & IPv6)
devpad cidr 10.24.0.0/20 --contains 10.24.5.17

# Generate shell completions (bash, zsh, fish)
devpad completion zsh > "${fpath[1]}/_devpad"
```

## Included Tools (22 CLI & Web UI Tools)

Both the CLI and `devpad ui` / Go-WASM Playground run on the exact same Go engine (`internal/tools` and `internal/detect`):

| Category | Web UI Tool | CLI Subcommand(s) | Capabilities |
|---|---|---|---|
| Inspect | Auto-Inspect | `devpad` (stdin) / `devpad inspect` | Auto-classifies MCP JSON-RPC, SSE streams, `.env`/log secrets, PEM certs, JWTs, CIDRs, UUID/ULID, URLs, JSON, cron, timestamps, Base64, and text |
| AI & MCP | Secret & PII Redactor | `devpad redact` | Deterministic RE2 scrubbing of OpenAI/Anthropic/GitHub/AWS/Stripe/Slack/Google keys, JWTs, PEM private keys, DB URL passwords, `.env` secrets, emails, and IPv4s |
| AI & MCP | MCP & Tool-Call Inspector | `devpad mcp-inspect` | Single/batch/NDJSON/`Content-Length` MCP JSON-RPC 2.0 frame decoding + OpenAI/Anthropic `inputSchema` & `arguments` validation |
| AI & MCP | SSE Stream Decoder | `devpad sse` | Reassembles OpenAI Chat/Responses, Anthropic Messages, Gemini, and MCP `text/event-stream` text, reasoning, tool calls & usage |
| AI & MCP | LLM Token & Cost | `devpad tokens` | Offline BPE heuristic token count, chars/token density, context window %, and Claude 5.6 / GPT-6.3 Astra / Gemini Helium / DeepSeek V4 / Kimi K3 cost table |
| Security & Auth | Keypair & Secret Gen | `devpad keygen` | Offline CSPRNG Ed25519 & ECDSA P-256 PKCS#8/PKIX PEM keypairs (+ SHA-256 fingerprint), prefixed API tokens, hex HMAC secrets, and unbiased passwords |
| Security & Auth | JWT Debugger | `devpad jwt` | Decode header/payload/claims, expiry countdown, offline `HS*`, `RS*`, `PS*`, `ES*`, `EdDSA` verification |
| Security & Auth | X.509 Cert Inspector | `devpad cert` | Single PEM certs and chains, SANs, expiry, key algorithm/bits, SHA-256/SHA-1 fingerprints, key usages |
| Security & Auth | Hash & HMAC | `devpad hash` | MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256/512, constant-time digest comparison |
| Data & Formats | JSON → Go / TS / Schema | `devpad struct` | Infers Go structs (`json` tags + `omitempty`), TypeScript interfaces, or JSON Schema (2020-12) from JSON samples |
| Data & Formats | JSON Format & Query | `devpad json` | Pretty-print, minify, recursive key sort, structure stats, dot/bracket path queries |
| Data & Formats | JSON / Text Diff | `devpad diff` | Structural JSON diff (key-order independent) and LCS unified text diff |
| Data & Formats | JSON <-> YAML <-> TOML | `devpad convert` | Lossless format conversion with auto-detection |
| Time & Parsing | Cron Explainer | `devpad cron` | Standard 5-field cron + `@hourly`/`@daily`/etc., English translation, next-N runs with timezone support |
| Time & Parsing | Timestamp & TZ | `devpad time` | Auto-detects Unix `s`/`ms`/`us`/`ns`, RFC3339, RFC1123, dates, timezone conversion, relative deltas |
| Time & Parsing | Regex Tester | `devpad regex` | Linear-time Go RE2 matching, byte offsets, named & numbered capture groups, replacement preview |
| Encoders & IDs | Base64 / Hex / URL / HTML | `devpad base64`, `hex`, `url`, `html` | Strict & URL-safe codecs, whitespace/unpadded Base64 tolerance, colon/0x Hex tolerance |
| Encoders & IDs | URL Parser | `devpad url` | Scheme, host, port, path, fragment, and order-preserving query parameter table |
| Encoders & IDs | UUID & ULID | `devpad id` | Cryptographic UUIDv4, RFC 9562 UUIDv7, Crockford Base32 ULID generation & timestamp inspection |
| Network & Text | CIDR & Subnet | `devpad cidr` | Arbitrary-precision IPv4/IPv6 math (`/31`, `/32`, `/64`, `/128`), scope classification, IP containment |
| Network & Text | Text & Case | `devpad text` | `camel`, `snake`, `kebab`, `pascal`, `screaming`, `sort`, `dedupe`, `reverse`, `trim`, byte/rune/word stats |
| Network & Text | Chmod & HTTP Ref | `devpad chmod`, `devpad http` | Octal <-> symbolic permissions (including setuid/setgid/sticky) and searchable 1xx-5xx HTTP reference |

## Security & Zero-Egress Architecture

`devpad ui` is built specifically for inspecting sensitive local payloads (production tokens, private certs, `.env` secrets, internal MCP/LLM traces) without leaking them:

- **Zero external assets:** All HTML, CSS, JS, and SVG assets are compiled into the Go binary via `//go:embed`. No Google Fonts, CDNs, analytics, or external requests exist.
- **Strict Content-Security-Policy:** Every HTTP response sets:
  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  ```
- **Secret-aware local history:** Non-secret tool inputs can be recalled from browser `localStorage` (`Recent (Local)`), while `redact`, `jwt`, `hash`, and `keygen` payloads are never written to `localStorage`.
- **Loopback-only by default:** Refuses non-loopback bind addresses (`0.0.0.0`, LAN IPs) unless `--allow-remote` is explicitly passed.
- **Cross-site localhost protection:** Every `POST /api/*` endpoint verifies a per-process 256-bit `crypto/rand` `X-Devpad-Token`, enforces `Sec-Fetch-Site` (`same-origin` or `none`), validates loopback `Origin`, and sets `Cache-Control: no-store`.

## Limitations & Non-Goals

- **Pattern-based secret redaction:** `devpad redact` matches well-known key prefixes (`sk-ant-`, `sk-proj-`, `ghp_`, `AKIA`, etc.), PEM private keys, JWTs, URL credentials, `.env` secret keys, emails, and IPv4s deterministically; arbitrary custom passwords in unstructured prose without key names or known prefixes cannot be guessed without false positives.
- **Heuristic LLM token estimation:** `devpad tokens` computes a deterministic offline BPE approximation (`~±10–15%` vs model-specific `tiktoken`/SentencePiece vocabularies) so it never downloads external tokenizer tables; verify exact billing against your provider's API usage metadata.
- **No remote JWKS fetching:** `devpad jwt` verifies signatures only with a secret or PEM public key you supply locally. Fetching remote `jwks_uri` endpoints is intentionally omitted to uphold strict zero-egress guarantees.
- **Go RE2 regex engine:** `devpad regex` uses Go's linear-time `regexp` (RE2) engine to guarantee immunity to catastrophic backtracking (ReDoS). As a result, PCRE-only features such as backreferences (`\1`) and lookahead/lookbehind (`(?=...)`) are not supported.
- **Standard 5-field cron:** `devpad cron` supports standard Vixie 5-field schedules (`min hour dom month dow`) and `@` macros (`@hourly`, `@daily`, etc.). Quartz 6/7-field syntax (seconds/years) and `L`/`W`/`#` extensions are not supported.
- **10 MB HTTP payload cap:** `devpad ui` API endpoints cap request bodies at 10 MB to keep browser and server latency predictable. For multi-hundred-megabyte files, use dedicated streaming CLI tools.
- **Focused scope:** `devpad` is a fast offline utility workbench, not an HTTP API client, database browser, or full code editor.

## Development

```bash
go vet ./...
go test -race -count=1 ./...
make build
```

## Related Local-First Tools

- **[readme-visual-skill](https://github.com/sagox/readme-visual-skill)** — Audit READMEs (0–100) and generate adaptive dark/light SVG heroes, 48-icon clustered flows, and offline HTML walkthroughs
- **[thinkxray](https://github.com/sagox/thinkxray)** — Zero-config `127.0.0.1` dashboard & Stop hook for `~/.claude`, `~/.codex`, `~/.gemini`, OpenCode & Cursor token burn and cache drops
- **[planpeek](https://github.com/sagox/planpeek)** — Offline SQL migration auditor, `EXPLAIN ANALYZE` flamegraph, visual diff SVG & `CREATE INDEX` advisor

## License

[MIT](LICENSE)

