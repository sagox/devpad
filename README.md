# devpad

English | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

[![CI](https://github.com/sagox/devpad/actions/workflows/ci.yml/badge.svg)](https://github.com/sagox/devpad/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sagox/devpad)](https://github.com/sagox/devpad/releases)
[![Go Reference](https://img.shields.io/badge/Go-1.24%2B-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A 7.2 MB single-binary, zero-egress offline developer & AI-protocol workbench** for your terminal, browser, and coding agents.

**Try it now in your browser (100% client-side Go WebAssembly, zero backend):** https://sagox.github.io/devpad/ · [Agent Skill](SKILL.md)

Pipe anything from your clipboard (`pbpaste | devpad`) for instant auto-detection in under 5 ms — including **MCP JSON-RPC 2.0 frames, OpenAI/Anthropic/Gemini SSE streams, LLM token/cost estimates, JWTs, X.509 certs, cron, CIDR, and JSON/YAML/TOML** — or run `devpad ui` (`127.0.0.1` `Cmd+K` workbench) or `devpad mcp` (offline MCP stdio server).

![devpad live workbench inspecting MCP JSON-RPC, SSE streams, LLM tokens, and JWTs offline](docs/screenshots/hero.gif)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/ui-light.png">
  <img alt="devpad offline localhost workbench showing AI & MCP tools and JWT Debugger" src="docs/screenshots/ui-dark.png">
</picture>

## Why devpad

| Tool | Runtime / Footprint | Unix Pipe (`stdin`) | AI / MCP / SSE Tools | Local Web UI | Offline / Zero Egress |
|---|---|---|---|---|---|
| **devpad** | **7.2 MB static Go binary** (2 direct deps, 0 transitive, `CGO_ENABLED=0`) | Auto-detecting + 22 subcommands | **MCP JSON-RPC, SSE decoder, LLM tokens, `devpad mcp`** | Embedded `127.0.0.1` (`Cmd+K`) + Go-WASM | Enforced via strict CSP & loopback bind |
| `it-tools` | Docker / Node + Vue web stack | No | No | Yes | Self-hosted |
| `DevToys` | .NET runtime desktop app | Partial | No | Native GUI | Yes |
| `jwt.io` / web utilities | Cloud SaaS websites | No | No | Browser | Sends or runs on third-party origins |

## Quickstart

### Install

```bash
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

### 1. Auto-detect anything piped to stdin

```bash
# Inspect MCP JSON-RPC 2.0 frames & tool schemas automatically
printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"decode_jwt","arguments":{"token":"..."}}}' | devpad

# Reassemble OpenAI / Anthropic / Gemini / MCP SSE streams automatically
cat stream.txt | devpad

# Decode JWTs, PEM certs, cron schedules, CIDRs, timestamps, ULIDs, or Base64
printf 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDJhIiwiZW1haWwiOiJkZXZAZXhhbXBsZS5jb20iLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3OTcxODAwMDAsImV4cCI6MTc5NzI2NjQwMH0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' | devpad
```

```text
Detected: JWT (98% confidence)
Summary:  JWT (HS256), sub=usr_42a, in 22h 53m

Algorithm: HS256
Issued At: 2026-12-13T16:40:00Z
Expires At: 2026-12-14T16:40:00Z (in 22h 53m)

Header:
{
  "alg": "HS256",
  "typ": "JWT"
}

Payload:
{
  "email": "dev@example.com",
  "exp": 1797266400,
  "iat": 1797180000,
  "role": "admin",
  "sub": "usr_42a"
}
```

```bash
printf '*/15 9-17 * * 1-5' | devpad
```

```text
Detected: CRON (92% confidence)
Summary:  Cron (*/15 9-17 * * 1-5): Every 15 minutes, between 09:00 and 17:59, Monday through Friday

Expression:  */15 9-17 * * 1-5
Description: Every 15 minutes, between 09:00 and 17:59, Monday through Friday

Next Runs:
   1. 2026-12-14T09:00:00Z       (in 15h 13m)
   2. 2026-12-14T09:15:00Z       (in 15h 28m)
   3. 2026-12-14T09:30:00Z       (in 15h 43m)
   4. 2026-12-14T09:45:00Z       (in 15h 58m)
   5. 2026-12-14T10:00:00Z       (in 16h 13m)
```

### 2. Launch the offline local workbench

```bash
devpad ui
# devpad UI running at http://127.0.0.1:7890 (offline · zero egress · Ctrl+C to stop)
```

Use `Cmd+K` / `Ctrl+K` to jump across all 19 tools, `Cmd+Enter` / `Ctrl+Enter` to run immediately, and `--addr 127.0.0.1:8080` or `--open` to customize binding.

### 3. Offline MCP Server (`devpad mcp`) & Agent Skill

Connect `devpad` to Claude Code, Codex, Cursor, or Antigravity as a zero-egress MCP stdio server:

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

Exposed MCP tools: `inspect_payload`, `inspect_mcp_rpc`, `decode_sse_stream`, `estimate_llm_tokens`, `decode_jwt`, `diff_inputs`, `convert_format`.

### 4. Scriptable CLI subcommands (`--json` supported everywhere)

```bash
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

# Query nested JSON without writing a filter script
printf '{"user":{"roles":["admin","editor"]}}' | devpad json --query 'user.roles[0]'

# Check CIDR containment (supports IPv4 & IPv6)
devpad cidr 10.24.0.0/20 --contains 10.24.5.17

# Generate time-sortable UUIDv7 or ULIDs, or inspect embedded timestamps
devpad id uuidv7 --count 3

# Compute SHA-256 / SHA-512 / HMAC with constant-time digest comparison
printf 'hello' | devpad hash --key mysecret

# Generate shell completions (bash, zsh, fish)
devpad completion zsh > "${fpath[1]}/_devpad"
```

## Included Tools (CLI & Web UI)

Both the CLI and `devpad ui` / Go-WASM Playground run on the exact same Go engine (`internal/tools` and `internal/detect`):

| Category | Web UI Tool | CLI Subcommand(s) | Capabilities |
|---|---|---|---|
| Inspect | Auto-Inspect | `devpad` (stdin) / `devpad inspect` | Auto-classifies MCP JSON-RPC, SSE streams, PEM certs, JWTs, CIDRs, UUID/ULID, URLs, JSON, cron, timestamps, Base64, and text |
| AI & MCP | MCP & Tool-Call Inspector | `devpad mcp-inspect` | Single/batch/NDJSON/`Content-Length` MCP JSON-RPC 2.0 frame decoding + OpenAI/Anthropic `inputSchema` & `arguments` validation |
| AI & MCP | SSE Stream Decoder | `devpad sse` | Reassembles OpenAI Chat/Responses, Anthropic Messages, Gemini, and MCP `text/event-stream` text, reasoning, tool calls & usage |
| AI & MCP | LLM Token & Cost | `devpad tokens` | Offline BPE heuristic token count, chars/token density, context window %, and Claude/GPT/Gemini/DeepSeek API cost table |
| Security & Auth | JWT Debugger | `devpad jwt` | Decode header/payload/claims, expiry countdown, offline `HS*`, `RS*`, `PS*`, `ES*`, `EdDSA` verification |
| Security & Auth | X.509 Cert Inspector | `devpad cert` | Single PEM certs and chains, SANs, expiry, key algorithm/bits, SHA-256/SHA-1 fingerprints, key usages |
| Security & Auth | Hash & HMAC | `devpad hash` | MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256/512, constant-time digest comparison |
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

`devpad ui` is built specifically for inspecting sensitive local payloads (production tokens, private certs, internal MCP/LLM traces) without leaking them:

- **Zero external assets:** All HTML, CSS, JS, and SVG assets are compiled into the Go binary via `//go:embed`. No Google Fonts, CDNs, analytics, or external requests exist.
- **Strict Content-Security-Policy:** Every HTTP response sets:
  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  ```
- **Loopback-only by default:** Refuses non-loopback bind addresses (`0.0.0.0`, LAN IPs) unless `--allow-remote` is explicitly passed.
- **Cross-site localhost protection:** Every `POST /api/*` endpoint verifies a per-process 256-bit `crypto/rand` `X-Devpad-Token`, enforces `Sec-Fetch-Site` (`same-origin` or `none`), validates loopback `Origin`, and sets `Cache-Control: no-store`.

## Limitations & Non-Goals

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

- **[readme-visual-skill](https://github.com/sagox/readme-visual-skill)** — Audit READMEs (0–100) and generate adaptive dark/light SVG heroes, stack-icon flows, and benchmark cards
- **[thinkxray](https://github.com/sagox/thinkxray)** — Zero-config X-Ray for local `~/.claude`, `~/.codex`, and `~/.gemini` agent token burn & loops
- **[planpeek](https://github.com/sagox/planpeek)** — Offline SQL `EXPLAIN ANALYZE` flamegraph, row-skew detector, and `CREATE INDEX` advisor

## License

[MIT](LICENSE)
