# devpad

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

[![skills.sh](https://img.shields.io/badge/skills.sh-devpad-blue)](https://skills.sh/sagox/devpad/devpad)
[![CI](https://github.com/sagox/devpad/actions/workflows/ci.yml/badge.svg)](https://github.com/sagox/devpad/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sagox/devpad)](https://github.com/sagox/devpad/releases)
[![Go Reference](https://img.shields.io/badge/Go-1.24%2B-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**体积仅 7.5 MB 的单文件、零外联离线开发者与 AI 协议工作台**，同时提供命令行、本地浏览器界面与离线 MCP 2.x 服务。

将剪贴板中的任意内容通过管道传入（`pbpaste | devpad`），即可在 5 毫秒内自动识别并解析——支持 **`.env`/日志敏感信息与 PII 脱敏（`devpad redact`）、Ed25519/ECDSA PEM 密钥对与令牌生成（`devpad keygen`）、JSON → Go/TS/Schema 代码生成（`devpad struct`）、MCP JSON-RPC 2.0 帧、OpenAI/Anthropic/Gemini SSE 流、LLM Token/成本估算（Claude 5.6、GPT-6.3 Astra、Gemini Helium、DeepSeek V4、Kimi K3）、JWT、X.509 证书、Cron、CIDR 与 JSON/YAML/TOML**；或运行 `devpad ui` 启动 `127.0.0.1` `Cmd+K` 本地工作台（含本地历史记录），以及 `devpad mcp` 接入 Coding Agents。

**[在线浏览器演示](https://sagox.github.io/devpad/)**（纯本地 Go-WASM 运行，无需安装） · [Agent Skill](SKILL.md)

![devpad 实时演示：离线脱敏密钥、生成 Ed25519 密钥对、JSON 转 Go Struct 与解析 MCP JSON-RPC](docs/screenshots/hero.gif)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/ui-light.png">
  <img alt="devpad 离线本地工作台界面：展示敏感信息脱敏与 JSON 转 Go Struct 工具" src="docs/screenshots/ui-dark.png">
</picture>

## 为什么选择 devpad

| 工具 | 运行时 / 资源占用 | Unix 管道 (`stdin`) | AI / MCP / 安全工具 | 本地 Web UI | 离线 / 零外联 |
|---|---|---|---|---|---|
| **devpad** | **7.5 MB 静态 Go 二进制文件**（2 个直接依赖，0 个传递依赖，`CGO_ENABLED=0`） | 自动识别 + 25 个子命令 | **密钥脱敏、Ed25519 密钥生成、JSON→Go/TS、MCP/SSE、LLM Token、`devpad mcp`** | 内嵌 `127.0.0.1`（`Cmd+K` + 本地历史）+ Go-WASM | 通过严格 CSP 与回环绑定强制保障 |
| `it-tools` | Docker / Node + Vue Web 技术栈 | 不支持 | 不支持 | 支持 | 需自行部署 |
| `DevToys` | .NET 运行时桌面应用 | 部分支持 | 不支持 | 原生 GUI | 支持 |
| `jwt.io` 等在线工具 | 云端 SaaS 网页 | 不支持 | 不支持 | 浏览器 | 请求或运行在第三方域名下 |

## 快速开始

### 安装

```bash
# 零安装 npx 启动器（自动对照 GitHub Releases 校验 SHA-256）
npx @sagox/devpad

# Homebrew（macOS 与 Linux）
brew install sagox/tap/devpad

# Agent Skill（Claude Code、Codex、Cursor、OpenCode、Antigravity）
npx skills add sagox/devpad

# Shell 安装脚本（Linux 与 macOS，自动对照 GitHub Releases 校验 SHA-256）
curl -fsSL https://raw.githubusercontent.com/sagox/devpad/main/install.sh | sh

# Go 1.24+
go install github.com/sagox/devpad/cmd/devpad@latest
```

也可以前往 [GitHub Releases](https://github.com/sagox/devpad/releases) 下载适用于 Linux、macOS 或 Windows（`amd64`/`arm64`）的预编译二进制文件（附带 SHA-256 校验和），或从源码构建：

```bash
git clone https://github.com/sagox/devpad.git
cd devpad
make build
```

如需开启命令行自动补全，可运行 `devpad completion <bash|zsh|fish>` 生成对应脚本。

### 1. 发送给大模型前先本地脱敏（`devpad redact`）

```bash
# 确定性脱敏 API Key、JWT、PEM 私钥、数据库密码、邮箱与 IP
devpad redact .env
# 或直接管道传入——自动识别 .env / 日志中的泄露凭据！
pbpaste | devpad
```

### 2. 标准输入自动识别

```bash
# 自动解析 MCP JSON-RPC 2.0 帧或工具 Schema
printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"decode_jwt","arguments":{"token":"..."}}}' | devpad

# 自动重组 OpenAI / Anthropic / Gemini / MCP SSE 流
cat stream.txt | devpad

# 解析 JWT、PEM 证书、Cron、CIDR、时间戳、ULID 或 Base64
printf 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDJhIiwiZW1haWwiOiJkZXZAZXhhbXBsZS5jb20iLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3OTcxODAwMDAsImV4cCI6MTc5NzI2NjQwMH0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' | devpad
```

### 3. 启动离线本地工作台

```bash
devpad ui
# devpad UI running at http://127.0.0.1:7890 (offline · zero egress · Ctrl+C to stop)
```

使用 `Cmd+K` / `Ctrl+K` 在全部 **22 个工具**间快速切换，按 `Cmd+Enter` / `Ctrl+Enter` 立即执行，侧边栏 `Recent (Local)` 可从 `localStorage` 一键恢复近期非敏感片段，也可以通过 `--addr 127.0.0.1:8080` 或 `--open` 自定义监听地址。

### 4. 离线 MCP 2.x 服务（`devpad mcp`）与 Agent Skill

将 `devpad` 作为零外联 MCP `2025-11-25` stdio 服务接入 Claude Code、Codex、Cursor 或 Antigravity：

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

暴露的 MCP 工具（10 个）：`inspect_payload`、`redact_secrets`、`generate_secret`、`json_to_types`、`inspect_mcp_rpc`、`decode_sse_stream`、`estimate_llm_tokens`、`decode_jwt`、`diff_inputs`、`convert_format`。

### 5. 可脚本化的 CLI 子命令（全命令支持 `--json`）

```bash
# 脱敏日志中的密钥与 PII
devpad redact trace.log --style mask --keep-ips

# 生成 Ed25519 / ECDSA PEM 密钥对、带前缀的 API Token 或随机密码
devpad keygen ed25519 --json
devpad keygen token --prefix sk_live_ -n 3

# 从 JSON 样本推导 Go Struct、TypeScript Interface 或 JSON Schema
devpad struct payload.json --to go --name SessionTrace

# 解析 MCP JSON-RPC 2.0 NDJSON / Content-Length 帧或 OpenAI/Anthropic 工具 Schema
devpad mcp-inspect trace.ndjson

# 将 OpenAI / Anthropic / Gemini / MCP SSE 流重组为完整文本与工具调用
devpad sse stream.txt

# 离线估算 LLM Token 数、上下文占比与主流模型 API 成本
devpad tokens prompt.md --model claude

# 结构化 JSON 差异对比（忽略键顺序）
devpad diff '{"a":1,"b":2}' '{"b":3,"a":1,"c":4}'

# JSON、YAML 与 TOML 互转
printf 'name = "devpad"\nport = 7890\n' | devpad convert --to json

# 离线验证 JWT 签名（支持 HS256/384/512、RS/PS256/384/512、ES256/384/512、EdDSA）
devpad jwt "$TOKEN" --secret "my-secret"

# 检查 IP 是否落在 CIDR 网段内（支持 IPv4 与 IPv6）
devpad cidr 10.24.0.0/20 --contains 10.24.5.17
```

## 内置工具列表（22 个 CLI 与 Web UI 工具）

CLI 与 `devpad ui` / Go-WASM 演练场共用同一套 Go 核心引擎（`internal/tools` 与 `internal/detect`）：

| 分类 | Web UI 工具 | CLI 子命令 | 功能说明 |
|---|---|---|---|
| 智能识别 | Auto-Inspect | `devpad`（stdin）/ `devpad inspect` | 自动识别 MCP JSON-RPC、SSE 流、`.env` 密钥、PEM 证书、JWT、CIDR、UUID/ULID、URL、JSON、Cron、时间戳、Base64 及纯文本 |
| AI & MCP | Secret & PII Redactor | `devpad redact` | 确定性脱敏 OpenAI/Anthropic/GitHub/AWS/Stripe/Slack/Google 密钥、JWT、PEM 私钥、数据库密码、`.env`、邮箱与 IPv4 |
| AI & MCP | MCP & Tool-Call Inspector | `devpad mcp-inspect` | 支持单帧/批量/NDJSON/`Content-Length` MCP JSON-RPC 2.0 解析，以及 OpenAI/Anthropic `inputSchema` 与参数校验 |
| AI & MCP | SSE Stream Decoder | `devpad sse` | 重组 OpenAI Chat/Responses、Anthropic Messages、Gemini 与 MCP `text/event-stream` 的文本、推理过程、工具调用与用量 |
| AI & MCP | LLM Token & Cost | `devpad tokens` | 离线启发式 BPE Token 估算、每 Token 字符密度、上下文占比与 Claude 5.6 / GPT-6.3 Astra / Gemini Helium / DeepSeek V4 / Kimi K3 成本表 |
| 安全与认证 | Keypair & Secret Gen | `devpad keygen` | 离线生成 Ed25519 / ECDSA P-256 PEM 密钥对（含 SHA-256 指纹）、带前缀 API Token、Hex HMAC 密钥与强密码 |
| 安全与认证 | JWT Debugger | `devpad jwt` | 解码 Header/Payload/Claims、过期倒计时、离线校验 `HS*`、`RS*`、`PS*`、`ES*`、`EdDSA` 签名 |
| 安全与认证 | X.509 Cert Inspector | `devpad cert` | 解析单个 PEM 证书及证书链、SAN、有效期、密钥算法与位数、SHA-256/SHA-1 指纹、密钥用途 |
| 安全与认证 | Hash & HMAC | `devpad hash` | 计算 MD5、SHA-1、SHA-256、SHA-512、HMAC-SHA256/512，支持常量时间摘要比对 |
| 数据与格式 | JSON → Go / TS / Schema | `devpad struct` | 从 JSON 样本推导带 `json` 标签的 Go Struct、TypeScript Interface 或 JSON Schema (2020-12) |
| 数据与格式 | JSON Format & Query | `devpad json` | 格式化、压缩、递归按键排序、结构统计以及点号/下标路径查询 |
| 数据与格式 | JSON / Text Diff | `devpad diff` | 结构化 JSON 对比（忽略键顺序）与基于 LCS 的统一文本 Diff |
| 数据与格式 | JSON <-> YAML <-> TOML | `devpad convert` | 自动检测源格式并无损互转 |
| 时间与解析 | Cron Explainer | `devpad cron` | 支持标准 5 段 Cron 及 `@hourly`/`@daily` 等宏，输出可读说明与指定时区的后续 N 次执行时间 |
| 时间与解析 | Timestamp & TZ | `devpad time` | 自动识别 Unix 秒/毫秒/微秒/纳秒、RFC3339、RFC1123 等格式，支持时区转换与相对时间差 |
| 时间与解析 | Regex Tester | `devpad regex` | 基于 Go RE2 的线性时间正则匹配、字节偏移、命名与编号捕获组及替换预览 |
| 编码与 ID | Base64 / Hex / URL / HTML | `devpad base64`、`hex`、`url`、`html` | 支持标准与 URL 安全编解码、容忍空白/无填充 Base64 及冒号/`0x` 前缀十六进制 |
| 编码与 ID | URL Parser | `devpad url` | 解析 Scheme、Host、Port、Path、Fragment 以及保留顺序的查询参数表 |
| 编码与 ID | UUID & ULID | `devpad id` | 生成加密级 UUIDv4、RFC 9562 UUIDv7、Crockford Base32 ULID，并支持时间戳解析 |
| 网络与文本 | CIDR & Subnet | `devpad cidr` | 任意精度 IPv4/IPv6 子网计算（`/31`、`/32`、`/64`、`/128`）、地址范围分类与归属检测 |
| 网络与文本 | Text & Case | `devpad text` | `camel`、`snake`、`kebab`、`pascal`、`screaming`、排序、去重、反转、去空白及字节/字符/词数统计 |
| 网络与文本 | Chmod & HTTP Ref | `devpad chmod`、`devpad http` | 八进制与符号权限互转（含 setuid/setgid/sticky）以及可搜索的 1xx-5xx HTTP 状态码参考 |

## 安全与零外联架构

`devpad ui` 专为处理敏感本地数据（生产环境令牌、私钥证书、`.env` 密钥、内部 MCP/LLM 追踪载荷）而设计，从架构上杜绝数据外泄：

- **零外部资源依赖**：所有 HTML、CSS、JS 与 SVG 资源均通过 `//go:embed` 编译进 Go 二进制文件，不请求 Google Fonts、外部 CDN 或统计分析服务。
- **严格的内容安全策略（CSP）**：每个 HTTP 响应均强制设置以下响应头：
  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  ```
- **敏感工具不落盘**：`Recent (Local)` 仅在浏览器 `localStorage` 中缓存非敏感片段，刻意跳过 `redact`、`jwt`、`hash` 和 `keygen` 输入。
- **默认仅绑定回环地址**：除非显式传入 `--allow-remote`，否则拒绝绑定 `0.0.0.0` 或局域网 IP 等非回环地址。
- **跨站本地请求防护**：所有 `POST /api/*` 接口均校验基于 `crypto/rand` 生成的每进程 256 位 `X-Devpad-Token`，强制检查 `Sec-Fetch-Site`（`same-origin` 或 `none`）与回环 `Origin`，并设置 `Cache-Control: no-store`。

## 已知限制与非目标

- **基于规则的确定性脱敏**：`devpad redact` 针对常见密钥前缀（`sk-ant-`、`sk-proj-`、`ghp_`、`AKIA` 等）、PEM 私钥、JWT、URL 密码、`.env` 密钥变量、邮箱与 IPv4 进行匹配；无前缀或键名的普通文本口令不会强行猜测，以避免误杀。
- **启发式 LLM Token 估算**：`devpad tokens` 采用确定性离线 BPE 近似算法（相对具体模型的 `tiktoken`/SentencePiece 词表误差约 `±10–15%`），以确保不下载任何外部词表；精确计费请以模型 API 返回的 `usage` 为准。
- **不支持远程拉取 JWKS**：`devpad jwt` 仅使用本地传入的密钥或 PEM 公钥验签。为严格守住零外联原则，刻意不实现远程 `jwks_uri` 请求功能。
- **采用 Go RE2 正则引擎**：`devpad regex` 使用线性时间复杂度的 Go `regexp`（RE2）引擎，以彻底避免正则回溯拒绝服务（ReDoS）。因此不支持反向引用（`\1`）或前瞻/后顾断言（`(?=...)`）等 PCRE 专属特性。
- **标准 5 段 Cron 语法**：`devpad cron` 支持标准 Vixie 5 段格式（`min hour dom month dow`）和 `@hourly`、`@daily` 等宏，不支持 Quartz 6/7 段格式（含秒/年）以及 `L`/`W`/`#` 扩展。
- **10 MB HTTP 请求体上限**：`devpad ui` API 接口将单次请求体限制在 10 MB 以内；若需处理数百 MB 的大文件，请使用流式 CLI 工具。
- **克制的功能边界**：`devpad` 定位为轻量、快速的离线开发者工具箱，而不是 HTTP API 客户端、数据库浏览器或完整的代码编辑器。

## 本地开发

```bash
go vet ./...
go test -race -count=1 ./...
make build
```

## 相关本地优先工具

- **[readme-visual-skill](https://github.com/sagox/readme-visual-skill)** — 离线 README 转换率审计（0–100）、48 图标分组架构 SVG 与离线 HTML 演练生成器
- **[thinkxray](https://github.com/sagox/thinkxray)** — 零配置 `127.0.0.1` 看板与 Stop Hook，扫描 `~/.claude`、`~/.codex`、`~/.gemini`、OpenCode 与 Cursor 会话的缓存雪崩与 Token 浪费
- **[planpeek](https://github.com/sagox/planpeek)** — 离线 SQL 迁移审计、`EXPLAIN ANALYZE` 火焰图、可视化 Diff SVG 与索引建议工具

## 开源许可

[MIT](LICENSE)
