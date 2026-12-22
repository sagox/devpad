# devpad

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

[![CI](https://github.com/sagox/devpad/actions/workflows/ci.yml/badge.svg)](https://github.com/sagox/devpad/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sagox/devpad)](https://github.com/sagox/devpad/releases)
[![Go Reference](https://img.shields.io/badge/Go-1.24%2B-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**体积仅 7.1 MB 的单文件、零外联离线开发者工具箱**，同时提供命令行与本地浏览器界面。

将剪贴板中的任意内容通过管道传入（`pbpaste | devpad`），即可在 5 毫秒内自动识别并解析；或运行 `devpad ui` 启动内嵌于 `127.0.0.1` 的 `Cmd+K` 本地工作台——无需 Docker、Electron 或 .NET 运行时，不依赖任何外部 CDN，也无需把生产环境 JWT 或证书粘贴到第三方网站。

**[在线浏览器演示](https://sagox.github.io/devpad/)**（纯本地运行，无需安装）

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/ui-light.png">
  <img alt="devpad 离线本地工作台界面：展示已验证 HS256 签名的 JWT 调试器" src="docs/screenshots/ui-dark.png">
</picture>

## 为什么选择 devpad

| 工具 | 运行时 / 资源占用 | Unix 管道 (`stdin`) | 本地 Web UI | 离线 / 零外联 |
|---|---|---|---|---|
| **devpad** | **7.1 MB 静态 Go 二进制文件**（2 个直接依赖，0 个传递依赖，`CGO_ENABLED=0`） | 自动识别 + 19 个工具子命令 | 内嵌 `127.0.0.1`（`Cmd+K`） | 通过严格 CSP 与回环绑定强制保障 |
| `it-tools` | Docker / Node + Vue Web 技术栈 | 不支持 | 支持 | 需自行部署 |
| `DevToys` | .NET 运行时桌面应用 | 部分支持 | 原生 GUI | 支持 |
| `jwt.io` 等在线工具 | 云端 SaaS 网页 | 不支持 | 浏览器 | 请求或运行在第三方域名下 |

## 快速开始

### 安装

```bash
# Homebrew（macOS 与 Linux）
brew install sagox/tap/devpad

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

### 1. 标准输入自动识别

```bash
# macOS: pbpaste | devpad
# Linux: xclip -o -selection clipboard | devpad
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

传入 Cron 表达式、CIDR 网段、X.509 PEM 证书、Unix 时间戳、UUIDv7/ULID、URL、JSON 或 Base64 字符串，`devpad` 均会自动识别类型并输出解析结果：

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

```bash
printf '10.24.0.0/20' | devpad
```

```text
Detected: CIDR (97% confidence)
Summary:  IPv4 CIDR 10.24.0.0/20 (4094 usable hosts, private)

  CIDR:      10.24.0.0/20 (IPv4, private)
  Network:   10.24.0.0
  Broadcast: 10.24.15.255
  Netmask:   255.255.240.0
  Wildcard:  0.0.15.255
  Range:     10.24.0.1 - 10.24.15.254
  Total:     4096
  Usable:    4094
```

### 2. 启动离线本地工作台

```bash
devpad ui
# devpad UI running at http://127.0.0.1:7890 (offline · zero egress · Ctrl+C to stop)
```

使用 `Cmd+K` / `Ctrl+K` 快速切换工具，按 `Cmd+Enter` / `Ctrl+Enter` 立即执行，也可以通过 `--addr 127.0.0.1:8080` 或 `--open` 自定义监听地址或自动打开浏览器。

### 3. 可脚本化的 CLI 子命令（全命令支持 `--json`）

```bash
# 结构化 JSON 差异对比（忽略键顺序）
devpad diff '{"a":1,"b":2}' '{"b":3,"a":1,"c":4}'

# JSON、YAML 与 TOML 互转
printf 'name = "devpad"\nport = 7890\n' | devpad convert --to json

# 离线验证 JWT 签名（支持 HS256/384/512、RS/PS256/384/512、ES256/384/512、EdDSA）
devpad jwt "$TOKEN" --secret "my-secret"

# 从文件或 stdin 检查 PEM 证书及证书链
devpad cert /path/to/cert.pem

# 查询嵌套 JSON 字段，无需编写过滤脚本
printf '{"user":{"roles":["admin","editor"]}}' | devpad json --query 'user.roles[0]'

# 检查 IP 是否落在 CIDR 网段内（支持 IPv4 与 IPv6）
devpad cidr 10.24.0.0/20 --contains 10.24.5.17

# 生成按时间排序的 UUIDv7 或 ULID，或解析内嵌时间戳
devpad id uuidv7 --count 3

# 计算 SHA-256 / SHA-512 / HMAC 并支持常量时间摘要比对
printf 'hello' | devpad hash --key mysecret

# 任意子命令均可输出机器可读的 JSON
devpad cron '0 */4 * * 1-5' --count 5 --json
```

## 内置工具列表（CLI 与 Web UI）

CLI 与 `devpad ui` 共用同一套 Go 核心引擎（`internal/tools` 与 `internal/detect`）：

| 分类 | Web UI 工具 | CLI 子命令 | 功能说明 |
|---|---|---|---|
| 智能识别 | Auto-Inspect | `devpad`（stdin）/ `devpad inspect` | 自动识别 PEM 证书、JWT、CIDR、UUID/ULID、URL、JSON、Cron、Unix/RFC3339 时间戳、Base64 及纯文本 |
| 安全与认证 | JWT Debugger | `devpad jwt` | 解码 Header/Payload/Claims、过期倒计时、离线校验 `HS*`、`RS*`、`PS*`、`ES*`、`EdDSA` 签名 |
| 安全与认证 | X.509 Cert Inspector | `devpad cert` | 解析单个 PEM 证书及证书链、SAN、有效期、密钥算法与位数、SHA-256/SHA-1 指纹、密钥用途 |
| 安全与认证 | Hash & HMAC | `devpad hash` | 计算 MD5、SHA-1、SHA-256、SHA-512、HMAC-SHA256/512，支持常量时间摘要比对 |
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

`devpad ui` 专为处理敏感本地数据（生产环境令牌、私钥证书、内部接口载荷）而设计，从架构上杜绝数据外泄：

- **零外部资源依赖**：所有 HTML、CSS、JS 与 SVG 资源均通过 `//go:embed` 编译进 Go 二进制文件，不请求 Google Fonts、外部 CDN 或统计分析服务。
- **严格的内容安全策略（CSP）**：每个 HTTP 响应均强制设置以下响应头：
  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  ```
- **默认仅绑定回环地址**：除非显式传入 `--allow-remote`，否则拒绝绑定 `0.0.0.0` 或局域网 IP 等非回环地址。
- **跨站本地请求防护**：所有 `POST /api/*` 接口均校验基于 `crypto/rand` 生成的每进程 256 位 `X-Devpad-Token`，强制检查 `Sec-Fetch-Site`（`same-origin` 或 `none`）与回环 `Origin`，并设置 `Cache-Control: no-store`。

## 已知限制与非目标

- **不支持远程拉取 JWKS**：`devpad jwt` 仅使用本地传入的密钥或 PEM 公钥验签。为严格守住零外联原则，刻意不实现远程 `jwks_uri` 请求功能。
- **采用 Go RE2 正则引擎**：`devpad regex` 使用线性时间复杂度的 Go `regexp`（RE2）引擎，以彻底避免正则回溯拒绝服务（ReDoS）。因此不支持反向引用（`\1`）或前瞻/后顾断言（`(?=...)`）等 PCRE 专属特性。
- **标准 5 段 Cron 语法**：`devpad cron` 支持标准 Vixie 5 段格式（`min hour dom month dow`）和 `@hourly`、`@daily` 等宏，不支持 Quartz 6/7 段格式（含秒/年）以及 `L`/`W`/`#` 扩展。
- **10 MB HTTP 请求体上限**：`devpad ui` API 接口将单次请求体限制在 10 MB 以内，以保证浏览器与本地服务的响应可预期；若需处理数百 MB 的大文件，请使用流式 CLI 工具。
- **克制的功能边界**：`devpad` 定位为轻量、快速的离线开发者工具箱，而不是 HTTP API 客户端、数据库浏览器或完整的代码编辑器。

## 本地开发

```bash
go vet ./...
go test -race -count=1 ./...
make build
```

## 相关本地优先工具

- **[readme-visual-skill](https://github.com/sagox/readme-visual-skill)** — 离线 README 转换率审计（0–100）与深浅色自适应 SVG / 技术栈架构图生成器
- **[thinkxray](https://github.com/sagox/thinkxray)** — 零配置扫描本地 `~/.claude`、`~/.codex`、`~/.gemini` 会话日志，定位 Token 浪费与死循环
- **[planpeek](https://github.com/sagox/planpeek)** — 离线 SQL `EXPLAIN ANALYZE` 火焰图、行数误判检测与索引建议工具

## 开源许可

[MIT](LICENSE)
