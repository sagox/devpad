# devpad

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

[![skills.sh](https://img.shields.io/badge/skills.sh-devpad-blue)](https://skills.sh/sagox/devpad/devpad)
[![CI](https://github.com/sagox/devpad/actions/workflows/ci.yml/badge.svg)](https://github.com/sagox/devpad/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sagox/devpad)](https://github.com/sagox/devpad/releases)
[![Go Reference](https://img.shields.io/badge/Go-1.24%2B-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**7.5 MB の単一バイナリで動作する、完全オフライン（外部通信ゼロ）の開発者＆AIプロトコル・ワークベンチ**です。ターミナル、ローカルブラウザ、コーディングエージェントから利用できます。

クリップボードの内容をそのままパイプ（`pbpaste | devpad`）すれば 5 ms 未満で自動判定してデコードします。**`.env`/ログの機密情報＆PII マスキング（`devpad redact`）、Ed25519/ECDSA PEM 鍵＆トークン生成（`devpad keygen`）、JSON → Go/TS/Schema コード生成（`devpad struct`）、MCP JSON-RPC 2.0 フレーム、OpenAI/Anthropic/Gemini SSE ストリーム、LLM トークン/コスト試算（Claude 5.6、GPT-6.3 Astra、Gemini Helium、DeepSeek V4、Kimi K3）、JWT、X.509 証明書、Cron、CIDR、JSON/YAML/TOML** に対応し、`devpad ui`（`127.0.0.1` `Cmd+K` UI + ローカル履歴）および `devpad mcp`（オフライン MCP 2.x stdio サーバー）を搭載しています。

**[ブラウザ上のライブデモを試す](https://sagox.github.io/devpad/)**（インストール不要・Go-WASM でローカル完結） · [Agent Skill](SKILL.md)

![機密マスキング、Ed25519 鍵生成、JSON→Go Struct、MCP JSON-RPC をオフラインで処理する devpad ライブデモ](docs/screenshots/hero.gif)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/ui-light.png">
  <img alt="Secret & PII Redactor と JSON to Go Struct を表示する devpad オフラインローカルワークベンチ" src="docs/screenshots/ui-dark.png">
</picture>

## devpad を選ぶ理由

| ツール | ランタイム / フットプリント | Unix パイプ (`stdin`) | AI / MCP / セキュリティツール | ローカル Web UI | オフライン / 外部通信ゼロ |
|---|---|---|---|---|---|
| **devpad** | **7.5 MB 静的 Go バイナリ**（直接依存 2 個・推移的依存 0 個、`CGO_ENABLED=0`） | 自動判定 + 25 サブコマンド | **機密マスキング、Ed25519 鍵生成、JSON→Go/TS、MCP/SSE、LLM トークン、`devpad mcp`** | 埋め込み `127.0.0.1` (`Cmd+K` + 履歴) + Go-WASM | 厳格な CSP とループバック限定バインドで保証 |
| `it-tools` | Docker / Node + Vue Web スタック | 非対応 | 非対応 | 対応 | セルフホストが必要 |
| `DevToys` | .NET ランタイム デスクトップアプリ | 一部対応 | 非対応 | ネイティブ GUI | 対応 |
| `jwt.io` などの Web ツール | クラウド SaaS サイト | 非対応 | 非対応 | ブラウザ | サードパーティオリジン上で実行・送信 |

## クイックスタート

### インストール

```bash
# インストール不要の npx ランチャー（GitHub Releases の SHA-256 を検証）
npx @sagox/devpad

# Homebrew (macOS & Linux)
brew install sagox/tap/devpad

# Agent Skill (Claude Code, Codex, Cursor, OpenCode, Antigravity)
npx skills add sagox/devpad

# シェルインストーラー (Linux & macOS、GitHub Releases の SHA-256 を検証)
curl -fsSL https://raw.githubusercontent.com/sagox/devpad/main/install.sh | sh

# Go 1.24+
go install github.com/sagox/devpad/cmd/devpad@latest
```

または [GitHub Releases](https://github.com/sagox/devpad/releases) から Linux / macOS / Windows（`amd64` / `arm64`）向けのビルド済みバイナリと SHA-256 チェックサムをダウンロードするか、ソースからビルドしてください：

```bash
git clone https://github.com/sagox/devpad.git
cd devpad
make build
```

シェル補完を有効にするには、`devpad completion <bash|zsh|fish>` を実行してください。

### 1. LLM へ貼り付ける前に機密情報をローカルでマスキング（`devpad redact`）

```bash
# API キー、JWT、PEM 秘密鍵、DB パスワード、メール、IPv4 を決定論的にマスキング
devpad redact .env
# または標準入力へパイプすれば .env / ログ内の機密情報を自動検出します
pbpaste | devpad
```

### 2. 標準入力からの自動判定

```bash
# MCP JSON-RPC 2.0 フレームやツールスキーマを自動解析
printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"decode_jwt","arguments":{"token":"..."}}}' | devpad

# OpenAI / Anthropic / Gemini / MCP SSE ストリームを自動再構成
cat stream.txt | devpad

# JWT、PEM 証明書、Cron、CIDR、タイムスタンプ、ULID、Base64 をデコード
printf 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDJhIiwiZW1haWwiOiJkZXZAZXhhbXBsZS5jb20iLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3OTcxODAwMDAsImV4cCI6MTc5NzI2NjQwMH0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' | devpad
```

### 3. オフラインローカルワークベンチの起動

```bash
devpad ui
# devpad UI running at http://127.0.0.1:7890 (offline · zero egress · Ctrl+C to stop)
```

`Cmd+K` / `Ctrl+K` で全 **22 ツール**を切り替え、`Cmd+Enter` / `Ctrl+Enter` で即座に実行できます。サイドバーの `Recent (Local)` から非機密スニペット履歴を復元でき、`--addr 127.0.0.1:8080` や `--open` で動作を調整できます。

### 4. オフライン MCP 2.x サーバー（`devpad mcp`）＆ Agent Skill

Claude Code、Codex、Cursor、Antigravity に外部通信ゼロの MCP `2025-11-25` stdio サーバーとして接続できます：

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

公開される MCP ツール（10 種）：`inspect_payload`、`redact_secrets`、`generate_secret`、`json_to_types`、`inspect_mcp_rpc`、`decode_sse_stream`、`estimate_llm_tokens`、`decode_jwt`、`diff_inputs`、`convert_format`。

### 5. スクリプト連携向け CLI サブコマンド（全コマンドで `--json` 対応）

```bash
# ログや .env の機密情報・PII をマスク
devpad redact trace.log --style mask --keep-ips

# Ed25519 / ECDSA PEM 鍵ペア、プレフィックス付き API トークン、ランダムパスワードを生成
devpad keygen ed25519 --json
devpad keygen token --prefix sk_live_ -n 3

# JSON サンプルから Go struct / TypeScript interface / JSON Schema を生成
devpad struct payload.json --to go --name SessionTrace

# MCP JSON-RPC 2.0 NDJSON / Content-Length フレームまたは OpenAI/Anthropic ツールスキーマを検査
devpad mcp-inspect trace.ndjson

# OpenAI / Anthropic / Gemini / MCP SSE ストリームからテキストとツール呼び出しを再構成
devpad sse stream.txt

# LLM トークン数、コンテキスト使用率、主要モデル API コストをオフライン試算
devpad tokens prompt.md --model claude

# 構造化 JSON 差分比較（キーの順序を無視）
devpad diff '{"a":1,"b":2}' '{"b":3,"a":1,"c":4}'

# JSON / YAML / TOML の相互変換
printf 'name = "devpad"\nport = 7890\n' | devpad convert --to json

# JWT 署名のオフライン検証（HS256/384/512、RS/PS256/384/512、ES256/384/512、EdDSA）
devpad jwt "$TOKEN" --secret "my-secret"

# CIDR 内の IP 包含判定（IPv4 & IPv6 対応）
devpad cidr 10.24.0.0/20 --contains 10.24.5.17
```

## 搭載ツール一覧（CLI & Web UI 全 22 ツール）

CLI と `devpad ui` / Go-WASM プレイグラウンドは、まったく同じ Go エンジン（`internal/tools` および `internal/detect`）の上で動作します：

| カテゴリ | Web UI ツール | CLI サブコマンド | 機能概要 |
|---|---|---|---|
| 解析・判定 | Auto-Inspect | `devpad` (stdin) / `devpad inspect` | MCP JSON-RPC、SSE ストリーム、`.env` 機密、PEM 証明書、JWT、CIDR、UUID/ULID、URL、JSON、Cron、日時、Base64、テキストを自動判定 |
| AI & MCP | Secret & PII Redactor | `devpad redact` | OpenAI/Anthropic/GitHub/AWS/Stripe/Slack/Google キー、JWT、PEM 秘密鍵、DB パスワード、`.env`、メール、IPv4 を決定論的にマスク |
| AI & MCP | MCP & Tool-Call Inspector | `devpad mcp-inspect` | 単一/バッチ/NDJSON/`Content-Length` MCP JSON-RPC 2.0 解析および OpenAI/Anthropic `inputSchema`・引数検証 |
| AI & MCP | SSE Stream Decoder | `devpad sse` | OpenAI Chat/Responses、Anthropic Messages、Gemini、MCP の `text/event-stream` からテキスト・思考・ツール呼び出し・使用量を再構成 |
| AI & MCP | LLM Token & Cost | `devpad tokens` | オフライン BPE ヒューリスティックによるトークン数、文字密度、コンテキスト使用率、Claude 5.6 / GPT-6.3 Astra / Gemini Helium / DeepSeek V4 / Kimi K3 コスト試算 |
| セキュリティ・認証 | Keypair & Secret Gen | `devpad keygen` | オフライン CSPRNG Ed25519 / ECDSA P-256 PEM 鍵ペア（SHA-256 指紋付き）、API トークン、Hex シークレット、パスワード生成 |
| セキュリティ・認証 | JWT Debugger | `devpad jwt` | Header/Payload/Claims デコード、有効期限カウントダウン、`HS*` / `RS*` / `PS*` / `ES*` / `EdDSA` オフライン署名検証 |
| セキュリティ・認証 | X.509 Cert Inspector | `devpad cert` | 単一 PEM および証明書チェーン、SAN、有効期限、鍵アルゴリズム・ビット長、SHA-256/SHA-1 フィンガープリント、Key Usage |
| セキュリティ・認証 | Hash & HMAC | `devpad hash` | MD5、SHA-1、SHA-256、SHA-512、HMAC-SHA256/512、定数時間ダイジェスト比較 |
| データ・フォーマット | JSON → Go / TS / Schema | `devpad struct` | JSON サンプルから Go struct（`json` タグ・`omitempty` 付）、TypeScript interface、JSON Schema (2020-12) を推論生成 |
| データ・フォーマット | JSON Format & Query | `devpad json` | 整形、圧縮（Minify）、再帰的キーソート、構造統計、ドット/ブラケット記法によるパス検索 |
| データ・フォーマット | JSON / Text Diff | `devpad diff` | キー順序に依存しない構造化 JSON 差分および LCS ベースの Unified テキスト差分 |
| データ・フォーマット | JSON <-> YAML <-> TOML | `devpad convert` | 入力形式の自動検出を伴うロスレス相互変換 |
| 時間・パース | Cron Explainer | `devpad cron` | 標準 5 フィールド Cron と `@hourly`/`@daily` 等のマクロに対応、英語解説とタイムゾーン指定での次回実行時刻算出 |
| 時間・パース | Timestamp & TZ | `devpad time` | Unix 秒/ミリ秒/マイクロ秒/ナノ秒、RFC3339、RFC1123、日付の自動判定、タイムゾーン変換、相対時間差 |
| 時間・パース | Regex Tester | `devpad regex` | 線形時間の Go RE2 マッチング、バイトオフセット、名前付き・番号付きキャプチャグループ、置換プレビュー |
| エンコード・ID | Base64 / Hex / URL / HTML | `devpad base64`, `hex`, `url`, `html` | 標準・URL セーフ変換、空白やパディング省略 Base64 の許容、コロン/`0x` 付き Hex の許容 |
| エンコード・ID | URL Parser | `devpad url` | スキーム、ホスト、ポート、パス、フラグメント、順序を保持したクエリパラメータ一覧の解析 |
| エンコード・ID | UUID & ULID | `devpad id` | 暗号学的乱数 UUIDv4、RFC 9562 UUIDv7、Crockford Base32 ULID の生成とタイムスタンプ解析 |
| ネットワーク・テキスト | CIDR & Subnet | `devpad cidr` | 任意精度の IPv4/IPv6 サブネット演算（`/31`, `/32`, `/64`, `/128`）、アドレス範囲分類、IP 包含判定 |
| ネットワーク・テキスト | Text & Case | `devpad text` | `camel`, `snake`, `kebab`, `pascal`, `screaming`, ソート, 重複排除, 反転, トリム, バイト/文字/単語数集計 |
| ネットワーク・テキスト | Chmod & HTTP Ref | `devpad chmod`, `devpad http` | 8 進数 <-> シンボリック表記（setuid/setgid/sticky 対応）の相互変換、1xx-5xx HTTP ステータス検索 |

## セキュリティと外部通信ゼロの設計

`devpad ui` は、本番用トークンや秘密証明書、`.env` 機密、社内 MCP/LLM トレースといった機密データを外部へ漏洩させずにローカルで検証するために設計されています：

- **外部アセットを一切含まない**：HTML、CSS、JS、SVG アセットはすべて `//go:embed` により Go バイナリへ直接組み込まれます。Google Fonts、外部 CDN、アクセス解析、外部リクエストは一切存在しません。
- **厳格な Content-Security-Policy (CSP)**：すべての HTTP レスポンスに以下のヘッダーを付与します：
  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  ```
- **機密入力を保存しないローカル履歴**：`Recent (Local)` は非機密ツールの入力のみをブラウザの `localStorage` に保存し、`redact` / `jwt` / `hash` / `keygen` の入力は保存しません。
- **デフォルトでループバック専用**：`--allow-remote` を明示的に指定しない限り、非ループバックアドレス（`0.0.0.0` や LAN IP）へのバインドを拒否します。
- **クロスサイト・ローカルホスト攻撃対策**：すべての `POST /api/*` エンドポイントでプロセスごとに `crypto/rand` で生成した 256-bit `X-Devpad-Token` を検証し、`Sec-Fetch-Site`（`same-origin` または `none`）およびループバック `Origin` をチェックしたうえで `Cache-Control: no-store` を設定します。

## 制約事項とスコープ外（Non-Goals）

- **ルールベースの決定論的マスキング**：`devpad redact` は既知のキープレフィックス（`sk-ant-`, `sk-proj-`, `ghp_`, `AKIA` 等）、PEM 秘密鍵、JWT、URL 認証情報、`.env` 変数名、メール、IPv4 を検出します。プレフィックスや変数名のない一般的な文章中のパスワードは誤検知防止のため推測しません。
- **ヒューリスティックによる LLM トークン試算**：`devpad tokens` は外部トークナイザ表をダウンロードしないよう決定論的オフライン BPE 近似計算（各モデル固有の `tiktoken`/SentencePiece に対し概ね `±10–15%`）を行います。正確な課金確認には各プロバイダの API 使用量メタデータをご参照ください。
- **リモート JWKS の取得は非対応**：`devpad jwt` はローカルで指定されたシークレットまたは PEM 公開鍵のみで署名検証を行います。厳格な外部通信ゼロ保証を維持するため、リモートの `jwks_uri` を取得する機能は意図的に実装していません。
- **Go RE2 正規表現エンジン**：`devpad regex` は壊滅的バックトラッキング（ReDoS）を防ぐため、線形時間で動作する Go 標準の `regexp` (RE2) エンジンを使用しています。そのため、後方参照（`\1`）や先読み/後読み（`(?=...)`）などの PCRE 独自機能は利用できません。
- **標準 5 フィールド Cron**：`devpad cron` は標準的な Vixie 5 フィールド形式（`min hour dom month dow`）および `@` マクロ（`@hourly`、`@daily` 等）をサポートします。Quartz の 6/7 フィールド構文（秒・年）や `L`/`W`/`#` 拡張は非対応です。
- **HTTP ペイロード上限 10 MB**：`devpad ui` の API エンドポイントはリクエストボディを最大 10 MB に制限しています。数百 MB 規模のファイル処理には専用のストリーミング CLI ツールをご利用ください。
- **特化型のスコープ**：`devpad` は高速なオフライン開発ユーティリティであり、HTTP API クライアント、データベースブラウザ、汎用コードエディタを目指したものではありません。

## 開発とテスト

```bash
go vet ./...
go test -race -count=1 ./...
make build
```

## 関連ローカルファースト・ツール

- **[readme-visual-skill](https://github.com/sagox/readme-visual-skill)** — README 監査（0–100）、48 アイコン対応の自動構成 SVG・オフライン HTML ウォークスルー生成
- **[thinkxray](https://github.com/sagox/thinkxray)** — `~/.claude` / `~/.codex` / `~/.gemini` / OpenCode / Cursor 向けのローカル `127.0.0.1` ダッシュボード＆キャッシュ崩壊検出
- **[planpeek](https://github.com/sagox/planpeek)** — オフライン SQL マイグレーション監査、`EXPLAIN ANALYZE` フレームグラフ・差分 SVG・インデックス提案ツール

## ライセンス

[MIT](LICENSE)
