# devpad

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md)

[![CI](https://github.com/sagox/devpad/actions/workflows/ci.yml/badge.svg)](https://github.com/sagox/devpad/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sagox/devpad)](https://github.com/sagox/devpad/releases)
[![Go Reference](https://img.shields.io/badge/Go-1.24%2B-00ADD8)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**7.1 MB の単一バイナリで動作する、完全オフライン（外部通信ゼロ）の開発者向けワークベンチ**です。ターミナルとローカルブラウザの両方で利用できます。

クリップボードの内容をそのままパイプ（`pbpaste | devpad`）すれば 5 ms 未満で入力形式を自動判定してデコードします。`devpad ui` を実行すれば、`127.0.0.1` に埋め込まれた `Cmd+K` 対応のワークベンチが即座に起動します。Docker、Electron、.NET ランタイム、外部 CDN は一切不要で、本番環境の JWT や秘密証明書を外部サイトに貼り付ける必要もありません。

**[ブラウザ上のライブデモを試す](https://sagox.github.io/devpad/)**（インストール不要・ローカル完結）

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ui-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/ui-light.png">
  <img alt="HS256 署名検証済みの JWT Debugger を表示する devpad オフラインローカルワークベンチ" src="docs/screenshots/ui-dark.png">
</picture>

## devpad を選ぶ理由

| ツール | ランタイム / フットプリント | Unix パイプ (`stdin`) | ローカル Web UI | オフライン / 外部通信ゼロ |
|---|---|---|---|---|
| **devpad** | **7.1 MB 静的 Go バイナリ**（直接依存 2 個・推移的依存 0 個、`CGO_ENABLED=0`） | 自動判定 + 19 サブコマンド | 埋め込み `127.0.0.1` (`Cmd+K`) | 厳格な CSP とループバック限定バインドで保証 |
| `it-tools` | Docker / Node + Vue Web スタック | 非対応 | 対応 | セルフホストが必要 |
| `DevToys` | .NET ランタイム デスクトップアプリ | 一部対応 | ネイティブ GUI | 対応 |
| `jwt.io` などの Web ツール | クラウド SaaS サイト | 非対応 | ブラウザ | サードパーティオリジン上で実行・送信 |

## クイックスタート

### インストール

```bash
# Homebrew (macOS & Linux)
brew install sagox/tap/devpad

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

### 1. 標準入力からの自動判定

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

Cron 式、CIDR ブロック、X.509 PEM 証明書、Unix タイムスタンプ、UUIDv7/ULID、URL、JSON、Base64 文字列などをパイプすれば、`devpad` が種類を自動で分類して解析結果を表示します：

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

### 2. オフラインローカルワークベンチの起動

```bash
devpad ui
# devpad UI running at http://127.0.0.1:7890 (offline · zero egress · Ctrl+C to stop)
```

`Cmd+K` / `Ctrl+K` でツールを切り替え、`Cmd+Enter` / `Ctrl+Enter` で即座に実行できます。バインドアドレスの変更には `--addr 127.0.0.1:8080`、ブラウザの自動起動には `--open` を指定してください。

### 3. スクリプト連携向け CLI サブコマンド（全コマンドで `--json` 対応）

```bash
# 構造化 JSON 差分比較（キーの順序を無視）
devpad diff '{"a":1,"b":2}' '{"b":3,"a":1,"c":4}'

# JSON / YAML / TOML の相互変換
printf 'name = "devpad"\nport = 7890\n' | devpad convert --to json

# JWT 署名のオフライン検証（HS256/384/512、RS/PS256/384/512、ES256/384/512、EdDSA）
devpad jwt "$TOKEN" --secret "my-secret"

# ファイルまたは stdin から PEM 証明書・証明書チェーンを検査
devpad cert /path/to/cert.pem

# フィルタスクリプト不要でネストされた JSON をクエリ
printf '{"user":{"roles":["admin","editor"]}}' | devpad json --query 'user.roles[0]'

# CIDR 内の IP 包含判定（IPv4 & IPv6 対応）
devpad cidr 10.24.0.0/20 --contains 10.24.5.17

# 時刻順ソート可能な UUIDv7 / ULID の生成と埋め込みタイムスタンプの解析
devpad id uuidv7 --count 3

# SHA-256 / SHA-512 / HMAC 計算と定数時間ダイジェスト比較
printf 'hello' | devpad hash --key mysecret

# 任意のコマンドから機械可読な JSON 出力を取得
devpad cron '0 */4 * * 1-5' --count 5 --json
```

## 搭載ツール一覧（CLI & Web UI）

CLI と `devpad ui` は、まったく同じ Go エンジン（`internal/tools` および `internal/detect`）の上で動作します：

| カテゴリ | Web UI ツール | CLI サブコマンド | 機能概要 |
|---|---|---|---|
| 解析・判定 | Auto-Inspect | `devpad` (stdin) / `devpad inspect` | PEM 証明書、JWT、CIDR、UUID/ULID、URL、JSON、Cron、Unix/RFC3339 日時、Base64、生テキストを自動判定 |
| セキュリティ・認証 | JWT Debugger | `devpad jwt` | Header/Payload/Claims デコード、有効期限カウントダウン、`HS*` / `RS*` / `PS*` / `ES*` / `EdDSA` オフライン署名検証 |
| セキュリティ・認証 | X.509 Cert Inspector | `devpad cert` | 単一 PEM および証明書チェーン、SAN、有効期限、鍵アルゴリズム・ビット長、SHA-256/SHA-1 フィンガープリント、Key Usage |
| セキュリティ・認証 | Hash & HMAC | `devpad hash` | MD5、SHA-1、SHA-256、SHA-512、HMAC-SHA256/512、定数時間ダイジェスト比較 |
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

`devpad ui` は、本番用トークンや秘密証明書、社内ペイロードといった機密データを外部へ漏洩させずにローカルで検証するために設計されています：

- **外部アセットを一切含まない**：HTML、CSS、JS、SVG アセットはすべて `//go:embed` により Go バイナリへ直接組み込まれます。Google Fonts、外部 CDN、アクセス解析、外部リクエストは一切存在しません。
- **厳格な Content-Security-Policy (CSP)**：すべての HTTP レスポンスに以下のヘッダーを付与します：
  ```text
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
  ```
- **デフォルトでループバック専用**：`--allow-remote` を明示的に指定しない限り、非ループバックアドレス（`0.0.0.0` や LAN IP）へのバインドを拒否します。
- **クロスサイト・ローカルホスト攻撃対策**：すべての `POST /api/*` エンドポイントでプロセスごとに `crypto/rand` で生成した 256-bit `X-Devpad-Token` を検証し、`Sec-Fetch-Site`（`same-origin` または `none`）およびループバック `Origin` をチェックしたうえで `Cache-Control: no-store` を設定します。

## 制約事項とスコープ外（Non-Goals）

- **リモート JWKS の取得は非対応**：`devpad jwt` はローカルで指定されたシークレットまたは PEM 公開鍵のみで署名検証を行います。厳格な外部通信ゼロ保証を維持するため、リモートの `jwks_uri` を取得する機能は意図的に実装していません。
- **Go RE2 正規表現エンジン**：`devpad regex` は壊滅的バックトラッキング（ReDoS）を防ぐため、線形時間で動作する Go 標準の `regexp` (RE2) エンジンを使用しています。そのため、後方参照（`\1`）や先読み/後読み（`(?=...)`）などの PCRE 独自機能は利用できません。
- **標準 5 フィールド Cron**：`devpad cron` は標準的な Vixie 5 フィールド形式（`min hour dom month dow`）および `@` マクロ（`@hourly`、`@daily` 等）をサポートします。Quartz の 6/7 フィールド構文（秒・年）や `L`/`W`/`#` 拡張は非対応です。
- **HTTP ペイロード上限 10 MB**：`devpad ui` の API エンドポイントは、ブラウザとサーバーの応答性を一定に保つためリクエストボディを最大 10 MB に制限しています。数百 MB 規模のファイル処理には専用のストリーミング CLI ツールをご利用ください。
- **特化型のスコープ**：`devpad` は高速なオフライン開発ユーティリティであり、HTTP API クライアント、データベースブラウザ、汎用コードエディタを目指したものではありません。

## 開発とテスト

```bash
go vet ./...
go test -race -count=1 ./...
make build
```

## 関連ローカルファースト・ツール

- **[readme-visual-skill](https://github.com/sagox/readme-visual-skill)** — README 監査（0–100）とダーク/ライト対応 SVG・構成図ジェネレーター
- **[thinkxray](https://github.com/sagox/thinkxray)** — ローカル `~/.claude` / `~/.codex` / `~/.gemini` セッションのトークン消費・ループ診断
- **[planpeek](https://github.com/sagox/planpeek)** — オフライン SQL `EXPLAIN ANALYZE` フレームグラフ・インデックス提案ツール

## ライセンス

[MIT](LICENSE)
