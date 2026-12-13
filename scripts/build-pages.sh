#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-dist/pages}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

GOROOT="$(go env GOROOT)"
WASM_EXEC=""
if [[ -f "$GOROOT/lib/wasm/wasm_exec.js" ]]; then
  WASM_EXEC="$GOROOT/lib/wasm/wasm_exec.js"
elif [[ -f "$GOROOT/misc/wasm/wasm_exec.js" ]]; then
  WASM_EXEC="$GOROOT/misc/wasm/wasm_exec.js"
else
  echo "ERROR: unable to locate wasm_exec.js in GOROOT ($GOROOT)" >&2
  exit 1
fi

VERSION="${VERSION:-$(git -C "$ROOT_DIR" describe --tags --always --dirty 2>/dev/null || echo "wasm")}"

echo "Building devpad.wasm (version: ${VERSION})..."
(
  cd "$ROOT_DIR"
  GOOS=js GOARCH=wasm go build -trimpath \
    -ldflags="-s -w -checklinkname=0 -X runtime.defaultGOROOT= -X github.com/sagox/devpad/internal/wasmbridge.Version=${VERSION}" \
    -o "$OUT_ABS/devpad.wasm" ./cmd/devpad-wasm
)

cp "$ROOT_DIR/internal/server/web/style.css" "$OUT_ABS/style.css"
cp "$ROOT_DIR/internal/server/web/app.js" "$OUT_ABS/app.js"
cp "$ROOT_DIR/docs/wasm/wasm-loader.js" "$OUT_ABS/wasm-loader.js"
cp "$WASM_EXEC" "$OUT_ABS/wasm_exec.js"

awk '
BEGIN {
  saw_html = 0
  saw_token = 0
  saw_css = 0
  saw_theme = 0
  saw_app = 0
}
{
  line = $0
  if (index(line, "<html lang=\"en\">") > 0) {
    sub("<html lang=\"en\">", "<html lang=\"en\" data-runtime=\"wasm\">", line)
    saw_html = 1
  }
  if (index(line, "name=\"devpad-token\"") > 0) {
    saw_token = 1
    next
  }
  if (index(line, "href=\"/style.css\"") > 0) {
    sub("href=\"/style.css\"", "href=\"style.css\"", line)
    saw_css = 1
  }
  if (index(line, "id=\"theme-toggle\"") > 0) {
    print "        <a id=\"repoLink\" class=\"btn btn-subtle btn-sm\" href=\"https://github.com/sagox/devpad\" target=\"_blank\" rel=\"noopener noreferrer\" hidden>GitHub / CLI</a>"
    saw_theme = 1
  }
  if (index(line, "<script src=\"/app.js\" defer></script>") > 0) {
    print "  <script src=\"wasm_exec.js\" defer></script>"
    print "  <script src=\"wasm-loader.js\" defer></script>"
    print "  <script src=\"app.js\" defer></script>"
    saw_app = 1
    next
  }
  print line
}
END {
  if (!saw_html || !saw_token || !saw_css || !saw_theme || !saw_app) {
    printf("ERROR: index.html transform failed (html=%d token=%d css=%d theme=%d app=%d)\n", saw_html, saw_token, saw_css, saw_theme, saw_app) > "/dev/stderr"
    exit 1
  }
}
' "$ROOT_DIR/internal/server/web/index.html" > "$OUT_ABS/index.html"

: > "$OUT_ABS/.nojekyll"

RAW_BYTES=$(wc -c < "$OUT_ABS/devpad.wasm")
if command -v gzip >/dev/null 2>&1; then
  GZ_BYTES=$(gzip -9 -c "$OUT_ABS/devpad.wasm" | wc -c)
  echo "Built GitHub Pages bundle at $OUT_ABS"
  echo "  devpad.wasm: ${RAW_BYTES} bytes uncompressed, ${GZ_BYTES} bytes gzipped"
else
  echo "Built GitHub Pages bundle at $OUT_ABS"
  echo "  devpad.wasm: ${RAW_BYTES} bytes uncompressed"
fi
