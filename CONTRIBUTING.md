# Contributing to devpad

Thank you for helping improve `devpad`. Before opening a pull request, please review the architectural invariants below — CI enforces several of them automatically.

## Architectural Invariants

1. **Minimal dependencies:** `devpad` uses only the Go standard library plus two direct dependencies (`github.com/pelletier/go-toml/v2` and `gopkg.in/yaml.v3`) with zero transitive dependencies. Do not add new dependencies to `go.mod` when standard library packages suffice.
2. **Static `CGO_ENABLED=0` builds:** All code must compile cleanly with `CGO_ENABLED=0` across `linux`, `darwin`, and `windows` (`amd64` and `arm64`).
3. **15 MB binary size budget:** CI cross-compiles all release targets and fails if any binary reaches or exceeds 15 MB (the current stripped binary is ~7.1 MB). Keep embedded web assets (`internal/server/web`) lean and dependency-free.
4. **Zero-egress & loopback security model:**
   - All web UI assets must be embedded via `//go:embed`. Never load external fonts, scripts, stylesheets, images, or analytics.
   - Preserve the strict `Content-Security-Policy` headers, loopback-only default binding (`127.0.0.1`), `X-Devpad-Token`, `Sec-Fetch-Site`, and `Origin` checks on `POST /api/*`.
   - Never add features that make outbound network requests (such as remote JWKS fetching).
5. **Single shared engine:** Tool logic belongs in `internal/tools` and auto-detection in `internal/detect`. Both `internal/cli` and `internal/server` must call the same underlying functions so CLI and Web UI behavior never drift.

## Local Development

Requires Go 1.24+.

```bash
# Run static analysis
go vet ./...

# Run the full test suite with the race detector
go test -race -count=1 ./...

# Build a stripped static binary
make build
```

## Pull Request Checklist

- [ ] Changes respect the dependency, `CGO_ENABLED=0`, binary size, and zero-egress invariants above.
- [ ] New CLI commands or flags update `printTopHelp` / `subcommandHelps` in `internal/cli/cli.go` and shell completions in `internal/cli/completion.go`.
- [ ] Unit tests cover core behavior, edge cases, and error paths.
- [ ] `go vet ./...` and `go test -race -count=1 ./...` pass with zero warnings.
- [ ] For larger features or architectural changes, open an issue first to align on scope.
