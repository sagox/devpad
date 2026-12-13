BINARY := devpad
PKG := ./cmd/devpad
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/sagox/devpad/internal/cli.Version=$(VERSION)

.PHONY: all build test vet clean install wasm pages

all: build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) $(PKG)

wasm:
	mkdir -p dist
	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w -checklinkname=0 -X runtime.defaultGOROOT= -X github.com/sagox/devpad/internal/wasmbridge.Version=$(VERSION)" -o dist/devpad.wasm ./cmd/devpad-wasm

pages:
	VERSION="$(VERSION)" bash scripts/build-pages.sh dist/pages

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

clean:
	rm -rf $(BINARY) dist/ bin/ coverage.txt *.out *.test *.prof

install:
	CGO_ENABLED=0 go install -trimpath -ldflags="$(LDFLAGS)" $(PKG)
