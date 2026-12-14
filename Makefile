VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: all proto build build-hardened test test-secret vet lint clean

all: build

proto:
	buf dep update
	buf lint
	buf generate

build:
	@mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/bitwarden-server ./cmd/bitwarden-server
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/bitwarden-client ./cmd/bitwarden-client

build-hardened:
	@mkdir -p bin
	GOEXPERIMENT=runtimesecret go build -trimpath -ldflags "$(LDFLAGS)" -o bin/bitwarden-server ./cmd/bitwarden-server
	GOEXPERIMENT=runtimesecret go build -trimpath -ldflags "$(LDFLAGS)" -o bin/bitwarden-client ./cmd/bitwarden-client

test:
	go test -race -count=1 ./...

test-secret:
	GOEXPERIMENT=runtimesecret go test -race -count=1 ./internal/bwcrypto ./internal/vault

vet:
	go vet ./...

lint:
	golangci-lint run ./...

clean:
	rm -rf bin bitwarden-server bitwarden-client coverage.txt
