GO ?= go
VERSION ?= dev

.PHONY: build test check release

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/topsag ./cmd/topsag

test:
	$(GO) test -race ./...

check:
	$(GO) vet ./...
	@test -z "$$($(GO) fmt ./...)" || (echo 'Run go fmt ./... and commit formatting'; exit 1)

release:
	GO="$(GO)" VERSION="$(VERSION)" ./scripts/release.sh
